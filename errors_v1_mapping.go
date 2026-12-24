package sso

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// v1OperationVariants holds one operation's generated v1 variants. A nil
// variant means the operation has no such kind; a native error of that kind
// is then returned unmapped rather than forced into another class.
type v1OperationVariants struct {
	invalid, denied, replay, unknown error
	unavailable                      func(time.Duration) error
}

// v1OperationError is a native error mapped onto one operation's v1 variant.
// errors.Is and errors.As match the variant and, through it, its class. The
// sanitized native cause stays reachable through Unwrap, so an
// UnknownCommitError's CommandID or an UnavailableError's RetryAfter survives.
// See sanitizeV1Cause for what the cause keeps.
type v1OperationError struct {
	variant, cause error
}

func (e v1OperationError) Error() string { return e.variant.Error() }

// Is matches the variant and its class.
func (e v1OperationError) Is(target error) bool { return errors.Is(e.variant, target) }

// As fills a target of the variant's type.
func (e v1OperationError) As(target any) bool { return errors.As(e.variant, target) }

// Unwrap returns the sanitized native cause, or nil when nothing typed remains.
func (e v1OperationError) Unwrap() error { return e.cause }

// v1ThrottledCause stands in for a bare ErrThrottled leaf. It matches only
// ErrThrottled, so callers can still tell throttling from other unavailability,
// and never a class or an operation's variant.
type v1ThrottledCause struct{}

func (v1ThrottledCause) Error() string { return string(ErrThrottled) }

// Is matches ErrThrottled only.
func (v1ThrottledCause) Is(target error) bool { return target == ErrThrottled }

// v1TypedCause keeps a typed wrapper from a native package, such as a busy
// refusal that unwraps to a legacy sentinel, as an opaque leaf. errors.As still
// fills a target of exactly the wrapper's type, but errors.Is never reaches
// through it: Unwrap returns only the wrapper's sanitized inner cause.
type v1TypedCause struct {
	typed, inner error
}

func (c v1TypedCause) Error() string { return c.typed.Error() }

// Unwrap returns the wrapper's sanitized inner cause, or nil.
func (c v1TypedCause) Unwrap() error { return c.inner }

// As fills a non-interface target whose type is exactly the wrapper's type.
func (c v1TypedCause) As(target any) bool {
	destination := reflect.ValueOf(target)
	if destination.Kind() != reflect.Pointer || destination.IsNil() {
		return false
	}
	element := destination.Elem()
	if element.Kind() == reflect.Interface || element.Type() != reflect.TypeOf(c.typed) {
		return false
	}
	element.Set(reflect.ValueOf(c.typed))
	return true
}

// sanitizeV1Cause rebuilds the native cause tree without bare legacy sentinel
// leaves and reports whether anything changed. A bare sso.Error matches every
// operation's variant of its class, so keeping one anywhere in the tree,
// including inside a join or a %w wrap, would let the mapped error match a
// sibling operation. Typed leaves (identity and organization values,
// UnknownCommitError, NotCommittedError, UnavailableError) are kept; a bare
// ErrThrottled becomes v1ThrottledCause. A standard-library join is rebuilt
// from what remains and a standard-library %w wrap is replaced by its cleaned
// cause, since the mapped error's message is the variant's. Any other wrapper
// whose subtree changed becomes a v1TypedCause, keeping its type. An
// operation's mapped error inside the tree is replaced by its own cause,
// already sanitized, or by its class's typed root when it has none, so its
// variant never survives a remap while its class and typed leaves do.
func sanitizeV1Cause(err error) (error, bool) {
	//glippy:ignore error-type-assertion -- only this exact node is replaced; the rest of the tree recurses below
	if mapped, ok := err.(v1OperationError); ok {
		if mapped.cause != nil {
			return mapped.cause, true
		}
		return v1ClassRoot(mapped.variant), true
	}
	//glippy:ignore error-type-assertion -- only the exact bare sentinel leaf is replaced; wrapped values recurse below
	if sentinel, bare := err.(Error); bare {
		if sentinel == ErrThrottled {
			return v1ThrottledCause{}, true
		}
		return nil, true
	}
	var inner error
	switch wrapped := err.(type) {
	case interface{ Unwrap() []error }:
		children := wrapped.Unwrap()
		kept := make([]error, 0, len(children))
		changed := false
		for _, child := range children {
			clean, childChanged := sanitizeV1Cause(child)
			changed = changed || childChanged
			if clean != nil {
				kept = append(kept, clean)
			}
		}
		if !changed {
			return err, false
		}
		switch len(kept) {
		case 0:
		case 1:
			inner = kept[0]
		default:
			inner = errors.Join(kept...)
		}
	case interface{ Unwrap() error }:
		clean, changed := sanitizeV1Cause(wrapped.Unwrap())
		if !changed {
			return err, false
		}
		inner = clean
	default:
		return err, false
	}
	if standardLibraryWrapper(err) {
		return inner, true
	}
	return v1TypedCause{typed: err, inner: inner}, true
}

// standardLibraryWrapper reports whether err is an errors.Join or fmt.Errorf
// wrapper, which carries no type of its own worth keeping.
func standardLibraryWrapper(err error) bool {
	typ := reflect.TypeOf(err)
	if typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	return typ.PkgPath() == "errors" || typ.PkgPath() == "fmt"
}

type v1ErrorKind uint8

const (
	v1KindNone v1ErrorKind = iota
	v1KindInvalid
	v1KindDenied
	v1KindConflict
	v1KindUnavailable
	v1KindUnknown
)

// mapV1OperationError maps a native error onto the operation's variant of its
// kind. nil, an already mapped error, a cancellation, an unclassified error
// and a kind the operation has no variant for are returned unchanged.
func mapV1OperationError(err error, v v1OperationVariants) error {
	if err == nil {
		return nil
	}
	var mapped v1OperationError
	if errors.As(err, &mapped) && !v.hasForeignNode(err) {
		return err
	}
	foreign := v.hasForeignNode(err)
	kind, retry := classifyV1Error(err)
	var variant error
	switch kind {
	case v1KindInvalid:
		variant = v.invalid
	case v1KindDenied:
		variant = v.denied
	case v1KindConflict:
		variant = v.replay
	case v1KindUnknown:
		variant = v.unknown
	case v1KindUnavailable:
		if v.unavailable != nil {
			variant = v.unavailable(retry)
		}
	case v1KindNone:
	}
	cause, _ := sanitizeV1Cause(err)
	if variant != nil {
		return v1OperationError{variant: variant, cause: cause}
	}
	if !foreign {
		return err
	}
	// Another operation's mapped error never keeps its variant here: return
	// the tree with that node replaced by its cause or class root, which
	// sanitizeV1Cause never drops.
	return cause
}

// v1ClassRoot returns the typed root of a variant's class, standing in for a
// mapped error with no cause when it is remapped. An unavailable root keeps
// the variant's retry guidance.
// Every v1 variant belongs to one of five classes; unknown completion, whose
// typed root is identity.UnknownCommitError, is the one left after the four
// class errors.
func v1ClassRoot(variant error) error {
	switch {
	case errors.Is(variant, InvalidArgumentError{}):
		return InvalidArgumentError{}
	case errors.Is(variant, UnauthorizedError{}):
		return UnauthorizedError{}
	case errors.Is(variant, ConflictError{}):
		return ConflictError{}
	case errors.Is(variant, UnavailableError{}):
		var retry time.Duration
		if guided, ok := variant.(interface{ RetryDelay() time.Duration }); ok {
			retry = guided.RetryDelay()
		}
		return UnavailableError{RetryAfter: retry}
	}
	return identity.UnknownCommitError{}
}

// hasForeignNode reports whether the tree holds another operation's mapped
// error. A mapped node's own cause is already sanitized, so it is not walked.
func (v v1OperationVariants) hasForeignNode(err error) bool {
	switch node := err.(type) {
	//glippy:ignore error-type-assertion -- walks the tree node by node; each child recurses
	case v1OperationError:
		return !v.owns(node.variant)
	case interface{ Unwrap() []error }:
		return slices.ContainsFunc(node.Unwrap(), v.hasForeignNode)
	case interface{ Unwrap() error }:
		return v.hasForeignNode(node.Unwrap())
	}
	return false
}

// owns reports whether variant is one of these operation variants.
func (v v1OperationVariants) owns(variant error) bool {
	for _, own := range []error{v.invalid, v.denied, v.replay, v.unknown} {
		if own != nil && errors.Is(variant, own) {
			return true
		}
	}
	return v.unavailable != nil && errors.Is(variant, v.unavailable(0))
}

// classifyV1Error reads the native error's kind from the sso, identity and
// organization errors native owners return, plus any Retry-After guidance.
func classifyV1Error(err error) (v1ErrorKind, time.Duration) {
	var unknown identity.UnknownCommitError
	var unavailable UnavailableError
	switch {
	case errors.As(err, &unknown):
		return v1KindUnknown, 0
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded),
		errors.As(err, new(identity.CancelledError)), errors.As(err, new(identity.DeadlineExceededError)):
		return v1KindNone, 0
	case errors.Is(err, ErrInvalidInput), errors.As(err, new(identity.InvalidInputError)), errors.Is(err, organization.ErrInvalidInput):
		return v1KindInvalid, 0
	case errors.Is(err, ErrForbidden), errors.As(err, new(identity.ForbiddenError)), errors.As(err, new(identity.UnauthenticatedError)),
		errors.As(err, new(identity.FinalAccessError)), errors.Is(err, organization.ErrForbidden):
		return v1KindDenied, 0
	case errors.Is(err, ErrConflict), errors.As(err, new(identity.ConflictError)), errors.As(err, new(identity.InProgressError)), errors.Is(err, organization.ErrConflict):
		return v1KindConflict, 0
	case errors.As(err, &unavailable):
		return v1KindUnavailable, unavailable.RetryDelay()
	case errors.Is(err, ErrUnavailable), errors.Is(err, ErrThrottled), errors.As(err, new(identity.UnavailableError)),
		errors.Is(err, organization.ErrUnavailable), errors.Is(err, organization.ErrLimit):
		return v1KindUnavailable, 0
	}
	return v1KindNone, 0
}
