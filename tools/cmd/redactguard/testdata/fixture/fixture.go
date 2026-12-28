// Package fixture exercises every redactguard rule.
package fixture

import (
	"errors"
	"fmt"

	"github.com/faustbrian/go-sso/tools/cmd/redactguard/testdata/fixture/inner"
)

// ErrSensitiveSerialization is this package's refusal.
var ErrSensitiveSerialization = errors.New("refused")

// Holder holds a redacted leaf through a slice of pointers without Format.
type Holder struct{ Items []*inner.Secret }

// Nested reaches the leaf through an anonymous struct field.
type Nested struct{ Wrapper struct{ Leaf inner.Secret } }

// Aliased reaches the leaf through an alias.
type Aliased struct{ Leaf Alias }

// Alias names the leaf.
type Alias = inner.Secret

// Mapped reaches the leaf as a map value.
type Mapped struct{ ByName map[string]inner.Secret }

// ThroughReceipt reaches the leaf only through an allowlisted receipt.
type ThroughReceipt struct{ Receipt inner.Receipt }

// Hidden keeps its leaf in an unexported field, which JSON skips but fmt
// prints raw.
type Hidden struct{ leaf inner.Secret }

// Redacted is complete.
type Redacted struct{ Leaf inner.Secret }

func (Redacted) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("Redacted(redacted)")) }
func (Redacted) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (Redacted) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// NoEncoders redacts Format only.
type NoEncoders struct{ Value string }

func (NoEncoders) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("NoEncoders(redacted)")) }

// PointerFormat redacts only through a pointer.
type PointerFormat struct{ Value string }

func (*PointerFormat) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("PointerFormat(redacted)")) }
func (*PointerFormat) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (*PointerFormat) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// PointerEncoders refuses only through a pointer.
type PointerEncoders struct{ Value string }

func (PointerEncoders) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("PointerEncoders(redacted)"))
}
func (*PointerEncoders) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (*PointerEncoders) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// Service has nothing to print, so a pointer Format alone is enough.
type Service struct{ state string }

func (*Service) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("Service(redacted)")) }

// Token is a non-struct redacted type, which always has data.
type Token string

func (Token) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("Token(redacted)")) }

// Clock has an unrelated Format method.
type Clock struct{ Zone string }

func (Clock) Format(layout string) string { return layout }

// Plain holds nothing redacted.
type Plain struct{ Name string }

// RawService hides a redacted value in an unexported field, which fmt
// prints raw.
type RawService struct{ secret inner.Secret }

// KeyService hides only an address-only key and a pointer.
type KeyService struct {
	key    inner.Key
	secret *inner.Secret
}

// Wrapped prints the unexported leaf of its exported value field raw.
type Wrapped struct{ Value struct{ secret inner.Secret } }

// WrongBody encodes instead of refusing.
type WrongBody struct{ Value string }

func (WrongBody) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("WrongBody(redacted)")) }
func (WrongBody) MarshalJSON() ([]byte, error) { return []byte(`"value"`), nil }
func (WrongBody) MarshalText() ([]byte, error) { return nil, errors.New("refused") }

// ForeignSentinel refuses with the inner package's sentinel, which is
// neither its own nor the root's.
type ForeignSentinel struct{ Value string }

func (ForeignSentinel) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("ForeignSentinel(redacted)"))
}
func (ForeignSentinel) MarshalJSON() ([]byte, error) { return nil, inner.ErrSensitiveSerialization }
func (ForeignSentinel) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
