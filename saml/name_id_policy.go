package saml

import "encoding/json"

const (
	// NameIDFormatEmailAddress names an asserted subject format, not a verified
	// email claim or permission to link a local account.
	NameIDFormatEmailAddress = samlEmailNameID
	// NameIDFormatPersistent names the opaque stable provider subject format.
	NameIDFormatPersistent = samlPersistentNameID
)

// NameIDFormatPolicy is an immutable closed ordered allowlist for durable SAML
// subjects (reference saml.nameid_formats). Zero retains the existing two-format
// default. It neither normalizes a NameID nor grants subject or login authority.
// Its value is comparable; constructing it copies all caller input.
type NameIDFormatPolicy struct {
	formats [2]string
	count   uint8
}

// MarshalJSON preserves the exact selected order. Null is the unchanged default;
// an explicit empty array is not a configured allowlist.
func (p NameIDFormatPolicy) MarshalJSON() ([]byte, error) {
	if p.count == 0 {
		return []byte("null"), nil
	}
	return json.Marshal(p.formats[:p.count])
}

// UnmarshalJSON accepts only the same bounded closed constructor input. Failure
// leaves the receiver unchanged, so invalid input cannot install the default.
func (p *NameIDFormatPolicy) UnmarshalJSON(wire []byte) error {
	if p == nil || len(wire) > 256 {
		return ErrInvalidInput
	}
	var formats []string
	if err := json.Unmarshal(wire, &formats); err != nil {
		return ErrInvalidInput
	}
	if formats == nil {
		*p = NameIDFormatPolicy{}
		return nil
	}
	selected, err := NewNameIDFormatPolicy(formats)
	if err != nil {
		return err
	}
	*p = selected
	return nil
}

// NewNameIDFormatPolicy selects one or both exact supported format URIs in the
// caller's order. Empty, duplicate or unlisted values, including transient,
// return ErrInvalidInput; no alias, case folding or whitespace trimming occurs.
func NewNameIDFormatPolicy(formats []string) (NameIDFormatPolicy, error) {
	if len(formats) < 1 || len(formats) > 2 {
		return NameIDFormatPolicy{}, ErrInvalidInput
	}
	var policy NameIDFormatPolicy
	for i, format := range formats {
		if format != NameIDFormatEmailAddress && format != NameIDFormatPersistent || i > 0 && formats[0] == format {
			return NameIDFormatPolicy{}, ErrInvalidInput
		}
		policy.formats[i] = format
	}
	policy.count = uint8(len(formats))
	return policy, nil
}

// Allows tests only the configured format, never the NameID value, signature or
// current authority. Native owners must still authenticate the original message.
func (p NameIDFormatPolicy) Allows(format string) bool {
	if p.count == 0 {
		return format == NameIDFormatEmailAddress || format == NameIDFormatPersistent
	}
	for i := uint8(0); i < p.count; i++ {
		if p.formats[i] == format {
			return true
		}
	}
	return false
}

// WithNameIDFormatPolicy returns an independent configured SP verifier. It
// narrows only supported signed NameID formats; all original bindings, mapping,
// authentication-context and deadline checks remain. A zero profile is invalid.
func (p POSTResponseProfile) WithNameIDFormatPolicy(policy NameIDFormatPolicy) (POSTResponseProfile, error) {
	if len(p.signing) == 0 {
		return POSTResponseProfile{}, ErrInvalidInput
	}
	p.nameIDPolicy = policy
	return p, nil
}

// WithNameIDFormatPolicy applies the same policy to the distinct unsolicited
// verifier without enabling that route or inventing request/browser correlation.
func (p IDPInitiatedPOSTResponseProfile) WithNameIDFormatPolicy(policy NameIDFormatPolicy) (IDPInitiatedPOSTResponseProfile, error) {
	verifier, err := p.verifier.WithNameIDFormatPolicy(policy)
	if err != nil {
		return IDPInitiatedPOSTResponseProfile{}, err
	}
	p.verifier = verifier
	return p, nil
}
