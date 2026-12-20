package saml

import (
	"context"
	"strings"
)

// UnverifiedPOSTResponseRequestID returns only the bounded root Response's
// InResponseTo as an untrusted lookup hint for an explicitly selected SP flow
// without wire RelayState. It uses the same bounded XML parser as validation,
// but authenticates no signature, issuer, destination, subject or transaction.
// A caller must independently verify the located original request, installed
// trust, browser correlation and one-use replay/capability state before effects.
// Never use this result as login authority or as a replacement for required
// RelayState. Missing/malformed input returns no hint and ErrInvalidInput;
// cancellation returns the context error. Input is borrowed, output detached,
// and no state, network or filesystem operation is performed.
func UnverifiedPOSTResponseRequestID(ctx context.Context, encoded string) (string, error) {
	if ctx == nil {
		return "", ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	document, err := decodePOSTResponse(encoded)
	if err != nil {
		return "", err
	}
	response, err := parseSAMLDocument(ctx, document)
	if err != nil {
		return "", err
	}
	request := samlAttr(response, "InResponseTo")
	if !samlElement(response, samlProtocolNS, "Response") || samlAttr(response, "Version") != "2.0" ||
		!validSAMLID(request) || !uniqueSAMLDocumentIDs(response) {
		return "", ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return strings.Clone(request), nil
}
