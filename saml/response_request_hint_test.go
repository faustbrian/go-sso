package saml

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestUnverifiedPOSTResponseRequestIDIsOnlyBoundedLookupInput(t *testing.T) {
	const request = "_AAAAAAAAAAAAAAAAAAAAAQ"
	encode := func(xml string) string { return base64.StdEncoding.EncodeToString([]byte(xml)) }
	const prefix = `<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" Version="2.0"`
	wire := encode(prefix + ` InResponseTo="` + request + `"></p:Response>`)
	got, err := UnverifiedPOSTResponseRequestID(t.Context(), wire)
	if err != nil || got != request {
		t.Fatal("unsigned response did not yield its non-authorizing lookup hint", err)
	}
	for name, xml := range map[string]string{
		"absent request":    prefix + `></p:Response>`,
		"empty request":     prefix + ` InResponseTo=""></p:Response>`,
		"invalid request":   prefix + ` InResponseTo="two ids"></p:Response>`,
		"duplicate request": prefix + ` InResponseTo="` + request + `" InResponseTo="other"></p:Response>`,
		"nested response":   `<wrapper>` + prefix + ` InResponseTo="` + request + `"></p:Response></wrapper>`,
		"other version":     strings.Replace(prefix, `Version="2.0"`, `Version="1.0"`, 1) + ` InResponseTo="` + request + `"></p:Response>`,
		"malformed":         `<p:Response`,
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := UnverifiedPOSTResponseRequestID(t.Context(), encode(xml)); !errors.Is(err, ErrInvalidInput) || got != "" {
				t.Fatal("invalid response exposed a lookup hint", err)
			}
		})
	}
	if got, err := UnverifiedPOSTResponseRequestID(t.Context(), strings.Repeat("A", maximumPOSTBase64Bytes+1)); !errors.Is(err, ErrInvalidInput) || got != "" {
		t.Fatal("oversized response exposed a lookup hint", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := UnverifiedPOSTResponseRequestID(ctx, wire); !errors.Is(err, context.Canceled) || got != "" {
		t.Fatal("canceled response parsing exposed a lookup hint", err)
	}
}
