package sso

import (
	"net/url"
	"strings"
	"testing"
)

// UserInfo claim names accept every boundary of their character ranges and
// their exact length bounds.
func TestOIDCUserInfoClaimNameBoundaries(t *testing.T) {
	for _, name := range []string{"x", strings.Repeat("n", 128), "A", "Z", "a", "z", "_", "a0", "a9", "a.", "a-"} {
		if !oidcUserInfoClaimName(name) {
			t.Fatalf("%q was refused", name)
		}
	}
	for _, name := range []string{"", strings.Repeat("n", 129), "0a", ".a", "-a", "a/", "sub"} {
		if oidcUserInfoClaimName(name) {
			t.Fatalf("%q was accepted", name)
		}
	}
}

// A discovery address's local part accepts the boundaries of each
// character range.
func TestDiscoveryLocalPartBoundaries(t *testing.T) {
	for _, local := range []string{"a", "z", "A", "Z", "0", "9"} {
		domain, err := discoveryDomain(DiscoverRequest{EmailOrDomain: local + "@example.com"})
		if err != nil || domain != "example.com" {
			t.Fatalf("local part %q was refused: %q, %v", local, domain, err)
		}
	}
}

// An OAuth registration endpoint of exactly 2048 bytes is accepted, one of
// 2049 is not.
func TestOAuthRegistrationEndpointLengthBound(t *testing.T) {
	prefix := "https://idp.example.com/"
	for length, want := range map[int]bool{2048: true, 2049: false} {
		endpoint, err := url.Parse(prefix + strings.Repeat("p", length-len(prefix)))
		if err != nil {
			t.Fatal(err)
		}
		if got := validOAuthRegistrationEndpoint(*endpoint); got != want {
			t.Fatalf("a %d-byte endpoint: valid %t, want %t", length, got, want)
		}
	}
}

// SAML entity IDs accept the printable range's ends in HTTPS form and refuse
// a URN with an empty namespace.
func TestSAMLRegistrationEntityBoundaries(t *testing.T) {
	for _, entity := range []string{"https://idp.example.com/a!", "https://idp.example.com/a~", "urn:example:idp"} {
		if !validSAMLRegistrationEntity(entity) {
			t.Fatalf("%q was refused", entity)
		}
	}
	// net/url keeps a URN's opaque part as written, so a space or a
	// non-ASCII letter would survive parsing and only the byte check
	// refuses it.
	// net/url fails on an unclosed bracketed host, and that error must
	// refuse the entity before any parsed field is read.
	for _, entity := range []string{"urn::idp", "urn:example:", "urn:example", "urn:example:id p", "urn:example:id\u00e9", "urn://[idp"} {
		if validSAMLRegistrationEntity(entity) {
			t.Fatalf("%q was accepted", entity)
		}
	}
}

// Role snapshot times accept 12 digits, inner zeros and the last
// representable second, and refuse a leading zero.
func TestOAuthRoleSnapshotTimeBounds(t *testing.T) {
	for raw, want := range map[string]int64{"10": 10, "253402300799": 253402300799, "1": 1} {
		got, err := oauthRoleSnapshotTime(raw)
		if err != nil || got.Unix() != want {
			t.Fatalf("%q: %v, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"", "0", "01", "253402300800", "1234567890123", "1a"} {
		if _, err := oauthRoleSnapshotTime(raw); err == nil {
			t.Fatalf("%q was accepted", raw)
		}
	}
}

// A SAML HTTPS URL refuses a space or a non-ASCII byte in its query, which
// net/url keeps verbatim, so only the byte check sees them.
func TestSAMLRegistrationHTTPSURLRefusesQueryBytes(t *testing.T) {
	if _, ok := samlRegistrationHTTPSURL("https://idp.example.com/sso?a=b", 2048); !ok {
		t.Fatal("a plain query was refused")
	}
	for _, raw := range []string{"https://idp.example.com/sso?a b", "https://idp.example.com/sso?\u00e9"} {
		if _, ok := samlRegistrationHTTPSURL(raw, 2048); ok {
			t.Fatalf("%q was accepted", raw)
		}
	}
}
