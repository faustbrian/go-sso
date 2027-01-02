package saml

import (
	"context"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	httpclient "github.com/faustbrian/go-http-client/v2"
	"github.com/faustbrian/go-sso"
	"github.com/knroy/go-xml/v2/xdm"
)

// lateCancel reports no error to its first Err check and cancellation from
// then on, with Done already closed: a caller whose context ends right after
// the entry check. Any path that goes on to fetch then ends in
// context.Canceled without network I/O.
type lateCancel struct {
	context.Context
	checks atomic.Int32
}

func (c *lateCancel) Done() <-chan struct{} {
	done := make(chan struct{})
	close(done)
	return done
}

func (c *lateCancel) Err() error {
	if c.checks.Add(1) == 1 {
		return nil
	}
	return context.Canceled
}

// The fetch entry refuses each argument fault on its own before any fetch,
// and a valid request reaches the fetch.
func TestFetchIDPMetadataRefusesEachArgumentAlone(t *testing.T) {
	const source = "https://idp.example/metadata"
	digest := sha256.Sum256([]byte("approved"))
	if _, err := FetchIDPMetadata(&lateCancel{Context: t.Context()}, source, fetchTestEntity, digest); !errors.Is(err, context.Canceled) {
		t.Fatal("a valid request did not reach the fetch", err)
	}
	for name, tc := range map[string]struct {
		source, entity string
		digest         [32]byte
	}{
		"invalid source": {"http://idp.example/metadata", fetchTestEntity, digest},
		"invalid entity": {source, "not an entity", digest},
		"zero digest":    {source, fetchTestEntity, [32]byte{}},
	} {
		if _, err := FetchIDPMetadata(&lateCancel{Context: t.Context()}, tc.source, tc.entity, tc.digest); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("a request with %s was not refused before the fetch: %v", name, err)
		}
	}
	if target, ok := approvedMetadataSource("https://idp.example/metadata"); !ok || target.Host != "idp.example" {
		t.Error("a valid source was refused")
	}
	for _, raw := range []string{
		"https://idp.example/metadata#part",
		"http://idp.example/metadata",
		"https://localhost/metadata",
		"https://idp.example./metadata",
		"https://idp.example:/metadata",
		"https://192.0.2.1/metadata",
		"https://[2001:db8::1]/metadata",
	} {
		if _, ok := approvedMetadataSource(raw); ok {
			t.Errorf("source %q was approved", raw)
		}
	}
	target := url.URL{Scheme: "https", Host: "idp.example", Path: "/metadata"}
	own, err := metadataFetchEgress(target, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := metadataFetchEgress(url.URL{Scheme: "https", Host: "other.example"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !admitMetadataEgress(target, own, nil) {
		t.Error("the target's own policy was refused")
	}
	if admitMetadataEgress(target, own, errors.New("build failure")) {
		t.Error("a policy returned with an error was admitted")
	}
	if admitMetadataEgress(target, other, nil) {
		t.Error("a policy for another host admitted the target")
	}
	if egress, err := metadataFetchEgress(url.URL{Scheme: "https", Host: "idp.example:0"}, nil); !errors.Is(err, ErrInvalidInput) || egress != nil {
		t.Error("port 0 built an egress policy", err)
	}
	if _, err := metadataFetchEgress(url.URL{Scheme: "https", Host: "idp.example:8443"}, nil); err != nil {
		t.Error("port 8443 was refused", err)
	}
}

// fetchServer serves body with status and an explicit Content-Length.
func fetchServer(t *testing.T, status int, body []byte) (*httpclient.Client, string) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	trusted, err := httpclient.NewTLSPolicy(httpclient.TLSOptions{RootCertificatesPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(server.URL)
	port, _ := strconv.ParseUint(u.Port(), 10, 16)
	egress, err := httpclient.NewEgressPolicy(httpclient.EgressOptions{AllowedOrigins: []string{server.URL}, AllowedPorts: []uint16{uint16(port)}, AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := newMetadataFetchClient(egress, trusted)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client, server.URL + "/metadata"
}

// A non-200 response is unavailable even with an approved document, and a
// response declaring exactly one MiB is read.
func TestFetchMetadataStatusAndSize(t *testing.T) {
	metadata := testFetchDocument(t)
	client, source := fetchServer(t, http.StatusInternalServerError, metadata)
	if _, err := fetchMetadataWithClient(t.Context(), client, source, fetchTestEntity, sha256.Sum256(metadata)); !errors.Is(err, ErrMetadataUnavailable) {
		t.Fatal("a 500 response with an approved document was imported", err)
	}
	padded := append([]byte(nil), metadata...)
	padded = append(padded, strings.Repeat("\n", maximumSAMLXMLBytes-len(metadata))...)
	client, source = fetchServer(t, http.StatusOK, padded)
	if out, err := fetchMetadataWithClient(t.Context(), client, source, fetchTestEntity, sha256.Sum256(padded)); err != nil || out.EntityID != fetchTestEntity {
		t.Fatal("a one MiB response was refused", err)
	}
}

// Mapping scope and role claim names accept their exact bounds and the
// printable range's ends, and refuse control and space characters in the
// organization ID.
func TestSAMLMappingNameBounds(t *testing.T) {
	long := strings.Repeat("p", 128)
	for name, want := range map[string]bool{long: true, "!": true, "~": true, long + "p": false} {
		if validSAMLRoleClaimName(name) != want {
			t.Errorf("role claim %q: valid %t, want %t", name, !want, want)
		}
	}
	for name, tc := range map[string]struct {
		provider sso.Provider
		want     bool
	}{
		"128-byte IDs":            {sso.Provider{ID: long, OrganizationID: long}, true},
		"printable ID ends":       {sso.Provider{ID: "!~", OrganizationID: "org"}, true},
		"space in organization":   {sso.Provider{ID: "p", OrganizationID: "org a"}, false},
		"control in organization": {sso.Provider{ID: "p", OrganizationID: "org\x01"}, false},
	} {
		if validSAMLMappingScope(tc.provider) != tc.want {
			t.Errorf("%s: valid %t, want %t", name, !tc.want, tc.want)
		}
	}
}

// A mapping needs a verifier with signing keys, and a scalar's text is
// bounded across all of its text nodes, exactly at the limit.
func TestSAMLMappingVerifierAndScalarBounds(t *testing.T) {
	provider, mapping := responseAttributeMappingFixture(t)
	if _, err := (POSTResponseProfile{}).WithAssertionMapping(provider, mapping); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a verifier without signing keys took a mapping", err)
	}
	value := func(text string) *xdm.Node {
		return parseSignatureFixture(t, `<v xmlns="`+samlAssertionNS+`">`+text+`</v>`)
	}
	var spec sso.VerifiedAttributeSpec
	if !readSAMLScalar(value(strings.Repeat("s", maximumSAMLScalarBytes)), samlScalarClaim{name: "display"}, &spec) {
		t.Fatal("a scalar of exactly the limit was refused")
	}
	split := strings.Repeat("s", maximumSAMLScalarBytes) + "<!--c-->s"
	if readSAMLScalar(value(split), samlScalarClaim{name: "display"}, &spec) {
		t.Fatal("a scalar past the limit across text nodes was accepted")
	}
	// Under the XML Schema namespace, only the claim's own type name matches,
	// with or without a prefix.
	schema := parseSignatureFixture(t, `<v xmlns="`+samlXMLSchemaNS+`" xmlns:xs="`+samlXMLSchemaNS+`">x</v>`)
	for raw, want := range map[string]bool{"string": true, "xs:string": true, "integer": false, "xs:integer": false} {
		if samlMatchesScalarType(schema, raw, samlScalarClaim{name: "display"}) != want {
			t.Errorf("type %q: matched %t, want %t", raw, !want, want)
		}
	}
}
