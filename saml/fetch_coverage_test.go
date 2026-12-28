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
	"testing"

	httpclient "github.com/faustbrian/go-http-client/v2"
)

// Fetching refuses a nil context and a source port outside 1..65535 before
// any request, and a caller cancelled while the response
// is awaited gets its cancellation, not an unavailable source.
func TestFetchIDPMetadataCancellation(t *testing.T) {
	//glippy:ignore nil-context -- a nil context is the refusal under test
	if out, err := FetchIDPMetadata(nil, "https://idp.example/metadata", fetchTestEntity, [32]byte{1}); !errors.Is(err, ErrInvalidInput) || out.EntityID != "" {
		t.Fatal("a nil context fetched metadata", err)
	}
	for _, source := range []string{"https://idp.example:0/metadata", "https://idp.example:65536/metadata"} {
		if out, err := FetchIDPMetadata(t.Context(), source, fetchTestEntity, [32]byte{1}); !errors.Is(err, ErrInvalidInput) || out.EntityID != "" {
			t.Fatal("a source with an invalid port was fetched", source, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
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
	if out, err := fetchMetadataWithClient(ctx, client, server.URL+"/ok", fetchTestEntity, sha256.Sum256(nil)); !errors.Is(err, context.Canceled) || out.EntityID != "" {
		t.Fatal("a cancelled fetch was not reported as cancellation", err)
	}
}
