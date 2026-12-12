package oidc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	httpclient "github.com/faustbrian/go-http-client/v2"
	"github.com/faustbrian/go-sso"
)

const registrationIssuer = "https://identity.example.com/tenant/Exact"
const registrationSource = "https://metadata.example.com/selected.json?revision=1"
const registrationDocument = `{"issuer":"https://identity.example.com/tenant/Exact","authorization_endpoint":"https://login.example.com/authorize?profile=selected","token_endpoint":"https://token.example.com/token","jwks_uri":"https://keys.example.com/jwks","scopes_supported":["openid","profile"],"vendor_extension":{"enabled":true}}`

func TestRegistrationMetadataFetcherSnapshotsExactApproval(t *testing.T) {
	source := registrationMetadataURL(t, registrationSource)
	fetcher, err := NewRegistrationMetadataFetcher(registrationIssuer, source)
	if err != nil {
		t.Fatal(err)
	}
	source.RawQuery = "revision=2"
	for _, candidate := range []struct{ issuer, source string }{
		{registrationIssuer + "/", registrationSource},
		{strings.ToLower(registrationIssuer), registrationSource},
		{registrationIssuer, source.String()},
	} {
		metadata, err := fetcher.ResolveOIDCRegistrationMetadata(t.Context(), candidate.issuer, registrationMetadataURL(t, candidate.source))
		if !errors.Is(err, sso.ErrForbidden) || metadata != (sso.OIDCStaticMetadata{}) {
			t.Fatal("mismatched approval did not fail before egress", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := fetcher.ResolveOIDCRegistrationMetadata(ctx, registrationIssuer, registrationMetadataURL(t, registrationSource)); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was not preserved", err)
	}
	if text := fmt.Sprintf("%+v %#v", fetcher, *fetcher); strings.Contains(text, "example.com") {
		t.Fatal("fetcher diagnostics disclosed configuration")
	}
	if _, err := fetcher.MarshalJSON(); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("fetcher serialized configuration", err)
	}
}

func TestRegistrationMetadataFetcherRejectsInvalidConfiguration(t *testing.T) {
	for _, source := range []string{"http://metadata.example.com/config", "https://127.0.0.1/config", "https://localhost/config", "https://metadata.example.com/config#section", "https://user@metadata.example.com/config", "https://metadata.example.com:/config"} {
		if fetcher, err := NewRegistrationMetadataFetcher(registrationIssuer, registrationMetadataURL(t, source)); !errors.Is(err, sso.ErrInvalidInput) || fetcher != nil {
			t.Fatal("invalid discovery source was accepted", err)
		}
	}
	if _, err := NewRegistrationMetadataFetcher(registrationIssuer+"?tenant=other", registrationMetadataURL(t, registrationSource)); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("invalid issuer was accepted", err)
	}
	var fetcher *RegistrationMetadataFetcher
	if _, err := fetcher.ResolveOIDCRegistrationMetadata(t.Context(), registrationIssuer, url.URL{}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("nil fetcher was accepted", err)
	}
	if _, err := (&RegistrationMetadataFetcher{}).ResolveOIDCRegistrationMetadata(t.Context(), registrationIssuer, url.URL{}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("zero fetcher was accepted", err)
	}
}

func TestRegistrationMetadataFetchReturnsCompleteExactStaticConfiguration(t *testing.T) {
	client := registrationFixtureClient(t, func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodGet || request.URL.String() != registrationSource || request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" || request.Header.Get("Accept") != "application/json" {
			t.Fatal("unexpected metadata request")
		}
		deadline, ok := request.Context().Deadline()
		if !ok || time.Until(deadline) > 5*time.Second {
			t.Fatal("request lacked bounded deadline")
		}
		return registrationFixtureResponse(registrationDocument), nil
	})
	metadata, err := fetchRegistrationMetadata(t.Context(), client, registrationIssuer, registrationSource)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := metadata.Spec()
	if err != nil || spec != (sso.OIDCStaticMetadataSpec{Issuer: registrationIssuer, AuthorizationEndpoint: "https://login.example.com/authorize?profile=selected", TokenEndpoint: "https://token.example.com/token", JWKSURI: "https://keys.example.com/jwks"}) {
		t.Fatal("discovery did not preserve the complete exact static profile", err)
	}
}

func TestRegistrationMetadataFetchRejectsUnusableResponsesAndClosesBodies(t *testing.T) {
	for name, change := range map[string]func(*http.Response){
		"redirect": func(r *http.Response) {
			r.StatusCode = http.StatusFound
			r.Header.Set("Location", "https://other.example.com/config")
		},
		"status":               func(r *http.Response) { r.StatusCode = http.StatusServiceUnavailable },
		"media type":           func(r *http.Response) { r.Header.Set("Content-Type", "text/html") },
		"duplicate media type": func(r *http.Response) { r.Header.Add("Content-Type", "application/json") },
		"encoding":             func(r *http.Response) { r.Header.Set("Content-Encoding", "gzip") },
		"declared size":        func(r *http.Response) { r.ContentLength = maximumRegistrationMetadataBytes + 1 },
		"stream size": func(r *http.Response) {
			r.Body = io.NopCloser(strings.NewReader(strings.Repeat(" ", maximumRegistrationMetadataBytes+1)))
			r.ContentLength = -1
		},
		"read failure": func(r *http.Response) { r.Body = io.NopCloser(registrationReadFailure{}) },
		"close failure": func(r *http.Response) {
			r.Body = &registrationTrackedBody{ReadCloser: r.Body, closeErr: errors.New("synthetic close failure")}
		},
	} {
		t.Run(name, func(t *testing.T) {
			response := registrationFixtureResponse(registrationDocument)
			change(response)
			body := &registrationTrackedBody{ReadCloser: response.Body}
			response.Body = body
			calls := 0
			client := registrationFixtureClient(t, func(*http.Request) (*http.Response, error) { calls++; return response, nil })
			metadata, err := fetchRegistrationMetadata(t.Context(), client, registrationIssuer, registrationSource)
			if !errors.Is(err, sso.ErrUnavailable) || metadata != (sso.OIDCStaticMetadata{}) || calls != 1 || !body.closed {
				t.Fatalf("failed response was retried, leaked or accepted: calls=%d closed=%v err=%v", calls, body.closed, err)
			}
		})
	}
}

func TestRegistrationMetadataDocumentRejectsAmbiguousOrIncompleteConfiguration(t *testing.T) {
	for name, document := range map[string]string{
		"issuer mismatch":       strings.Replace(registrationDocument, registrationIssuer, strings.ToLower(registrationIssuer), 1),
		"missing endpoint":      strings.Replace(registrationDocument, `"jwks_uri":"https://keys.example.com/jwks",`, "", 1),
		"insecure endpoint":     strings.Replace(registrationDocument, "https://token.example.com", "http://token.example.com", 1),
		"non-string endpoint":   strings.Replace(registrationDocument, `"https://token.example.com/token"`, `null`, 1),
		"duplicate known field": strings.Replace(registrationDocument, `"issuer":`, `"issuer":"https://other.example.com","issuer":`, 1),
		"duplicate extension":   strings.Replace(registrationDocument, `"enabled":true`, `"enabled":true,"enabled":false`, 1),
		"escaped duplicate":     strings.Replace(registrationDocument, `"enabled":true`, `"enabled":true,"enabl\u0065d":false`, 1),
		"case mismatch":         strings.Replace(registrationDocument, `"issuer":`, `"Issuer":`, 1),
		"trailing document":     registrationDocument + `{}`,
		"malformed":             `{"issuer":`,
		"not object":            `[]`,
		"null":                  `null`,
		"depth":                 `{"extension":` + strings.Repeat(`[`, maximumRegistrationMetadataDepth) + `0` + strings.Repeat(`]`, maximumRegistrationMetadataDepth) + `}`,
	} {
		t.Run(name, func(t *testing.T) {
			client := registrationFixtureClient(t, func(*http.Request) (*http.Response, error) { return registrationFixtureResponse(document), nil })
			metadata, err := fetchRegistrationMetadata(t.Context(), client, registrationIssuer, registrationSource)
			if !errors.Is(err, sso.ErrUnavailable) || metadata != (sso.OIDCStaticMetadata{}) {
				t.Fatal("unusable document returned partial metadata", err)
			}
		})
	}
}

func FuzzRegistrationMetadataConfiguration(f *testing.F) {
	f.Add([]byte(registrationDocument))
	f.Add([]byte(`{"issuer":""}`))
	f.Add([]byte(`{"issuer":null}`))
	f.Fuzz(func(t *testing.T, document []byte) {
		if len(document) > maximumRegistrationMetadataBytes {
			t.Skip()
		}
		metadata, err := decodeRegistrationMetadata(document, registrationIssuer)
		if err != nil {
			if metadata != (sso.OIDCStaticMetadata{}) {
				t.Fatal("invalid discovery metadata returned configuration")
			}
			return
		}
		spec, err := metadata.Spec()
		if err != nil || spec.Issuer != registrationIssuer {
			t.Fatal("successful discovery lost the approved issuer", err)
		}
		if validated, err := sso.NewOIDCStaticMetadata(spec); err != nil || validated != metadata {
			t.Fatal("successful discovery did not return valid immutable static metadata", err)
		}
	})
}

func TestRegistrationMetadataFetchSanitizesTransportFailuresAndPreservesCancellation(t *testing.T) {
	client := registrationFixtureClient(t, func(*http.Request) (*http.Response, error) {
		return nil, errors.New("synthetic transport failure containing " + registrationSource)
	})
	if _, err := fetchRegistrationMetadata(t.Context(), client, registrationIssuer, registrationSource); !errors.Is(err, sso.ErrUnavailable) || strings.Contains(err.Error(), "example.com") {
		t.Fatal("transport failure was not sanitized", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	client = registrationFixtureClient(t, func(*http.Request) (*http.Response, error) { cancel(); return nil, context.Canceled })
	if _, err := fetchRegistrationMetadata(ctx, client, registrationIssuer, registrationSource); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation did not survive transport failure", err)
	}
}

func TestRegistrationMetadataEgressUsesExistingPublicOnlyPolicy(t *testing.T) {
	egress, err := registrationMetadataEgress(registrationMetadataURL(t, registrationSource))
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.1.1", "192.0.2.1", "::1", "2001:db8::1"} {
		if err := egress.ValidateIP(net.ParseIP(ip)); !errors.Is(err, httpclient.ErrEgressDenied) {
			t.Fatal("non-public fixture address was admitted", err)
		}
	}
	if err := egress.ValidateURL(new(registrationMetadataURL(t, "https://other.example.com/config"))); !errors.Is(err, httpclient.ErrEgressDenied) {
		t.Fatal("unapproved origin was admitted", err)
	}
	client, err := newRegistrationMetadataClient(egress)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if err := client.HTTPClient().CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatal("redirects are enabled", err)
	}
}

func registrationMetadataURL(t *testing.T, raw string) url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return *parsed
}

type registrationTransport func(*http.Request) (*http.Response, error)

func (transport registrationTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func registrationFixtureClient(t *testing.T, transport registrationTransport) *httpclient.Client {
	t.Helper()
	client, err := newRegistrationMetadataClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.HTTPClient().Transport = transport
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func registrationFixtureResponse(document string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json; charset=utf-8"}}, ContentLength: int64(len(document)), Body: io.NopCloser(strings.NewReader(document))}
}

type registrationTrackedBody struct {
	io.ReadCloser
	closed   bool
	closeErr error
}

func (body *registrationTrackedBody) Close() error {
	body.closed = true
	return errors.Join(body.ReadCloser.Close(), body.closeErr)
}

type registrationReadFailure struct{}

func (registrationReadFailure) Read([]byte) (int, error) {
	return 0, errors.New("synthetic read failure")
}
