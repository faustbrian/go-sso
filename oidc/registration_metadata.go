package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	httpclient "github.com/faustbrian/go-http-client/v2"
	"github.com/faustbrian/go-sso"
)

// Registration discovery uses the same one-MiB/five-second administration
// budget as saml.FetchIDPMetadata. A 64-container depth ceiling bounds the
// duplicate-member walk, including provider extensions we do not interpret.
const (
	maximumRegistrationMetadataBytes = 1 << 20
	maximumRegistrationMetadataDepth = 64
	registrationMetadataTimeout      = 5 * time.Second
)

// RegistrationMetadataFetcher is an immutable deployment-approved exact
// issuer/source pairing. Its zero value is invalid. It is safe for concurrent
// use; each call owns and closes its HTTP client and response. Copies neither
// grant command authority nor coordinate retries or once-only use.
type RegistrationMetadataFetcher struct {
	issuer string
	source string
	egress *httpclient.EgressPolicy
}

// NewRegistrationMetadataFetcher snapshots one deployment-approved pairing
// without I/O. Pass trusted deployment configuration, never request-selected
// approval. Discovery requires an absolute HTTPS URL with a DNS host, no
// credentials or fragment, and at most 4096 bytes; issuer validation uses the
// root static-metadata contract. Queries on the discovery source are preserved.
// Invalid configuration returns sso.ErrInvalidInput without rendering input.
func NewRegistrationMetadataFetcher(issuer string, discoveryURL url.URL) (*RegistrationMetadataFetcher, error) {
	source := discoveryURL.String()
	_, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{
		Issuer: issuer, AuthorizationEndpoint: source, TokenEndpoint: source, JWKSURI: source,
	})
	host := discoveryURL.Hostname()
	if err != nil || strings.Contains(source, "#") || !strings.Contains(host, ".") ||
		strings.HasSuffix(host, ".") || strings.HasSuffix(discoveryURL.Host, ":") || net.ParseIP(host) != nil {
		return nil, sso.ErrInvalidInput
	}
	egress, err := registrationMetadataEgress(discoveryURL)
	if err != nil || egress.ValidateURL(&discoveryURL) != nil {
		return nil, sso.ErrInvalidInput
	}
	return &RegistrationMetadataFetcher{issuer: issuer, source: source, egress: egress}, nil
}

// ResolveOIDCRegistrationMetadata makes one bounded GET only for the exact
// approved issuer/source. It uses system TLS trust, direct public-address-only
// egress, no proxy, redirects, cookies or credentials, and a five-second total
// budget that the caller may shorten. It accepts one uncompressed application/
// json document with unique member names, an exact matching issuer, and complete
// HTTPS authorization/token/JWKS locations. Unknown metadata remains supported
// but grants no capabilities; endpoints are configuration, not fetched keys.
//
// Invoke only after native current authorization and prepared-command egress
// admission. The native owner, not this fetcher, owns storage, once-across-retry
// custody and registration policy. No cache, fallback or automatic retry is
// provided. Invalid receiver/context returns sso.ErrInvalidInput; mismatched
// approval returns sso.ErrForbidden; retrieval/document failures return
// sso.ErrUnavailable. Cancellation/deadline returns the context error. Every
// failure returns zero metadata and omits input and underlying diagnostics.
func (fetcher *RegistrationMetadataFetcher) ResolveOIDCRegistrationMetadata(ctx context.Context, issuer string, discoveryURL url.URL) (sso.OIDCStaticMetadata, error) {
	if fetcher == nil || fetcher.egress == nil || ctx == nil {
		return sso.OIDCStaticMetadata{}, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return sso.OIDCStaticMetadata{}, err
	}
	if issuer != fetcher.issuer || discoveryURL.String() != fetcher.source {
		return sso.OIDCStaticMetadata{}, sso.ErrForbidden
	}
	client, err := newRegistrationMetadataClient(fetcher.egress)
	if err != nil {
		return sso.OIDCStaticMetadata{}, sso.ErrUnavailable
	}
	defer client.Close()
	return fetchRegistrationMetadata(ctx, client, fetcher.issuer, fetcher.source)
}

// Format omits the approved pairing from implicit diagnostics.
func (RegistrationMetadataFetcher) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("oidc.RegistrationMetadataFetcher(redacted)"))
}

// MarshalJSON refuses implicit serialization of the approved pairing.
func (RegistrationMetadataFetcher) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// MarshalText refuses implicit serialization of the approved pairing.
func (RegistrationMetadataFetcher) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func registrationMetadataEgress(target url.URL) (*httpclient.EgressPolicy, error) {
	port := uint64(443)
	if value := target.Port(); value != "" {
		var err error
		if port, err = strconv.ParseUint(value, 10, 16); err != nil || port == 0 {
			return nil, sso.ErrInvalidInput
		}
	}
	return httpclient.NewEgressPolicy(httpclient.EgressOptions{
		AllowedHosts: []string{target.Hostname()}, AllowedOrigins: []string{"https://" + target.Host},
		AllowedPorts: []uint16{uint16(port)},
		// Match saml.metadataFetchEgress: the client rejects local/metadata
		// address classes; these CIDRs additionally exclude special-use and
		// IPv6 transition ranges that must not stand in for public egress.
		AllowedCIDRs: []string{"0.0.0.0/0", "2000::/3"},
		DeniedCIDRs: []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
			"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
			"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"},
	})
}

func newRegistrationMetadataClient(egress *httpclient.EgressPolicy) (*httpclient.Client, error) {
	client, err := httpclient.New(httpclient.Config{Egress: egress, Timeout: registrationMetadataTimeout, ProxyMode: httpclient.ProxyDisabled})
	if err != nil {
		return nil, err
	}
	client.HTTPClient().CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client, nil
}

func fetchRegistrationMetadata(ctx context.Context, client *httpclient.Client, issuer, source string) (sso.OIDCStaticMetadata, error) {
	ctx, cancel := context.WithTimeout(ctx, registrationMetadataTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return sso.OIDCStaticMetadata{}, sso.ErrInvalidInput
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Encoding", "identity")
	response, err := client.Do(request)
	if err != nil {
		return sso.OIDCStaticMetadata{}, registrationMetadataFailure(ctx)
	}
	if response.StatusCode != http.StatusOK || response.ContentLength > maximumRegistrationMetadataBytes ||
		len(response.Header.Values("Content-Encoding")) != 0 || len(response.Header.Values("Content-Type")) != 1 {
		_ = response.Body.Close()
		return sso.OIDCStaticMetadata{}, registrationMetadataFailure(ctx)
	}
	document, err := httpclient.DecodeResponse(response, httpclient.DecodeOptions{
		MaximumBodyBytes: maximumRegistrationMetadataBytes, ExpectedMediaTypes: []string{"application/json"},
	}, io.ReadAll)
	if err != nil {
		return sso.OIDCStaticMetadata{}, registrationMetadataFailure(ctx)
	}
	metadata, err := decodeRegistrationMetadata(document, issuer)
	if err != nil || ctx.Err() != nil {
		return sso.OIDCStaticMetadata{}, registrationMetadataFailure(ctx)
	}
	return metadata, nil
}

func registrationMetadataFailure(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return sso.ErrUnavailable
}

func decodeRegistrationMetadata(document []byte, issuer string) (sso.OIDCStaticMetadata, error) {
	if !utf8.Valid(document) {
		return sso.OIDCStaticMetadata{}, sso.ErrInvalidInput
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	if err := registrationJSONValue(decoder, 0); err != nil {
		return sso.OIDCStaticMetadata{}, sso.ErrInvalidInput
	}
	if _, err := decoder.Token(); err != io.EOF {
		return sso.OIDCStaticMetadata{}, sso.ErrInvalidInput
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(document, &fields); err != nil || fields == nil {
		return sso.OIDCStaticMetadata{}, sso.ErrInvalidInput
	}
	spec := sso.OIDCStaticMetadataSpec{}
	for name, destination := range map[string]*string{
		"issuer": &spec.Issuer, "authorization_endpoint": &spec.AuthorizationEndpoint,
		"token_endpoint": &spec.TokenEndpoint, "jwks_uri": &spec.JWKSURI,
	} {
		if err := json.Unmarshal(fields[name], destination); err != nil || *destination == "" {
			return sso.OIDCStaticMetadata{}, sso.ErrInvalidInput
		}
	}
	// OIDC Discovery 1.0 section 4.3 requires exact issuer equality. Do not
	// normalize case, path, escaping or a trailing slash before comparison.
	if spec.Issuer != issuer {
		return sso.OIDCStaticMetadata{}, sso.ErrInvalidInput
	}
	return sso.NewOIDCStaticMetadata(spec)
}

// The standard decoder owns JSON syntax; this token walk adds the unique-member
// rule RFC 8259 section 4 recommends, including uninterpreted extension objects.
func registrationJSONValue(decoder *json.Decoder, depth int) error {
	if depth > maximumRegistrationMetadataDepth {
		return sso.ErrInvalidInput
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, container := token.(json.Delim)
	if !container {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			token, err := decoder.Token()
			if err != nil {
				return err
			}
			name, ok := token.(string)
			if !ok {
				return sso.ErrInvalidInput
			}
			if _, duplicate := seen[name]; duplicate {
				return sso.ErrInvalidInput
			}
			seen[name] = struct{}{}
			if err := registrationJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := registrationJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
	default:
		return sso.ErrInvalidInput
	}
	_, err = decoder.Token()
	return err
}
