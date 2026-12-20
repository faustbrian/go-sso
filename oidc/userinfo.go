package oidc

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"unicode/utf8"

	httpclient "github.com/faustbrian/go-http-client/v2"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-sso"
)

// This finite profile accepts only a small mapped scalar document, not a
// directory or authorization policy. The provider's smaller budget still wins.
const maximumUserInfoBytes = 16 << 10

type userInfoObservation struct {
	kind oauth.OIDCClaimKind
	text string
	flag bool
}

func (s *Service) fetchUserInfo(ctx context.Context, result oauth.ExchangeResult) (map[string]userInfoObservation, error) {
	if !s.cfg.UserInfo.Enabled() {
		return nil, nil
	}
	policy, err := s.cfg.UserInfo.Spec()
	if err != nil {
		return nil, err
	}
	// The completed signed exchange already validated this supplied standard
	// transport. Isolate its connections, redirects and ambient client state;
	// retain the same authenticated roots/dial owner, not a new egress authority.
	original, ok := s.cfg.HTTPClient.Transport.(*http.Transport)
	if !ok || original == nil {
		return nil, sso.ErrInvalidInput
	}
	transport := original.Clone()
	defer transport.CloseIdleConnections()
	endpoint, _ := url.Parse(policy.Endpoint)
	if transport.TLSClientConfig != nil && transport.TLSClientConfig.ServerName != "" && transport.TLSClientConfig.ServerName != endpoint.Hostname() {
		return nil, sso.ErrInvalidInput
	}
	transport.Proxy = nil
	transport.DisableKeepAlives = true
	transport.ForceAttemptHTTP2 = false
	transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetHTTP1(true)
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if transport.TLSClientConfig.MinVersion == 0 {
		transport.TLSClientConfig.MinVersion = tls.VersionTLS12
	}
	transport.TLSClientConfig.NextProtos = []string{"http/1.1"}
	client, err := httpclient.New(httpclient.Config{Transport: transport, Timeout: s.cfg.Profile.Timeout})
	if err != nil {
		return nil, err
	}
	defer func() { _ = client.Close() }()
	client.HTTPClient().CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var observations map[string]userInfoObservation
	err = result.Tokens.Use(ctx, func(ctx context.Context, tokens oauth.TokenBytes) error {
		if len(tokens.AccessToken) == 0 {
			return sso.ErrInvalidInput
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, policy.Endpoint, nil)
		if err != nil {
			return err
		}
		request.Header.Set("Authorization", "Bearer "+string(tokens.AccessToken))
		defer request.Header.Del("Authorization")
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Accept-Encoding", "identity")
		response, err := client.Do(request)
		if err != nil {
			return err
		}
		limit := min(int64(maximumUserInfoBytes), s.cfg.Profile.MaxResponseBytes)
		if response.StatusCode != http.StatusOK || response.ContentLength > limit || len(response.Header.Values("Content-Encoding")) != 0 || len(response.Header.Values("Content-Type")) != 1 {
			_ = response.Body.Close()
			return sso.ErrUnavailable
		}
		document, err := httpclient.DecodeResponse(response, httpclient.DecodeOptions{MaximumBodyBytes: limit, ExpectedMediaTypes: []string{"application/json"}}, io.ReadAll)
		defer clear(document)
		if err != nil {
			return err
		}
		observations, err = s.decodeUserInfo(document, result.Identity.Subject())
		return err
	})
	return observations, err
}

func (s *Service) decodeUserInfo(document []byte, subject string) (map[string]userInfoObservation, error) {
	if !utf8.Valid(document) {
		return nil, sso.ErrInvalidInput
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, sso.ErrInvalidInput
	}
	observations := make(map[string]userInfoObservation, 3)
	seen := make(map[string]bool, 4)
	matchedSubject := false
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] || name != "sub" && !s.cfg.UserInfo.Allows(name) {
			return nil, sso.ErrInvalidInput
		}
		seen[name] = true
		value, err := decoder.Token()
		if err != nil {
			return nil, sso.ErrInvalidInput
		}
		if name == "sub" {
			// OIDC Core 1.0 section 5.3.2 requires exact equality to the
			// authenticated ID-token subject before using UserInfo values.
			text, ok := value.(string)
			if !ok || text == "" || text != subject {
				return nil, sso.ErrForbidden
			}
			matchedSubject = true
			continue
		}
		observation := userInfoObservation{}
		switch scalar := value.(type) {
		case nil:
			observation.kind = oauth.OIDCClaimNull
		case string:
			observation.kind, observation.text = oauth.OIDCClaimString, scalar
		case bool:
			observation.kind, observation.flag = oauth.OIDCClaimBool, scalar
		default:
			return nil, sso.ErrInvalidInput
		}
		if name == s.mapping.VerifiedEmailClaim && observation.kind == oauth.OIDCClaimString || name != s.mapping.VerifiedEmailClaim && observation.kind == oauth.OIDCClaimBool {
			return nil, sso.ErrInvalidInput
		}
		observations[name] = observation
	}
	if closing, err := decoder.Token(); err != nil || closing != json.Delim('}') || !matchedSubject {
		return nil, sso.ErrInvalidInput
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, sso.ErrInvalidInput
	}
	return observations, nil
}
