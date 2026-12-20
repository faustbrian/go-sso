package sso

// OAuthClientAuthentication pins how an installed enterprise OAuth2 provider
// authenticates its token request. Zero preserves the original client_secret_post
// profile. The selection is metadata, never a credential or permission to send.
type OAuthClientAuthentication string

const (
	// OAuthClientSecretPost sends the client credentials in the HTTPS form.
	OAuthClientSecretPost OAuthClientAuthentication = "client_secret_post"
	// OAuthClientSecretBasic sends RFC 6749 section 2.3.1 form-escaped credentials
	// only in the HTTPS Authorization header, without form credentials or fallback.
	OAuthClientSecretBasic OAuthClientAuthentication = "client_secret_basic"
)

func (method OAuthClientAuthentication) valid() bool {
	return method == "" || method == OAuthClientSecretPost || method == OAuthClientSecretBasic
}
