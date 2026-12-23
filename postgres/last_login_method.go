package postgres

import "github.com/faustbrian/go-identity/session"

// LoginMethod is the durable last-login method ID every enterprise SSO signin
// records, whether OIDC, SAML SP-initiated or SAML IdP-initiated. It names no
// organization or connection, so no tenant connection ID reaches a per-user
// row.
const LoginMethod session.LoginMethodID = "sso"
