module github.com/faustbrian/go-sso/postgres

go 1.27.0

require (
	github.com/coreos/go-oidc/v3 v3.21.0
	github.com/faustbrian/go-audit v1.0.0
	github.com/faustbrian/go-audit/postgres v1.1.1-0.20261130014101-0b32cd90ece8
	github.com/faustbrian/go-authentication/v2 v2.1.0
	github.com/faustbrian/go-authentication/v3 v3.0.1-0.20261130081348-ffad6255d76c
	github.com/faustbrian/go-authorization/v3 v3.1.0
	github.com/faustbrian/go-authorization/v4 v4.0.1-0.20261129161619-ccea0014f4c4
	github.com/faustbrian/go-capability/postgres/identity v0.0.0-20261129015601-54a20d560ae1
	github.com/faustbrian/go-capability/v2 v2.1.0
	github.com/faustbrian/go-clock v1.2.1
	github.com/faustbrian/go-identifier/v2 v2.1.0
	github.com/faustbrian/go-identity v0.0.0-20261204223147-3e23f60d3308
	github.com/faustbrian/go-identity/email v0.0.0-20261130091526-b13c306ed19c
	github.com/faustbrian/go-identity/mfa/postgres v0.0.0-20261130090601-1f3708a884d5
	github.com/faustbrian/go-identity/oauth v0.0.0-20261130021044-8a62cfb5d973
	github.com/faustbrian/go-identity/password/postgres v0.0.0-20261130100526-40c4f1038ccf
	github.com/faustbrian/go-identity/postgres v0.0.0-20261212000103-415c3457dcc0
	github.com/faustbrian/go-identity/risk v0.0.0-20261202083748-f77433075d22
	github.com/faustbrian/go-identity/risk/postgres v0.0.0-20261130034939-ee6dfa82ce89
	github.com/faustbrian/go-identity/session v0.0.0-20261130084439-3630cca0d9e2
	github.com/faustbrian/go-identity/session/postgres v0.0.0-20261130092459-aa8fd86bee9a
	github.com/faustbrian/go-identity/session/valkey v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-migrations/v3 v3.2.2
	github.com/faustbrian/go-organization v0.0.0-20261202083413-04c3c75c2bf0
	github.com/faustbrian/go-organization/postgres v0.0.0-20261204173217-5f1ef9741a5a
	github.com/faustbrian/go-postgres v1.1.1-0.20260912090843-61261695bcc7
	github.com/faustbrian/go-rate-limit/v2 v2.1.0
	github.com/faustbrian/go-scim v0.0.0-20261130061111-5761e01ed273
	github.com/faustbrian/go-scim/organization v0.0.0-20261130021429-970ad07e586b
	github.com/faustbrian/go-scim/postgres v0.0.0-20261212001133-8546c761167e
	github.com/faustbrian/go-secret-envelope/v2 v2.0.2
	github.com/faustbrian/go-sso v0.0.0-20261130012707-b851ca25b0c2
	github.com/faustbrian/go-sso/domain-verification v0.0.0-20261114033730-562e61a62734
	github.com/faustbrian/go-sso/oidc v0.0.0-20261130012707-b851ca25b0c2
	github.com/faustbrian/go-sso/saml v0.0.0-20261130012707-b851ca25b0c2
	github.com/faustbrian/go-transactional-outbox/postgres/identity v0.0.0-20261126134407-a906b32ea083
	github.com/faustbrian/go-transactional-outbox/v2 v2.1.2
	github.com/jackc/pgx/v5 v5.13.0
	github.com/knroy/go-xml/v2 v2.3.1
	github.com/miekg/dns v1.1.73
	github.com/valkey-io/valkey-go v1.0.80
)

require (
	github.com/faustbrian/go-authentication v1.2.2 // indirect
	github.com/faustbrian/go-authentication/oidc v1.1.0 // indirect
	github.com/faustbrian/go-authentication/oidc/v2 v2.0.1-0.20261113095502-c3c7b7cba8f4 // indirect
	github.com/faustbrian/go-circuit-breaker v1.1.0 // indirect
	github.com/faustbrian/go-http-client/v2 v2.1.0 // indirect
	github.com/faustbrian/go-identity/delivery v0.0.0-20261130021044-8a62cfb5d973 // indirect
	github.com/faustbrian/go-identity/delivery/postgres v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/i18n v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/mfa v0.0.0-20261130085915-d1669a70052b // indirect
	github.com/faustbrian/go-identity/otp v0.0.0-20261130091526-b13c306ed19c // indirect
	github.com/faustbrian/go-identity/otp/postgres v0.0.0-20261130094826-076fe7d3e2d1 // indirect
	github.com/faustbrian/go-identity/password v0.0.0-20261130092459-aa8fd86bee9a // indirect
	github.com/faustbrian/go-identity/phone v0.0.0-20261130094019-481305d3078f // indirect
	github.com/faustbrian/go-identity/username v0.0.0-20261130091526-b13c306ed19c // indirect
	github.com/faustbrian/go-migrations/v2 v2.0.0 // indirect
	github.com/faustbrian/go-password/v2 v2.1.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/mfridman/interpolate v0.2.0 // indirect
	github.com/nyaruka/phonenumbers/v2 v2.1.0 // indirect
	github.com/pressly/goose/v3 v3.30.2 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/oauth2 v0.38.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
