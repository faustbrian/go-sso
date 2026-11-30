module github.com/faustbrian/go-sso/postgres

go 1.27.0

require (
	github.com/coreos/go-oidc/v3 v3.21.0
	github.com/faustbrian/go-audit v1.0.0
	github.com/faustbrian/go-audit/postgres v1.1.1-0.20261130014101-0b32cd90ece8
	github.com/faustbrian/go-authentication/v2 v2.0.2-0.20261015052822-d9f5132c7f68
	github.com/faustbrian/go-authentication/v3 v3.0.1-0.20261130081348-ffad6255d76c
	github.com/faustbrian/go-authorization/v3 v3.0.1-0.20261015052455-a55bbebb1060
	github.com/faustbrian/go-authorization/v4 v4.0.1-0.20261129161619-ccea0014f4c4
	github.com/faustbrian/go-capability/postgres/identity v0.0.0-20261129015601-54a20d560ae1
	github.com/faustbrian/go-capability/v2 v2.0.2-0.20261015044219-caab644d2fec
	github.com/faustbrian/go-clock v1.2.0
	github.com/faustbrian/go-identifier/v2 v2.0.3-0.20261015083104-9892f17723c0
	github.com/faustbrian/go-identity v0.0.0-20261130083606-721d265cbcf5
	github.com/faustbrian/go-identity/email v0.0.0-20261130091526-b13c306ed19c
	github.com/faustbrian/go-identity/mfa/postgres v0.0.0-20261130090601-1f3708a884d5
	github.com/faustbrian/go-identity/oauth v0.0.0-20261123033150-16bb95b21f95
	github.com/faustbrian/go-identity/password/postgres v0.0.0-20261130100526-40c4f1038ccf
	github.com/faustbrian/go-identity/postgres v0.0.0-20261130085142-e9339d19092d
	github.com/faustbrian/go-identity/risk v0.0.0-20261130041454-634481dbfac7
	github.com/faustbrian/go-identity/risk/postgres v0.0.0-20261130034939-ee6dfa82ce89
	github.com/faustbrian/go-identity/session v0.0.0-20261130084439-3630cca0d9e2
	github.com/faustbrian/go-identity/session/postgres v0.0.0-20261130092459-aa8fd86bee9a
	github.com/faustbrian/go-identity/session/valkey v0.0.0-20261129104350-bfe2168abd98
	github.com/faustbrian/go-migrations/v3 v3.1.1-0.20261015110643-ca105f265cfc
	github.com/faustbrian/go-organization v0.0.0-20261130092222-d9230fe5626b
	github.com/faustbrian/go-organization/postgres v0.0.0-20261130111452-4926f808d0ee
	github.com/faustbrian/go-postgres v1.1.1-0.20260912090843-61261695bcc7
	github.com/faustbrian/go-rate-limit/v2 v2.0.1-0.20261015090634-0ebce3975fe1
	github.com/faustbrian/go-scim v0.0.0-20261129222027-eab57959ef74
	github.com/faustbrian/go-scim/organization v0.0.0-20261125045503-4dffc1be962c
	github.com/faustbrian/go-scim/postgres v0.0.0-20261130044458-79a77482bf62
	github.com/faustbrian/go-secret-envelope/v2 v2.0.1
	github.com/faustbrian/go-sso v0.0.0-20261129045559-79805179f547
	github.com/faustbrian/go-sso/domain-verification v0.0.0-20261114033730-562e61a62734
	github.com/faustbrian/go-sso/oidc v0.0.0-20261123000546-023dd34bb0c7
	github.com/faustbrian/go-sso/saml v0.0.0-20261124105739-9ee486c62479
	github.com/faustbrian/go-transactional-outbox/postgres/identity v0.0.0-20261026011803-e03d6969b19b
	github.com/faustbrian/go-transactional-outbox/v2 v2.1.1-0.20261022172917-6ed5e0861542
	github.com/jackc/pgx/v5 v5.11.0
	github.com/knroy/go-xml/v2 v2.3.1
	github.com/miekg/dns v1.1.73
	github.com/valkey-io/valkey-go v1.0.78
)

require (
	github.com/faustbrian/go-authentication v1.0.0 // indirect
	github.com/faustbrian/go-authentication/oidc v1.0.1 // indirect
	github.com/faustbrian/go-authentication/oidc/v2 v2.0.1-0.20261113095502-c3c7b7cba8f4 // indirect
	github.com/faustbrian/go-circuit-breaker v1.0.1 // indirect
	github.com/faustbrian/go-http-client/v2 v2.1.0 // indirect
	github.com/faustbrian/go-identity/delivery v0.0.0-20261015061706-1f0b46ab1053 // indirect
	github.com/faustbrian/go-identity/delivery/postgres v0.0.0-20261015104034-f16881100907 // indirect
	github.com/faustbrian/go-identity/i18n v0.0.0-20261126141413-e236c3ee150e // indirect
	github.com/faustbrian/go-identity/mfa v0.0.0-20261130085915-d1669a70052b // indirect
	github.com/faustbrian/go-identity/otp v0.0.0-20261130091526-b13c306ed19c // indirect
	github.com/faustbrian/go-identity/otp/postgres v0.0.0-20261130094826-076fe7d3e2d1 // indirect
	github.com/faustbrian/go-identity/password v0.0.0-20261130092459-aa8fd86bee9a // indirect
	github.com/faustbrian/go-identity/phone v0.0.0-20261130094019-481305d3078f // indirect
	github.com/faustbrian/go-identity/username v0.0.0-20261130091526-b13c306ed19c // indirect
	github.com/faustbrian/go-migrations/v2 v2.0.0 // indirect
	github.com/faustbrian/go-password/v2 v2.0.2-0.20261015050515-4eb0fefa60ff // indirect
	github.com/go-jose/go-jose/v4 v4.1.4 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	github.com/mfridman/interpolate v0.0.2 // indirect
	github.com/nyaruka/phonenumbers/v2 v2.0.14 // indirect
	github.com/pressly/goose/v3 v3.28.0 // indirect
	github.com/sethvargo/go-retry v0.4.0 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	golang.org/x/crypto v0.57.0 // indirect
	golang.org/x/net v0.60.0 // indirect
	golang.org/x/oauth2 v0.37.0 // indirect
	golang.org/x/sync v0.23.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
	golang.org/x/text v0.42.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
