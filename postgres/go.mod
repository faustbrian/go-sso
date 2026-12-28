module github.com/faustbrian/go-sso/postgres

go 1.27.0

require (
	github.com/coreos/go-oidc/v3 v3.21.0
	github.com/faustbrian/go-audit v1.0.0
	github.com/faustbrian/go-audit/postgres v1.1.1-0.20261227112258-dc1520213b17
	github.com/faustbrian/go-authentication/v2 v2.1.0
	github.com/faustbrian/go-authentication/v3 v3.0.1-0.20261130081348-ffad6255d76c
	github.com/faustbrian/go-authorization/v3 v3.1.0
	github.com/faustbrian/go-authorization/v4 v4.0.1-0.20261129161619-ccea0014f4c4
	github.com/faustbrian/go-capability/postgres/identity v0.0.0-20261223012424-5a52dccc0044
	github.com/faustbrian/go-capability/v2 v2.1.1-0.20261220090830-f3d12263605d
	github.com/faustbrian/go-clock v1.2.1
	github.com/faustbrian/go-identifier/v2 v2.1.0
	github.com/faustbrian/go-identity v0.0.0-20261228022248-58002a3efcff
	github.com/faustbrian/go-identity/email v0.0.0-20261221095732-e917ae3d20e3
	github.com/faustbrian/go-identity/mfa/postgres v0.0.0-20261226055448-ebb8a26a18f6
	github.com/faustbrian/go-identity/oauth v0.0.0-20261221041809-e96faccca907
	github.com/faustbrian/go-identity/password/postgres v0.0.0-20261224044347-bf530a495e07
	github.com/faustbrian/go-identity/postgres v0.0.0-20261228022716-d42385d98a55
	github.com/faustbrian/go-identity/risk v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/risk/postgres v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/session v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/session/postgres v0.0.0-20261226055508-fdbe5666f6b9
	github.com/faustbrian/go-identity/session/valkey v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-migrations/v3 v3.2.2
	github.com/faustbrian/go-organization v0.0.0-20261226055812-53a459e83b37
	github.com/faustbrian/go-organization/postgres v0.0.0-20261226062757-90869059ca47
	github.com/faustbrian/go-postgres v1.1.1-0.20260912090843-61261695bcc7
	github.com/faustbrian/go-rate-limit/v2 v2.1.0
	github.com/faustbrian/go-scim v0.0.0-20261221065145-0c3f0804d6d9
	github.com/faustbrian/go-scim/organization v0.0.0-20261220063108-be418ef769e3
	github.com/faustbrian/go-scim/postgres v0.0.0-20261227222953-6f57de218acc
	github.com/faustbrian/go-secret-envelope/v2 v2.0.3
	github.com/faustbrian/go-sso v0.0.0-20261224080232-88fa804f1317
	github.com/faustbrian/go-sso/domain-verification v0.0.0-20261114033730-562e61a62734
	github.com/faustbrian/go-sso/oauth2 v0.0.0-20261221070703-4151171568de
	github.com/faustbrian/go-sso/oidc v0.0.0-20261220084131-a7dbe74b1e10
	github.com/faustbrian/go-sso/saml v0.0.0-20261224045417-6eaa2c5f18ae
	github.com/faustbrian/go-transactional-outbox/postgres/identity v0.0.0-20261222162701-01a44d64ea1b
	github.com/faustbrian/go-transactional-outbox/v2 v2.1.2
	github.com/jackc/pgx/v5 v5.13.0
	github.com/knroy/go-xml/v2 v2.3.1
	github.com/miekg/dns v1.1.73
	github.com/valkey-io/valkey-go v1.0.80
	go.uber.org/goleak v1.3.0
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/faustbrian/go-authentication v1.2.2 // indirect
	github.com/faustbrian/go-authentication/oidc v1.1.0 // indirect
	github.com/faustbrian/go-authentication/oidc/v2 v2.0.1-0.20261113095502-c3c7b7cba8f4 // indirect
	github.com/faustbrian/go-authorization/v5 v5.2.0 // indirect
	github.com/faustbrian/go-circuit-breaker v1.1.0 // indirect
	github.com/faustbrian/go-http-client/v2 v2.1.0 // indirect
	github.com/faustbrian/go-identity/delivery v0.0.0-20261223020525-9dd5ec3f3fc6 // indirect
	github.com/faustbrian/go-identity/delivery/postgres v0.0.0-20261214020623-6dd2a7cfe758 // indirect
	github.com/faustbrian/go-identity/i18n v0.0.0-20261205082907-133b39edc2dd // indirect
	github.com/faustbrian/go-identity/mfa v0.0.0-20261225215013-5c7a179770e6 // indirect
	github.com/faustbrian/go-identity/otp v0.0.0-20261224011947-dced486ff867 // indirect
	github.com/faustbrian/go-identity/otp/postgres v0.0.0-20261224012135-11dd7ce76f0a // indirect
	github.com/faustbrian/go-identity/password v0.0.0-20261222073154-0fc235c54d2f // indirect
	github.com/faustbrian/go-identity/phone v0.0.0-20261215105204-5b64343a298d // indirect
	github.com/faustbrian/go-identity/risk/hibp v0.0.0-20261220125905-9086081bdc48 // indirect
	github.com/faustbrian/go-identity/username v0.0.0-20261220062139-e8b912bba3be // indirect
	github.com/faustbrian/go-migrations/v2 v2.0.0 // indirect
	github.com/faustbrian/go-migrations/v5 v5.0.0 // indirect
	github.com/faustbrian/go-password/v2 v2.1.0 // indirect
	github.com/faustbrian/go-webauthn v0.0.0-20261222070629-4d49dd76443b // indirect
	github.com/faustbrian/go-webauthn/postgres v0.0.0-20261222070629-4d49dd76443b // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/mfridman/interpolate v0.2.0 // indirect
	github.com/nyaruka/phonenumbers/v2 v2.1.0 // indirect
	github.com/pressly/goose/v3 v3.30.2 // indirect
	go.opentelemetry.io/otel v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/oauth2 v0.38.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
