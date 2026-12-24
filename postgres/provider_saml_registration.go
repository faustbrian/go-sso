package postgres

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

const providerSAMLInsertSQL = `INSERT INTO sso_providers.providers(tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,protocol) VALUES($1,$2,$3,$4,$5,$6::numeric,$7,'saml') ON CONFLICT DO NOTHING`

func providerSAMLRegistrationOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider.register-saml", SchemaID: "sso-disabled-static-saml-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// WithSAMLRegistration returns an opt-in copy using a deployment-owned HTTPS
// origin and the selected SAML module's local validator. Apply both SAML
// protocol migrations and upgrade all registry users
// to protocol-aware readers and writers before registering actual SAML rows.
// This never changes the original service, enables a provider or installs a
// route. Org administrators cannot supply the SP entity or callback origin.
func (s *ProviderService) WithSAMLRegistration(trustedOrigin string, validate sso.SAMLRegistrationValidator) (*ProviderService, error) {
	if s == nil || s.pool == nil || validate == nil || !validSAMLProviderOrigin(trustedOrigin) {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.samlOrigin = strings.Clone(trustedOrigin)
	selected.samlValidator = validate
	return &selected, nil
}

func validSAMLProviderOrigin(raw string) bool {
	// Leave room in the selected SAML profile's 1024-byte SP entity for the
	// generated provider ID and the metadata route.
	if len(raw) > 512 || strings.ContainsAny(raw, "\\#%") {
		return false
	}
	parsed, err := url.Parse(raw)
	return err == nil && parsed.Scheme == "https" && parsed.Hostname() != "" && parsed.Host == strings.ToLower(parsed.Host) &&
		parsed.User == nil && parsed.Opaque == "" && parsed.Path == "" && parsed.RawQuery == "" && !parsed.ForceQuery && parsed.String() == raw
}

type providerSAMLConfiguration struct {
	IdP     sso.SAMLConfigurationSpec
	Origin  string
	Mapping sso.AttributeMappingSpec
	Domains []string
	// MetadataSHA256 is the lowercase hex SHA-256 of the exact IdP metadata
	// document the current IdP fields were imported from, or empty when they
	// were supplied explicitly or have since been changed by an update.
	MetadataSHA256 string `json:",omitempty"`
}

// samlRegistrationIdP returns the IdP fields to persist and the metadata pin.
// A submitted document is imported with its own digest and declared entity:
// an authenticated administrator's submission is the approval. Explicit
// fields carry no pin. The import performs no I/O.
func (s *ProviderService) samlRegistrationIdP(ctx context.Context, r sso.ProviderRegisterSamlRequest) (sso.SAMLConfigurationSpec, string, error) {
	if len(r.IDPMetadata) == 0 {
		spec, err := r.Configuration.Spec()
		return spec, "", err
	}
	metadata, digest, err := saml.ImportSubmittedIDPMetadata(ctx, r.IDPMetadata, s.config.Clock.Now().UTC())
	if err != nil {
		if canceled := ctx.Err(); canceled != nil {
			return sso.SAMLConfigurationSpec{}, "", canceled
		}
		return sso.SAMLConfigurationSpec{}, "", sso.ErrInvalidInput
	}
	spec := sso.SAMLConfigurationSpec{EntityID: metadata.EntityID, RedirectEndpoint: metadata.RedirectEndpoint, SigningCertificates: metadata.SigningCertificates}
	if _, err := sso.NewSAMLConfiguration(spec); err != nil {
		return sso.SAMLConfigurationSpec{}, "", sso.ErrInvalidInput
	}
	return spec, hex.EncodeToString(digest[:]), nil
}

// ProviderRegisterSaml validates explicit pinned IdP configuration, or the
// fields imported from a submitted IdP metadata document, through the selected
// native SAML profile and registers only disabled metadata. An imported
// document's digest is pinned on the stored configuration. The document is
// imported on every call, so an exact retry after its validUntil is refused as
// invalid input rather than replaying the original receipt; read that outcome
// with the original key before the document expires, or through recovery. It uses
// the ordinary org:sso-write and keyed coordinator, including audit/outbox and
// original-intent recovery. No metadata fetch, egress, proof or login occurs.
func (s *ProviderService) ProviderRegisterSaml(ctx context.Context, r sso.ProviderRegisterSamlRequest) (sso.ProviderRegisterSamlResult, error) {
	out, err := s.providerRegisterSamlNative(ctx, r)
	return out, sso.ProviderRegisterSamlV1Error(err)
}

// providerRegisterSamlNative is ProviderRegisterSaml before its error is mapped onto the v1 variant.
func (s *ProviderService) providerRegisterSamlNative(ctx context.Context, r sso.ProviderRegisterSamlRequest) (sso.ProviderRegisterSamlResult, error) {
	if s == nil || ctx == nil || r.Validate() != nil {
		return sso.ProviderRegisterSamlResult{}, sso.ErrInvalidInput
	}
	if s.samlOrigin == "" || s.samlValidator == nil {
		return sso.ProviderRegisterSamlResult{}, sso.ErrForbidden
	}
	mapping, _ := r.Mapping.Spec()
	request := providerCommandInput{CommandID: r.CommandID, OrganizationID: r.OrganizationID,
		Domains: r.Domains, Mapping: r.Mapping, protocol: providerProtocolSAML}
	result, err := s.registerDisabledProvider(ctx, request, r.IdempotencyKey, func(ctx context.Context, request *providerCommandInput) ([]byte, error) {
		// Import only after admission, as the browser path does.
		spec, pin, err := s.samlRegistrationIdP(ctx, r)
		if err != nil {
			return nil, err
		}
		request.Issuer = spec.EntityID
		// Lend the validator a detached copy so its borrowed slices cannot
		// alter the persisted IdP input.
		validation := spec
		validation.SigningCertificates = make([][]byte, len(spec.SigningCertificates))
		for i, certificate := range spec.SigningCertificates {
			validation.SigningCertificates[i] = append([]byte(nil), certificate...)
		}
		if err := s.samlValidator(ctx, validation.EntityID, validation.RedirectEndpoint, validation.SigningCertificates); err != nil {
			return nil, err
		}
		return json.Marshal(providerSAMLConfiguration{IdP: spec, Origin: s.samlOrigin, Mapping: mapping, Domains: r.Domains, MetadataSHA256: pin})
	})
	return sso.ProviderRegisterSamlResult(result), err
}
