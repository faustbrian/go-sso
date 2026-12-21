package oauth2

import (
	"reflect"
	"strconv"
	"testing"

	"github.com/faustbrian/go-sso"
)

func TestRoleSnapshotClaimSelectionIsExplicitBoundedAndDetached(t *testing.T) {
	cfg, _, _, _ := snapshotFixture(t, true)
	cfg.RoleClaimNames = []string{"can_read", "can_export"}
	service, err := NewWithRoleSnapshot(cfg)
	if err != nil {
		t.Fatal("explicit complete role response selection rejected", err)
	}
	if !reflect.DeepEqual(service.claims, []string{"name", "can_read", "can_export"}) {
		t.Fatal("existing wire owner omitted the selected role booleans", service.claims)
	}
	cfg.RoleClaimNames[0] = "changed_after_construction"
	if !reflect.DeepEqual(service.config.RoleClaimNames, []string{"can_read", "can_export"}) || service.claims[1] != "can_read" {
		t.Fatal("caller mutation changed the original role projection")
	}
	legacy, _, _, _ := snapshotFixture(t, false)
	legacy.RoleClaimNames = []string{"can_read"}
	if got, err := New(legacy); err != sso.ErrInvalidInput || got != nil {
		t.Fatal("ordinary constructor silently accepted role projection")
	}
}

func TestRoleSnapshotClaimSelectionRejectsAmbiguousOrSecretNames(t *testing.T) {
	tooMany := make([]string, 101)
	for i := range tooMany {
		tooMany[i] = "role_" + strconv.Itoa(i)
	}
	cfg, _, _, _ := snapshotFixture(t, true)
	cfg.RoleClaimNames = tooMany[:100]
	if service, err := NewWithRoleSnapshot(cfg); err != nil || service == nil {
		t.Fatal("existing 100-role budget was narrowed", err)
	}
	for name, claims := range map[string][]string{
		"subject": {"sub"}, "identity mapping": {"name"}, "snapshot time": {"roles_updated_at"},
		"duplicate": {"can_read", "can_read"}, "token": {"access_token"}, "empty": {""},
		"too many": tooMany,
	} {
		t.Run(name, func(t *testing.T) {
			cfg, _, _, _ := snapshotFixture(t, true)
			cfg.RoleClaimNames = claims
			if service, err := NewWithRoleSnapshot(cfg); err != sso.ErrInvalidInput || service != nil {
				t.Fatal("selected role projection accepted conflicting or unsupported names", err)
			}
		})
	}
}

func roleSnapshotBooleanAttribute(t *testing.T, assertion sso.ProtocolAssertion, name string, value bool) sso.VerifiedAttribute {
	t.Helper()
	base, err := assertion.Attributes[0].Spec()
	if err != nil {
		t.Fatal(err)
	}
	attribute, err := sso.NewVerifiedAttribute(sso.VerifiedAttributeSpec{Name: name, Presence: sso.AttributeValue,
		BooleanValue: &value, Provenance: base.Provenance})
	if err != nil {
		t.Fatal(err)
	}
	return attribute
}

func TestRoleSnapshotProjectionRetainsExactCompleteBooleanObservations(t *testing.T) {
	cfg, metadata, assertion, now := snapshotFixture(t, true)
	cfg.RoleClaimNames = []string{"can_read", "can_export"}
	service, err := NewWithRoleSnapshot(cfg)
	if err != nil {
		t.Fatal(err)
	}
	assertion.Attributes = append(assertion.Attributes, roleSnapshotBooleanAttribute(t, assertion, "can_read", true), roleSnapshotBooleanAttribute(t, assertion, "can_export", false))
	got, err := service.projectRoleSnapshotSpec(metadata, assertion, cfg.Callback.ValidUntil, now)
	if err != nil {
		t.Fatal("complete authenticated-role response refused", err)
	}
	for i, want := range []bool{true, false} {
		attribute, err := got.Attributes[i+1].Spec()
		if err != nil || attribute.BooleanValue == nil || *attribute.BooleanValue != want || !attribute.Verified || !attribute.Authoritative {
			t.Fatal("selected boolean lost its original value or endpoint provenance assessment", err)
		}
		original, err := assertion.Attributes[i+1].Spec()
		if err != nil || original.Verified || original.Authoritative {
			t.Fatal("projection mutated the input assertion", err)
		}
	}
	if got.RoleSnapshot.ValidateAt(now) != nil || got.ProviderSubject != assertion.ProviderSubject ||
		!reflect.DeepEqual(got.Attributes[0], assertion.Attributes[0]) {
		t.Fatal("role projection changed original snapshot scope or ordinary identity attributes")
	}
}

func TestRoleSnapshotProjectionPreservesUnusableObservationsForNativePolicy(t *testing.T) {
	for _, kind := range []string{"absent", "null", "string"} {
		t.Run(kind, func(t *testing.T) {
			cfg, metadata, assertion, now := snapshotFixture(t, true)
			cfg.RoleClaimNames = []string{"can_read"}
			service, err := NewWithRoleSnapshot(cfg)
			if err != nil {
				t.Fatal(err)
			}
			base, err := assertion.Attributes[0].Spec()
			if err != nil {
				t.Fatal(err)
			}
			spec := sso.VerifiedAttributeSpec{Name: "can_read", Presence: sso.AttributeAbsent, Provenance: base.Provenance}
			if kind == "null" {
				spec.Presence = sso.AttributeNull
			}
			if kind == "string" {
				text := "true"
				spec.Presence, spec.StringValue = sso.AttributeValue, &text
			}
			attribute, err := sso.NewVerifiedAttribute(spec)
			if err != nil {
				t.Fatal(err)
			}
			assertion.Attributes = append(assertion.Attributes, attribute)
			got, err := service.projectRoleSnapshotSpec(metadata, assertion, cfg.Callback.ValidUntil, now)
			if err != nil {
				t.Fatal("adapter hid a known observation before native policy could retain its terminal refusal", err)
			}
			observed, err := got.Attributes[1].Spec()
			if err != nil || !reflect.DeepEqual(observed, spec) || observed.BooleanValue != nil || observed.Verified || observed.Authoritative {
				t.Fatal("unusable role observation was dropped, coerced to false or marked authoritative", err)
			}
		})
	}
}

func TestRoleSnapshotProjectionDeniesIncompleteOrForeignProjection(t *testing.T) {
	for _, kind := range []string{"missing", "duplicate", "foreign source"} {
		t.Run(kind, func(t *testing.T) {
			cfg, metadata, assertion, now := snapshotFixture(t, true)
			cfg.RoleClaimNames = []string{"can_read"}
			service, err := NewWithRoleSnapshot(cfg)
			if err != nil {
				t.Fatal(err)
			}
			attribute := roleSnapshotBooleanAttribute(t, assertion, "can_read", true)
			spec, err := attribute.Spec()
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "missing":
			case "duplicate":
				assertion.Attributes = append(assertion.Attributes, attribute)
			case "foreign source":
				spec.Provenance.Source = sso.AttributeSourceOIDCIDToken
			}
			attribute, err = sso.NewVerifiedAttribute(spec)
			if err != nil {
				t.Fatal(err)
			}
			if kind != "missing" {
				assertion.Attributes = append(assertion.Attributes, attribute)
			}
			if got, err := service.projectRoleSnapshotSpec(metadata, assertion, cfg.Callback.ValidUntil, now); err != sso.ErrInvalidInput || got.ProviderSubject != "" {
				t.Fatal("incomplete/foreign projection produced usable assertion", err)
			}
		})
	}
}
