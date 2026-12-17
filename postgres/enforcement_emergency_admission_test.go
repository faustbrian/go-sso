package postgres

import (
	"bytes"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestEmergencyDisableNeedsOriginalRecoveryCredentialAndSynchronizer(t *testing.T) {
	lookup, err := session.NewDigestKey(11, bytes.Repeat([]byte{201}, 32))
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewCSRFKey(12, bytes.Repeat([]byte{202}, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	now := time.Date(2026, time.November, 29, 3, 13, 0, 0, time.UTC)
	id := newID()
	lookupDigest, err := token.Digest(lookup, "tenant")
	if err != nil {
		t.Fatal(err)
	}
	synchronizer, err := csrf.Digest(key, session.CSRFBinding{TenantID: "tenant", SessionID: string(id), SessionVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://recovery.example.invalid"
	record, err := session.NewSSORecoverySession(session.SSORecoverySessionSpec{
		TenantID: "tenant", OrganizationID: "organization", RecipientID: "recipient", SessionID: id,
		ConsumeCommandID: newID(), PreAuthID: identity.PreAuthTransactionID(newID()), CapabilityID: "capability",
		Origin: origin, Audience: breakGlassRecoveryAudience, PolicyVersion: 2, IssuedAt: now,
		ExpiresAt: now.Add(time.Minute), PreAuthExpiresAt: now.Add(time.Minute), CapabilityExpiresAt: now.Add(time.Minute),
		Lookup: lookupDigest, CSRF: synchronizer,
	})
	if err != nil {
		t.Fatal(err)
	}
	valid := EmergencyEnforcementDisableRequest{TenantID: "tenant", OrganizationID: "organization", ExpectedVersion: 2,
		Origin: origin, SessionID: id, CommandID: newID(), Cookie: token, CSRF: csrf}
	if err := requireEmergencyRecoveryCredential(now, valid, record, lookup, key); err != nil {
		t.Fatal("original scoped credential and synchronizer denied", err)
	}
	for name, change := range map[string]func(*EmergencyEnforcementDisableRequest){
		"tenant":          func(r *EmergencyEnforcementDisableRequest) { r.TenantID = "foreign" },
		"organization":    func(r *EmergencyEnforcementDisableRequest) { r.OrganizationID = "foreign" },
		"version":         func(r *EmergencyEnforcementDisableRequest) { r.ExpectedVersion++ },
		"origin":          func(r *EmergencyEnforcementDisableRequest) { r.Origin = "https://foreign.example.invalid" },
		"unpaired token":  func(r *EmergencyEnforcementDisableRequest) { r.Cookie, _ = session.NewToken(32) },
		"unpaired CSRF":   func(r *EmergencyEnforcementDisableRequest) { r.CSRF, _ = session.NewCSRFToken() },
		"foreign session": func(r *EmergencyEnforcementDisableRequest) { r.SessionID = newID() },
	} {
		t.Run(name, func(t *testing.T) {
			request := valid
			change(&request)
			if err := requireEmergencyRecoveryCredential(now, request, record, lookup, key); err == nil {
				t.Fatal("changed scope or proof admitted emergency disable")
			}
		})
	}
	if err := requireEmergencyRecoveryCredential(now.Add(time.Minute), valid, record, lookup, key); err == nil {
		t.Fatal("expired original recovery proof admitted emergency disable")
	}
	// Break-glass consume stamped IssuedAt with database time. Admission checks
	// it on database time: database time just after consume is valid, while an
	// application clock trailing the database would refuse a fresh recovery.
	if err := requireEmergencyRecoveryCredential(now.Add(time.Millisecond), valid, record, lookup, key); err != nil {
		t.Fatal("database time just after consume denied emergency disable", err)
	}
	if err := requireEmergencyRecoveryCredential(now.Add(-50*time.Millisecond), valid, record, lookup, key); err == nil {
		t.Fatal("a time before the database-stamped consume admitted emergency disable")
	}
}
