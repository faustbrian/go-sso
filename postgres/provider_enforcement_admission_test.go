package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
)

func TestValidEnforcementPolicyEvidenceRequiresExactCurrentAuthority(t *testing.T) {
	anchor := time.Date(2024, time.March, 12, 9, 30, 0, 0, time.UTC)
	want := authorization.DecisionContext{
		PolicyRevision: 7,
		CorrelationID:  "enforcement-change",
		Request: authorization.Request{
			Tenant: "tenant-one",
			Subject: authorization.Subject{
				Kind:   authorization.SubjectUser,
				ID:     "admin-one",
				Groups: []authorization.SubjectID{"administrators"},
			},
			Action:      "org:sso-write",
			Resource:    authorization.Resource{Type: "organization", ID: "organization-one"},
			Environment: authorization.Environment{Time: anchor},
		},
	}
	const epoch uint64 = 42
	valid := ProviderUpdateAuthorizationEvidence{
		Context:                   want.Clone(),
		Decision:                  authorization.Decision{Outcome: authorization.Allow, Revision: want.PolicyRevision},
		ActorAuthorizationVersion: epoch,
		ValidUntil:                anchor.Add(time.Minute),
	}
	if !validEnforcementPolicyEvidence(want, epoch, valid) {
		t.Fatal("exact detached Allow evidence with a live deadline was rejected")
	}
	justLive := valid
	justLive.ValidUntil = anchor.Add(time.Nanosecond)
	if !validEnforcementPolicyEvidence(want, epoch, justLive) {
		t.Fatal("deadline strictly after the supplied evaluation time was rejected")
	}

	for _, tc := range []struct {
		name  string
		alter func(*authorization.DecisionContext, *uint64, *ProviderUpdateAuthorizationEvidence)
	}{
		{"zero evidence", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			*e = ProviderUpdateAuthorizationEvidence{}
		}},
		{"zero epoch on both sides", func(_ *authorization.DecisionContext, expected *uint64, e *ProviderUpdateAuthorizationEvidence) {
			*expected = 0
			e.ActorAuthorizationVersion = 0
		}},
		{"different epoch", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.ActorAuthorizationVersion++
		}},
		{"denied", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.Decision.Outcome = authorization.Deny
		}},
		{"no applicable policy", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.Decision.Outcome = authorization.NotApplicable
		}},
		{"different decision revision", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.Decision.Revision++
		}},
		{"different context revision", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.Context.PolicyRevision++
		}},
		{"different tenant", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.Context.Request.Tenant = "tenant-two"
		}},
		{"different action", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.Context.Request.Action = "org:sso-read"
		}},
		{"different organization", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.Context.Request.Resource.ID = "organization-two"
		}},
		{"different resource type", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.Context.Request.Resource.Type = "provider"
		}},
		{"different actor", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.Context.Request.Subject.ID = "admin-two"
		}},
		{"different actor kind", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.Context.Request.Subject.Kind = authorization.SubjectServiceAccount
		}},
		{"different actor groups", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.Context.Request.Subject.Groups[0] = "members"
		}},
		{"different evaluation time", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.Context.Request.Environment.Time = anchor.Add(time.Nanosecond)
		}},
		{"different correlation", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.Context.CorrelationID = "another-change"
		}},
		{"zero deadline", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.ValidUntil = time.Time{}
		}},
		{"deadline at evaluation time", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.ValidUntil = anchor
		}},
		{"deadline before evaluation time", func(_ *authorization.DecisionContext, _ *uint64, e *ProviderUpdateAuthorizationEvidence) {
			e.ValidUntil = anchor.Add(-time.Nanosecond)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expected := want.Clone()
			expectedEpoch := epoch
			evidence := valid
			evidence.Context = valid.Context.Clone()
			tc.alter(&expected, &expectedEpoch, &evidence)
			if validEnforcementPolicyEvidence(expected, expectedEpoch, evidence) {
				t.Fatal("mismatched, denied or expired policy evidence authorized enforcement")
			}
		})
	}
}

func TestEnforcementAdmissionDeadlinePreservesAbsoluteEarliestBoundary(t *testing.T) {
	anchor := time.Date(2024, time.March, 12, 9, 30, 0, 0, time.UTC)
	policyCap := anchor.Add(30 * time.Second)
	sessionDeadline := anchor.Add(2 * time.Minute)
	admissionDeadline := anchor.Add(time.Minute)
	for _, tc := range []struct {
		name      string
		anchor    time.Time
		deadlines []time.Time
		want      time.Time
	}{
		{"policy cap wins", anchor, []time.Time{sessionDeadline, policyCap, admissionDeadline}, policyCap},
		{"admission deadline wins", anchor, []time.Time{admissionDeadline, sessionDeadline, anchor.Add(3 * time.Minute)}, admissionDeadline},
		{"one live boundary", anchor, []time.Time{anchor.Add(time.Nanosecond)}, anchor.Add(time.Nanosecond)},
		{"equal live boundaries", anchor, []time.Time{policyCap, policyCap}, policyCap},
		{"missing anchor", time.Time{}, []time.Time{policyCap}, time.Time{}},
		{"missing boundaries", anchor, nil, time.Time{}},
		{"missing first boundary", anchor, []time.Time{time.Time{}, policyCap}, time.Time{}},
		{"missing later boundary", anchor, []time.Time{policyCap, time.Time{}}, time.Time{}},
		{"boundary at anchor", anchor, []time.Time{policyCap, anchor}, time.Time{}},
		{"boundary before anchor", anchor, []time.Time{anchor.Add(-time.Nanosecond), policyCap}, time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := enforcementAdmissionDeadline(tc.anchor, tc.deadlines...)
			if !got.Equal(tc.want) {
				t.Fatalf("deadline = %s, want unchanged absolute boundary %s", got, tc.want)
			}
		})
	}
}
