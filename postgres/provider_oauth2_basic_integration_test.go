//go:build integration

package postgres_test

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestNativeOAuth2BasicLoginCallbackCommitsLinkedSession(t *testing.T) {
	x := newNativeOAuth2JourneyFixture(t, "basic-linked-member")
	proveNativeOAuth2LoginCallbackCommitsLinkedSession(t, x)
}

func TestNativeOAuth2BasicInvalidClientDoesNotFallbackOrCommit(t *testing.T) {
	x := newNativeOAuth2JourneyFixture(t, "basic-invalid-client")
	before := nativeOAuth2JourneySuccessEffects(t, x)
	for range 2 {
		got, err := x.completion.SigninCallbackOAuth2(x.start.enable.f.ctx, x.request)
		assertNativeOAuth2JourneyNoDisclosure(t, got)
		if err == nil || got.Completion.Outcome == identity.CommitOutcomeCommitted || x.posts.Load() != 1 || x.identities.Load() != 0 || nativeOAuth2JourneySuccessEffects(t, x) != before {
			t.Fatal("invalid Basic client retried, fell back or committed local success", err)
		}
	}
}
