package postgres

import (
	"context"
	"testing"

	"github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestBreakGlassConsumeOriginIsOneExactHTTPSOrigin(t *testing.T) {
	for origin, want := range map[string]bool{
		"https://identity.example":          true,
		"https://identity.example:8443":     true,
		"https://identity.example/":         false,
		"https://identity.example/recover":  false,
		"https://user@identity.example":     false,
		"https://user:pw@identity.example":  false,
		"https://identity.example?next=x":   false,
		"https://identity.example#fragment": false,
		"http://identity.example":           false,
		"https://IDENTITY.example":          false,
		"https://identity.example:443":      false,
		"":                                  false,
	} {
		if got := validProviderLoginOrigin(origin); got != want {
			t.Fatalf("configured origin %q accepted=%v, want %v", origin, got, want)
		}
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	s := &BreakGlassConsumeService{directory: &kernel.Repository{}, config: BreakGlassConsumeConfig{Origin: "https://identity.example"}}
	ctx := context.Background()
	if !s.validBreakGlassRequest(ctx, "tenant-a", "org-a", 7, "https://identity.example", command) {
		t.Fatal("exact configured origin was refused")
	}
	for _, origin := range []string{"https://identity.example/", "https://user@identity.example", "https://IDENTITY.example", "https://identity.example:443"} {
		if s.validBreakGlassRequest(ctx, "tenant-a", "org-a", 7, origin, command) {
			t.Fatalf("request origin %q was accepted for a different configured origin", origin)
		}
	}
}
