package postgres

import (
	"math"
	"testing"
)

func TestProviderDeletionOrganizationSourcePreservesExactVersions(t *testing.T) {
	source, err := parseProviderDeletionOrganizationSource("18446744073709551615", "9007199254740993")
	if err != nil || source.generation != math.MaxUint64 || source.mappingVersion != 9007199254740993 {
		t.Fatal("read the admitted provider source successor without precision loss", err)
	}
	for _, invalid := range [][2]string{
		{"0", "1"}, {"1", "1"}, {"2", "0"}, {"2", "-1"}, {"02", "1"}, {"2", "1e1"},
		{"18446744073709551616", "1"}, {"2", "18446744073709551616"},
	} {
		if source, err := parseProviderDeletionOrganizationSource(invalid[0], invalid[1]); err == nil || source != (providerDeletionOrganizationSource{}) {
			t.Fatalf("invalid admitted successor or mapping was accepted: %v", invalid)
		}
	}
}
