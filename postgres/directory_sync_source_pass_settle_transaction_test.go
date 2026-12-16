package postgres

import (
	"math"
	"testing"
)

func TestDirectorySourcePassSettleReservesHoldSettlementAndFrontierVersions(t *testing.T) {
	for _, test := range []struct {
		version uint64
		allowed bool
	}{
		{0, false}, {1, true}, {math.MaxUint64 - 3, true}, {math.MaxUint64 - 2, false}, {math.MaxUint64 - 1, false}, {math.MaxUint64, false},
	} {
		if directorySourcePassHoldVersionHasHeadroom(test.version) != test.allowed {
			t.Fatal("page-aware hold did not reserve all three aggregate increments", test.version)
		}
	}
}
