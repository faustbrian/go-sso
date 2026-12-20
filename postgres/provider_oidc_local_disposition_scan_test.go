package postgres

import (
	"errors"
	"testing"
)

type oidcLocalDispositionDestinationProbe struct {
	startString, callbackString bool
	stop                        error
}

func (p *oidcLocalDispositionDestinationProbe) Scan(dest ...any) error {
	if len(dest) == 28 {
		_, p.startString = dest[11].(*string)
		_, p.callbackString = dest[12].(*string)
	}
	// Stop before populating any row: this test proves only the protected
	// scanner's destination contract, not fabricated custody or a receipt.
	return p.stop
}

func TestProviderOIDCLocalDispositionReadUsesClosedNativeScanDestinations(t *testing.T) {
	stop := errors.New("closed destination probe complete")
	probe := &oidcLocalDispositionDestinationProbe{stop: stop}
	_, err := readOIDCLocalDispositionProof(probe)
	if !errors.Is(err, stop) || !probe.startString || !probe.callbackString {
		t.Fatal("original start and callback must scan as native closed strings before strict CommandID parsing")
	}
}
