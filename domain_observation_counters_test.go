package sso

import (
	"testing"
	"time"
)

func TestDomainObservationCountersRetainClosedMethodAndResult(t *testing.T) {
	counters := new(DomainObservationCounters)
	cases := []struct {
		observed DomainObservationClass
		err      error
		want     DomainObservationResultClass
	}{
		{DomainObservedMatch, nil, DomainResultMatch},
		{DomainObservedMismatch, nil, DomainResultMismatch},
		{DomainObservedNXDOMAIN, nil, DomainResultNXDOMAIN},
		{DomainObservedNoData, nil, DomainResultNoData},
		{DomainObservedServerFailure, ErrUnavailable, DomainResultServerFailure},
		{DomainObservedTimeout, nil, DomainResultTimeout},
		{DomainObservedTruncated, ErrUnavailable, DomainResultTruncated},
		{DomainObservedMalformed, ErrUnavailable, DomainResultMalformed},
		{"", ErrUnavailable, DomainResultUnclassified},
		{DomainObservedMatch, ErrUnavailable, DomainResultUnclassified},
	}
	for _, method := range []DomainProofMethod{DomainProofDNS, DomainProofHTTPS} {
		request := testProofRequest()
		request.record.Method = method
		at := request.IssuedAt().Add(time.Minute)
		for _, tc := range cases {
			var observed DomainProofObservation
			if tc.observed != "" {
				var err error
				observed, err = NewDomainProofObservation(request, tc.observed, at, at.Add(time.Minute), domainSource(method))
				if err != nil {
					t.Fatal("could not construct synthetic observation", err)
				}
			}
			gotMethod, gotResult := ProjectDomainObservationResult(request, observed, tc.err)
			if gotMethod != method || gotResult != tc.want {
				t.Fatalf("unexpected method/result: %d / %d", gotMethod, gotResult)
			}
			counters.Record(gotMethod, gotResult)
		}
	}
	for _, method := range []DomainProofMethod{DomainProofDNS, DomainProofHTTPS} {
		for result := DomainResultMatch; result <= DomainResultMalformed; result++ {
			if got := counters.Count(method, result); got != 1 {
				t.Fatalf("method %d result %d count = %d, want 1", method, result, got)
			}
		}
		if got := counters.Count(method, DomainResultUnclassified); got != 2 {
			t.Fatalf("method %d unclassified count = %d, want 2", method, got)
		}
	}
}
