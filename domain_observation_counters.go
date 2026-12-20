package sso

import "sync/atomic"

// DomainObservationResultClass is a closed telemetry-only result dimension.
// Unclassified means the engine returned no attributable typed result; Match
// means only a matching observed publication, never an authoritative proof.
type DomainObservationResultClass uint8

const (
	DomainResultMatch DomainObservationResultClass = iota + 1
	DomainResultMismatch
	DomainResultNXDOMAIN
	DomainResultNoData
	DomainResultServerFailure
	DomainResultTimeout
	DomainResultTruncated
	DomainResultMalformed
	DomainResultUnclassified
)

// DomainObservationCounters retains only fixed, process-local method/result
// counts. Its zero value is usable. The deployment owns the instance; it must
// not be copied after first use. Calls are safe concurrently, start no work,
// call no exporter and retain no identifiers, timestamps or request data.
// These counters describe engine observations, not durable audit or ownership.
type DomainObservationCounters struct {
	counts [2][DomainResultUnclassified]atomic.Uint64
}

// Record counts one classified engine result. A nil counter or unsupported
// dimension is ignored; the diagnostic cannot change the verification result.
func (c *DomainObservationCounters) Record(method DomainProofMethod, result DomainObservationResultClass) {
	if counter := c.counter(method, result); counter != nil {
		counter.Add(1)
	}
}

// Count reads one process-local dimension. A nil counter or unsupported
// dimension returns zero. Independent reads are not an atomic snapshot.
func (c *DomainObservationCounters) Count(method DomainProofMethod, result DomainObservationResultClass) uint64 {
	if counter := c.counter(method, result); counter != nil {
		return counter.Load()
	}
	return 0
}

func (c *DomainObservationCounters) counter(method DomainProofMethod, result DomainObservationResultClass) *atomic.Uint64 {
	if c == nil || method != DomainProofDNS && method != DomainProofHTTPS || result < DomainResultMatch || result > DomainResultUnclassified {
		return nil
	}
	return &c.counts[method-DomainProofDNS][result-DomainResultMatch]
}

// ProjectDomainObservationResult detaches the only two retained dimensions
// from a returned engine observation. Attributed typed denials are preserved
// even when the engine also returns an error. A match with an error or a result
// not bound to the exact invoked request is unclassified. It is not proof
// validation: callers must still use their original admission and freshness
// checks. It does not expose the request, observation, error or their details.
func ProjectDomainObservationResult(request DomainProofRequest, observed DomainProofObservation, err error) (DomainProofMethod, DomainObservationResultClass) {
	method := request.Method()
	if method != DomainProofDNS && method != DomainProofHTTPS {
		return DomainProofMethodInvalid, DomainResultUnclassified
	}
	if observed.Request() != request || observed.Source() != domainSource(method) {
		return method, DomainResultUnclassified
	}
	switch observed.Classification() {
	case DomainObservedMatch:
		if err == nil {
			return method, DomainResultMatch
		}
	case DomainObservedMismatch:
		return method, DomainResultMismatch
	case DomainObservedNXDOMAIN:
		return method, DomainResultNXDOMAIN
	case DomainObservedNoData:
		return method, DomainResultNoData
	case DomainObservedServerFailure:
		return method, DomainResultServerFailure
	case DomainObservedTimeout:
		return method, DomainResultTimeout
	case DomainObservedTruncated:
		return method, DomainResultTruncated
	case DomainObservedMalformed:
		return method, DomainResultMalformed
	}
	return method, DomainResultUnclassified
}
