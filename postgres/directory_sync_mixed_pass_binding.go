package postgres

import (
	"crypto/sha256"
	"encoding/binary"
)

// bindDirectoryMixedSourcePass commits the original selection, not the later
// settlement outcome. SCIM may reseal an authorized successor after a child
// applies its effects; that new seal must not replace the original batch ID.
func bindDirectoryMixedSourcePass(batch [32]byte, page *directorySourcePassSettlementProposal) [32]byte {
	if page == nil {
		return batch
	}

	frame := []byte("sso.directory-mixed.source-pass/v1\x00")
	frame = append(frame, batch[:]...)
	frame = binary.BigEndian.AppendUint64(frame, page.connectionVersion)
	frame = binary.BigEndian.AppendUint64(frame, page.epoch)
	frame = binary.BigEndian.AppendUint64(frame, uint64(page.validUntil.Unix()))
	frame = binary.BigEndian.AppendUint32(frame, uint32(page.validUntil.Nanosecond()))
	frame = appendDirectorySourcePassBindingPhase(frame, page.predecessorPhase, page.predecessorCursor, page.predecessorTerminal)
	frame = appendDirectorySourcePassBindingPhase(frame, page.successorPhase,
		directorySourcePassPayloadCommitment(page.cursor), directorySourcePassPayloadCommitment(page.terminal))
	return sha256.Sum256(frame)
}

func appendDirectorySourcePassBindingPhase(frame []byte, phase directorySourcePassPhase, cursor, terminal [32]byte) []byte {
	frame = binary.BigEndian.AppendUint64(frame, uint64(len(phase)))
	frame = append(frame, phase...)
	frame = append(frame, cursor[:]...)
	return append(frame, terminal[:]...)
}
