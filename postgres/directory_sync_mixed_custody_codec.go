package postgres

import (
	"bytes"
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

// These primitive projections exist only inside the private encrypted frame;
// the public source types intentionally refuse general-purpose serialization.
type directoryMixedOriginal struct {
	Generation  identity.CommandID
	Provider    sso.ProviderID
	Mapping     uint64
	Predecessor [32]byte
	Children    []directoryMixedOriginalChild
}

type directoryMixedOriginalChild struct {
	Kind                              uint8
	Command                           identity.CommandID
	Resource, Revision, Group, Member string
	Action                            sso.DirectoryMembershipAction
	State                             sso.DirectoryUserDeprovisionState
}

func encodeDirectoryMixedOriginal(request DirectoryMixedApplyRequest) ([]byte, error) {
	if _, err := identity.ParseCommandID(string(request.GenerationID)); err != nil {
		return nil, sso.ErrInvalidInput
	}
	batch := sso.DirectoryDeltaBatch{TenantID: "retained", OrganizationID: "retained", ConnectionID: "retained", ProviderID: request.ProviderID,
		Generation: 1, MappingVersion: request.MappingVersion, PredecessorCheckpoint: request.PredecessorCheckpoint, Deltas: request.Deltas}
	if err := batch.Validate(); err != nil {
		return nil, err
	}
	frame := directoryMixedOriginal{Generation: request.GenerationID, Provider: request.ProviderID, Mapping: request.MappingVersion,
		Predecessor: request.PredecessorCheckpoint, Children: make([]directoryMixedOriginalChild, 0, len(request.Deltas))}
	for _, delta := range request.Deltas {
		var child directoryMixedOriginalChild
		if user, err := delta.UserAdmission(); err == nil {
			child = directoryMixedOriginalChild{Kind: 1, Command: user.CommandID, Resource: user.ResourceID, Revision: user.SourceRevision}
		} else if group, err := delta.GroupMembership(); err == nil {
			child = directoryMixedOriginalChild{Kind: 2, Command: group.CommandID, Group: group.GroupID, Member: group.MemberID, Action: group.Action}
		} else if user, err := delta.UserDeprovision(); err == nil {
			child = directoryMixedOriginalChild{Kind: 3, Command: user.CommandID, Resource: user.ResourceID, Revision: user.SourceRevision, State: user.State}
		} else {
			return nil, sso.ErrInvalidInput
		}
		frame.Children = append(frame.Children, child)
	}
	wire, err := providerLoginPayloadEncode(frame)
	if err != nil || len(wire) > directoryMixedOriginalMaximum {
		clear(wire)
		return nil, sso.ErrInvalidInput
	}
	return wire, nil
}

func decodeDirectoryMixedOriginal(wire []byte) (DirectoryMixedApplyRequest, error) {
	var zero DirectoryMixedApplyRequest
	if len(wire) == 0 || len(wire) > directoryMixedOriginalMaximum {
		return zero, sso.ErrForbidden
	}
	var frame directoryMixedOriginal
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&frame) != nil {
		return zero, sso.ErrForbidden
	}
	request := DirectoryMixedApplyRequest{GenerationID: frame.Generation, ProviderID: frame.Provider, MappingVersion: frame.Mapping,
		PredecessorCheckpoint: frame.Predecessor, Deltas: make([]sso.DirectoryDelta, 0, len(frame.Children))}
	for _, child := range frame.Children {
		var delta sso.DirectoryDelta
		var err error
		switch child.Kind {
		case 1:
			delta, err = sso.NewDirectoryUserAdmissionDelta(child.Command, child.Resource, child.Revision)
		case 2:
			delta, err = sso.NewDirectoryGroupMembershipDelta(child.Command, child.Group, child.Member, child.Action)
		case 3:
			delta, err = sso.NewDirectoryUserDeprovisionDelta(child.Command, child.Resource, child.Revision, child.State)
		default:
			return zero, sso.ErrForbidden
		}
		if err != nil {
			return zero, sso.ErrForbidden
		}
		request.Deltas = append(request.Deltas, delta)
	}
	canonical, err := encodeDirectoryMixedOriginal(request)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, wire) {
		return zero, sso.ErrForbidden
	}
	return request, nil
}
