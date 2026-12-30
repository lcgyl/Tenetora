package safeio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const windowsHandoffPublicationFormat = "tenetora-windows-handoff-publication-v1"

type WindowsHandoffFileVersion struct {
	ID           string `json:"id"`
	CreationTime int64  `json:"creation_time"`
	WriteTime    int64  `json:"write_time"`
	ChangeTime   int64  `json:"change_time"`
	Size         int64  `json:"size"`
	Attributes   uint32 `json:"attributes"`
	Links        uint32 `json:"links"`
}

// This value is issued while the creator still holds the exclusively-created,
// flushed and sealed original record. A reader may only compare it with the
// reference obtained from its authenticated original owner, never mint one
// from a subsequently observed filename.
type WindowsHandoffPublication struct {
	Format         string                    `json:"format"`
	Home           string                    `json:"home"`
	RootID         string                    `json:"root_id"`
	StateID        string                    `json:"state_id"`
	Operation      string                    `json:"operation"`
	RecordSHA256   string                    `json:"record_sha256"`
	OwnerSHA256    string                    `json:"owner_sha256"`
	ParentPID      uint32                    `json:"parent_pid"`
	ParentCreated  uint64                    `json:"parent_created"`
	WorkerID       string                    `json:"worker_id"`
	WorkerSHA256   string                    `json:"worker_sha256"`
	Path           string                    `json:"path"`
	File           WindowsHandoffFileVersion `json:"file"`
	SHA256         string                    `json:"sha256"`
	Security       string                    `json:"security"`
	ParentSecurity string                    `json:"parent_security"`
	Budget         WindowsOccupationTransfer `json:"budget"`
}

type WindowsHandoffProcess struct {
	PID     uint32 `json:"pid"`
	Created uint64 `json:"created"`
}

func CurrentWindowsHandoffProcess() (WindowsHandoffProcess, error) {
	identity, err := windowsStoreOwner()
	return WindowsHandoffProcess{identity.pid, identity.created}, err
}

func WindowsHandoffProcessAlive(p WindowsHandoffProcess) (bool, error) {
	return windowsStoreProcessAlive(windowsStoreProcess{p.PID, p.Created})
}

type WindowsHandoffCheckPurpose uint8

const (
	WindowsHandoffIssueCheck WindowsHandoffCheckPurpose = iota + 1
	WindowsHandoffEnterCheck
	WindowsHandoffRetireCheck
	WindowsHandoffClaimCheck
)

type WindowsHandoffVerifier func(context.Context, json.RawMessage, WindowsHandoffPublication, WindowsHandoffCheckPurpose) error

type WindowsHandoffAuthority struct {
	Reference json.RawMessage
	Issue     func(context.Context, WindowsHandoffPublication) error
	Claim     func(context.Context, WindowsHandoffPublication, WindowsHandoffProcess) error
	Verify    WindowsHandoffVerifier
	Settle    func(context.Context, json.RawMessage, WindowsHandoffPublication, int64) error
}
type windowsHandoffAuthorityKey struct{}

// An issuer must be installed by the already-selected original domain owner.
// A worker installs only a verifier; packet reference bytes remain locators
// until that verifier has checked the original owner's issued publication.
func WithWindowsHandoffAuthority(ctx context.Context, authority WindowsHandoffAuthority) (context.Context, error) {
	if authority.Verify == nil || authority.Issue == nil && len(authority.Reference) != 0 || authority.Issue != nil && (authority.Claim == nil || len(authority.Reference) == 0 || len(authority.Reference) > 32768) {
		return ctx, ErrChanged
	}
	if authority.Issue != nil {
		var value any
		if err := strictjson.DecodeBounded(authority.Reference, &value, 32768); err != nil || value == nil {
			return ctx, errors.Join(ErrChanged, err)
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, authority.Reference); err != nil {
			return ctx, err
		}
		normalized, err := json.Marshal(json.RawMessage(compact.Bytes()))
		if err != nil {
			return ctx, err
		}
		authority.Reference = normalized
	}
	authority.Reference = bytes.Clone(authority.Reference)
	return context.WithValue(WithWindowsOccupationBudget(ctx), windowsHandoffAuthorityKey{}, authority), nil
}

func (s *Store) StartWindowsReleaseStoreOwnedHandoff(ctx context.Context, operation, recordSHA string) error {
	owner, ok := ctx.Value(windowsHandoffAuthorityKey{}).(WindowsHandoffAuthority)
	if !ok || owner.Issue == nil || len(owner.Reference) == 0 {
		return errors.New("original handoff owner is required; pending transaction preserved")
	}
	return s.startWindowsReleaseStoreHandoff(ctx, operation, recordSHA, nil)
}

func (t *windowsStoreSession) handoffPublication(ctx context.Context, request windowsStoreHandoff, packet *windowsStoreFile) (WindowsHandoffPublication, error) {
	var proof WindowsHandoffPublication
	if len(request.Owner) == 0 || packet == nil {
		return proof, ErrChanged
	}
	if err := packet.check(ctx); err != nil {
		return proof, err
	}
	version, err := windowsPublicationVersion(packet.file)
	if err != nil {
		return proof, err
	}
	security, err := windowsSecuritySnapshot(packet.file)
	if err != nil {
		return proof, err
	}
	parent, identity, err := windowsPinnedDirectory(t.state)
	if err != nil {
		return proof, err
	}
	parentSecurity, err := windowsSecuritySnapshot(parent)
	err = errors.Join(err, parent.Close())
	if err != nil || identity.String() != request.StateID || version.id != packet.id.String() || version.links != 1 {
		return proof, errors.Join(ErrChanged, err)
	}
	proof = WindowsHandoffPublication{
		Format: windowsHandoffPublicationFormat, Home: request.Root, RootID: request.RootID, StateID: request.StateID,
		Operation: request.Operation, RecordSHA256: request.RecordSHA, OwnerSHA256: contentDigest(request.Owner),
		ParentPID: request.ParentPID, ParentCreated: request.ParentCreated, WorkerID: request.WorkerID, WorkerSHA256: request.WorkerSHA,
		Path: windowsStoreDirectory + "/handoff.json", SHA256: contentDigest(packet.raw), Security: security, ParentSecurity: parentSecurity,
		File: WindowsHandoffFileVersion{version.id, version.creation, version.write, version.change, version.size, version.attributes, version.links},
	}
	if request.Budget != nil {
		proof.Budget = *request.Budget
	}
	return proof, nil
}

func (t *windowsStoreSession) verifyHandoffOwner(ctx context.Context, request windowsStoreHandoff, packet *windowsStoreFile, purpose WindowsHandoffCheckPurpose) error {
	owner, ok := ctx.Value(windowsHandoffAuthorityKey{}).(WindowsHandoffAuthority)
	if len(request.Owner) == 0 {
		if ok {
			return errors.New("original handoff owner reference missing; existing packet preserved")
		}
		return nil // Existing bare core protocol; production OwnedHandoff requires an issuer.
	}
	if !ok || owner.Verify == nil {
		return ErrChanged
	}
	proof, err := t.handoffPublication(ctx, request, packet)
	if err != nil {
		return err
	}
	return owner.Verify(ctx, bytes.Clone(request.Owner), proof, purpose)
}
