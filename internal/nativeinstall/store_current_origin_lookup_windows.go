//go:build windows

package nativeinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const windowsOriginBootstrapFormat = "tenetora-windows-origin-bootstrap-proof-v1"

type windowsOriginBootstrap struct {
	Format     string                         `json:"format"`
	Checkpoint WindowsCurrentOriginCheckpoint `json:"checkpoint"`
}

func windowsOriginBootstrapName(home, rootID string) string {
	return ".tenetora-go-origin-proof-" + digest([]byte(strings.ToLower(filepath.Clean(home))+"\x00"+rootID)) + ".json"
}

// This immutable creation record is written by the original origin authorizer
// before the home journal can be published. It is retained as transaction
// evidence; loading it never authorizes deleting or replacing that record.
func lookupWindowsOriginBootstrap(ctx context.Context, s *safeio.Store) (checkpoint *WindowsCurrentOriginCheckpoint, returned error) {
	root, err := s.SelectMetadata(ctx, ".", safeio.MetadataOwnedDirectory)
	if err != nil {
		return nil, err
	}
	facts, err := root.Facts()
	err = errors.Join(err, root.Close())
	if err != nil {
		return nil, err
	}
	parent, err := safeio.OpenInput(filepath.Dir(s.Path()))
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	name := windowsOriginBootstrapName(s.Path(), facts.NativeID)
	metadata, err := parent.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw, input, err := parent.SelectInputFromMetadata(ctx, name, strictjson.MaxBytes, metadata)
	err = errors.Join(err, metadata.Close())
	if input != nil {
		if err == nil {
			err = input.Check(ctx, parent, name)
		}
		err = errors.Join(err, input.Close())
	}
	if err != nil {
		return nil, err
	}
	var record windowsOriginBootstrap
	if err := strictjson.DecodeFields(raw, &record, "format", "checkpoint"); err != nil {
		return nil, err
	}
	cp := record.Checkpoint
	p := cp.Publication
	if err := validateWindowsOriginStoreLock(cp.StoreLock, p.RootID); err != nil {
		return nil, err
	}
	if record.Format != windowsOriginBootstrapFormat || p.RootID != facts.NativeID || p.Skeleton == nil || p.Journal == nil || p.Descriptor != nil || p.Receipt != nil || cp.Reference.Before.Format == "" {
		return nil, safeio.ErrChanged
	}
	if err := parent.CheckWindowsRuntimeSkeletonDirectories(ctx, *p.Skeleton); err != nil {
		return nil, err
	}
	if _, err := validateWindowsCurrentOriginReference(parent, s.Path(), p, cp.Reference); err != nil {
		return nil, err
	}
	stream, err := s.ReadControlJournalAnchor(ctx, *p.Journal)
	if err != nil {
		return nil, err
	}
	if len(stream.Entries) != 0 {
		return nil, safeio.ErrChanged
	}
	var header struct {
		Format string `json:"format"`
		Home   string `json:"home"`
		RootID string `json:"root_id"`
	}
	if err := strictjson.DecodeFields(stream.Header, &header, "format", "home", "root_id"); err != nil {
		return nil, err
	}
	if header.Format != windowsCurrentJournalFormat || header.Home != s.Fingerprint() || header.RootID != p.RootID {
		return nil, safeio.ErrChanged
	}
	origin, anchor, err := parent.SelectPublicationAnchorInput(ctx, cp.Reference.After, strictjson.MaxBytes)
	if err != nil {
		return nil, err
	}
	lease := windowsCurrentOriginLease{parent: parent, ref: cp.Reference, publication: p}
	if err := errors.Join(lease.checkPayload(origin), anchor.Close()); err != nil {
		return nil, err
	}
	return &cp, nil
}

// The bounded lookup locates references only. They become usable only after
// the original header inode/anchor, root creation, origin anchor and payload
// are all authenticated. A new same-byte journal cannot replace that header.
func lookupWindowsCurrentOrigin(ctx context.Context, home string) (checkpoint *WindowsCurrentOriginCheckpoint, returned error) {
	s, err := safeio.OpenInput(home)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, s.Close()) }()
	metadata, err := s.SelectMetadata(ctx, windowsCurrentJournalPath, safeio.MetadataPrivateOwned)
	if errors.Is(err, fs.ErrNotExist) {
		return lookupWindowsOriginBootstrap(ctx, s)
	}
	if err != nil {
		return nil, err
	}
	raw, input, err := s.SelectInputFromMetadata(ctx, windowsCurrentJournalPath, 64*1024*1024, metadata)
	err = errors.Join(err, metadata.Close())
	if input != nil {
		if err == nil {
			err = input.Check(ctx, s, windowsCurrentJournalPath)
		}
		err = errors.Join(err, input.Close())
	}
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return nil, safeio.ErrChanged
	}
	at := bytes.LastIndexByte(raw[:len(raw)-1], '\n')
	if at < 0 {
		return lookupWindowsOriginBootstrap(ctx, s)
	}
	var line struct {
		Sequence uint64          `json:"sequence"`
		Previous string          `json:"previous_sha256"`
		Payload  json.RawMessage `json:"payload"`
	}
	if err := strictjson.DecodeBounded(raw[at+1:], &line, 2*1024*1024+1024); err != nil {
		return nil, err
	}
	var state windowsCurrentStoreState
	if err := decodeWindowsCurrentSnapshot(line.Payload, &state); err != nil {
		return nil, err
	}
	if state.OriginIssued == nil {
		return nil, nil
	}
	cp := state.OriginIssued
	p := cp.Publication
	if err := validateWindowsOriginStoreLock(cp.StoreLock, p.RootID); err != nil {
		return nil, err
	}
	if p.Skeleton == nil || p.Journal == nil || p.RootID != state.RootID || p.RootID != p.Skeleton.NativeRootID() || p.Journal.HeaderProof.Path != windowsCurrentJournalPath {
		return nil, safeio.ErrChanged
	}
	parent, err := safeio.OpenInput(filepath.Dir(s.Path()))
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	if err := parent.CheckWindowsRuntimeSkeletonDirectories(ctx, *p.Skeleton); err != nil {
		return nil, err
	}
	if _, err := validateWindowsCurrentOriginReference(parent, s.Path(), p, cp.Reference); err != nil {
		return nil, err
	}
	journal, err := s.OpenControlJournal(ctx, *p.Journal)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, journal.Close()) }()
	stream, err := journal.Read(ctx)
	if err != nil || stream.SHA256 != digest(raw[at+1:]) || stream.Size != int64(len(raw)) || len(stream.Entries) == 0 || !bytes.Equal(stream.Entries[len(stream.Entries)-1].Payload, line.Payload) {
		return nil, errors.Join(safeio.ErrChanged, err)
	}
	var header struct {
		Format string `json:"format"`
		Home   string `json:"home"`
		RootID string `json:"root_id"`
	}
	if err := strictjson.DecodeFields(stream.Header, &header, "format", "home", "root_id"); err != nil {
		return nil, err
	}
	if header.Format != windowsCurrentJournalFormat || header.Home != s.Fingerprint() || header.RootID != p.RootID {
		return nil, safeio.ErrChanged
	}
	origin, anchor, err := parent.SelectPublicationAnchorInput(ctx, cp.Reference.After, strictjson.MaxBytes)
	if err != nil {
		return nil, err
	}
	lease := windowsCurrentOriginLease{parent: parent, ref: cp.Reference, publication: p}
	err = errors.Join(lease.checkPayload(origin), anchor.Close())
	if err != nil {
		return nil, err
	}
	return cp, nil
}
