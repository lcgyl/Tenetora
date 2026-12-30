package installunit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/zcodeintegration"
)

type zcodeIssuedRegistry struct {
	Format     string                  `json:"format"`
	IntentSHA  string                  `json:"intent_sha256"`
	CommitSHA  string                  `json:"commit_sha256"`
	Before     safeio.PublicationProof `json:"before"`
	After      safeio.PublicationProof `json:"after"`
	ForeignSHA string                  `json:"foreign_sha256"`
}
type zcodeRegistryRetired struct {
	Format     string                  `json:"format"`
	IntentSHA  string                  `json:"intent_sha256"`
	CommitSHA  string                  `json:"commit_sha256"`
	Snapshot   safeio.PublicationProof `json:"snapshot"`
	ForeignSHA string                  `json:"foreign_sha256"`
}

// A pending public replacement deliberately blocks CheckPublicationFile on
// its public target. Read only the independently named retained anchor using
// its own typed input, then let RecoverFixedPublication authenticate the full
// Before/After tuple under the actual target gate before any recovery write.
type zcodeRegistryAnchor struct {
	store            *safeio.Store
	path, parentPath string
	input            *safeio.InputVersion
	parent           *safeio.MetadataVersion
}

func (a *zcodeRegistryAnchor) close() error {
	var err error
	if a.input != nil {
		err = a.input.Close()
		a.input = nil
	}
	if a.parent != nil {
		err = errors.Join(err, a.parent.Close())
		a.parent = nil
	}
	return err
}
func (a *zcodeRegistryAnchor) check(ctx context.Context) error {
	if a.input == nil || a.parent == nil {
		return ErrRecovery
	}
	if err := a.parent.CheckDirectory(ctx, a.store, a.parentPath); err != nil {
		return err
	}
	return a.input.Check(ctx, a.store, a.path)
}

func readRegistryIssuedAnchor(ctx context.Context, old *selected, p safeio.PublicationProof) (raw []byte, held *zcodeRegistryAnchor, returned error) {
	defer func() {
		if returned != nil && held != nil {
			returned = errors.Join(returned, held.close())
		}
	}()
	parent, err := old.target.SelectMetadata(ctx, path.Dir(p.Anchor), safeio.MetadataObserve)
	if err != nil {
		return nil, nil, err
	}
	held = &zcodeRegistryAnchor{store: old.target, path: p.Anchor, parentPath: path.Dir(p.Anchor), parent: parent}
	parentFacts, err := parent.Facts()
	if err != nil || parentFacts.Kind != "directory" || parentFacts.NativeID != p.ParentID {
		return nil, held, errors.Join(ErrRecovery, err)
	}
	raw, input, err := old.target.SelectPublicationAnchorInput(ctx, p, zcodeintegration.MaxMetadataBytes)
	if err != nil {
		return nil, held, err
	}
	held.input = input
	facts, err := input.Facts()
	if err != nil || facts.NativeID != p.FileID || facts.SHA256 != p.SHA {
		return nil, held, errors.Join(ErrRecovery, err)
	}
	if err := input.Check(ctx, old.target, p.Anchor); err != nil {
		return nil, held, err
	}
	if err := parent.CheckDirectory(ctx, old.target, path.Dir(p.Anchor)); err != nil {
		return nil, held, err
	}
	return raw, held, nil
}

func (s *selected) changesZcodeStorage() bool {
	return s.zcode != nil && s.zcode.transfer != nil && s.zcode.transfer.old.binding.TargetID != s.binding.TargetID
}

func oldRegistryEmpty(ctx context.Context, old *selected) (returned error) {
	name := old.zcodeDocumentNames()["registry"]
	raw, input, err := old.target.SelectInput(ctx, name, zcodeintegration.MaxMetadataBytes, safeio.InputAuthored)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	count, _, err := zcodeintegration.RegistryIdentityCount(raw)
	if err != nil || count != 0 {
		return errors.Join(ErrRecovery, err)
	}
	return input.Check(ctx, old.target, name)
}

func (s *selected) registryRetirementRecords(ctx context.Context, base string, commitRaw []byte) ([]zcodeIssuedRegistry, error) {
	t := s.zcode.transfer
	old := t.old
	name := old.zcodeDocumentNames()["registry"]
	root := base + "/captures/" + digest([]byte(name))
	entries, err := s.home.ReadDirBounded(ctx, root, maxTransactions+8)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var values []zcodeIssuedRegistry
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") || !hashPattern.MatchString(strings.TrimSuffix(entry.Name(), ".json")) {
			temporary := false
			for _, prefix := range []string{".tenetora-write-", ".tenetora-init-pub-"} {
				if !entry.IsDir() && strings.HasPrefix(entry.Name(), prefix) && idPattern.MatchString(strings.TrimPrefix(entry.Name(), prefix)) {
					temporary = true
				}
			}
			if temporary {
				continue
			}
			return nil, ErrRecovery
		}
		file := root + "/" + entry.Name()
		w, err := readWire(ctx, s.home, file)
		if err != nil {
			return nil, err
		}
		var record zcodeIssuedRegistry
		if !w.present || strictjson.Decode(w.raw, &record) != nil || !bytes.Equal(w.raw, encode(record)) || digest(w.raw) != strings.TrimSuffix(entry.Name(), ".json") || record.Format != zcodeTransferFormat || record.IntentSHA != digest(t.record.raw) || record.CommitSHA != digest(commitRaw) || !old.validProof(record.Before, name) || !old.validProof(record.After, name) || record.Before.ParentID != record.After.ParentID || record.Before.Mode != record.After.Mode || !hashPattern.MatchString(record.ForeignSHA) {
			w.close()
			return nil, ErrRecovery
		}
		before, beforeHeld, err := readRegistryIssuedAnchor(ctx, old, record.Before)
		if err != nil {
			w.close()
			return nil, errors.Join(ErrRecovery, err)
		}
		t.registryInputs = append(t.registryInputs, beforeHeld)
		retired, err := zcodeintegration.RetireRegistryMetadata(before, t.oldProjection["registry"])
		_, foreign, splitErr := zcodeintegration.SplitMetadata("registry", before)
		_, afterHeld, afterErr := readRegistryIssuedAnchor(ctx, old, record.After)
		if afterErr == nil {
			t.registryInputs = append(t.registryInputs, afterHeld)
		}
		if err != nil || splitErr != nil || foreign != record.ForeignSHA || digest(retired) != record.After.SHA || afterErr != nil {
			w.close()
			return nil, errors.Join(ErrRecovery, err, splitErr, afterErr)
		}
		t.issued = append(t.issued, zcodeIssuedWire{file, w})
		values = append(values, record)
	}
	if len(values) > maxTransactions {
		return nil, ErrRecovery
	}
	return values, nil
}

func (s *selected) retireOldZcodeRegistry(ctx context.Context, base string, commitRaw []byte, guard func() error) (returned error) {
	if !s.changesZcodeStorage() {
		return nil
	}
	t := s.zcode.transfer
	old := t.old
	name := old.zcodeDocumentNames()["registry"]
	issued, err := s.registryRetirementRecords(ctx, base, commitRaw)
	if err != nil {
		return fmt.Errorf("ZCode old registry issued records: %w", err)
	}
	if _, err := old.target.EntryKind(name); errors.Is(err, safeio.ErrFixedPending) {
		if len(issued) == 0 {
			return ErrRecovery
		}
		// Only an immutable authorizer-issued exact pair may settle a pending
		// ordinary publication. Never inspect/adopt a shared fixed directory.
		var recovered bool
		var recoveryErr error
		for _, record := range issued {
			if err := guard(); err != nil {
				return err
			}
			for _, held := range t.registryInputs {
				if err := held.check(ctx); err != nil {
					return err
				}
			}
			if _, err := old.target.RecoverFixedPublication(ctx, record.Before, record.After); err == nil {
				recovered = true
				break
			} else {
				recoveryErr = errors.Join(recoveryErr, err)
			}
		}
		if !recovered {
			return fmt.Errorf("ZCode old registry exact publication recovery: %w", errors.Join(ErrRecovery, recoveryErr))
		}
	} else if err != nil {
		return err
	}
	for _, record := range issued {
		for _, held := range t.registryInputs {
			if err := held.check(ctx); err != nil {
				return err
			}
		}
		if err := old.target.CheckPublicationFile(ctx, record.Before, record.Before.Anchor); err != nil {
			return err
		}
		if err := old.target.CheckPublicationFile(ctx, record.After, record.After.Anchor); err != nil {
			return err
		}
	}
	if err := guard(); err != nil {
		return err
	}
	raw, input, err := old.target.SelectInput(ctx, name, zcodeintegration.MaxMetadataBytes, safeio.InputAuthored)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	managed, foreign, err := zcodeintegration.SplitMetadata("registry", raw)
	if err != nil {
		return err
	}
	count, onlyUser, err := zcodeintegration.RegistryIdentityCount(raw)
	if err != nil {
		return err
	}
	if count != 0 {
		if count != 1 || !onlyUser || !bytes.Equal(managed, t.oldProjection["registry"]) {
			return ErrRecovery
		}
		retired, err := zcodeintegration.RetireRegistryMetadata(raw, t.oldProjection["registry"])
		if err != nil {
			return err
		}
		facts, err := input.Facts()
		if err != nil {
			return err
		}
		before, err := old.target.AnchorInput(ctx, name, digest(raw), facts.Mode.Perm(), input)
		if err != nil {
			return err
		}
		if err := checkpoint(ctx, s.options, "zcode-transfer-before-old-registry"); err != nil {
			return err
		}
		err = old.target.ReplaceInput(ctx, name, digest(raw), facts.Mode.Perm(), input, retired, facts.Mode.Perm(), zcodeintegration.MaxMetadataBytes, func(after safeio.PublicationProof) error {
			if err := guard(); err != nil {
				return err
			}
			record := zcodeIssuedRegistry{zcodeTransferFormat, digest(t.record.raw), digest(commitRaw), before, after, foreign}
			recordRaw := encode(record)
			root := base + "/captures/" + digest([]byte(name))
			file := root + "/" + digest(recordRaw) + ".json"
			if err := s.home.EnsureDirectory(ctx, root); err != nil {
				return err
			}
			if err := s.home.PublishModeContext(ctx, file, recordRaw, 0600); err != nil {
				return err
			}
			w, err := readWire(ctx, s.home, file)
			if err != nil {
				return err
			}
			if !w.present || !bytes.Equal(w.raw, recordRaw) {
				w.close()
				return ErrRecovery
			}
			t.issued = append(t.issued, zcodeIssuedWire{file, w})
			return s.home.ConfirmFileDurable(ctx, file, digest(recordRaw), maxMetadataBytes)
		})
		if err != nil {
			return err
		}
		if err := checkpoint(ctx, s.options, "zcode-transfer-after-old-registry"); err != nil {
			return err
		}
	}
	// Snapshot the actual retired document, including ordinary user data and
	// observed mode. Historical transfers verify this retained snapshot; only
	// the active head must keep the old live registry free of this identity.
	if err := oldRegistryEmpty(ctx, old); err != nil {
		return err
	}
	after, version, err := old.target.SelectInput(ctx, name, zcodeintegration.MaxMetadataBytes, safeio.InputAuthored)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, version.Close()) }()
	_, afterForeign, err := zcodeintegration.SplitMetadata("registry", after)
	if err != nil {
		return err
	}
	file := base + "/registry-retired.json"
	w, err := readWire(ctx, s.home, file)
	if err != nil {
		return err
	}
	if w.present {
		t.issued = append(t.issued, zcodeIssuedWire{file, w})
		return s.validateRegistryRetiredSnapshot(ctx, t.record, commitRaw, w.raw)
	}
	if err := closeTransferWire(w); err != nil {
		return err
	}
	facts, err := version.Facts()
	if err != nil {
		return err
	}
	snapshot, err := old.target.AnchorInput(ctx, name, digest(after), facts.Mode.Perm(), version)
	if err != nil {
		return err
	}
	if err := old.target.ConfirmPublicationDurable(ctx, snapshot, zcodeintegration.MaxMetadataBytes); err != nil {
		return err
	}

	certificate := zcodeRegistryRetired{zcodeTransferFormat, digest(t.record.raw), digest(commitRaw), snapshot, afterForeign}
	if err := guard(); err != nil {
		return err
	}
	if err := s.home.PublishModeContext(ctx, file, encode(certificate), 0600); err != nil {
		return err
	}
	published, err := readWire(ctx, s.home, file)
	if err != nil {
		return err
	}
	if !published.present || !bytes.Equal(published.raw, encode(certificate)) {
		published.close()
		return ErrRecovery
	}
	t.issued = append(t.issued, zcodeIssuedWire{file, published})
	return s.home.ConfirmFileDurable(ctx, file, digest(published.raw), maxMetadataBytes)
}

func (s *selected) validateRegistryRetiredSnapshot(ctx context.Context, record zcodeTransferRecord, commitRaw, raw []byte) (returned error) {
	if record.intent.Old.Binding.TargetID == record.intent.New.Binding.TargetID {
		return nil
	}
	var certificate zcodeRegistryRetired
	if strictjson.Decode(raw, &certificate) != nil || certificate.Format != zcodeTransferFormat || certificate.IntentSHA != digest(record.raw) || certificate.CommitSHA != digest(commitRaw) || !hashPattern.MatchString(certificate.ForeignSHA) {
		return ErrRecovery
	}
	store, err := safeio.Open(record.intent.Old.Store)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	old := &selected{target: store, binding: record.intent.Old.Binding, options: s.options, zcode: &zcodeInput{cacheBase: record.intent.Old.Cache, configPath: s.zcode.configPath}}
	old.options.TargetRoot = old.zcodeActualPath(record.intent.Old.Binding.Target)
	name := old.zcodeDocumentNames()["registry"]
	if !old.validProof(certificate.Snapshot, name) {
		return ErrRecovery
	}
	doc, held, err := readRegistryIssuedAnchor(ctx, old, certificate.Snapshot)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, held.close()) }()
	count, _, err := zcodeintegration.RegistryIdentityCount(doc)
	_, foreign, splitErr := zcodeintegration.SplitMetadata("registry", doc)
	if err != nil || splitErr != nil || count != 0 || foreign != certificate.ForeignSHA || digest(doc) != certificate.Snapshot.SHA {
		return ErrRecovery
	}
	return held.check(ctx)
}

func (s *selected) validateOldRegistryCertificate(ctx context.Context, record zcodeTransferRecord) (returned error) {
	if record.intent.Old.Binding.TargetID == record.intent.New.Binding.TargetID {
		return nil
	}
	if record.commit == nil {
		return ErrRecovery
	}
	w, err := readWire(ctx, s.home, s.zcodePrincipal()+"/"+record.intent.ID+"/registry-retired.json")
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, closeTransferWire(w)) }()
	if !w.present {
		return errZcodeRetirementPending
	}
	return s.validateRegistryRetiredSnapshot(ctx, record, encode(*record.commit), w.raw)
}

func (s *selected) validateLiveOldRegistry(ctx context.Context, record zcodeTransferRecord) (returned error) {
	if record.intent.Old.Binding.TargetID == record.intent.New.Binding.TargetID {
		return nil
	}
	store, err := safeio.Open(record.intent.Old.Store)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	meta, err := store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return err
	}
	facts, err := meta.Facts()
	_ = meta.Close()
	if err != nil || facts.NativeID != record.intent.Old.Binding.StoreID || store.Fingerprint() != record.intent.Old.Binding.StoreSHA256 {
		return ErrRecovery
	}
	name := path.Join(record.intent.Old.Binding.Target, "cli/plugins/installed_plugins.json")
	raw, input, err := store.SelectInput(ctx, name, zcodeintegration.MaxMetadataBytes, safeio.InputAuthored)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	count, _, err := zcodeintegration.RegistryIdentityCount(raw)
	if err != nil || count != 0 {
		return errors.Join(ErrRecovery, err)
	}
	return input.Check(ctx, store, name)
}
