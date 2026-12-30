//go:build darwin || linux

package nativeinstall

import (
	"bytes"
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"io/fs"
	"os"
	"path"
)

func selectStoreControl(ctx context.Context, s *safeio.Store, name string) (raw []byte, id string, version *safeio.InputVersion, returnedErr error) {
	m, err := s.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, "", nil, err
	}
	defer func() {
		if e := m.Close(); e != nil {
			returnedErr = errors.Join(returnedErr, e)
			if version != nil {
				returnedErr = errors.Join(returnedErr, version.Close())
				version = nil
			}
		}
	}()
	facts, err := m.Facts()
	if err != nil || facts.Kind != "file" || !facts.OwnerVerified || !exactNativeMode(facts.Mode, 0600) {
		return nil, "", nil, safeio.ErrChanged
	}
	raw, version, err = s.SelectInputFromMetadata(ctx, name, strictjson.MaxBytes, m)
	if err != nil {
		return nil, "", nil, err
	}
	if err := m.Check(ctx, s, name); err != nil {
		return nil, "", nil, errors.Join(err, version.Close())
	}
	return raw, facts.NativeID, version, nil
}
func terminalStateFor(t posixStoreTransaction) (*posixStoreState, error) {
	var st posixStoreState
	if t.StateBefore != nil {
		st = *t.StateBefore
		st.History = append([]safeio.SymlinkProof{}, t.StateBefore.History...)
	} else {
		if t.Initial == nil || t.SourceAlias == nil || t.Launcher == nil {
			return nil, nil
		}
		st = posixStoreState{Format: "tenetora-posix-release-store-v1", HomeFingerprint: t.HomeFingerprint, Current: *t.Initial, History: []safeio.SymlinkProof{*t.Initial}, Source: *t.SourceAlias, Launcher: *t.Launcher, OldLauncher: t.OldLauncher}
	}
	if t.Activation != nil {
		st.Current = *t.Activation
		st.History = append(st.History, *t.Activation)
	}
	return &st, nil
}
func validatePendingStoreState(ctx context.Context, s *safeio.Store, t posixStoreTransaction, raw []byte) error {
	if len(raw) == 0 {
		if t.StateBefore == nil {
			return nil
		}
		return safeio.ErrChanged
	}
	observed, id, v, err := selectStoreControl(ctx, s, StoreStatePath)
	if err != nil {
		return err
	}
	defer v.Close()
	if !bytes.Equal(observed, raw) {
		return safeio.ErrChanged
	}
	if t.StateBefore != nil && id == t.StateBeforeID && digest(raw) == t.StateBeforeSHA {
		return nil
	}
	expected, err := terminalStateFor(t)
	if err != nil || expected == nil || t.StateAfter == nil {
		return safeio.ErrChanged
	}
	next, err := marshalPosixState(*expected)
	if err != nil {
		return err
	}
	p := *t.StateAfter
	if p.Path != StoreStatePath || p.Root != s.Fingerprint() || p.Mode != 0600 || p.FileID != id || p.SHA != digest(next) || !bytes.Equal(next, raw) {
		return safeio.ErrChanged
	}
	if err := s.CheckPublication(ctx, p); err != nil && t.Phase != "state-written" {
		return err
	}
	return v.Check(ctx, s, StoreStatePath)
}
func publishTerminalStoreState(ctx context.Context, s *safeio.Store, t *posixStoreTransaction, txRaw *[]byte, next []byte) error {
	current, err := loadStoreRecord(s, StoreStatePath)
	if err != nil {
		return err
	}
	if err := validatePendingStoreState(ctx, s, *t, current); err != nil {
		return err
	}
	if len(current) > 0 && bytes.Equal(current, next) && t.StateAfter != nil {
		return nil
	}
	if t.StateAfter != nil {
		if err := s.CleanupPublication(ctx, *t.StateAfter); err != nil {
			return err
		}
		t.StateAfter = nil
		if err := saveStoreRecord(ctx, s, StoreTransactionPath, txRaw, t); err != nil {
			return err
		}
	}
	authorize := func(p safeio.PublicationProof) error {
		t.StateAfter = &p
		return saveStoreRecord(ctx, s, StoreTransactionPath, txRaw, t)
	}
	if len(current) == 0 {
		return s.PublishModeContext(ctx, StoreStatePath, next, 0600, authorize)
	}
	raw, _, v, err := selectStoreControl(ctx, s, StoreStatePath)
	if err != nil {
		return err
	}
	defer v.Close()
	if !bytes.Equal(raw, current) {
		return safeio.ErrChanged
	}
	return s.ReplaceInput(ctx, StoreStatePath, digest(raw), 0600, v, next, 0600, strictjson.MaxBytes, authorize)
}
func checkPendingStoreInventory(ctx context.Context, s *safeio.Store, t posixStoreTransaction) error {
	allowed := map[string]string{ReceiptPath: "file", "bin": "directory", "bin/tenetora": "link", "releases": "directory", "current": "link", "source": "link"}
	releases, err := readStoreReleases(ctx, s, StoredRelease{})
	if err != nil {
		return err
	}
	for _, b := range releases {
		base := "releases/" + b.ID
		allowed[base] = "directory"
		allowed[base+"/bin"] = "directory"
		allowed[base+"/bin/tenetora"] = "file"
		allowed[base+"/manifest.json"] = "file"
	}
	add := func(name, kind string, check func() error) error {
		if name == "" {
			return safeio.ErrChanged
		}
		if _, err := s.EntryMode(ctx, name); err == nil {
			if err := check(); err != nil {
				return err
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		allowed[name] = kind
		return nil
	}
	addCurrent := func(p safeio.SymlinkProof, before *safeio.SymlinkProof) error {
		if p.Path != "current" || p.Root != s.Fingerprint() {
			return safeio.ErrChanged
		}
		for _, name := range []string{p.Anchor, p.Temporary} {
			name := name
			if err := add(name, "link", func() error { return s.CheckSymlinkFile(ctx, p, name) }); err != nil {
				return err
			}
		}
		if before != nil {
			name := p.PreviousTemporary
			if err := add(name, "link", func() error { return s.CheckSymlinkFile(ctx, *before, name) }); err != nil {
				return err
			}
		}
		return nil
	}
	addAlias := func(p safeio.RuntimeAliasProof, before *safeio.RuntimeAliasProof, bound bool) error {
		names := []string{p.Anchor}
		if !bound {
			names = append(names, p.Temporary)
		}
		for _, name := range names {
			name := name
			if err := add(name, "link", func() error { return s.CheckRuntimeAlias(ctx, p, name) }); err != nil {
				return err
			}
		}
		if before != nil {
			name := p.PreviousTemporary
			if err := add(name, "link", func() error { return s.CheckRuntimeAlias(ctx, *before, name) }); err != nil {
				return err
			}
		}
		return nil
	}
	var prior *safeio.SymlinkProof
	if t.StateBefore != nil {
		for n, p := range t.StateBefore.History {
			var before *safeio.SymlinkProof
			if n > 0 {
				before = &t.StateBefore.History[n-1]
			}
			if err := addCurrent(p, before); err != nil {
				return err
			}
		}
		prior = &t.StateBefore.Current
		if err := addAlias(t.StateBefore.Source, nil, false); err != nil {
			return err
		}
		if err := addAlias(t.StateBefore.Launcher, t.StateBefore.OldLauncher, false); err != nil {
			return err
		}
		if t.StateBefore.OldLauncher != nil {
			if err := addAlias(*t.StateBefore.OldLauncher, nil, true); err != nil {
				return err
			}
		}
	}
	if t.Initial != nil {
		if err := addCurrent(*t.Initial, nil); err != nil {
			return err
		}
		prior = t.Initial
	}
	if t.Activation != nil {
		if err := addCurrent(*t.Activation, prior); err != nil {
			return err
		}
	}
	if t.SourceAlias != nil {
		if err := addAlias(*t.SourceAlias, nil, false); err != nil {
			return err
		}
	}
	if t.OldLauncher != nil {
		if err := addAlias(*t.OldLauncher, nil, true); err != nil {
			return err
		}
	}
	if t.Launcher != nil {
		if err := addAlias(*t.Launcher, t.OldLauncher, false); err != nil {
			return err
		}
	}
	if t.StateAfter != nil {
		p := *t.StateAfter
		if p.Path != StoreStatePath || p.Root != s.Fingerprint() || p.Mode != 0600 {
			return safeio.ErrChanged
		}
		for _, name := range []string{p.Anchor, p.Temporary} {
			name := name
			if err := add(name, "file", func() error { return s.CheckPublicationFile(ctx, p, name) }); err != nil {
				return err
			}
		}
	}
	if _, err := s.EntryMode(ctx, "current"); err == nil {
		valid := prior != nil && s.CheckSymlink(ctx, *prior) == nil
		if t.Activation != nil {
			valid = valid || s.CheckSymlink(ctx, *t.Activation) == nil
		}
		if !valid {
			return safeio.ErrChanged
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, err := s.EntryMode(ctx, "source"); err == nil {
		var proof *safeio.RuntimeAliasProof
		if t.StateBefore != nil {
			proof = &t.StateBefore.Source
		} else {
			proof = t.SourceAlias
		}
		if proof == nil || s.CheckRuntimeAlias(ctx, *proof, "source") != nil {
			return safeio.ErrChanged
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if t.Stage != "" {
		allowed[t.Stage] = "directory"
		allowed[t.Stage+"/bin"] = "directory"
		allowed[t.Stage+"/bin/tenetora"] = "file"
		allowed[t.Stage+"/manifest.json"] = "file"
	}
	count := 0
	var walk func(string) error
	walk = func(dir string) error {
		var entries []fs.DirEntry
		var err error
		if dir == "." {
			entries, err = s.ReadRootDirBounded(ctx, inspectEntryLimit-count)
		} else {
			entries, err = s.ReadDirBounded(ctx, dir, inspectEntryLimit-count)
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			count++
			name := entry.Name()
			if dir != "." {
				name = path.Join(dir, name)
			}
			kind, known := allowed[name]
			ad, expectedMode, aux := auxiliaryEntryPath(name, entry.IsDir())
			if !known && !aux {
				return errors.New("pending native store contains unreferenced entry; preserve it before recovery: " + name)
			}
			if kind == "link" {
				if entry.Type()&os.ModeSymlink == 0 {
					return safeio.ErrChanged
				}
				continue
			}
			mode, err := s.EntryKind(name)
			if err != nil {
				return err
			}
			if known && mode.IsDir() != (kind == "directory") || aux && mode.IsDir() != ad {
				return safeio.ErrChanged
			}
			if aux && IsObservationWriteTemporary(name) {
				selected, err := s.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
				if err != nil {
					return err
				}
				facts, factsErr := selected.Facts()
				checkErr := selected.Check(ctx, s, name)
				if err := errors.Join(factsErr, checkErr, selected.Close()); err != nil {
					return err
				}
				if !facts.OwnerVerified || !exactNativeMode(facts.Mode, expectedMode) {
					return safeio.ErrChanged
				}
			}
			if mode.IsDir() {
				if err := walk(name); err != nil {
					return err
				}
			}
		}
		return ctx.Err()
	}
	return walk(".")
}

func loadInitialStoreTransaction(ctx context.Context, s *safeio.Store) (returned []byte, recovered bool, returnedErr error) {
	raw, err := loadStoreRecord(s, StoreTransactionPath)
	if !errors.Is(err, safeio.ErrFixedPending) {
		return raw, false, err
	}
	recovered = true
	unlock, lockErr := s.LockExisting(ctx, StoreLockPath)
	if lockErr != nil {
		return nil, true, errors.Join(err, lockErr)
	}
	defer func() { returnedErr = errors.Join(returnedErr, unlock()) }()
	if _, err := s.RecoverFixed(ctx, StoreTransactionPath); err != nil {
		return nil, true, err
	}
	raw, err = loadStoreRecord(s, StoreTransactionPath)
	return raw, true, err
}
