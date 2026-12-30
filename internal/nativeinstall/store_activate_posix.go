//go:build darwin || linux

package nativeinstall

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type posixStoreTransaction struct {
	Format          string                    `json:"format"`
	HomeFingerprint string                    `json:"home_fingerprint"`
	Source          StoreCurrent              `json:"source"`
	OldRelease      string                    `json:"old_release"`
	OldReceipt      []byte                    `json:"old_receipt"`
	StateBefore     *posixStoreState          `json:"state_before"`
	StateBeforeSHA  string                    `json:"state_before_sha256"`
	StateBeforeID   string                    `json:"state_before_id"`
	StateAfter      *safeio.PublicationProof  `json:"state_after"`
	Stage           string                    `json:"stage"`
	StageID         string                    `json:"stage_id"`
	Initial         *safeio.SymlinkProof      `json:"initial"`
	SourceAlias     *safeio.RuntimeAliasProof `json:"source_alias"`
	OldLauncher     *safeio.RuntimeAliasProof `json:"old_launcher"`
	Launcher        *safeio.RuntimeAliasProof `json:"launcher"`
	Activation      *safeio.SymlinkProof      `json:"activation"`
	Phase           string                    `json:"phase"`
}

func decodePosixTransaction(raw []byte) (posixStoreTransaction, error) {
	var t posixStoreTransaction
	err := decodeStoreControl(raw, &t, map[string]bool{"state_before": true, "initial": true, "source_alias": true, "old_launcher": true, "launcher": true, "activation": true, "state_after": true}, "format", "home_fingerprint", "source", "old_release", "old_receipt", "state_before", "state_before_sha256", "state_before_id", "state_after", "stage", "stage_id", "initial", "source_alias", "old_launcher", "launcher", "activation", "phase")
	if err != nil {
		return t, err
	}
	_, err = EncodeStoreCurrent(t.Source)
	if err != nil || t.Format != "tenetora-posix-release-transaction-v1" || !digestPattern.MatchString(t.HomeFingerprint) || len(t.OldReceipt) == 0 || len(t.OldReceipt) > strictjson.MaxBytes {
		return t, errors.New("native store transaction source or old receipt is invalid")
	}
	if _, err := storePointer(t.OldRelease); err != nil {
		return t, err
	}
	if t.Stage != "" {
		const prefix = "state/go-v1/release-store/stage-"
		if len(t.Stage) != len(prefix)+32 || t.Stage[:len(prefix)] != prefix || !unitTransactionID.MatchString(t.Stage[len(prefix):]) {
			return t, errors.New("native store transaction stage is invalid")
		}
	}
	switch t.Phase {
	case "prepared", "stage-selected", "release-published", "initial-current", "source-alias", "launcher-bound", "launcher-alias", "store-receipt", "activation-prepared", "activated", "state-written":
	default:
		return t, errors.New("native store transaction phase is unsupported")
	}
	old, err := DecodeReceipt(t.OldReceipt)
	if err != nil || old.HomeFingerprint != t.HomeFingerprint {
		return t, errors.New("native store old receipt identity is invalid")
	}
	if old.Format == ReceiptFormatV3 {
		if t.StateBefore == nil || !digestPattern.MatchString(t.StateBeforeSHA) || t.StateBeforeID == "" {
			return t, errors.New("native store transaction lost its selected prior state")
		}
		b, err := marshalPosixState(*t.StateBefore)
		if err != nil || len(b) == 0 || t.StateBefore.HomeFingerprint != t.HomeFingerprint || t.StateBefore.Current.TargetRoot != "releases/"+t.OldRelease {
			return t, errors.New("native store transaction prior state is invalid")
		}
	}
	return t, nil
}
func saveStoreRecord(ctx context.Context, s *safeio.Store, path string, prior *[]byte, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(raw) > strictjson.MaxBytes {
		return errors.New("native store control record exceeds bounded size")
	}
	if len(*prior) == 0 {
		err = s.PublishNewContext(ctx, path, raw)
	} else {
		err = s.ReplaceModeIfVersion(ctx, path, digest(*prior), 0600, raw, 0600, strictjson.MaxBytes)
	}
	if err != nil {
		return err
	}
	*prior = raw
	return nil
}
func loadStoreRecord(s *safeio.Store, path string) ([]byte, error) {
	raw, err := s.ReadFile(path, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return raw, err
}

// probe is a bounded in-process verification seam. Production supplies nil.
func installStorePOSIX(ctx context.Context, source, home, expected string, beforeActivate func() error, probe func(string) error) (Result, error) {
	return installStorePOSIXWithPolicy(ctx, source, home, expected, beforeActivate, probe, false)
}

func installStorePOSIXWithPolicy(ctx context.Context, source, home, expected string, beforeActivate func() error, probe func(string) error, keepCurrent bool) (returned Result, returnedErr error) {
	out := StoreOutcome{Phase: "source-verification"}
	defer func() {
		if returnedErr != nil {
			var old *StoreError
			if errors.As(returnedErr, &old) {
				out = old.Outcome
			} else {
				returnedErr = storeFailure(out, returnedErr)
			}
		}
		if returned != (Result{}) {
			copy := out
			returned.StoreOutcome = &copy
			returned.StoreStatePath = StoreStatePath
		}
	}()
	bundle, err := Verify(source, expected)
	if err != nil {
		return Result{}, err
	}
	out.SourceVerified = true
	absolute, err := filepath.Abs(home)
	if err != nil {
		return Result{}, err
	}
	abs, err := installregistry.NormalizePath(absolute, "")
	if err != nil {
		return Result{}, err
	}
	recoveredFresh, emptyOut, emptyErr := resumePendingEmptyHome(ctx, abs, bundle)
	if emptyErr != nil {
		emptyOut.SourceVerified = true
		out = emptyOut
		var r Result
		if emptyOut.Published {
			r = result(bundle, "activation-pending")
		}
		return r, emptyErr
	}
	if recoveredFresh {
		returned = result(bundle, "installed")
		out, err = enterInitialStoreConversion(emptyOut, probe)
		if err != nil {
			return returned, err
		}
		beforeActivate = nil
	}

	if abs == filepath.Dir(abs) {
		return Result{}, errors.New("filesystem root cannot be a runtime home")
	}
	// The existing fresh image publisher already provides complete-tree staging,
	// no-replace activation and truthful pre-activation interruption behavior.
	info, statErr := os.Lstat(abs)
	if statErr == nil && (!info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0) {
		return Result{}, errors.New("runtime home is not an ordinary unredirected directory")
	}
	fresh := errors.Is(statErr, fs.ErrNotExist)
	if statErr == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		entries, e := os.ReadDir(abs)
		if e != nil {
			return Result{}, e
		}
		fresh = len(entries) == 0
	}
	if fresh {
		r, e := installPOSIX(ctx, source, abs, expected, beforeActivate)
		if e != nil {
			return r, e
		}
		returned = r
		out.TargetWrites = true
		out.ReleasePublished = true
		// Success establishes an effective complete initial image, regardless
		// of whether its publisher used a new or selected-empty home.
		out.Published = true
		out, err = enterInitialStoreConversion(out, probe)
		if err != nil {
			return returned, err
		}
		beforeActivate = nil
	} else if statErr != nil {
		return Result{}, statErr
	}
	s, err := safeio.Open(abs)
	if err != nil {
		return returned, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, s.Close()) }()
	rawTxn, recoveredControl, err := loadInitialStoreTransaction(ctx, s)
	if recoveredControl {
		out.TargetWrites = true
		out.RecoveryRequired = true
		out.Phase = "control-recovery"
	}
	if err != nil {
		return returned, err
	}
	var old Bundle
	var receipt Receipt
	var state *posixStoreState
	var stateRaw []byte
	if keepCurrent && len(rawTxn) != 0 {
		tx, err := decodePosixTransaction(rawTxn)
		if err != nil {
			return returned, err
		}
		if tx.OldRelease != releaseID(bundle) || tx.Source.ReleaseID != tx.OldRelease {
			out.RecoveryRequired = true
			out.RecoveryPath = StoreTransactionPath
			return returned, errBootstrapReleaseChange
		}
	}
	if len(rawTxn) == 0 {
		old, receipt, err = InspectContext(ctx, s.Path())
		if err != nil {
			return returned, errors.New("existing legacy, foreign or modified home is preserved; explicit reinstallation is required: " + err.Error())
		}
		if keepCurrent && receipt.ManifestSHA256 != expected {
			return returned, errBootstrapReleaseChange
		}
		releases, err := readStoreReleases(ctx, s, StoredRelease{})
		if err != nil {
			return returned, err
		}
		if err := checkImmutableVersion(releases, bundle); err != nil {
			return returned, err
		}
		if receipt.Format == ReceiptFormatV3 {
			if receipt.Activation != StoreActivationPOSIX {
				return returned, errors.New("native store platform activation is incompatible")
			}
			stateRaw, err = loadStoreRecord(s, StoreStatePath)
			if err != nil {
				return returned, err
			}
			st, err := decodePosixStoreState(stateRaw)
			if err != nil {
				return returned, err
			}
			state = &st
			if receipt.ManifestSHA256 == expected {
				out.ReleasePublished = true
				out.Published = true
				out.Committed = true
				// This read-only repeat observes the terminal relation; it
				// performs no writer barriers and cannot reattest durability.
				out.Durable = false
				out.Phase = "already-installed-no-barriers"
				return result(bundle, "already-installed"), nil
			}
			if len(st.History) >= StoreReleaseLimit {
				return returned, errors.New("native store retained pointer proof bound is full; preserve history for explicit maintenance")
			}
		}
		exists := false
		for _, b := range releases {
			exists = exists || b.ID == releaseID(bundle)
		}
		if !exists && len(releases) >= StoreReleaseLimit {
			return returned, errors.New("native release store is full; no history is pruned implicitly")
		}
	}
	out.Phase = "lock"
	// Entry creation is separate from an existing-lock acquisition. Source,
	// ownership and immutable-version refusals above therefore perform no writes.
	if _, err := s.EntryKind(StoreLockPath); errors.Is(err, fs.ErrNotExist) {
		for _, name := range []string{"state", "state/go-v1", "state/go-v1/release-store"} {
			_, before := s.EntryKind(name)
			err := s.EnsureDirectory(ctx, name)
			if errors.Is(before, fs.ErrNotExist) {
				if _, after := s.EntryKind(name); after == nil {
					out.TargetWrites = true
				}
			}
			if err != nil {
				return returned, err
			}
		}
	} else if err != nil {
		return returned, err
	}
	_, lockBefore := s.EntryKind(StoreLockPath)
	unlock, err := s.Lock(ctx, StoreLockPath)
	if errors.Is(lockBefore, fs.ErrNotExist) {
		if _, after := s.EntryKind(StoreLockPath); after == nil {
			out.TargetWrites = true
		}
	}
	if err != nil {
		return returned, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, unlock()) }()
	// The acquired lock is qualified by SafeIO. Reselecting control under it is
	// allowed only when it is identical to the original transaction observation.
	actualTxn, err := loadStoreRecord(s, StoreTransactionPath)
	if err != nil {
		return returned, err
	}
	if !bytes.Equal(rawTxn, actualTxn) {
		return returned, safeio.ErrChanged
	}
	rawTxn = actualTxn
	var tx posixStoreTransaction
	if len(rawTxn) > 0 {
		tx, err = decodePosixTransaction(rawTxn)
		if err != nil {
			return returned, err
		}
		if tx.HomeFingerprint != s.Fingerprint() || tx.Source.ManifestSHA256 != expected || tx.Source.ReleaseID != releaseID(bundle) {
			return returned, errors.New("pending native store transaction requires its exact original source; other sources are preserved")
		}
		out.TargetWrites = true
		out.RecoveryRequired = true
		out.RecoveryPath = StoreTransactionPath
		stateRaw, err = loadStoreRecord(s, StoreStatePath)
		if err != nil {
			return returned, err
		}
	} else {
		// Full static revalidation after lock; foreign replacement is never adopted.
		now, nr, err := InspectContext(ctx, s.Path())
		if err != nil || nr.ReleaseID != receipt.ReleaseID || nr.ManifestSHA256 != receipt.ManifestSHA256 || now.BinaryFile != old.BinaryFile {
			return returned, errors.Join(safeio.ErrChanged, err)
		}
		oldRaw, err := s.ReadFile(ReceiptPath, strictjson.MaxBytes)
		if err != nil {
			return returned, err
		}
		tx = posixStoreTransaction{Format: "tenetora-posix-release-transaction-v1", HomeFingerprint: s.Fingerprint(), Source: StoreCurrent{StoreCurrentFormat, releaseID(bundle), expected}, OldRelease: receipt.ReleaseID, OldReceipt: oldRaw, StateBefore: state, Phase: "prepared"}
		if state != nil {
			raw, id, v, e := selectStoreControl(ctx, s, StoreStatePath)
			if e != nil {
				return returned, e
			}
			if !bytes.Equal(raw, stateRaw) {
				_ = v.Close()
				return returned, safeio.ErrChanged
			}
			tx.StateBeforeSHA = digest(raw)
			tx.StateBeforeID = id
			if e := v.Close(); e != nil {
				return returned, e
			}
		}
		if _, err := s.EntryKind("releases/" + releaseID(bundle)); errors.Is(err, fs.ErrNotExist) {
			var nonce [16]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				return returned, err
			}
			tx.Stage = "state/go-v1/release-store/stage-" + hex.EncodeToString(nonce[:])
		} else if err != nil {
			return returned, err
		}
		saveErr := saveStoreRecord(ctx, s, StoreTransactionPath, &rawTxn, tx)
		out = storeTransactionPublicationFacts(out, saveErr)
		if saveErr != nil {
			return returned, saveErr
		}
	}
	if len(rawTxn) > 0 {
		if _, err := s.RecoverFixed(ctx, StoreStatePath); err != nil {
			return returned, err
		}
		stateRaw, err = loadStoreRecord(s, StoreStatePath)
		if err != nil {
			return returned, err
		}
		if err := validatePendingStoreState(ctx, s, tx, stateRaw); err != nil {
			return returned, err
		}
		if err := checkPendingStoreInventory(ctx, s, tx); err != nil {
			return returned, err
		}
	}
	terminalRecorded := tx.Phase == "state-written"
	step := func(phase string) error {
		if terminalRecorded && phase != "state-written" {
			out.Phase = "state-written"
			return ctx.Err()
		}
		if phase == "state-written" {
			terminalRecorded = true
		}
		tx.Phase = phase
		out.Phase = phase
		if err := saveStoreRecord(ctx, s, StoreTransactionPath, &rawTxn, tx); err != nil {
			return err
		}
		if probe != nil {
			return probe(phase)
		}
		return ctx.Err()
	}
	if probe != nil {
		if err := probe("prepared"); err != nil {
			return returned, err
		}
	}
	out.Phase = "release-staging"
	if err := stageStoreRelease(ctx, s, bundle, &tx, &rawTxn, step); err != nil {
		if complete, e := readStoredRelease(context.Background(), s, releaseID(bundle)); e == nil && complete.ManifestSHA256 == expected {
			out.ReleasePublished = true
		}
		return returned, err
	}
	out.ReleasePublished = true
	if tx.StateBefore != nil {
		state = tx.StateBefore
		if err := s.CheckSymlink(ctx, state.Current); err != nil && tx.Activation == nil {
			return returned, err
		}
	} else {
		if tx.Initial == nil {
			root, err := s.OpenDirectory("releases/" + tx.OldRelease)
			if err != nil {
				return returned, err
			}
			targetID, err := safeio.DirectoryIdentity(root)
			closeErr := root.Close()
			if err != nil || closeErr != nil {
				return returned, errors.Join(err, closeErr)
			}
			root, err = os.OpenRoot(s.Path())
			if err != nil {
				return returned, err
			}
			parentID, err := safeio.DirectoryIdentity(root)
			closeErr = root.Close()
			if err != nil || closeErr != nil {
				return returned, errors.Join(err, closeErr)
			}
			p, err := s.PublishDirectorySymlink(ctx, "current", "releases/"+tx.OldRelease, parentID, targetID, nil, func(p safeio.SymlinkProof) error {
				tx.Initial = &p
				return saveStoreRecord(ctx, s, StoreTransactionPath, &rawTxn, tx)
			})
			if tx.Initial == nil && p.Format != "" {
				tx.Initial = &p
			}
			if err != nil {
				return returned, err
			}
		} else if tx.Activation == nil {
			if err := s.ResumeDirectorySymlink(ctx, *tx.Initial, nil); err != nil {
				return returned, err
			}
		} else if err := s.CheckSymlinkFile(ctx, *tx.Initial, tx.Initial.Anchor); err != nil {
			return returned, err
		}
		if err := step("initial-current"); err != nil {
			return returned, err
		}
		if tx.SourceAlias == nil {
			p, err := s.PublishRuntimeAlias(ctx, "source", "current", nil, func(p safeio.RuntimeAliasProof) error {
				tx.SourceAlias = &p
				return saveStoreRecord(ctx, s, StoreTransactionPath, &rawTxn, tx)
			})
			if tx.SourceAlias == nil && p.Format != "" {
				tx.SourceAlias = &p
			}
			if err != nil {
				return returned, err
			}
		} else if err := s.ResumeRuntimeAlias(ctx, *tx.SourceAlias, nil); err != nil {
			return returned, err
		}
		if err := step("source-alias"); err != nil {
			return returned, err
		}
		if tx.OldLauncher == nil {
			oldReceipt, err := DecodeReceipt(tx.OldReceipt)
			if err != nil {
				return returned, err
			}
			oldBundle, err := readStoredRelease(ctx, s, tx.OldRelease)
			if err != nil {
				return returned, err
			}
			launch, err := VerifyLauncherRelation(oldBundle, oldReceipt)
			if err != nil {
				return returned, err
			}
			selected, err := os.Lstat(filepath.Join(s.Path(), "bin/tenetora"))
			if err != nil {
				return returned, err
			}
			p, err := s.BindRuntimeAlias(ctx, "bin/tenetora", launch.Target, selected, func(p safeio.RuntimeAliasProof) error {
				tx.OldLauncher = &p
				return saveStoreRecord(ctx, s, StoreTransactionPath, &rawTxn, tx)
			})
			if tx.OldLauncher == nil && p.Format != "" {
				tx.OldLauncher = &p
			}
			if err != nil {
				return returned, err
			}
		}
		if err := step("launcher-bound"); err != nil {
			return returned, err
		}
		if tx.Launcher == nil {
			p, err := s.PublishRuntimeAlias(ctx, "bin/tenetora", "../current/bin/tenetora", tx.OldLauncher, func(p safeio.RuntimeAliasProof) error {
				tx.Launcher = &p
				return saveStoreRecord(ctx, s, StoreTransactionPath, &rawTxn, tx)
			})
			if tx.Launcher == nil && p.Format != "" {
				tx.Launcher = &p
			}
			if err != nil {
				return returned, err
			}
		} else if err := s.ResumeRuntimeAlias(ctx, *tx.Launcher, tx.OldLauncher); err != nil {
			return returned, err
		}
		if err := step("launcher-alias"); err != nil {
			return returned, err
		}
		nextRaw, err := json.Marshal(storeReceiptFor(s.Fingerprint(), StoreActivationPOSIX))
		if err != nil {
			return returned, err
		}
		actual, err := s.ReadFile(ReceiptPath, strictjson.MaxBytes)
		if err != nil {
			return returned, err
		}
		if bytes.Equal(actual, tx.OldReceipt) {
			if err := s.ReplaceModeIfVersion(ctx, ReceiptPath, digest(tx.OldReceipt), 0600, nextRaw, 0600, strictjson.MaxBytes); err != nil {
				return returned, err
			}
		} else if !bytes.Equal(actual, nextRaw) {
			return returned, safeio.ErrChanged
		}
		if err := step("store-receipt"); err != nil {
			return returned, err
		}
		state = &posixStoreState{Format: "tenetora-posix-release-store-v1", HomeFingerprint: s.Fingerprint(), Current: *tx.Initial, History: []safeio.SymlinkProof{*tx.Initial}, Source: *tx.SourceAlias, Launcher: *tx.Launcher, OldLauncher: tx.OldLauncher}
	}
	// The fixed aliases and complete target are revalidated before any current
	// capture. The old complete image remains current throughout conversion.
	if _, err := readStoredRelease(ctx, s, releaseID(bundle)); err != nil {
		return returned, err
	}
	if err := s.CheckRuntimeAlias(ctx, state.Source, state.Source.Path); err != nil {
		return returned, err
	}
	if err := s.CheckRuntimeAlias(ctx, state.Launcher, state.Launcher.Path); err != nil {
		return returned, err
	}
	if tx.Activation == nil && state.Current.TargetRoot != "releases/"+releaseID(bundle) {
		if beforeActivate != nil {
			if err := beforeActivate(); err != nil {
				return returned, err
			}
		}
		root, err := s.OpenDirectory("releases/" + releaseID(bundle))
		if err != nil {
			return returned, err
		}
		targetID, err := safeio.DirectoryIdentity(root)
		closeErr := root.Close()
		if err != nil || closeErr != nil {
			return returned, errors.Join(err, closeErr)
		}
		p, err := s.PublishDirectorySymlink(ctx, "current", "releases/"+releaseID(bundle), state.Current.ParentID, targetID, &state.Current, func(p safeio.SymlinkProof) error {
			tx.Activation = &p
			tx.Phase = "activation-prepared"
			out.Phase = tx.Phase
			return saveStoreRecord(ctx, s, StoreTransactionPath, &rawTxn, tx)
		})
		if tx.Activation == nil && p.Format != "" {
			tx.Activation = &p
		}
		if err != nil {
			if tx.Activation != nil && s.CheckSymlink(context.Background(), *tx.Activation) == nil {
				out.Published = true
			}
			return returned, err
		}
	} else if tx.Activation != nil {
		if err := s.ResumeDirectorySymlink(ctx, *tx.Activation, &state.Current); err != nil {
			if s.CheckSymlink(context.Background(), *tx.Activation) == nil {
				out.Published = true
			}
			return returned, err
		}
	}
	out.Published = true
	if err := step("activated"); err != nil {
		return result(bundle, "activation-pending"), err
	}
	if tx.Activation != nil {
		state.History = append(append([]safeio.SymlinkProof{}, state.History...), *tx.Activation)
		state.Current = *tx.Activation
	}
	if err := s.CheckSymlink(ctx, state.Current); err != nil {
		return result(bundle, "activation-pending"), err
	}
	stateNext, err := marshalPosixState(*state)
	if err != nil {
		return returned, err
	}
	if err := publishTerminalStoreState(ctx, s, &tx, &rawTxn, stateNext); err != nil {
		if facts, ok := safeio.FixedOutcomeFromError(err); ok && facts.Target == StoreStatePath && facts.Committed {
			out.Committed = true
		}
		return result(bundle, "activation-pending"), err
	}
	stateRaw = stateNext
	out.Committed = true
	if err := step("state-written"); err != nil {
		return result(bundle, "activation-pending"), err
	}
	if tx.StateAfter != nil {
		if err := s.CleanupPublication(ctx, *tx.StateAfter); err != nil {
			return result(bundle, "activation-pending"), err
		}
	}
	if probe != nil {
		if err := probe("state-cleaned"); err != nil {
			return result(bundle, "activation-pending"), err
		}
	}
	// Journal removal is conditional. Ordinary readers stay pending until this
	// terminal barrier completes; no cleanup failure is reported as full success.
	if err := s.RemoveIfDigest(ctx, StoreTransactionPath, digest(rawTxn), strictjson.MaxBytes); err != nil {
		return result(bundle, "activation-pending"), err
	}
	if _, _, err := InspectContext(ctx, s.Path()); err != nil {
		return result(bundle, "activation-pending"), err
	}
	out.Durable = true
	out.RecoveryRequired = false
	out.RecoveryPath = ""
	out.Phase = "complete"
	status := "updated"
	if fresh || recoveredFresh {
		status = "installed"
	} else if tx.OldRelease == releaseID(bundle) {
		status = "already-installed"
	}
	return result(bundle, status), nil
}

func stageStoreRelease(ctx context.Context, s *safeio.Store, b Bundle, t *posixStoreTransaction, raw *[]byte, step func(string) error) (returnedErr error) {
	destination := "releases/" + releaseID(b)
	if _, err := s.EntryKind(destination); err == nil {
		existing, err := readStoredRelease(ctx, s, releaseID(b))
		if err != nil || existing.ManifestSHA256 != b.ManifestSHA256 {
			return errors.Join(safeio.ErrChanged, err)
		}
		if t.StageID != "" {
			r, err := s.OpenDirectory(destination)
			if err != nil {
				return err
			}
			id, err := safeio.DirectoryIdentity(r)
			closeErr := r.Close()
			if err != nil || closeErr != nil || id != t.StageID {
				return errors.Join(safeio.ErrChanged, err, closeErr)
			}
		}
		return step("release-published")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if t.Stage == "" {
		return errors.New("missing recorded native release stage")
	}
	if t.StageID == "" {
		if _, err := s.EntryKind(t.Stage); !errors.Is(err, fs.ErrNotExist) {
			return errors.New("unbound native release stage is preserved; explicit recovery review is required")
		}
		if err := s.EnsureDirectory(ctx, t.Stage); err != nil {
			return err
		}
		r, err := s.OpenDirectory(t.Stage)
		if err != nil {
			return err
		}
		t.StageID, err = safeio.DirectoryIdentity(r)
		closeErr := r.Close()
		if err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
		if err := step("stage-selected"); err != nil {
			return err
		}
	}
	stage, err := s.OpenDirectory(t.Stage)
	if err != nil {
		return err
	}
	defer func() { returnedErr = errors.Join(returnedErr, stage.Close()) }()
	id, err := safeio.DirectoryIdentity(stage)
	if err != nil || id != t.StageID {
		return safeio.ErrChanged
	}
	local, err := safeio.Open(filepath.Join(s.Path(), filepath.FromSlash(t.Stage)))
	if err != nil {
		return err
	}
	defer func() { returnedErr = errors.Join(returnedErr, local.Close()) }()
	if err := local.EnsureDirectory(ctx, "bin"); err != nil {
		return err
	}
	for _, f := range []struct {
		path string
		data []byte
		mode fs.FileMode
	}{{"bin/tenetora", b.Binary, 0700}, {"manifest.json", b.ManifestBytes, 0600}} {
		mode, err := local.EntryKind(f.path)
		if errors.Is(err, fs.ErrNotExist) {
			if err := local.PublishModeContext(ctx, f.path, f.data, f.mode); err != nil {
				return err
			}
		} else if err != nil {
			return err
		} else {
			if !mode.IsRegular() || !exactNativeMode(mode, f.mode) {
				return safeio.ErrChanged
			}
			raw, err := local.ReadFile(f.path, int64(len(f.data)))
			if err != nil || !bytes.Equal(raw, f.data) {
				return errors.Join(safeio.ErrChanged, err)
			}
		}
	}
	if _, err := Verify(local.Path(), b.ManifestSHA256); err != nil {
		return err
	}
	for _, name := range []string{"bin", "."} {
		var r *os.Root
		var err error
		if name == "." {
			r, err = os.OpenRoot(local.Path())
		} else {
			r, err = local.OpenDirectory(name)
		}
		if err != nil {
			return err
		}
		err = local.ConfirmDirectoryDurable(ctx, name, r)
		closeErr := r.Close()
		if err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
	}
	if err := s.MoveDirectory(ctx, t.Stage, destination, stage); err != nil {
		return err
	}
	if _, err := readStoredRelease(ctx, s, releaseID(b)); err != nil {
		return err
	}
	return step("release-published")
}
