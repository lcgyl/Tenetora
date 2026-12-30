//go:build windows

package clipath

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"path"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const windowsOperationFormat = "tenetora-cli-path-registry-operation-v1"

var windowsOperationID = lazypattern.New(`^[a-f0-9]{32}$`)

type windowsOperation struct {
	Format    string        `json:"format"`
	ID        string        `json:"id"`
	Home      string        `json:"home"`
	HomeID    string        `json:"home_id"`
	UserHome  string        `json:"user_home"`
	Namespace string        `json:"namespace"`
	Phase     string        `json:"phase"`
	Before    registryValue `json:"before"`
	After     registryValue `json:"after"`
}
type windowsWire struct {
	raw   []byte
	input *safeio.InputVersion
}

func (w *windowsWire) close() error {
	if w == nil || w.input == nil {
		return nil
	}
	return w.input.Close()
}

type windowsSelection struct {
	o         Options
	home      *safeio.Store
	root      *safeio.MetadataVersion
	report    installownership.Report
	homeID    string
	unlock    func() error
	namespace string
}

func (s *windowsSelection) close() (err error) {
	if s.unlock != nil {
		err = s.unlock()
	}
	if s.root != nil {
		err = errors.Join(err, s.root.Close())
	}
	err = errors.Join(err, s.report.Close())
	if s.home != nil {
		err = errors.Join(err, s.home.Close())
	}
	return err
}
func selectWindows(ctx context.Context, o Options, write bool, namespace string) (out *windowsSelection, returned error) {
	h, err := installregistry.NormalizePath(o.Home, "")
	if err != nil || h == filepath.Dir(h) {
		return nil, ErrConflict
	}
	u, err := installregistry.NormalizePath(o.UserHome, "")
	if err != nil || u == h {
		return nil, ErrConflict
	}
	o.Home, o.UserHome = h, u
	s := &windowsSelection{o: o, namespace: namespace}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, s.close())
		}
	}()
	initial, err := installownership.Inspect(ctx, installownership.Options{Home: h})
	if err != nil {
		return nil, err
	}
	if !initial.RuntimeResourcesVerified || initial.Identity == nil || !initial.Identity.CurrentPlatform {
		initial.Close()
		return nil, errors.New("PATH requires a verified current-platform native runtime")
	}
	initial.Close()
	s.home, err = safeio.Open(h)
	if err != nil {
		return nil, err
	}
	s.root, err = s.home.SelectMetadata(ctx, ".", safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	facts, err := s.root.Facts()
	if err != nil {
		return nil, err
	}
	s.homeID = facts.NativeID
	if write {
		if err := s.home.EnsureDirectory(ctx, stateBase); err != nil {
			return nil, err
		}
		s.unlock, err = s.home.Lock(ctx, stateBase+"/.lock")
		if err != nil {
			return nil, err
		}
	}
	s.report, err = installownership.Inspect(ctx, installownership.Options{Home: h})
	if err != nil {
		return nil, err
	}
	if !s.report.RuntimeResourcesVerified || s.report.Identity == nil || !s.report.Identity.CurrentPlatform {
		return nil, ErrConflict
	}
	return s, nil
}
func (s *windowsSelection) check(ctx context.Context) error {
	if err := s.root.CheckDirectory(ctx, s.home, "."); err != nil {
		return err
	}
	r, err := installownership.Revalidate(ctx, installownership.Options{Home: s.o.Home}, s.report.Snapshot)
	if err != nil {
		return err
	}
	return r.Close()
}
func (s *windowsSelection) result() Result {
	return Result{Format: Format, Home: s.o.Home, Profile: `HKCU\` + s.namespace + `\Path`, Shell: "windows", Command: filepath.Join(s.o.Home, "bin/tenetora.exe"), DryRun: s.o.DryRun, ParentShellReloadRequired: true}
}
func windowsOpPath(id string) string { return stateBase + "/" + id + "/operation.json" }
func (s *windowsSelection) valid(v windowsOperation) bool {
	if v.Format != windowsOperationFormat || !windowsOperationID.MatchString(v.ID) || v.Home != s.o.Home || v.HomeID != s.homeID || v.UserHome != s.o.UserHome || v.Namespace != s.namespace {
		return false
	}
	if v.Phase != "prepared" && v.Phase != "committed" && v.Phase != "rolled-back" && v.Phase != "restoring" && v.Phase != "restored" {
		return false
	}
	if _, err := v.Before.text(); err != nil {
		return false
	}
	if _, err := v.After.text(); err != nil || !v.After.Exists {
		return false
	}
	return true
}
func (s *windowsSelection) read(ctx context.Context, id string) (windowsOperation, *windowsWire, error) {
	var v windowsOperation
	raw, input, err := s.home.SelectInput(ctx, windowsOpPath(id), strictjson.MaxBytes, safeio.InputPrivateState)
	if err != nil {
		return v, nil, err
	}
	w := &windowsWire{raw, input}
	if strictjson.Decode(raw, &v) != nil || v.ID != id || !s.valid(v) {
		w.close()
		return v, nil, ErrConflict
	}
	return v, w, nil
}
func (s *windowsSelection) save(ctx context.Context, v windowsOperation, w **windowsWire) error {
	if !s.valid(v) {
		return ErrConflict
	}
	if err := s.check(ctx); err != nil {
		return err
	}
	raw := encode(v)
	if len(raw) > strictjson.MaxBytes {
		return ErrConflict
	}
	var err error
	if *w == nil {
		err = s.home.PublishModeContext(ctx, windowsOpPath(v.ID), raw, 0600)
	} else {
		err = s.home.ReplaceInput(ctx, windowsOpPath(v.ID), digest((*w).raw), 0600, (*w).input, raw, 0600, strictjson.MaxBytes)
	}
	if err != nil {
		return err
	}
	if err := s.home.ConfirmFileDurable(ctx, windowsOpPath(v.ID), digest(raw), strictjson.MaxBytes); err != nil {
		return err
	}
	if *w != nil {
		(*w).close()
	}
	b, i, err := s.home.SelectInput(ctx, windowsOpPath(v.ID), strictjson.MaxBytes, safeio.InputPrivateState)
	if err != nil {
		return err
	}
	*w = &windowsWire{b, i}
	return nil
}
func (s *windowsSelection) recover(ctx context.Context, v *windowsOperation, w **windowsWire) (returned error) {
	if v.Phase != "prepared" && v.Phase != "restoring" {
		return nil
	}
	t, err := openRegistryTransaction(ctx, s.namespace)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, t.close()) }()
	now, err := t.read()
	if err != nil {
		return err
	}
	if v.Phase == "prepared" {
		if now.equal(v.After) {
			if err := t.flush(); err != nil {
				return err
			}
			v.Phase = "committed"
		} else if now.equal(v.Before) {
			v.Phase = "rolled-back"
		} else {
			return ErrRecovery
		}
	} else {
		if now.equal(v.Before) {
			v.Phase = "restored"
		} else if now.equal(v.After) {
			if err := t.write(v.Before); err != nil {
				return err
			}
			if err := t.commit(ctx); err != nil {
				return err
			}
			if err := t.flush(); err != nil {
				return err
			}
			v.Phase = "restored"
		} else {
			return ErrRecovery
		}
	}
	// Finish the native transaction before the slow durable operation record.
	if err := t.close(); err != nil {
		return err
	}
	return s.save(ctx, *v, w)
}
func (s *windowsSelection) recoverPending(ctx context.Context) error {
	entries, err := s.home.ReadDirBounded(ctx, stateBase, 1025)
	if err != nil {
		return err
	}
	if len(entries) > 1024 {
		return ErrConflict
	}
	for _, e := range entries {
		if e.Name() == ".lock" {
			continue
		}
		if !e.IsDir() || !windowsOperationID.MatchString(e.Name()) {
			return ErrConflict
		}
		if _, err := s.home.RecoverFixed(ctx, windowsOpPath(e.Name())); err != nil {
			return err
		}
		v, w, err := s.read(ctx, e.Name())
		if errors.Is(err, fs.ErrNotExist) {
			m, e1 := s.home.SelectMetadata(ctx, stateBase+"/"+e.Name(), safeio.MetadataPrivateOwned)
			if e1 != nil {
				return e1
			}
			children, e2 := s.home.ReadDirBounded(ctx, stateBase+"/"+e.Name(), 1)
			check := m.CheckDirectory(ctx, s.home, stateBase+"/"+e.Name())
			m.Close()
			if e2 == nil && check == nil && len(children) == 0 {
				continue
			}
		}
		if err != nil {
			return err
		}
		err = s.recover(ctx, &v, &w)
		closeErr := w.close()
		if err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
	}
	return nil
}
func windowsPathHas(raw, bin string) bool {
	norm := func(s string) string { return strings.ToLower(filepath.Clean(strings.Trim(strings.TrimSpace(s), `"`))) }
	for _, e := range strings.Split(raw, ";") {
		if e != "" && norm(e) == norm(bin) {
			return true
		}
	}
	return false
}
func configurePlatform(ctx context.Context, o Options) (Result, error) {
	return configureWindows(ctx, o, registryNamespace)
}
func configureWindows(ctx context.Context, o Options, namespace string) (r Result, returned error) {
	defer finishOperation(&r, &returned)
	s, err := selectWindows(ctx, o, !o.DryRun, namespace)
	if err != nil {
		return Result{Format: Format, Status: "BLOCKED", Home: o.Home, DryRun: o.DryRun}, err
	}
	defer func() { finishResult(&r, &returned, s.close()) }()
	r = s.result()
	if !o.DryRun && o.machineBefore == nil {
		if err := s.recoverPending(ctx); err != nil {
			r.Status = "RECOVERY_REQUIRED"
			r.RecoveryRequired = true
			return r, err
		}
	} else if err := s.assessPending(ctx); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	before, err := readRegistryValue(ctx, namespace)
	if err != nil {
		r.Status = "BLOCKED"
		return r, err
	}
	if o.machineBefore != nil {
		if err := s.matchMachineRegistry(*o.machineBefore, before, false); err != nil {
			return r, err
		}
	}
	text, err := before.text()
	if err != nil {
		return r, err
	}
	bin := filepath.Join(s.o.Home, "bin")
	if windowsPathHas(text, bin) {
		if o.machineBefore != nil && digest(encode(before)) != o.machineBefore.AfterSHA {
			return r, ErrConflict
		}
		r.Status = "current"
		r.Durable = true
		return r, s.check(ctx)
	}
	r.Changed = true
	if o.DryRun {
		r.Status = "DRY_RUN"
		return r, s.check(ctx)
	}
	kind := uint32(regExpandSZ)
	if before.Exists {
		kind = before.Type
	}
	afterText := bin
	if text != "" {
		afterText += ";" + text
	}
	after, err := registryText(afterText, kind)
	if err != nil {
		return r, err
	}
	if o.machineBefore != nil && digest(encode(after)) != o.machineBefore.AfterSHA {
		return r, ErrConflict
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return r, err
	}
	id := hex.EncodeToString(nonce[:])
	if o.machineBefore != nil {
		id = o.machineBefore.OperationID
	}
	r.OperationID = id
	v := windowsOperation{Format: windowsOperationFormat, ID: id, Home: s.o.Home, HomeID: s.homeID, UserHome: s.o.UserHome, Namespace: namespace, Phase: "prepared", Before: before, After: after}
	if err := s.home.EnsureDirectory(ctx, path.Dir(windowsOpPath(id))); err != nil {
		return r, err
	}
	var w *windowsWire
	defer func() {
		if w != nil {
			finishResult(&r, &returned, w.close())
		}
	}()
	if err := s.save(ctx, v, &w); err != nil {
		return r, err
	}
	if err := checkpoint(ctx, o, "prepared"); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	// Durable filesystem preparation is outside the short registry transaction.
	// One fresh native transaction compares the retained Before, writes and
	// commits atomically. It never refreshes Before or retries a foreign edit.
	if err := s.check(ctx); err != nil {
		return r, err
	}
	t, err := openRegistryTransaction(ctx, namespace)
	if err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	defer func() { finishResult(&r, &returned, t.close()) }()
	current, readErr := t.read()
	if readErr != nil {
		r.Status = "BLOCKED"
		return r, readErr
	}
	if digest(encode(current)) != digest(encode(before)) {
		r.Status = "BLOCKED"
		r.Published = false
		return r, ErrConflict
	}
	if err := t.write(after); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	if err := t.commit(ctx); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	r.Published = true
	if err := checkpoint(ctx, o, "published"); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	if err := t.flush(); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	r.Durable = true
	if err := t.close(); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	v.Phase = "committed"
	if err := s.save(ctx, v, &w); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	r.Status = "configured"
	r.WindowsEnvironmentBroadcast = broadcastRegistryEnvironment(ctx)
	return r, nil
}
func restorePlatform(ctx context.Context, o Options, id string) (Result, error) {
	return restoreWindows(ctx, o, id, registryNamespace)
}
func restoreWindows(ctx context.Context, o Options, id, namespace string) (r Result, returned error) {
	defer finishOperation(&r, &returned)
	if !windowsOperationID.MatchString(id) {
		return Result{Format: Format, Status: "BLOCKED"}, ErrConflict
	}
	s, err := selectWindows(ctx, o, !o.DryRun, namespace)
	if err != nil {
		return r, err
	}
	defer func() { finishResult(&r, &returned, s.close()) }()
	r = s.result()
	r.OperationID = id
	v, w, err := s.read(ctx, id)
	if err != nil {
		return r, err
	}
	if o.machineBefore != nil {
		if err := s.matchMachineRegistry(*o.machineBefore, v.Before, false); err != nil ||
			digest(encode(v.After)) != o.machineBefore.AfterSHA {
			return r, errors.Join(ErrConflict, err, w.close())
		}
	}
	defer func() {
		if w != nil {
			finishResult(&r, &returned, w.close())
		}
	}()
	if v.Phase == "prepared" || v.Phase == "restoring" {
		if o.DryRun {
			return r, ErrRecovery
		}
		if err := s.recover(ctx, &v, &w); err != nil {
			return r, err
		}
	}
	if v.Phase == "restored" || o.machineBefore != nil && v.Phase == "rolled-back" {
		r.Status = v.Phase
		r.Durable = true
		return r, nil
	}
	if v.Phase != "committed" {
		return r, ErrConflict
	}
	now, err := readRegistryValue(ctx, namespace)
	if err != nil {
		return r, err
	}
	if !now.equal(v.After) {
		r.Status = "BLOCKED"
		return r, ErrConflict
	}
	r.Changed = true
	if o.DryRun {
		r.Status = "DRY_RUN"
		return r, nil
	}
	v.Phase = "restoring"
	if err := s.save(ctx, v, &w); err != nil {
		return r, err
	}
	if err := checkpoint(ctx, o, "restoring"); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	if err := s.check(ctx); err != nil {
		return r, err
	}
	t, err := openRegistryTransaction(ctx, namespace)
	if err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	defer func() { finishResult(&r, &returned, t.close()) }()
	now, err = t.read()
	if err != nil {
		return r, err
	}
	if !now.equal(v.After) {
		r.Status = "BLOCKED"
		return r, ErrConflict
	}
	if err := t.write(v.Before); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	if err := t.commit(ctx); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	r.Published = true
	if err := t.flush(); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	r.Durable = true
	if err := t.close(); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	v.Phase = "restored"
	if err := s.save(ctx, v, &w); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	r.Status = "restored"
	r.WindowsEnvironmentBroadcast = broadcastRegistryEnvironment(ctx)
	return r, nil
}

func (s *windowsSelection) assessPending(ctx context.Context) error {
	entries, err := s.home.ReadDirBounded(ctx, stateBase, 1025)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) > 1024 {
		return ErrConflict
	}
	for _, e := range entries {
		if e.Name() == ".lock" {
			continue
		}
		if !e.IsDir() || !windowsOperationID.MatchString(e.Name()) {
			return ErrConflict
		}
		v, w, err := s.read(ctx, e.Name())
		if errors.Is(err, fs.ErrNotExist) {
			children, e2 := s.home.ReadDirBounded(ctx, stateBase+"/"+e.Name(), 1)
			if e2 == nil && len(children) == 0 {
				continue
			}
		}
		if err != nil {
			return err
		}
		w.close()
		if v.Phase == "prepared" || v.Phase == "restoring" {
			return ErrRecovery
		}
	}
	return s.check(ctx)
}
