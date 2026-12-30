package installunit

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"

	"github.com/lcgyl/tenetora/internal/cursorintegration"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type cursorInput struct {
	raw, merged, managed []byte
	version              *safeio.InputVersion
	before               *safeio.PublicationProof
	mode                 uint32
	retiring             bool
}

func (c *cursorInput) close() {
	if c != nil && c.version != nil {
		_ = c.version.Close()
	}
}

func (s *selected) cursorHooks(name string) bool {
	return s.options.Tool == "cursor" && name == path.Join(s.binding.Target, "hooks.json")
}

func (s *selected) resourceMode(name string, mode uint32) bool {
	return mode == 0600 || s.sharedDocument(name) && mode&^uint32(0777) == 0
}

func (s *selected) validateCursorIntent(i intent) error {
	if i.Cursor != nil && i.Cursor.RetiredDocument != nil {
		return s.validateCursorRetirementIntent(i)
	}
	if s.options.Tool != "cursor" || runtimeRecordShadow(i.Runtime) {
		if i.Cursor != nil {
			return ErrConflict
		}
		return nil
	}
	if i.Cursor == nil || len(i.Cursor.ManagedJSON) > maxFileBytes {
		return ErrConflict
	}
	if err := cursorintegration.ValidateRecordedHooks(i.Cursor.ManagedJSON, s.options.Homes.RuntimeHome, runtime.GOOS); err != nil {
		return ErrConflict
	}
	mode := uint32(0600)
	if before := i.Cursor.Before; before != nil {
		if !s.cursorHooks(before.Path) || !s.validProof(*before, before.Path) {
			return ErrConflict
		}
		mode = before.Mode
	}
	for _, r := range i.Resources {
		if s.cursorHooks(r.Path) && r.Mode != mode {
			return ErrConflict
		}
	}
	return nil
}

// A terminal-bound intent authenticates only its managed projection. Current
// whole-file bytes and inode may legitimately differ after user edits.
func (s *selected) cursorManagedFromReceipt(ctx context.Context, r receipt) ([]byte, error) {
	if r.MachineRestore != nil {
		if len(r.MachineRestore.Before) == 0 {
			return nil, nil
		}
		prior, err := s.decodeReceipt(r.MachineRestore.Before)
		if err != nil {
			return nil, err
		}
		return s.cursorManagedFromReceipt(ctx, prior)
	}
	if runtimeRecordShadow(r.Runtime) {
		return nil, ErrConflict
	}
	iw, err := readWire(ctx, s.home, s.intentPath(r.TransactionID))
	if err != nil {
		return nil, err
	}
	defer iw.close()
	i, err := s.decodeIntent(iw.raw, r.TransactionID)
	if err != nil || i.Source != r.Source || i.Revision != r.Revision || i.Cursor == nil {
		return nil, ErrConflict
	}
	tw, err := readWire(ctx, s.home, s.terminalPath(r.TransactionID))
	if err != nil {
		return nil, err
	}
	defer tw.close()
	t, err := s.decodeTerminal(tw.raw, r.TransactionID, i, digest(iw.raw))
	if err != nil || t.Status != "committed" || t.ReceiptSHA256 != digest(encode(r)) {
		return nil, ErrConflict
	}
	return append([]byte(nil), i.Cursor.ManagedJSON...), nil
}

func (s *selected) verifyCursorProjection(ctx context.Context, r receipt) error {
	owned, err := s.cursorManagedFromReceipt(ctx, r)
	if err != nil {
		return err
	}
	name := path.Join(s.binding.Target, "hooks.json")
	raw, version, err := s.target.SelectInput(ctx, name, maxFileBytes, safeio.InputAuthored)
	if err != nil {
		return err
	}
	defer version.Close()
	merged, err := cursorintegration.MergeRecordedConfig(raw, owned, owned)
	if err != nil || merged.Changed || !bytes.Equal(merged.JSON, raw) {
		return errors.Join(ErrConflict, err)
	}
	return version.Check(ctx, s.target, name)
}

// This pre-lock check permits ordinary user data, not an unowned native hook.
// An existing controller is qualified by the existing strict controller phase;
// target/managed ownership is then rechecked after its pending journal settles.
func (s *selected) checkCursorSurface(ctx context.Context) error {
	if s.options.Tool != "cursor" {
		return nil
	}
	_, controllerErr := s.home.EntryKind(s.operationPath)
	if controllerErr == nil || errors.Is(controllerErr, safeio.ErrFixedPending) {
		return nil
	}
	if !recoveryInputMissing(controllerErr) {
		return controllerErr
	}
	name := path.Join(s.binding.Target, "hooks.json")
	raw, version, err := s.target.SelectInput(ctx, name, maxFileBytes, safeio.InputAuthored)
	if recoveryInputMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer version.Close()
	desired, err := cursorintegration.ExpectedHooks(s.options.Homes.RuntimeHome, runtime.GOOS)
	if err == nil {
		_, err = cursorintegration.MergeConfig(raw, desired, nil)
	}
	if err != nil {
		return errors.Join(ErrConflict, err)
	}
	return version.Check(ctx, s.target, name)
}

func (s *selected) observeCursor(ctx context.Context, current receipt, currentRaw []byte) error {
	if s.options.Tool == "cursor" && s.runtimeShadow() && current.Revision > 0 && !runtimeRecordShadow(current.Runtime) && !emptyRestoredLifecycle(current) {
		return s.observeCursorRetirement(ctx, current)
	}
	if s.options.Tool != "cursor" || s.runtimeShadow() {
		return nil
	}
	if s.cursor != nil {
		s.cursor.close()
	}
	c := &cursorInput{mode: 0600}
	s.cursor = c
	var err error
	c.managed, err = cursorintegration.ExpectedHooks(s.options.Homes.RuntimeHome, runtime.GOOS)
	if err != nil {
		return err
	}
	name := path.Join(s.binding.Target, "hooks.json")
	c.raw, c.version, err = s.target.SelectInput(ctx, name, maxFileBytes, safeio.InputAuthored)
	if err != nil && !recoveryInputMissing(err) {
		return err
	}
	if c.version != nil {
		facts, err := c.version.Facts()
		if err != nil {
			return err
		}
		c.mode = uint32(facts.Mode.Perm())
	}
	var owned []byte
	if len(currentRaw) > 0 && !runtimeRecordShadow(current.Runtime) && !emptyRestoredLifecycle(current) {
		owned, err = s.cursorManagedFromReceipt(ctx, current)
		if err != nil {
			return err
		}
	}
	merged, err := cursorintegration.MergeConfig(c.raw, c.managed, owned)
	if err != nil {
		return errors.Join(ErrConflict, err)
	}
	c.merged = merged.JSON
	for n := range s.resources {
		if s.cursorHooks(s.resources[n].Path) {
			s.resources[n].Content, s.resources[n].SHA256, s.resources[n].Mode = c.merged, digest(c.merged), c.mode
		}
	}
	return nil
}

func (s *selected) anchorCursor(ctx context.Context) (*cursorIntent, error) {
	if s.options.Tool != "cursor" || s.runtimeShadow() && (s.cursor == nil || !s.cursor.retiring) {
		return nil, nil
	}
	if s.cursor == nil {
		return nil, ErrConflict
	}
	c := s.cursor
	if c.version != nil {
		proof, err := s.target.AnchorInput(ctx, path.Join(s.binding.Target, "hooks.json"), digest(c.raw), fs.FileMode(c.mode), c.version)
		if err != nil {
			return nil, err
		}
		c.before = &proof
	}
	if membership := s.options.machineMembership; membership != nil {
		var before MachineBefore
		if err := membership.check(ctx); err != nil {
			return nil, err
		}
		if strictjson.DecodeBounded(membership.raw, &before, 16*maxMetadataBytes) != nil || !before.CursorBefore.matches(c.before) {
			return nil, ErrConflict
		}
	}
	sealed := &cursorIntent{ManagedJSON: append([]byte(nil), c.managed...), Before: c.before}
	if retired := s.cursorRetirementResource(); retired != nil {
		header := *retired
		header.Content = nil
		sealed.RetiredDocument = &header
	}
	return sealed, nil
}

func (s *selected) validateCursorBefore(ctx context.Context, i intent, previous receipt) error {
	if i.MachineRestore != nil {
		// Machine compensation authenticates the exact issued and original
		// receipts. It never derives a new managed projection from the host.
		return nil
	}
	if i.Cursor != nil && i.Cursor.RetiredDocument != nil {
		return s.validateCursorRetirementBefore(ctx, i, previous)
	}
	if s.options.Tool != "cursor" || runtimeRecordShadow(i.Runtime) {
		return nil
	}
	if i.Cursor == nil {
		return ErrConflict
	}
	var beforeRaw []byte
	if p := i.Cursor.Before; p != nil {
		if err := s.target.CheckPublicationFile(ctx, *p, p.Anchor); err != nil {
			return err
		}
		if runtime.GOOS == "windows" {
			raw, input, err := s.selectWindowsPrivateProofInput(ctx, *p, p.Anchor)
			if err != nil {
				return err
			}
			defer input.Close()
			beforeRaw = raw
			if err := input.Check(ctx, s.target, p.Anchor); err != nil {
				return err
			}
		} else {
			var err error
			beforeRaw, err = s.target.ReadFile(p.Anchor, maxFileBytes)
			mode, e := s.target.EntryKind(p.Anchor)
			if err != nil || e != nil || digest(beforeRaw) != p.SHA || uint32(mode.Perm()) != p.Mode {
				return ErrRecovery
			}
		}
	}
	var owned []byte
	if previous.Revision > 0 && !runtimeRecordShadow(previous.Runtime) && !emptyRestoredLifecycle(previous) {
		var err error
		owned, err = s.cursorManagedFromReceipt(ctx, previous)
		if err != nil {
			return err
		}
	}
	merged, err := cursorintegration.MergeRecordedConfig(beforeRaw, i.Cursor.ManagedJSON, owned)
	if err != nil {
		return errors.Join(ErrRecovery, err)
	}
	for _, r := range i.Resources {
		if s.cursorHooks(r.Path) && r.SHA256 != digest(merged.JSON) {
			return ErrRecovery
		}
	}
	return nil
}

func (s *selected) controllerResourcesMatch(i intent, expected []resource) bool {
	if runtime.GOOS == "windows" && claudeGlobal(s.options.Tool, s.options.Scope) {
		return s.claudeControllerResourceVersionsMatch(i, expected)
	}
	if runtime.GOOS == "windows" && s.options.Tool == "codex" {
		return s.windowsCodexControllerResourcesMatch(i, expected)
	}
	if i.Cursor != nil && i.Cursor.RetiredDocument != nil && len(expected) == len(i.Resources)+1 {
		// A sealed retirement is strictly subtractive. A historical effective
		// witness may authenticate all remaining lifecycle versions by removing
		// only its one exact hooks path; it cannot authorize any added bytes.
		filtered := make([]resource, 0, len(i.Resources))
		removed := 0
		for _, r := range expected {
			if s.cursorHooks(r.Path) {
				removed++
				continue
			}
			filtered = append(filtered, r)
		}
		if removed != 1 {
			return false
		}
		expected = filtered
	}
	if runtimeAdapter(s.options.Tool) {
		if s.validateLifecycleIntent(i) != nil || len(i.Resources) != len(expected) {
			return false
		}
		for n, r := range i.Resources {
			if r.Path != expected[n].Path || !s.cursorHooks(r.Path) && (r.SHA256 != expected[n].SHA256 || r.Mode != expected[n].Mode) {
				return false
			}
		}
		return s.validateCursorIntent(i) == nil
	}
	if codexCanonicalGlobal(s.options) && i.CodexProject != nil {
		return s.profileRecordResources(i.Resources, i.Source, i.Lifecycle, codexIntentSpec(i.Codex), &i.CodexProject.Spec, projectOtherSpecs(i.CodexProject))
	}
	if s.dsh != nil {
		return s.dshControllerResourcesMatch(i, expected)
	}
	if i.Lifecycle != nil {
		if runtime.GOOS == "windows" {
			return s.windowsControllerResourceVersionsMatch(i, expected)
		}
		return s.validateLifecycleIntent(i) == nil && s.lifecycleResourceHeaders(i.Resources, i.Source, i.Lifecycle)
	}

	if zcodeGlobal(s.options.Tool, s.options.Scope) {
		if i.ZCode == nil {
			return false
		}
		return s.zcodeControllerResourceVersionsMatch(i, expected)
	}
	if codexGlobal(s.options.Tool, s.options.Scope) {
		var spec *codexSpec
		if i.Codex != nil {
			spec = &i.Codex.Spec
		}
		return s.codexResourceSet(i.Resources, i.Source, spec)
	}
	if claudeGlobal(s.options.Tool, s.options.Scope) {
		var spec *claudeSpec
		if i.Claude != nil {
			spec = &i.Claude.Spec
		}
		return s.claudeResourceSet(i.Resources, i.Source, spec)
	}
	if s.options.Tool != "cursor" {
		return sameResourceVersions(i.Resources, expected)
	}
	if s.validateCursorIntent(i) != nil || len(i.Resources) != len(expected) {
		return false
	}
	for n, r := range i.Resources {
		if r.Path != expected[n].Path || !s.cursorHooks(r.Path) && (r.SHA256 != expected[n].SHA256 || r.Mode != expected[n].Mode) {
			return false
		}
	}
	return true
}

func (s *selected) successStatus() string {
	if s.runtimeShadow() {
		return "SKILLS_ONLY"
	}
	if s.codexProject != nil && !s.codexCanonicalNative() {
		if s.codexProject.spec.Mode == "off" {
			return "SKILLS_ONLY"
		}
		if s.codexProject.disabled {
			return "HOST_LIMITED"
		}
		if !s.codexProject.trusted {
			return "PENDING_TRUST"
		}
		return "FULL"
	}
	if s.dsh != nil {
		if s.dsh.mode == "skills-only" {
			return "SKILLS_ONLY"
		}
		return "HOST_LIMITED"
	}
	if codexGlobal(s.options.Tool, s.options.Scope) && s.codex != nil && s.codex.mode == "skills-only" {
		return "SKILLS_ONLY"
	}
	if codexGlobal(s.options.Tool, s.options.Scope) && s.codex != nil && s.codex.mode == "native" {
		if s.codex.disabled {
			return "SKILLS_ONLY"
		}
		if !s.codex.trusted {
			return "PENDING_TRUST"
		}
	}
	if claudeGlobal(s.options.Tool, s.options.Scope) && s.claude != nil && s.claude.mode == "skills-only" {
		return "SKILLS_ONLY"
	}
	if s.options.Tool == "cursor" {
		return "PENDING_TRUST"
	}
	return "FULL"
}

// Original Git-exclude writes span the project's actual Git administration
// directory and require T49 coordination. This reports applicability only.
func cursorGitExclude(root string) string {
	for current := root; ; current = filepath.Dir(current) {
		_, err := os.Lstat(filepath.Join(current, ".git"))
		if err == nil {
			return "pending-machine-coordination"
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "unknown"
		}
		if filepath.Dir(current) == current {
			return "not-applicable"
		}
	}
}
