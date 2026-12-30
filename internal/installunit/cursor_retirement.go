package installunit

import (
	"bytes"
	"context"
	"errors"
	"runtime"

	"github.com/lcgyl/tenetora/internal/cursorintegration"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func (s *selected) observeCursorRetirement(ctx context.Context, current receipt) error {
	if !s.options.PruneShadowed || current.Revision == 0 || runtimeRecordShadow(current.Runtime) {
		return ErrConflict
	}
	if s.cursor != nil {
		s.cursor.close()
	}
	c := &cursorInput{retiring: true}
	s.cursor = c
	var err error
	c.managed, err = s.cursorManagedFromReceipt(ctx, current)
	if err != nil {
		return err
	}
	c.raw, c.version, err = s.target.SelectInput(ctx, s.primaryRuntimePath(), maxFileBytes, safeio.InputAuthored)
	if err != nil {
		return err
	}
	facts, err := c.version.Facts()
	if err != nil {
		return err
	}
	c.mode = uint32(facts.Mode.Perm())
	merged, err := cursorintegration.RetireRecordedConfig(c.raw, c.managed)
	if err != nil {
		return errors.Join(ErrConflict, err)
	}
	if len(merged.JSON) > maxFileBytes {
		return ErrConflict
	}
	c.merged = merged.JSON
	return c.version.Check(ctx, s.target, s.primaryRuntimePath())
}
func (s *selected) cursorRetirementResource() *resource {
	if s.cursor == nil || !s.cursor.retiring {
		return nil
	}
	c := s.cursor
	return &resource{Path: s.primaryRuntimePath(), SHA256: digest(c.merged), Mode: c.mode, Content: c.merged}
}
func (s *selected) cursorRetiringPath(name string) bool {
	return s.cursorRetirementResource() != nil && s.cursorHooks(name)
}
func (s *selected) validateCursorRetirementIntent(i intent) error {
	if s.options.Tool != "cursor" || !runtimeRecordShadow(i.Runtime) || i.Revision <= 1 || i.PreviousReceiptSHA256 == "" || i.Cursor == nil || i.Cursor.Before == nil || i.Cursor.RetiredDocument == nil {
		return ErrConflict
	}
	c := i.Cursor
	r := c.RetiredDocument
	if cursorintegration.ValidateRecordedHooks(c.ManagedJSON, s.options.Homes.RuntimeHome, runtime.GOOS) != nil || len(c.ManagedJSON) > maxFileBytes || !s.cursorHooks(c.Before.Path) || !s.validProof(*c.Before, c.Before.Path) || r.Path != s.primaryRuntimePath() || !hashPattern.MatchString(r.SHA256) || r.Mode != c.Before.Mode || len(r.Content) != 0 {
		return ErrConflict
	}
	for _, resource := range i.Resources {
		if s.cursorHooks(resource.Path) {
			return ErrConflict
		}
	}
	return nil
}
func (s *selected) validateCursorRetirementBefore(ctx context.Context, i intent, previous receipt) error {
	if s.validateCursorRetirementIntent(i) != nil || previous.Revision == 0 || runtimeRecordShadow(previous.Runtime) {
		return ErrConflict
	}
	owned, err := s.cursorManagedFromReceipt(ctx, previous)
	if err != nil || !bytes.Equal(owned, i.Cursor.ManagedJSON) {
		return errors.Join(ErrConflict, err)
	}
	p := i.Cursor.Before
	if err := s.target.CheckPublicationFile(ctx, *p, p.Anchor); err != nil {
		return err
	}
	var before []byte
	if runtime.GOOS == "windows" {
		raw, input, err := s.selectWindowsPrivateProofInput(ctx, *p, p.Anchor)
		if err != nil {
			return err
		}
		defer input.Close()
		before = raw
		if err := input.Check(ctx, s.target, p.Anchor); err != nil {
			return err
		}
	} else {
		var err error
		before, err = s.target.ReadFile(p.Anchor, maxFileBytes)
		mode, modeErr := s.target.EntryKind(p.Anchor)
		if err != nil || modeErr != nil || digest(before) != p.SHA || uint32(mode.Perm()) != p.Mode {
			return errors.Join(ErrRecovery, err, modeErr)
		}
	}
	merged, err := cursorintegration.RetireRecordedConfig(before, owned)
	if err != nil || digest(merged.JSON) != i.Cursor.RetiredDocument.SHA256 {
		return errors.Join(ErrRecovery, err)
	}
	return nil
}
func (s *selected) postflightCursorRetirement(ctx context.Context, o *operation, i intent) error {
	if i.Cursor == nil || i.Cursor.RetiredDocument == nil {
		return nil
	}
	if s.validateCursorRetirementIntent(i) != nil {
		return ErrConflict
	}
	desired := i.Cursor.RetiredDocument
	var selected *safeio.PublicationProof
	for _, e := range o.Entries {
		if e.Path == desired.Path && e.Current != nil {
			if selected != nil {
				return ErrConflict
			}
			copy := *e.Current
			selected = &copy
		}
	}
	if selected == nil || o.Proposal.CursorRetirement == nil || *o.Proposal.CursorRetirement != *selected || selected.SHA != desired.SHA256 || selected.Mode != desired.Mode {
		return ErrConflict
	}
	// This is a transient authored replacement, not a resource owned by the
	// shadow receipt. It is checked exactly until its retained decision commits.
	return s.verifyReceiptResources(ctx, receipt{Resources: []safeio.PublicationProof{*selected}}, true)
}
