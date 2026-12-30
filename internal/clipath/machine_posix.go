//go:build darwin || linux

package clipath

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func CaptureMachine(ctx context.Context, o Options) (_ MachineBefore, returned error) {
	s, err := selectInputs(ctx, o, false)
	if err != nil {
		return MachineBefore{}, err
	}
	defer func() { returned = errors.Join(returned, s.close()) }()
	if err := s.assessPending(ctx); err != nil {
		return MachineBefore{}, err
	}
	if err := s.selectProfile(ctx); err != nil {
		return MachineBefore{}, err
	}
	after, err := replaceBlock(s.raw, filepath.Join(s.o.Home, "bin"), s.kind)
	if err != nil {
		return MachineBefore{}, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return MachineBefore{}, err
	}
	before := MachineBefore{OperationID: hex.EncodeToString(nonce[:]), Home: s.o.Home, HomeID: s.homeID,
		UserHome: s.o.UserHome, UserID: s.userID, Profile: s.profile, Shell: s.kind, Mode: uint32(s.mode),
		BeforeSHA: digest(s.raw), AfterSHA: digest(after)}
	if s.input != nil {
		facts, err := s.input.Facts()
		if err != nil {
			return MachineBefore{}, err
		}
		before.NativeID = facts.NativeID
	}
	return before, s.matchMachineBefore(ctx, before)
}

func ConfigureMachine(ctx context.Context, before MachineBefore) (Result, error) {
	if !operationID.MatchString(before.OperationID) {
		return Result{}, ErrConflict
	}
	return configurePlatform(ctx, Options{Home: before.Home, UserHome: before.UserHome, Shell: before.Shell, machineBefore: &before})
}

func (s *selected) matchMachineBefore(ctx context.Context, before MachineBefore) error {
	if s.o.Home != before.Home || s.homeID != before.HomeID || s.o.UserHome != before.UserHome ||
		s.userID != before.UserID || s.profile != before.Profile || s.kind != before.Shell ||
		digest(s.raw) != before.BeforeSHA || uint32(s.mode) != before.Mode {
		return ErrConflict
	}
	if s.input == nil {
		if _, err := s.user.EntryKind(s.profile); before.NativeID != "" || !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(ErrConflict, err)
		}
		return s.check(ctx)
	}
	facts, err := s.input.Facts()
	if err != nil || facts.NativeID != before.NativeID {
		return errors.Join(ErrConflict, err)
	}
	return errors.Join(s.input.Check(ctx, s.user, s.profile), s.check(ctx))
}

func matchMachineOperation(before MachineBefore, v operation) error {
	if v.Format != operationFormat || v.ID != before.OperationID || v.Home != before.Home || v.HomeID != before.HomeID ||
		v.UserHome != before.UserHome || v.UserID != before.UserID || v.Profile != before.Profile ||
		v.Shell != before.Shell || v.BeforeSHA != before.BeforeSHA || v.AfterSHA != before.AfterSHA ||
		(v.Before == nil) != (before.NativeID == "") {
		return ErrConflict
	}
	if v.Before != nil && (v.Before.FileID != before.NativeID || v.Before.Mode != before.Mode) {
		return safeio.ErrChanged
	}
	return nil
}

func CompensateMachine(ctx context.Context, before MachineBefore) (_ Result, returned error) {
	o := Options{Home: before.Home, UserHome: before.UserHome, Shell: before.Shell}
	if !operationID.MatchString(before.OperationID) {
		return Result{}, ErrConflict
	}
	s, err := selectInputs(ctx, o, false)
	if err != nil {
		return Result{}, err
	}
	defer func() { returned = errors.Join(returned, s.close()) }()
	if _, err := s.home.EntryKind(stateBase); errors.Is(err, fs.ErrNotExist) {
		if err := s.selectProfile(ctx); err != nil {
			return Result{}, err
		}
		return s.result(), s.matchMachineBefore(ctx, before)
	} else if err != nil {
		return Result{}, err
	}
	s.unlock, err = s.home.LockExisting(ctx, stateBase+"/.lock")
	if errors.Is(err, fs.ErrNotExist) {
		if err := s.selectProfile(ctx); err != nil {
			return Result{}, err
		}
		return s.result(), s.matchMachineBefore(ctx, before)
	}
	if err != nil {
		return Result{}, err
	}
	if _, err := s.home.RecoverFixed(ctx, opPath(before.OperationID)); err != nil {
		return Result{}, err
	}
	v, w, err := s.readOp(ctx, before.OperationID)
	if errors.Is(err, fs.ErrNotExist) {
		if err := s.selectProfile(ctx); err != nil {
			return Result{}, err
		}
		return s.result(), s.matchMachineBefore(ctx, before)
	}
	if err != nil {
		return Result{}, err
	}
	defer func() { returned = errors.Join(returned, w.close()) }()
	if err := matchMachineOperation(before, v); err != nil {
		return Result{}, err
	}
	if v.Phase == "prepared" {
		r, err := s.recoverOp(ctx, &v, &w)
		if err != nil || v.Phase == "rolled-back" {
			return r, err
		}
	}
	return s.restoreOperation(ctx, &v, &w)
}

func ProjectMachine(ctx context.Context, before MachineBefore, result Result) (_ MachineProjection, returned error) {
	projection := MachineProjection{Before: before}
	if !result.Changed {
		return projection, projection.Check(ctx)
	}
	s, err := selectInputs(ctx, Options{Home: before.Home, UserHome: before.UserHome, Shell: before.Shell}, false)
	if err != nil {
		return projection, err
	}
	defer func() { returned = errors.Join(returned, s.close()) }()
	v, w, err := s.readOp(ctx, before.OperationID)
	if err != nil {
		return projection, err
	}
	defer func() { returned = errors.Join(returned, w.close()) }()
	if err := matchMachineOperation(before, v); err != nil || v.Phase != "committed" || v.After == nil {
		return projection, errors.Join(ErrRecovery, err)
	}
	projection.Publication = v.After
	return projection, projection.Check(ctx)
}

func (p MachineProjection) Check(ctx context.Context) (returned error) {
	before := p.Before
	user, err := safeio.Open(before.UserHome)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, user.Close()) }()
	meta, err := user.SelectMetadata(ctx, ".", safeio.MetadataOwnedDirectory)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, meta.Close()) }()
	facts, err := meta.Facts()
	if err != nil || facts.NativeID != before.UserID || user.Path() != before.UserHome {
		return errors.Join(ErrConflict, err)
	}
	if p.Publication != nil {
		if p.Publication.Path != before.Profile || p.Publication.SHA != before.AfterSHA || p.Publication.Mode != before.Mode {
			return ErrConflict
		}
		return user.CheckPublication(ctx, *p.Publication)
	}
	_, input, err := user.SelectInput(ctx, before.Profile, maxProfileBytes, safeio.InputAuthored)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	selected, err := input.Facts()
	if err != nil || selected.NativeID != before.NativeID || selected.SHA256 != before.BeforeSHA ||
		selected.SHA256 != before.AfterSHA || uint32(selected.Mode.Perm()) != before.Mode {
		return errors.Join(ErrConflict, err)
	}
	return input.Check(ctx, user, before.Profile)
}
