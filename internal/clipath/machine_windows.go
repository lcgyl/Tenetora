//go:build windows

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
	s, err := selectWindows(ctx, o, false, registryNamespace)
	if err != nil {
		return MachineBefore{}, err
	}
	defer func() { returned = errors.Join(returned, s.close()) }()
	if err := s.assessPending(ctx); err != nil {
		return MachineBefore{}, err
	}
	value, err := readRegistryValue(ctx, registryNamespace)
	if err != nil {
		return MachineBefore{}, err
	}
	after, err := wantedWindowsPATH(value, filepath.Join(s.o.Home, "bin"))
	if err != nil {
		return MachineBefore{}, err
	}
	user, err := safeio.WindowsCurrentPrincipal()
	if err != nil {
		return MachineBefore{}, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return MachineBefore{}, err
	}
	before := MachineBefore{OperationID: hex.EncodeToString(nonce[:]), Home: s.o.Home, HomeID: s.homeID,
		UserHome: s.o.UserHome, UserID: user, Profile: registryNamespace, Shell: "windows",
		BeforeSHA: digest(encode(value)), AfterSHA: digest(encode(after))}
	return before, s.check(ctx)
}

func wantedWindowsPATH(before registryValue, bin string) (registryValue, error) {
	text, err := before.text()
	if err != nil {
		return registryValue{}, err
	}
	if windowsPathHas(text, bin) {
		return before, nil
	}
	kind := uint32(regExpandSZ)
	if before.Exists {
		kind = before.Type
	}
	if text != "" {
		bin += ";" + text
	}
	return registryText(bin, kind)
}

func (s *windowsSelection) matchMachineRegistry(before MachineBefore, value registryValue, after bool) error {
	if err := checkMachineRegistryBinding(before); err != nil {
		return err
	}
	if s.o.Home != before.Home || s.homeID != before.HomeID || s.o.UserHome != before.UserHome || s.namespace != before.Profile {
		return ErrConflict
	}
	expected := before.BeforeSHA
	if after {
		expected = before.AfterSHA
	}
	if digest(encode(value)) != expected {
		return ErrConflict
	}
	return nil
}

func checkMachineRegistryBinding(before MachineBefore) error {
	if before.Profile != registryNamespace || before.Shell != "windows" ||
		!windowsOperationID.MatchString(before.OperationID) || before.NativeID != "" || before.Mode != 0 {
		return ErrConflict
	}
	user, err := safeio.WindowsCurrentPrincipal()
	if err != nil || user != before.UserID {
		return errors.Join(ErrConflict, err)
	}
	return nil
}

func ConfigureMachine(ctx context.Context, before MachineBefore) (Result, error) {
	if err := checkMachineRegistryBinding(before); err != nil {
		return Result{}, err
	}
	return configureWindows(ctx, Options{Home: before.Home, UserHome: before.UserHome, machineBefore: &before}, registryNamespace)
}

func CompensateMachine(ctx context.Context, before MachineBefore) (_ Result, returned error) {
	if err := checkMachineRegistryBinding(before); err != nil {
		return Result{}, err
	}
	options := Options{Home: before.Home, UserHome: before.UserHome, machineBefore: &before}
	s, err := selectWindows(ctx, options, false, registryNamespace)
	if err != nil {
		return Result{}, err
	}
	defer func() { returned = errors.Join(returned, s.close()) }()
	if s.o.Home != before.Home || s.homeID != before.HomeID || s.o.UserHome != before.UserHome {
		return Result{}, ErrConflict
	}
	if _, err := s.home.EntryKind(windowsOpPath(before.OperationID)); errors.Is(err, fs.ErrNotExist) &&
		!errors.Is(err, safeio.ErrFixedPending) && !errors.Is(err, safeio.ErrChanged) {
		value, err := readRegistryValue(ctx, registryNamespace)
		return s.result(), errors.Join(err, s.matchMachineRegistry(before, value, false))
	}
	return restoreWindows(ctx, options, before.OperationID, registryNamespace)
}

func ProjectMachine(ctx context.Context, before MachineBefore, result Result) (_ MachineProjection, returned error) {
	projection := MachineProjection{Before: before}
	if !result.Changed {
		return projection, projection.Check(ctx)
	}
	s, err := selectWindows(ctx, Options{Home: before.Home, UserHome: before.UserHome}, false, registryNamespace)
	if err != nil {
		return projection, err
	}
	defer func() { returned = errors.Join(returned, s.close()) }()
	v, w, err := s.read(ctx, before.OperationID)
	if err != nil {
		return projection, err
	}
	defer func() { returned = errors.Join(returned, w.close()) }()
	if v.Phase != "committed" || s.matchMachineRegistry(before, v.Before, false) != nil ||
		s.matchMachineRegistry(before, v.After, true) != nil {
		return projection, ErrRecovery
	}
	return projection, projection.Check(ctx)
}

func (p MachineProjection) Check(ctx context.Context) (returned error) {
	if p.Publication != nil {
		return ErrConflict
	}
	before := p.Before
	if err := checkMachineRegistryBinding(before); err != nil {
		return err
	}
	store, err := safeio.Open(before.Home)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	root, err := store.SelectMetadata(ctx, ".", safeio.MetadataPrivateOwned)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, root.Close()) }()
	facts, err := root.Facts()
	if err != nil || facts.NativeID != before.HomeID || store.Path() != before.Home {
		return errors.Join(ErrConflict, err)
	}
	value, err := readRegistryValue(ctx, registryNamespace)
	if err != nil || digest(encode(value)) != before.AfterSHA {
		return errors.Join(ErrConflict, err)
	}
	return root.CheckDirectory(ctx, store, ".")
}
