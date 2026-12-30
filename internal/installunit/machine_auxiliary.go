package installunit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func machineAuxiliaryPaths(ctx context.Context, o Options) ([]string, error) {
	if machineCodexProjectRoute(o) && o.Scope == "global" {
		project := filepath.Join(o.Root, ".codex")
		if inside(project, o.TargetRoot) || inside(o.TargetRoot, project) || inside(project, o.Homes.RuntimeHome) || inside(project, o.Homes.RegistryHome) {
			return nil, ErrConflict
		}
		if o.CodexSharedProject {
			// The project participant owns only .codex/skills. The global
			// producer observes the existing parent through its authored
			// config and Hook inputs and never replaces that directory.
			info, err := os.Lstat(project)
			if err != nil || !info.IsDir() {
				return nil, errors.Join(ErrConflict, err)
			}
			return nil, nil
		}
		return []string{project}, nil
	}
	if !zcodeGlobal(o.Tool, o.Scope) {
		return nil, nil
	}
	zcode, err := selectZcodePolicy(ctx, o)
	if err != nil {
		return nil, err
	}
	defer zcode.close()
	return zcodeMachineAuxiliaryPaths(o, zcode)
}

func zcodeMachineAuxiliaryPaths(o Options, zcode *zcodeInput) ([]string, error) {
	paths := []string{}
	for _, name := range []string{filepath.Dir(filepath.Dir(zcode.configPath)), zcode.cacheBase} {
		if inside(o.TargetRoot, name) {
			continue
		}
		if inside(name, o.TargetRoot) || inside(name, o.Homes.RuntimeHome) || inside(name, o.Homes.RegistryHome) {
			return nil, ErrConflict
		}
		if slices.ContainsFunc(paths, func(root string) bool { return inside(root, name) }) {
			continue
		}
		paths = slices.DeleteFunc(paths, func(root string) bool { return inside(name, root) })
		paths = append(paths, name)
	}
	slices.Sort(paths)
	return paths, nil
}

func captureMachineAuxiliary(ctx context.Context, o Options) (_ []*installcoord.Target, _ []installcoord.TargetFacts, returned error) {
	paths, err := machineAuxiliaryPaths(ctx, o)
	if err != nil || len(paths) == 0 {
		return nil, nil, err
	}
	targets := make([]*installcoord.Target, 0, len(paths))
	facts := make([]installcoord.TargetFacts, 0, len(paths))
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, closeMachineAuxiliary(targets))
		}
	}()
	for _, name := range paths {
		target, err := installcoord.Capture(ctx, name)
		if err != nil {
			return nil, nil, err
		}
		targets = append(targets, target)
		fact, err := target.Facts()
		if err != nil || fact.Path != name || !fact.Present && len(fact.Missing) != 1 {
			return nil, nil, errors.Join(ErrUnsupported, err)
		}
		facts = append(facts, fact)
	}
	return targets, facts, nil
}

func checkMachineAuxiliary(ctx context.Context, targets []*installcoord.Target, prepared map[*installcoord.Target]*installcoord.PreparedTarget, lease *installcoord.Lease) error {
	for _, target := range targets {
		var err error
		if lease != nil {
			err = lease.Covers(ctx, target)
		} else if after := prepared[target]; after != nil {
			err = after.Check(ctx)
		} else {
			err = target.Check(ctx)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func closeMachineAuxiliary(targets []*installcoord.Target) (err error) {
	for _, target := range targets {
		err = errors.Join(err, target.Close())
	}
	return err
}

func recaptureMachineAuxiliary(ctx context.Context, o Options, before []installcoord.TargetFacts, issued map[string]safeio.EmptyDirectoryProof) ([]*installcoord.Target, error) {
	targets, actual, err := captureMachineAuxiliary(ctx, o)
	if err != nil {
		return nil, err
	}
	fail := func(err error) ([]*installcoord.Target, error) {
		return nil, errors.Join(ErrConflict, err, closeMachineAuxiliary(targets))
	}
	if len(actual) != len(before) {
		return fail(nil)
	}
	seen := 0
	for n, original := range before {
		current := actual[n]
		proof, prepared := issued[original.Path]
		if !prepared {
			if !reflect.DeepEqual(current, original) {
				return fail(nil)
			}
			continue
		}
		seen++
		if original.Present || len(original.Missing) != 1 || original.Path != current.Path ||
			filepath.Join(original.Ancestor, original.Missing[0]) != original.Path ||
			proof.Path != original.Missing[0] || proof.ParentID != original.AncestorID ||
			!nativeIDPattern.MatchString(proof.NativeID) || !strings.HasPrefix(proof.Temporary, ".tenetora-mode-dir-") ||
			!idPattern.MatchString(strings.TrimPrefix(proof.Temporary, ".tenetora-mode-dir-")) {
			return fail(nil)
		}
		if !current.Present {
			if !reflect.DeepEqual(current, original) {
				return fail(nil)
			}
			continue
		}
		if current.TargetID != proof.NativeID {
			return fail(nil)
		}
		parent, err := installcoord.Capture(ctx, original.Ancestor)
		if err != nil {
			return fail(err)
		}
		facts, err := parent.Facts()
		err = errors.Join(err, parent.Close())
		if err != nil || !facts.Present || facts.Path != original.Ancestor || facts.TargetID != original.AncestorID {
			return fail(err)
		}
	}
	if seen != len(issued) {
		return fail(nil)
	}
	return targets, nil
}

// The public name is still absent. Only the issued private, empty stage can
// be removed, and only while its original parent and absent name are retained.
func settleMachineAuxiliaryStage(ctx context.Context, lease *installcoord.Lease, target *installcoord.Target, before installcoord.TargetFacts, proof safeio.EmptyDirectoryProof, checkMembership func(context.Context) error) (returned error) {
	stagePath := filepath.Join(before.Ancestor, proof.Temporary)
	defer func() {
		if returned != nil {
			returned = fmt.Errorf("ZCode auxiliary directory staging cleanup is unconfirmed at %s: %w", stagePath, errors.Join(ErrRecovery, returned))
		}
	}()
	store, err := safeio.Open(before.Ancestor)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	parent, err := store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	parentFacts, err := parent.Facts()
	if err != nil || store.Path() != before.Ancestor || parentFacts.NativeID != proof.ParentID {
		return errors.Join(ErrConflict, err)
	}
	check := func() error {
		return errors.Join(checkMembership(ctx), lease.Covers(ctx, target), parent.CheckDirectory(ctx, store, "."))
	}
	if err := check(); err != nil {
		return err
	}
	stage, err := store.RetainDirectory(ctx, proof.Temporary)
	if recoveryInputMissing(err) {
		return check()
	}
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, stage.Close()) }()
	id, err := safeio.DirectoryIdentity(stage)
	if err != nil || id != proof.NativeID {
		return errors.Join(ErrConflict, err)
	}
	if err := check(); err != nil {
		return err
	}
	if err := store.RemoveEmptyDirectory(ctx, proof.Temporary, stage); err != nil {
		return err
	}
	if _, err := store.EntryKind(proof.Temporary); !recoveryInputMissing(err) {
		return errors.Join(ErrConflict, err)
	}
	return check()
}
