//go:build windows

package nativeinstall

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/safeio"
	"io/fs"
	"reflect"
	"strings"
)

// Every admitted execution/control artifact below comes from the original
// owner's recorded proof. Auxiliary mutable data keeps its existing domain
// boundary and never supplies file or cleanup authority.
func checkWindowsCurrentPending(ctx context.Context, s *safeio.Store, publication FreshPublication, state windowsCurrentStoreState, b Bundle) error {
	return checkWindowsCurrentPendingInventory(ctx, s, publication, state, func(proof safeio.WindowsImmutableReleaseProof) error {
		return s.CheckWindowsImmutableReleasePrefix(ctx, windowsCurrentImage(b), proof)
	})
}

func checkWindowsCurrentPendingInventory(ctx context.Context, s *safeio.Store, publication FreshPublication, state windowsCurrentStoreState, checkPendingVersion func(safeio.WindowsImmutableReleaseProof) error) error {
	return checkWindowsCurrentControlInventory(ctx, s, publication, state, checkPendingVersion, false)
}

func checkWindowsCurrentControlInventory(ctx context.Context, s *safeio.Store, publication FreshPublication, state windowsCurrentStoreState, checkPendingVersion func(safeio.WindowsImmutableReleaseProof) error, unpublished bool) error {
	allowed := map[string]string{"releases": "directory", "state": "directory", "state/go-v1": "directory", "state/go-v1/release-store": "directory", StoreLockPath: "file"}
	addPublication := func(p *safeio.PublicationProof) error {
		if p == nil {
			return nil
		}
		check := s.CheckPublication(ctx, *p)
		if unpublished {
			if _, err := s.EntryKind(p.Path); errors.Is(err, fs.ErrNotExist) {
				check = s.CheckPublicationFile(ctx, *p, p.Anchor)
			}
		}
		if err := check; err != nil {
			return err
		}
		allowed[p.Path] = "file"
		allowed[p.Anchor] = "file"
		if _, err := s.EntryMode(ctx, p.Temporary); err == nil {
			if err := s.CheckPublicationFile(ctx, *p, p.Temporary); err != nil {
				return err
			}
			allowed[p.Temporary] = "file"
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	for _, p := range []*safeio.PublicationProof{publication.Descriptor, publication.Receipt} {
		if err := addPublication(p); err != nil {
			return err
		}
	}
	if publication.Journal != nil {
		ref := *publication.Journal
		allowed[ref.HeaderProof.Path] = "file"
		allowed[ref.HeaderProof.Anchor] = "file"
		// An interrupted initial publication can retain its exact original temp.
		if _, err := s.EntryMode(ctx, ref.HeaderProof.Temporary); err == nil {
			metadata, err := s.SelectMetadata(ctx, ref.HeaderProof.Temporary, safeio.MetadataPrivateOwned)
			if err != nil {
				return err
			}
			facts, fe := metadata.Facts()
			ce := metadata.Check(ctx, s, ref.HeaderProof.Temporary)
			closeErr := metadata.Close()
			if fe != nil || ce != nil || closeErr != nil || facts.NativeID != ref.HeaderProof.FileID || facts.Kind != "file" {
				return errors.Join(safeio.ErrChanged, fe, ce, closeErr)
			}
			allowed[ref.HeaderProof.Temporary] = "file"
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	versions := map[string]bool{}
	if err := addWindowsCurrentCleanupInventory(ctx, s, state, allowed); err != nil {
		return err
	}
	addVersion := func(proof safeio.WindowsImmutableReleaseProof, check func() error) error {
		if versions[proof.ReleaseID] {
			return safeio.ErrChanged
		}
		versions[proof.ReleaseID] = true
		if err := check(); err != nil {
			return err
		}
		base := "releases/" + proof.ReleaseID
		for index, node := range proof.Nodes {
			path := base
			if node.Path != "" {
				path += "/" + node.Path
			}
			kind := "file"
			if index < 2 {
				kind = "directory"
			}
			allowed[path] = kind
		}
		return nil
	}
	for _, proof := range state.Releases {
		if state.Cleanup != nil && state.Cleanup.Moved && reflect.DeepEqual(state.Cleanup.Version, proof) {
			if versions[proof.ReleaseID] {
				return safeio.ErrChanged
			}
			versions[proof.ReleaseID] = true
			continue
		}
		old, err := readStoredRelease(ctx, s, proof.ReleaseID)
		if err != nil {
			return err
		}
		if err := addVersion(proof, func() error { return s.CheckWindowsImmutableRelease(ctx, windowsCurrentImage(old), proof) }); err != nil {
			return err
		}
	}
	if state.Pending != nil && state.Pending.Stage != nil {
		stage := *state.Pending.Stage
		if state.Pending.Version != nil || stage.Version.ReleaseID != state.Pending.Source.ReleaseID || stage.Version.ManifestSHA256 != state.Pending.Source.ManifestSHA256 || stage.Version.HomeID != state.RootID {
			return safeio.ErrChanged
		}
		published, err := s.CheckWindowsImmutableReleaseStage(ctx, stage)
		if err != nil {
			return err
		}
		if published {
			if err := addVersion(stage.Version, func() error { return nil }); err != nil {
				return err
			}
		}
	}
	if state.Pending != nil && state.Pending.Version != nil {
		proof := *state.Pending.Version
		// A rollback may select a previously committed original version. A
		// repeated locator must carry precisely that same original checkpoint.
		if versions[proof.ReleaseID] {
			matched := false
			for _, old := range state.Releases {
				if old.ReleaseID == proof.ReleaseID {
					matched = reflect.DeepEqual(old, proof)
				}
			}
			if !matched {
				return safeio.ErrChanged
			}
		} else if err := addVersion(proof, func() error { return checkPendingVersion(proof) }); err != nil {
			return err
		}
	}
	links := map[string]string{}
	if state.Pending != nil {
		for _, item := range []struct {
			name             string
			stage            *safeio.WindowsCurrentJunctionStageProof
			prepared, active *safeio.SymlinkProof
		}{
			{"current", state.Pending.CurrentStage, state.Pending.Current, nil},
			{"source", state.Pending.SourceAliasStage, state.Pending.SourceAlias, state.Source},
			{"bin", state.Pending.BinStage, state.Pending.Bin, state.Bin},
		} {
			if item.stage == nil {
				continue
			}
			p := *item.stage
			if state.Pending.Stage != nil || state.Pending.Version == nil || len(state.Pending.Version.Nodes) != 4 || item.prepared != nil || item.active != nil || p.Proof.Path != item.name || p.Proof.Root != s.Fingerprint() || p.Proof.ParentID != state.RootID {
				return safeio.ErrChanged
			}
			target, targetID := "releases/"+state.Pending.Source.ReleaseID, state.Pending.Version.Nodes[0].ID
			if item.name != "current" {
				if state.Pending.Current == nil || s.CheckSymlink(ctx, *state.Pending.Current) != nil {
					return safeio.ErrChanged
				}
				target, targetID = "current", state.RootID
				if item.name == "bin" {
					target = "current/bin"
				}
			}
			if p.Proof.TargetRoot != target || p.Proof.TargetID != targetID {
				return safeio.ErrChanged
			}
			linkHere, anchorHere, err := s.CheckWindowsCurrentJunctionStage(ctx, p)
			if err != nil {
				return err
			}
			if linkHere {
				links[p.Proof.Temporary] = p.Proof.FileID
				allowed[p.Proof.Temporary] = "link"
			}
			if anchorHere {
				allowed[p.Proof.Anchor] = "file"
			}
		}
	}
	addLink := func(p *safeio.SymlinkProof, locations []string) error {
		if p == nil {
			return nil
		}
		found := false
		for _, name := range locations {
			if _, err := s.EntryMode(ctx, name); errors.Is(err, fs.ErrNotExist) {
				continue
			} else if err != nil {
				return err
			}
			if err := s.CheckSymlinkFile(ctx, *p, name); err != nil {
				return err
			}
			if old, exists := links[name]; exists && old != p.FileID {
				return safeio.ErrChanged
			}
			links[name] = p.FileID
			allowed[name] = "link"
			found = true
		}
		if !found {
			return safeio.ErrChanged
		}
		allowed[p.Anchor] = "file"
		return nil
	}
	for index := range state.History {
		proof := state.History[index]
		locations := []string{proof.Path}
		if index < len(state.History)-1 {
			locations = []string{state.History[index+1].PreviousTemporary}
		}
		if index == len(state.History)-1 && state.Pending != nil && state.Pending.Current != nil {
			// One original old current is either still public or at its recorded
			// capture. Ignore a public name only when it is the proven new current.
			locations = []string{state.Pending.Current.PreviousTemporary}
			if s.CheckSymlinkFile(ctx, proof, proof.Path) == nil {
				locations = []string{proof.Path}
			}
		}
		if err := addLink(&proof, locations); err != nil {
			return err
		}
	}
	for _, p := range []*safeio.SymlinkProof{state.Bin, state.Source} {
		if p != nil {
			if err := addLink(p, []string{p.Path}); err != nil {
				return err
			}
		}
	}
	if state.Pending != nil {
		for _, p := range []*safeio.SymlinkProof{state.Pending.Current, state.Pending.Bin, state.Pending.SourceAlias} {
			if p == nil {
				continue
			}
			locations := []string{p.Temporary}
			if s.CheckSymlinkFile(ctx, *p, p.Path) == nil {
				locations = []string{p.Path}
			}
			if err := addLink(p, locations); err != nil {
				return err
			}
		}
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
				name = dir + "/" + name
			}
			kind, known := allowed[name]
			auxiliaryDir, _, aux := auxiliaryEntryPath(name, entry.IsDir())
			if !known && !aux {
				return errors.New("unrecorded native current inventory: " + name)
			}
			if kind == "link" {
				if _, ok := links[name]; !ok {
					return safeio.ErrChanged
				}
				continue
			}
			metadata, err := s.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
			if err != nil {
				return err
			}
			facts, fe := metadata.Facts()
			ce := metadata.Check(ctx, s, name)
			closeErr := metadata.Close()
			if fe != nil || ce != nil || closeErr != nil || !facts.OwnerVerified {
				return errors.Join(safeio.ErrChanged, fe, ce, closeErr)
			}
			directory := kind == "directory"
			if !known {
				directory = auxiliaryDir
			}
			if (facts.Kind == "directory") != directory {
				return safeio.ErrChanged
			}
			if directory {
				if err := walk(name); err != nil {
					return err
				}
			}
		}
		return ctx.Err()
	}
	if err := walk("."); err != nil {
		return err
	}
	if state.Pending != nil {
		for _, stage := range []*safeio.WindowsCurrentJunctionStageProof{state.Pending.CurrentStage, state.Pending.SourceAliasStage, state.Pending.BinStage} {
			if stage != nil {
				if _, _, err := s.CheckWindowsCurrentJunctionStage(ctx, *stage); err != nil {
					return err
				}
			}
		}
	}
	// No prefix exemptions exist for pending immutable versions.
	for name := range allowed {
		if strings.HasPrefix(name, "releases/") && strings.Contains(name, ".tenetora-release-stage-") {
			return safeio.ErrChanged
		}
	}
	return nil
}
