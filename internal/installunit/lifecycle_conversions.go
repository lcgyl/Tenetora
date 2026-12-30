package installunit

import (
	"context"
	"errors"
	"path"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type lifecycleModeChange struct {
	Path, FromKind, ToKind, BeforeDirectoryID, BeforeQuarantine, AfterQuarantine string
	BeforeLink                                                                   *safeio.SymlinkProof
	CreatedDirectory                                                             *safeio.EmptyDirectoryProof `json:"created_directory,omitempty"`
}

func (s *selected) prepareLifecycleConversions(ctx context.Context, current receipt) error {
	s.modeChanges = nil
	s.lifecyclePrior = &current
	nativeRetirement := s.lifecycle == nil &&
		(claudeGlobal(s.options.Tool, s.options.Scope) && s.claude != nil && s.claude.mode == "native" && current.Claude == nil ||
			codexGlobal(s.options.Tool, s.options.Scope) && s.codex != nil && s.codex.mode == "native" && current.Codex == nil)
	if current.Revision == 0 || emptyRestoredLifecycle(current) ||
		s.lifecycle == nil && !nativeRetirement {
		return nil
	}
	priorView := s.marketplaceRecordView(current.Lifecycle, current.Claude, current.Codex)
	old := map[string]string{}
	if current.Lifecycle != nil {
		for _, item := range current.Lifecycle.Skills {
			old[item.Path] = item.Kind
		}
	} else {
		for _, name := range tenetora.LifecycleSkills() {
			old[path.Join(priorView.lifecycleBase(), name)] = "copy"
		}
	}
	links := map[string]safeio.SymlinkProof{}
	for _, proof := range current.Links {
		links[proof.Path] = proof
	}
	var desired []lifecycleSkillMode
	if s.lifecycle != nil {
		desired = s.lifecycle.Skills
	} else {
		for _, name := range tenetora.LifecycleSkills() {
			name = path.Join(priorView.lifecycleBase(), name)
			if old[name] == "symlink" {
				desired = append(desired, lifecycleSkillMode{Path: name, Kind: "retired"})
			}
		}
	}
	for _, item := range desired {
		if old[item.Path] == item.Kind {
			continue
		}
		change := lifecycleModeChange{Path: item.Path, FromKind: old[item.Path], ToKind: item.Kind}
		if change.FromKind == "copy" {
			directory, err := s.target.OpenDirectory(item.Path)
			if err != nil {
				return err
			}
			id, err := safeio.DirectoryIdentity(directory)
			_ = directory.Close()
			if err != nil {
				return err
			}
			change.BeforeDirectoryID = id
			if err := s.checkLifecycleCopyDirectory(ctx, current, item.Path, item.Path, id); err != nil {
				return err
			}
		} else if change.FromKind == "symlink" {
			proof, found := links[item.Path]
			if !found || s.target.CheckSymlink(ctx, proof) != nil {
				return ErrConflict
			}
			change.BeforeLink = &proof
		} else {
			return ErrConflict
		}
		s.modeChanges = append(s.modeChanges, change)
	}
	return nil
}

func emptyRestoredLifecycle(r receipt) bool {
	return r.MachineRestore != nil && len(r.Resources) == 0 && len(r.Links) == 0
}
func (s *selected) checkLifecycleCopyDirectory(ctx context.Context, prior receipt, original, selected, id string) error {
	directory, err := s.target.OpenDirectory(selected)
	if err != nil {
		return err
	}
	actual, err := safeio.DirectoryIdentity(directory)
	_ = directory.Close()
	if err != nil || actual != id {
		return ErrConflict
	}
	allowed := map[string]bool{}
	count := 0
	for _, proof := range prior.Resources {
		if path.Dir(proof.Path) != original {
			continue
		}
		count++
		moved := lifecycleRebaseProof(proof, original, selected)
		if proof.ParentID != id || s.target.CheckPublication(ctx, moved) != nil {
			return ErrConflict
		}
		allowed[path.Base(proof.Path)] = true
		allowed[path.Base(proof.Anchor)] = true
		allowed[path.Base(proof.Temporary)] = true
	}
	if count != 2 {
		return ErrConflict
	}
	entries, err := s.target.ReadDirBounded(ctx, selected, 8)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !allowed[entry.Name()] {
			return ErrConflict
		}
	}
	return nil
}
func lifecycleRebaseProof(proof safeio.PublicationProof, from, to string) safeio.PublicationProof {
	rebase := func(value string) string {
		if strings.HasPrefix(value, from+"/") {
			return to + strings.TrimPrefix(value, from)
		}
		return value
	}
	proof.Path = rebase(proof.Path)
	proof.Anchor = rebase(proof.Anchor)
	proof.Temporary = rebase(proof.Temporary)
	return proof
}
func (s *selected) modeChangeFor(pathName string) *lifecycleModeChange {
	for n := range s.modeChanges {
		if s.modeChanges[n].Path == pathName {
			return &s.modeChanges[n]
		}
	}
	return nil
}
func (s *selected) modeChangeSkipsDirectory(name string) bool {
	change := s.modeChangeFor(name)
	return change != nil && change.FromKind == "symlink" && change.ToKind == "copy"
}
func (s *selected) sealLifecycleChanges(id string) []lifecycleModeChange {
	changes := append([]lifecycleModeChange{}, s.modeChanges...)
	for n := range changes {
		changes[n].BeforeQuarantine = path.Join(path.Dir(changes[n].Path), ".tenetora-mode-before-"+id+"-"+path.Base(changes[n].Path))
		changes[n].AfterQuarantine = path.Join(path.Dir(changes[n].Path), ".tenetora-mode-after-"+id+"-"+path.Base(changes[n].Path))
	}
	return changes
}
func (s *selected) startLifecycleConversions(ctx context.Context, o *operation, current receipt) error {
	for n := range o.ModeChanges {
		change := &o.ModeChanges[n]
		if change.FromKind != "symlink" {
			continue
		}
		if change.BeforeLink == nil {
			return ErrConflict
		}
		if err := checkpoint(ctx, s.options, "before-mode-capture:"+change.Path); err != nil {
			return err
		}
		if err := s.target.CaptureSymlink(ctx, *change.BeforeLink, change.BeforeQuarantine); err != nil {
			return err
		}
		if err := checkpoint(ctx, s.options, "after-mode-capture:"+change.Path); err != nil {
			return err
		}
		if change.ToKind == "retired" {
			continue
		}
		proof, err := s.target.PublishEmptyDirectory(ctx, change.Path, change.BeforeLink.ParentID, func(proof safeio.EmptyDirectoryProof) error {
			change.CreatedDirectory = &proof
			return s.saveOperation(ctx, o)
		})
		if err != nil {
			return err
		}
		o.Directories = append(o.Directories, directory{Path: change.Path, NativeID: proof.NativeID, ParentID: proof.ParentID, CreationUnproven: true})
		if err := s.saveOperation(ctx, o); err != nil {
			return err
		}
	}
	return nil
}
func (s *selected) captureLifecycleCopyDirectories(ctx context.Context, o *operation, current receipt) error {
	for _, change := range o.ModeChanges {
		if change.FromKind != "copy" {
			continue
		}
		if err := s.checkLifecycleCopyDirectory(ctx, current, change.Path, change.Path, change.BeforeDirectoryID); err != nil {
			return err
		}
		directory, err := s.target.OpenDirectory(change.Path)
		if err != nil {
			return err
		}
		err = s.target.MoveDirectory(ctx, change.Path, change.BeforeQuarantine, directory)
		if err != nil {
			_ = directory.Close()
			return err
		}
		if err := s.checkLifecycleCopyDirectory(ctx, current, change.Path, change.BeforeQuarantine, change.BeforeDirectoryID); err != nil {
			restoreErr := s.target.MoveDirectory(ctx, change.BeforeQuarantine, change.Path, directory)
			_ = directory.Close()
			return errors.Join(ErrConflict, err, restoreErr)
		}
		_ = directory.Close()
		if err := checkpoint(ctx, s.options, "after-mode-capture:"+change.Path); err != nil {
			return err
		}
	}
	return nil
}
func (s *selected) modePriorProof(ctx context.Context, o *operation, proof safeio.PublicationProof) (safeio.PublicationProof, error) {
	for _, change := range o.ModeChanges {
		if change.FromKind == "copy" && strings.HasPrefix(proof.Path, change.Path+"/") {
			if _, err := s.target.EntryMode(ctx, change.BeforeQuarantine); err == nil {
				return lifecycleRebaseProof(proof, change.Path, change.BeforeQuarantine), nil
			} else if !recoveryInputMissing(err) {
				return proof, err
			}
		}
	}
	return proof, nil
}
func (s *selected) modeDirectoryPath(ctx context.Context, o *operation, name string) string {
	for _, change := range o.ModeChanges {
		if change.Path == name && change.CreatedDirectory != nil {
			if _, err := s.target.EntryMode(ctx, change.AfterQuarantine); err == nil {
				return change.AfterQuarantine
			}
		}
	}
	return name
}
func (s *selected) modeCleanupProof(ctx context.Context, o *operation, proof safeio.PublicationProof) safeio.PublicationProof {
	for _, change := range o.ModeChanges {
		if change.CreatedDirectory != nil && strings.HasPrefix(proof.Path, change.Path+"/") {
			if _, err := s.target.EntryMode(ctx, change.AfterQuarantine); err == nil {
				return lifecycleRebaseProof(proof, change.Path, change.AfterQuarantine)
			}
		}
	}
	return proof
}
func (s *selected) restoreLifecycleConversions(ctx context.Context, o *operation) error {
	for n := len(o.ModeChanges) - 1; n >= 0; n-- {
		change := o.ModeChanges[n]
		if change.FromKind == "copy" {
			moved, err := s.target.OpenDirectory(change.BeforeQuarantine)
			if recoveryInputMissing(err) {
				continue
			}
			if err != nil {
				return err
			}
			id, err := safeio.DirectoryIdentity(moved)
			if err != nil || id != change.BeforeDirectoryID {
				_ = moved.Close()
				return ErrRecovery
			}
			err = s.target.MoveDirectory(ctx, change.BeforeQuarantine, change.Path, moved)
			_ = moved.Close()
			if err != nil {
				return err
			}
		} else {
			if change.BeforeLink == nil {
				return ErrRecovery
			}
			if s.target.CheckSymlink(ctx, *change.BeforeLink) == nil {
				continue
			}
			if change.CreatedDirectory != nil {
				for _, name := range []string{change.Path, change.CreatedDirectory.Temporary} {
					directory, err := s.target.OpenDirectory(name)
					if recoveryInputMissing(err) {
						continue
					}
					if err != nil {
						return err
					}
					id, err := safeio.DirectoryIdentity(directory)
					if err != nil || id != change.CreatedDirectory.NativeID {
						_ = directory.Close()
						return ErrRecovery
					}
					err = s.target.MoveDirectory(ctx, name, change.AfterQuarantine, directory)
					_ = directory.Close()
					if err != nil {
						return err
					}
					break
				}
			}
			if s.target.CheckSymlink(ctx, *change.BeforeLink) == nil {
				continue
			}
			if err := s.target.RestoreCapturedSymlink(ctx, *change.BeforeLink, change.BeforeQuarantine); err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *selected) validateLifecycleChanges(o *operation, i intent) error {
	if len(o.PreviousReceipt) == 0 && len(o.ModeChanges) == 0 && len(i.ModeChanges) == 0 && i.CodexAdoption == nil {
		return nil
	}
	if len(o.ModeChanges) != len(i.ModeChanges) || len(o.ModeChanges) > 9 ||
		len(o.ModeChanges) != 0 && len(o.PreviousReceipt) == 0 && i.CodexAdoption == nil {
		return ErrConflict
	}
	prior, err := s.lifecycleConversionBefore(o.PreviousReceipt, i.CodexAdoption)
	if err != nil {
		return err
	}
	if emptyRestoredLifecycle(prior) {
		if len(o.ModeChanges) != 0 {
			return ErrConflict
		}
		return nil
	}
	if prior.Lifecycle == nil && i.Lifecycle == nil && len(o.ModeChanges) == 0 && len(i.ModeChanges) == 0 {
		return nil // Native/legacy records with no lifecycle topology retain their original path.
	}
	priorView := s.marketplaceRecordView(prior.Lifecycle, prior.Claude, prior.Codex)
	oldKinds := map[string]string{}
	if prior.Lifecycle == nil {
		for _, name := range tenetora.LifecycleSkills() {
			oldKinds[path.Join(priorView.lifecycleBase(), name)] = "copy"
		}
	} else {
		for _, item := range prior.Lifecycle.Skills {
			oldKinds[item.Path] = item.Kind
		}
	}
	newKinds := map[string]string{}
	if i.Lifecycle != nil {
		for _, item := range i.Lifecycle.Skills {
			newKinds[item.Path] = item.Kind
		}
	}
	if i.Lifecycle == nil && (claudeGlobal(s.options.Tool, s.options.Scope) && i.Claude != nil || codexGlobal(s.options.Tool, s.options.Scope) && i.Codex != nil) {
		// Native retirement removes only authenticated named files from copy
		// directories; those containers and foreign notes remain unchanged.
		for name, kind := range oldKinds {
			if kind == "copy" {
				newKinds[name] = kind
			} else if s.marketplaceNativeRetirement(i) {
				newKinds[name] = "retired"
			}
		}
	}
	priorLinks := map[string]safeio.SymlinkProof{}
	for _, p := range prior.Links {
		priorLinks[p.Path] = p
	}
	seen := map[string]bool{}
	for n, change := range o.ModeChanges {
		if seen[change.Path] || oldKinds[change.Path] != change.FromKind || newKinds[change.Path] != change.ToKind || change.FromKind == change.ToKind {
			return ErrConflict
		}
		seen[change.Path] = true
		if change.FromKind == "symlink" {
			p, ok := priorLinks[change.Path]
			if !ok || change.BeforeLink == nil || *change.BeforeLink != p {
				return ErrConflict
			}
		}
		if change.FromKind == "copy" {
			count := 0
			for _, p := range prior.Resources {
				if path.Dir(p.Path) == change.Path {
					count++
					if p.ParentID != change.BeforeDirectoryID {
						return ErrConflict
					}
				}
			}
			if count != 2 {
				return ErrConflict
			}
		}
		sealed := change
		sealed.CreatedDirectory = nil
		original := i.ModeChanges[n]
		if original.CreatedDirectory != nil || string(encode(sealed)) != string(encode(original)) || path.Dir(change.Path) != priorView.lifecycleBase() || change.BeforeQuarantine != path.Join(path.Dir(change.Path), ".tenetora-mode-before-"+o.ID+"-"+path.Base(change.Path)) || change.AfterQuarantine != path.Join(path.Dir(change.Path), ".tenetora-mode-after-"+o.ID+"-"+path.Base(change.Path)) {
			return ErrConflict
		}
		if change.FromKind == "copy" {
			if change.ToKind != "symlink" || !nativeIDPattern.MatchString(change.BeforeDirectoryID) || change.BeforeLink != nil {
				return ErrConflict
			}
		} else if change.FromKind == "symlink" {
			if change.ToKind != "copy" && change.ToKind != "retired" || change.BeforeLink == nil {
				return ErrConflict
			}
		} else {
			return ErrConflict
		}
		if proof := change.CreatedDirectory; proof != nil {
			if change.FromKind != "symlink" || change.ToKind == "retired" || proof.Path != change.Path || !nativeIDPattern.MatchString(proof.NativeID) || proof.ParentID != change.BeforeLink.ParentID || path.Dir(proof.Temporary) != path.Dir(change.Path) || !strings.HasPrefix(path.Base(proof.Temporary), ".tenetora-mode-dir-") || !idPattern.MatchString(strings.TrimPrefix(path.Base(proof.Temporary), ".tenetora-mode-dir-")) {
				return ErrConflict
			}
		}
	}
	// Every actual topology difference needs exactly one immutable witness.
	// A journal cannot omit a capture and still authorize the proposed shape.
	for name, kind := range oldKinds {
		if next, ok := newKinds[name]; !ok || (kind != next) != seen[name] {
			return ErrConflict
		}
	}
	return nil
}

// The new controller has its own receipt lineage. Only the lifecycle topology
// comes from the old unit authenticated by the adoption intent.
func (s *selected) lifecycleConversionBefore(raw []byte, adoption *codexAdoptionSpec) (receipt, error) {
	var before receipt
	if len(raw) != 0 {
		var err error
		before, err = s.decodeReceipt(raw)
		if err != nil || adoption == nil {
			return before, err
		}
		if !emptyRestoredLifecycle(before) {
			return receipt{}, ErrConflict
		}
	}
	if adoption == nil {
		return before, nil
	}
	if err := s.validateCodexAdoption(intent{CodexAdoption: adoption}); err != nil {
		return receipt{}, err
	}
	if err := strictjson.Decode(adoption.Receipt, &before); err != nil {
		return receipt{}, err
	}
	for n := range before.Lifecycle.Skills {
		skill := &before.Lifecycle.Skills[n]
		skill.Path = s.projectRelative(filepath.Join(adoption.Store, filepath.FromSlash(skill.Path)))
		if skill.Backing != "" {
			skill.Backing = s.projectRelative(filepath.Join(adoption.Store, filepath.FromSlash(skill.Backing)))
		}
	}
	before.Resources, before.Links = adoption.Before, adoption.Links
	return before, nil
}

func (s *selected) verifyLifecycleChangesBefore(ctx context.Context, o *operation, adoption *codexAdoptionSpec) error {
	if len(o.ModeChanges) == 0 {
		return nil
	}
	if len(o.PreviousReceipt) == 0 && adoption == nil {
		return ErrRecovery
	}
	prior, err := s.lifecycleConversionBefore(o.PreviousReceipt, adoption)
	if err != nil {
		return err
	}
	beforeLinks := map[string]safeio.SymlinkProof{}
	for _, proof := range prior.Links {
		beforeLinks[proof.Path] = proof
	}
	for _, change := range o.ModeChanges {
		if change.FromKind == "copy" {
			selected := change.Path
			if _, err := s.target.EntryMode(ctx, change.BeforeQuarantine); err == nil {
				selected = change.BeforeQuarantine
			} else if !recoveryInputMissing(err) {
				return err
			}
			if err := s.checkLifecycleCopyDirectory(ctx, prior, change.Path, selected, change.BeforeDirectoryID); err != nil {
				return err
			}
		} else {
			proof, present := beforeLinks[change.Path]
			if !present || change.BeforeLink == nil || proof != *change.BeforeLink {
				return ErrRecovery
			}
			if s.target.CheckSymlink(ctx, proof) != nil {
				if err := s.target.CheckSymlinkFile(ctx, proof, change.BeforeQuarantine); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
