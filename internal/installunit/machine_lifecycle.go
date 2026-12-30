package installunit

import (
	"context"
	"path"
	"slices"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func (s *selected) machineCopyToLink(current receipt) bool {
	if s.lifecycle == nil || len(s.lifecycle.Skills) != 9 || len(current.Resources) == 0 ||
		!allLifecycleCopies(current.Lifecycle) || len(current.Links) != 0 || s.options.Mode != "symlink" {
		return false
	}
	return !slices.ContainsFunc(s.lifecycle.Skills, func(skill lifecycleSkillMode) bool {
		return skill.Kind != "symlink"
	})
}

func validMachineCopyToLink(changes []lifecycleModeChange) bool {
	return len(changes) == 9 && !slices.ContainsFunc(changes, func(change lifecycleModeChange) bool {
		return change.FromKind != "copy" || change.ToKind != "symlink" ||
			change.BeforeLink != nil || change.CreatedDirectory != nil
	})
}

func (s *selected) machineLinkToCopy(current receipt) bool {
	if s.lifecycle == nil || current.Lifecycle == nil || len(s.lifecycle.Skills) != 9 ||
		len(current.Lifecycle.Skills) != 9 || len(current.Links) != 9 || s.options.Mode != "copy" {
		return false
	}
	for n, old := range current.Lifecycle.Skills {
		if old.Path != s.lifecycle.Skills[n].Path || old.Kind != "symlink" || s.lifecycle.Skills[n].Kind != "copy" {
			return false
		}
	}
	return true
}

func validMachineLinkToCopy(changes []lifecycleModeChange, issued receipt) bool {
	if len(changes) != 9 {
		return false
	}
	for _, change := range changes {
		proof := change.CreatedDirectory
		if change.FromKind != "symlink" || change.ToKind != "copy" || change.BeforeLink == nil || proof == nil {
			return false
		}
		matched := 0
		for _, published := range issued.Resources {
			if path.Dir(published.Path) == change.Path {
				if published.ParentID != proof.NativeID {
					return false
				}
				matched++
			}
		}
		if matched != 2 {
			return false
		}
	}
	return true
}

func validMachineRetiredSkillLinks(changes []lifecycleModeChange, before receipt) bool {
	if len(changes) == 0 || len(changes) != len(before.Links) {
		return false
	}
	for _, change := range changes {
		if change.FromKind != "symlink" || change.ToKind != "retired" || change.BeforeLink == nil ||
			change.CreatedDirectory != nil || !slices.Contains(before.Links, *change.BeforeLink) {
			return false
		}
	}
	return true
}

func retiredSkillBacking(changes []lifecycleModeChange, name string) bool {
	for _, change := range changes {
		if change.ToKind == "retired" && change.BeforeLink != nil && path.Dir(name) == change.BeforeLink.TargetRoot {
			return true
		}
	}
	return false
}

func (m *machineRestore) copyToLinkAt(name string) *lifecycleModeChange {
	for n := range m.CopyToLink {
		if m.CopyToLink[n].Path == name {
			return &m.CopyToLink[n]
		}
	}
	return nil
}

func (m *machineRestore) copyToLinkProofName(proofPath string) bool {
	return m.copyToLinkAt(path.Dir(proofPath)) != nil
}

func (m *machineRestore) linkToCopyAt(name string) *lifecycleModeChange {
	for n := range m.LinkToCopy {
		if m.LinkToCopy[n].Path == name {
			return &m.LinkToCopy[n]
		}
	}
	return nil
}

// A reverse step can move the issued copy directory out of the way before
// the original link is restored. Keep checking exact proofs in that directory.
func (s *selected) machineCopyNamespace(ctx context.Context, m *machineRestore, name string) (string, error) {
	change := m.linkToCopyAt(name)
	if change == nil {
		return name, nil
	}
	_, err := s.target.EntryMode(ctx, change.AfterQuarantine)
	if err == nil {
		return change.AfterQuarantine, nil
	}
	if recoveryInputMissing(err) {
		return name, nil
	}
	return "", err
}

func (s *selected) machineIssuedCopyProof(ctx context.Context, m *machineRestore, proof safeio.PublicationProof) (safeio.PublicationProof, error) {
	from := path.Dir(proof.Path)
	to, err := s.machineCopyNamespace(ctx, m, from)
	if err != nil {
		return proof, err
	}
	return lifecycleRebaseProof(proof, from, to), nil
}
