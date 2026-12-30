package installunit

import (
	"context"
	"errors"
	"io/fs"
	"slices"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func isMachineLinkAbsence(err error) bool {
	return errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrChanged) && !errors.Is(err, safeio.ErrFixedPending)
}

func validMachineRestoreLinks(entries []lifecycleLinkEntry, issued, before receipt, restore *machineRestore) bool {
	before.Links = append(slices.Clone(before.Links), restore.CodexAdoptedLinks...)
	if len(issued.Links) == 0 {
		if len(restore.RetiredSkillLinks) != 0 {
			return len(entries) == 0 && validMachineRetiredSkillLinks(restore.RetiredSkillLinks, before)
		}
		if len(entries) != 0 || len(before.Links) != len(restore.LinkToCopy) {
			return false
		}
		for _, link := range before.Links {
			if change := restore.linkToCopyAt(link.Path); change == nil || change.BeforeLink == nil || *change.BeforeLink != link {
				return false
			}
		}
		return true
	}
	if len(entries) > len(issued.Links) {
		return false
	}
	proofs := make(map[string]safeio.SymlinkProof, len(issued.Links))
	for _, proof := range issued.Links {
		proofs[proof.Path] = proof
	}
	prior := make(map[string]safeio.SymlinkProof, len(before.Links))
	for _, proof := range before.Links {
		if _, exists := proofs[proof.Path]; !exists {
			return false
		}
		prior[proof.Path] = proof
	}
	for _, entry := range entries {
		proof, ok := proofs[entry.Path]
		original, present := prior[entry.Path]
		if !ok || entry.Current == nil || *entry.Current != proof ||
			(entry.Previous != nil) != present || present && *entry.Previous != original {
			return false
		}
		delete(proofs, entry.Path)
	}
	return true
}

func (s *selected) checkMachineLinkRemovals(ctx context.Context, o *operation, issued, before receipt) error {
	recorded := make(map[string]lifecycleLinkEntry, len(o.LinkEntries))
	for _, entry := range o.LinkEntries {
		recorded[entry.Path] = entry
	}
	for _, proof := range issued.Links {
		if err := s.target.CheckSymlink(ctx, proof); err != nil {
			entry, owns := recorded[proof.Path]
			if owns && entry.Previous != nil && s.target.CheckSymlink(ctx, *entry.Previous) == nil {
				continue
			}
			if change := o.Proposal.MachineRestore.copyToLinkAt(proof.Path); owns && change != nil &&
				s.checkLifecycleCopyDirectory(ctx, before, change.Path, change.Path, change.BeforeDirectoryID) == nil {
				continue
			}
			_, currentErr := s.target.EntryMode(ctx, proof.Path)
			if !owns || !isMachineLinkAbsence(currentErr) {
				return err
			}
			if err := s.target.CheckSymlinkFile(ctx, proof, proof.Anchor); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *MachineParticipant) compensateLinks(ctx context.Context, o *operation) error {
	s := p.active
	prior := make(map[string]safeio.SymlinkProof, len(p.current.Links))
	for _, proof := range append(slices.Clone(p.current.Links), o.Proposal.MachineRestore.CodexAdoptedLinks...) {
		prior[proof.Path] = proof
	}
	recorded := make(map[string]bool, len(o.LinkEntries))
	for _, entry := range o.LinkEntries {
		recorded[entry.Path] = true
	}
	for _, proof := range p.after.Links {
		if err := s.checkMachineRestoreProgress(ctx, o); err != nil {
			return err
		}
		var before *safeio.SymlinkProof
		if original, found := prior[proof.Path]; found {
			if original == proof {
				continue
			}
			before = &original
		}
		if !recorded[proof.Path] {
			o.LinkEntries = append(o.LinkEntries, lifecycleLinkEntry{Path: proof.Path, Previous: before, Current: &proof})
			if err := s.saveOperation(ctx, o); err != nil {
				return err
			}
		}
		if change := o.Proposal.MachineRestore.copyToLinkAt(proof.Path); change != nil &&
			s.checkLifecycleCopyDirectory(ctx, p.current, change.Path, change.Path, change.BeforeDirectoryID) == nil {
			continue
		}
		if err := s.target.RestoreSymlink(ctx, before, proof); err != nil {
			return err
		}
		if err := checkpoint(ctx, s.options, "machine-compensation-after-link:"+proof.Path); err != nil {
			return err
		}
	}
	return nil
}
