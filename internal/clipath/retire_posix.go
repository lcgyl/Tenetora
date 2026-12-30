//go:build darwin || linux

package clipath

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func removeExactBlock(raw []byte, bin, kind string) ([]byte, bool) {
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 ||
		bytes.Count(raw, []byte(StartMarker)) != 1 || bytes.Count(raw, []byte(EndMarker)) != 1 {
		return nil, false
	}
	for _, ending := range []string{"\n", "\r\n"} {
		block := managedBlock(bin, kind, ending)
		start := bytes.Index(raw, block)
		if start < 0 || start > 0 && raw[start-1] != '\n' {
			continue
		}
		after := raw[start+len(block):]
		if len(after) == 0 || after[0] == '\n' || bytes.HasPrefix(after, []byte("\r\n")) {
			return append(bytes.Clone(raw[:start]), after...), true
		}
	}
	return nil, false
}

func retireProfilesPlatform(ctx context.Context, o Options) (retirements []ProfileRetirement, returned error) {
	selected, err := selectInputs(ctx, o, !o.DryRun)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, selected.close()) }()
	selected.retiring = true
	if o.DryRun {
		err := selected.assessPending(ctx)
		if errors.Is(err, ErrRecovery) || errors.Is(err, safeio.ErrFixedPending) {
			return []ProfileRetirement{{Status: "recovery-required"}}, nil
		}
		if err != nil {
			return nil, err
		}
	} else if err := selected.recoverPending(ctx); err != nil {
		return append(selected.reconciledProfiles, ProfileRetirement{Status: "recovery-required"}), err
	}
	retirements = append(retirements, selected.reconciledProfiles...)
	for _, kind := range []string{"bash", "zsh", "fish"} {
		selected.kind, selected.profile = kind, profileRelative(kind)
		retirement, err := selected.retireProfile(ctx)
		if retirement.Status != "" {
			retirements = append(retirements, retirement)
		}
		if err := errors.Join(err, selected.closeProfile()); err != nil {
			return retirements, err
		}
	}
	return retirements, selected.check(ctx)
}

func (s *selected) retireProfile(ctx context.Context) (ProfileRetirement, error) {
	result := ProfileRetirement{Profile: filepath.Join(s.o.UserHome, filepath.FromSlash(s.profile))}
	if err := s.selectProfile(ctx); err != nil {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		result.Status = "preserved"
		return result, nil
	}
	if s.input == nil {
		return result, nil
	}
	after, exact := removeExactBlock(s.raw, filepath.Join(s.o.Home, "bin"), s.kind)
	if !exact {
		if bytes.Contains(s.raw, []byte(StartMarker)) || bytes.Contains(s.raw, []byte(EndMarker)) {
			result.Status = "preserved"
		}
		return result, nil
	}
	s.after = after
	if original, matched, err := s.originalUnchangedProfile(ctx, s.raw, s.input); err != nil {
		return result, err
	} else if matched {
		s.after = original
	}
	if s.o.DryRun {
		result.Status = "planned"
		return result, s.input.Check(ctx, s.user, s.profile)
	}
	update := s.result()
	update.Changed = true
	update, err := s.publishProfile(ctx, update)
	if update.RecoveryRequired {
		result.Status = "recovery-required"
	} else if err == nil && update.Published && update.Durable {
		result.Status = "removed"
	} else {
		result.Status = "preserved"
	}
	return result, err
}

// An existing PATH journal records a source and proposal, but their semantic
// relation is part of the retirement domain. Secure recovery requires that
// the recorded proposal equals removal of the selected home's exact block.
func (s *selected) checkProfileRetirement(ctx context.Context, operation operation) (returned error) {
	raw, anchor, err := s.user.SelectPublicationAnchorInput(ctx, *operation.Before, maxProfileBytes)
	if err != nil {
		return errors.Join(ErrRecovery, err)
	}
	defer func() { returned = errors.Join(returned, anchor.Close()) }()
	after, exact := removeExactBlock(raw, filepath.Join(s.o.Home, "bin"), operation.Shell)
	if exact && digest(after) == operation.AfterSHA {
		return nil
	}
	original, matched, err := s.originalUnchangedProfile(ctx, raw, anchor)
	if err != nil || !exact || !matched || digest(original) != operation.AfterSHA {
		return errors.Join(ErrRecovery, ErrConflict, err)
	}
	return nil
}

// An exact committed configuration can identify the separators it added.
// For edited or manually authored profiles only the managed block is removed.
func (s *selected) originalUnchangedProfile(ctx context.Context, current []byte, input *safeio.InputVersion) ([]byte, bool, error) {
	facts, err := input.Facts()
	if err != nil {
		return nil, false, err
	}
	entries, err := s.home.ReadDirBounded(ctx, stateBase, 1025)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if len(entries) > 1024 {
		return nil, false, ErrConflict
	}
	for _, entry := range entries {
		if entry.Name() == ".lock" {
			continue
		}
		v, selected, err := s.readOp(ctx, entry.Name())
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, false, err
		}
		if err := selected.close(); err != nil {
			return nil, false, err
		}
		if v.Format != operationFormat || v.Phase != "committed" || v.Profile != s.profile || v.Shell != s.kind ||
			v.Before == nil || v.After.FileID != facts.NativeID || v.After.SHA != facts.SHA256 || v.After.Mode != uint32(facts.Mode.Perm()) {
			continue
		}
		configured, issued, err := s.user.SelectPublicationAnchorInput(ctx, *v.After, maxProfileBytes)
		if err != nil {
			return nil, false, ctx.Err()
		}
		if err := issued.Close(); err != nil {
			return nil, false, err
		}
		if !bytes.Equal(configured, current) {
			continue
		}
		original, before, err := s.user.SelectPublicationAnchorInput(ctx, *v.Before, maxProfileBytes)
		if err != nil {
			return nil, false, ctx.Err()
		}
		if err := before.Close(); err != nil {
			return nil, false, err
		}
		if bytes.Contains(original, []byte(StartMarker)) || bytes.Contains(original, []byte(EndMarker)) {
			continue
		}
		if reproduced, err := replaceBlock(original, filepath.Join(s.o.Home, "bin"), s.kind); err == nil && bytes.Equal(reproduced, current) {
			return original, true, nil
		}
	}
	return nil, false, ctx.Err()
}

func recoverFlatProfileRetirementsPlatform(ctx context.Context, o Options) (retirements []ProfileRetirement, returned error) {
	s, err := selectInputs(ctx, o, false)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, s.close()) }()
	if filepath.Dir(s.o.Home) != s.o.UserHome {
		return nil, nil
	}
	s.unlock, err = s.home.LockExisting(ctx, stateBase+"/.lock")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	entries, err := s.home.ReadDirBounded(ctx, stateBase, 1025)
	if err != nil {
		return nil, err
	}
	if len(entries) > 1024 {
		return nil, ErrConflict
	}
	for _, entry := range entries {
		if !entry.IsDir() || !operationID.MatchString(entry.Name()) {
			continue
		}
		v, w, err := s.readOp(ctx, entry.Name())
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return retirements, err
		}
		if v.Format != retirementFormat || v.Phase != "prepared" || v.After == nil || filepath.Base(v.Profile) != v.Profile {
			if err := w.close(); err != nil {
				return retirements, err
			}
			continue
		}
		pending, err := s.user.PendingFixedPublication(ctx, v.Profile)
		if err != nil || !pending {
			if err := errors.Join(err, w.close()); err != nil {
				return retirements, err
			}
			continue
		}
		s.kind, s.profile = v.Shell, v.Profile
		value, err := s.recoverOp(ctx, &v, &w)
		if err := errors.Join(err, w.close()); err != nil {
			return append(retirements, ProfileRetirement{Profile: value.Profile, Status: "recovery-required"}), err
		}
		status := "removed"
		if value.Status == "rolled-back" {
			status = "pending-removal"
		}
		retirements = append(retirements, ProfileRetirement{Profile: value.Profile, Status: status})
	}
	return retirements, nil
}
