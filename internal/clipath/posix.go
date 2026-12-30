//go:build darwin || linux

package clipath

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"path"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const operationFormat = "tenetora-cli-path-operation-v1"
const retirementFormat = "tenetora-cli-path-retirement-v1"

var operationID = lazypattern.New(`^[a-f0-9]{32}$`)
var digestID = lazypattern.New(`^[a-f0-9]{64}$`)

type operation struct {
	Format    string                   `json:"format"`
	ID        string                   `json:"id"`
	Home      string                   `json:"home"`
	HomeID    string                   `json:"home_id"`
	UserHome  string                   `json:"user_home"`
	UserID    string                   `json:"user_id"`
	Profile   string                   `json:"profile"`
	Shell     string                   `json:"shell"`
	Phase     string                   `json:"phase"`
	BeforeSHA string                   `json:"before_sha256"`
	AfterSHA  string                   `json:"after_sha256"`
	Before    *safeio.PublicationProof `json:"before,omitempty"`
	After     *safeio.PublicationProof `json:"after,omitempty"`
	Removal   *safeio.RemovalProof     `json:"removal,omitempty"`
}
type wire struct {
	raw     []byte
	version *safeio.InputVersion
}

func (w *wire) close() error {
	if w == nil || w.version == nil {
		return nil
	}
	return w.version.Close()
}

type selected struct {
	o                  Options
	home, user         *safeio.Store
	homeRoot, userRoot *safeio.MetadataVersion
	report             installownership.Report
	profile            string
	kind               string
	homeID, userID     string
	input              *safeio.InputVersion
	inputMetadata      *safeio.MetadataVersion
	raw, after         []byte
	mode               fs.FileMode
	unlock             func() error
	retiring           bool
	reconciledProfiles []ProfileRetirement
}

func (s *selected) closeProfile() (err error) {
	if s.input != nil {
		err = errors.Join(err, s.input.Close())
		s.input = nil
	}
	if s.inputMetadata != nil {
		err = errors.Join(err, s.inputMetadata.Close())
		s.inputMetadata = nil
	}
	s.raw, s.after, s.mode = nil, nil, 0600
	return err
}

func (s *selected) close() (err error) {
	err = s.closeProfile()
	if s.unlock != nil {
		err = errors.Join(err, s.unlock())
	}
	if s.userRoot != nil {
		err = errors.Join(err, s.userRoot.Close())
	}
	if s.homeRoot != nil {
		err = errors.Join(err, s.homeRoot.Close())
	}
	err = errors.Join(err, s.report.Close())
	if s.user != nil {
		err = errors.Join(err, s.user.Close())
	}
	if s.home != nil {
		err = errors.Join(err, s.home.Close())
	}
	return err
}
func selectInputs(ctx context.Context, o Options, write bool) (out *selected, returned error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h, err := installregistry.NormalizePath(o.Home, "")
	if err != nil || h == filepath.Dir(h) {
		return nil, ErrConflict
	}
	u, err := installregistry.NormalizePath(o.UserHome, "")
	if err != nil || u == filepath.Dir(u) || u == h {
		return nil, ErrConflict
	}
	o.Home, o.UserHome = h, u
	s := &selected{o: o, kind: shellKind(o.Shell), mode: 0600}
	s.profile = profileRelative(s.kind)
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, s.close())
		}
	}()
	initial, err := installownership.Inspect(ctx, installownership.Options{Home: h})
	if err != nil {
		return nil, err
	}
	if !initial.RuntimeResourcesVerified || initial.Identity == nil || !initial.Identity.CurrentPlatform {
		initial.Close()
		return nil, errors.New("PATH requires a verified current-platform native runtime")
	}
	initial.Close()
	s.home, err = safeio.Open(h)
	if err != nil {
		return nil, err
	}
	s.user, err = safeio.Open(u)
	if err != nil {
		return nil, err
	}
	s.homeRoot, err = s.home.SelectMetadata(ctx, ".", safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	s.userRoot, err = s.user.SelectMetadata(ctx, ".", safeio.MetadataOwnedDirectory)
	if err != nil {
		return nil, err
	}
	hf, err := s.homeRoot.Facts()
	if err != nil {
		return nil, err
	}
	uf, err := s.userRoot.Facts()
	if err != nil {
		return nil, err
	}
	s.homeID, s.userID = hf.NativeID, uf.NativeID
	if write {
		if err := s.home.EnsureDirectory(ctx, stateBase); err != nil {
			return nil, err
		}
		s.unlock, err = s.home.Lock(ctx, stateBase+"/.lock")
		if err != nil {
			return nil, err
		}
	}
	// Capture the retained runtime view after our own allowed control container
	// exists. Subsequent opaque path journals are not executable resources.
	s.report, err = installownership.Inspect(ctx, installownership.Options{Home: h})
	if err != nil {
		return nil, err
	}
	if !s.report.RuntimeResourcesVerified || s.report.Identity == nil || !s.report.Identity.CurrentPlatform {
		return nil, ErrConflict
	}
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	return s, nil
}
func (s *selected) check(ctx context.Context) error {
	if err := s.homeRoot.CheckDirectory(ctx, s.home, "."); err != nil {
		return err
	}
	if err := s.userRoot.CheckDirectory(ctx, s.user, "."); err != nil {
		return err
	}
	now, err := installownership.Revalidate(ctx, installownership.Options{Home: s.o.Home}, s.report.Snapshot)
	if err != nil {
		return err
	}
	return now.Close()
}
func (s *selected) result() Result {
	return Result{Format: Format, Home: s.o.Home, Profile: filepath.Join(s.o.UserHome, filepath.FromSlash(s.profile)), Shell: s.kind, Command: filepath.Join(s.o.Home, "bin/tenetora"), DryRun: s.o.DryRun, ParentShellReloadRequired: true}
}
func (s *selected) selectProfile(ctx context.Context) error {
	meta, err := s.user.SelectMetadata(ctx, s.profile, safeio.MetadataPrivateOwned)
	if errors.Is(err, fs.ErrNotExist) {
		s.raw = nil
		s.mode = 0600
		return nil
	}
	if err != nil {
		return err
	}
	s.inputMetadata = meta
	facts, err := meta.Facts()
	if err != nil || facts.Kind != "file" || !facts.OwnerVerified || facts.Mode.Perm()&0022 != 0 {
		return ErrConflict
	}
	s.mode = facts.Mode.Perm()
	s.raw, s.input, err = s.user.SelectInputFromMetadata(ctx, s.profile, maxProfileBytes, meta)
	return err
}
func opPath(id string) string { return stateBase + "/" + id + "/operation.json" }
func (s *selected) validateOperation(v operation) error {
	if (v.Format != operationFormat && v.Format != retirementFormat) || !operationID.MatchString(v.ID) || v.Home != s.o.Home || v.HomeID != s.homeID || v.UserHome != s.o.UserHome || v.UserID != s.userID || v.Profile != profileRelative(v.Shell) || !digestID.MatchString(v.BeforeSHA) || !digestID.MatchString(v.AfterSHA) {
		return ErrConflict
	}
	if v.Shell != "zsh" && v.Shell != "bash" && v.Shell != "fish" {
		return ErrConflict
	}
	if v.Phase != "prepared" && v.Phase != "committed" && v.Phase != "rolled-back" && v.Phase != "restored" && v.Phase != "restoring" {
		return ErrConflict
	}
	if v.Format == retirementFormat && (v.Before == nil || v.Removal != nil || v.Phase == "restoring" || v.Phase == "restored" ||
		v.BeforeSHA == v.AfterSHA || v.After != nil && v.Before.Mode != v.After.Mode) {
		return ErrConflict
	}
	for _, p := range []*safeio.PublicationProof{v.Before, v.After} {
		if p != nil && (p.Path != v.Profile || p.Root != s.user.Fingerprint() || p.NativeProfile != "" || p.Mode&^uint32(0777) != 0 || p.Mode&0022 != 0 || path.Dir(p.Anchor) != path.Dir(v.Profile) || path.Dir(p.Temporary) != path.Dir(v.Profile)) {
			return ErrConflict
		}
	}
	if v.Before != nil && v.Before.SHA != v.BeforeSHA || v.Before == nil && v.BeforeSHA != digest(nil) || v.After != nil && v.After.SHA != v.AfterSHA {
		return ErrConflict
	}
	if (v.Phase == "committed" || v.Phase == "restoring" || v.Phase == "restored") && v.After == nil {
		return ErrConflict
	}
	return validateRemovalBinding(v)
}

// Removal is not a free-standing Store capability. It is only the recorded
// removal of this operation's newly created profile while restoring it to
// absence. The generic safeio proof format alone cannot bind that domain.
func validateRemovalBinding(v operation) error {
	p := v.Removal
	if p == nil {
		return nil
	}
	if v.Before != nil || v.After == nil || (v.Phase != "restoring" && v.Phase != "restored") {
		return ErrConflict
	}
	if safeio.ValidateRemovalProof(*p) != nil || p.Original != v.Profile || p.SHA256 != v.AfterSHA || p.SHA256 != v.After.SHA || p.MaxBytes != maxProfileBytes {
		return ErrConflict
	}
	native := p.FileID != "" || p.ParentID != "" || p.Anchor != "" || p.ReceiptFileID != ""
	if native && (p.FileID != v.After.FileID || p.ParentID != v.After.ParentID || p.Anchor != v.After.Anchor) {
		return ErrConflict
	}
	return nil
}
func (s *selected) readOp(ctx context.Context, id string) (operation, *wire, error) {
	var v operation
	raw, input, err := s.home.SelectInput(ctx, opPath(id), strictjson.MaxBytes, safeio.InputPrivateState)
	if err != nil {
		return v, nil, err
	}
	w := &wire{raw, input}
	if strictjson.Decode(raw, &v) != nil || v.ID != id || s.validateOperation(v) != nil {
		w.close()
		return v, nil, ErrConflict
	}
	return v, w, nil
}
func (s *selected) saveOp(ctx context.Context, v operation, w **wire) error {
	raw := encode(v)
	if len(raw) > strictjson.MaxBytes || s.validateOperation(v) != nil {
		return ErrConflict
	}
	if err := s.check(ctx); err != nil {
		return err
	}
	var err error
	if *w == nil {
		err = s.home.PublishModeContext(ctx, opPath(v.ID), raw, 0600)
	} else {
		err = s.home.ReplaceInput(ctx, opPath(v.ID), digest((*w).raw), 0600, (*w).version, raw, 0600, strictjson.MaxBytes)
	}
	if err != nil {
		return err
	}
	if err := s.home.ConfirmFileDurable(ctx, opPath(v.ID), digest(raw), strictjson.MaxBytes); err != nil {
		return err
	}
	if *w != nil {
		(*w).close()
	}
	b, input, err := s.home.SelectInput(ctx, opPath(v.ID), strictjson.MaxBytes, safeio.InputPrivateState)
	if err != nil {
		return err
	}
	*w = &wire{b, input}
	return nil
}
func (s *selected) recoverOp(ctx context.Context, v *operation, w **wire) (Result, error) {
	r := s.result()
	if err := s.validateOperation(*v); err != nil {
		return r, err
	}
	if v.Format == retirementFormat && v.Phase == "prepared" {
		if err := s.checkProfileRetirement(ctx, *v); err != nil {
			return r, err
		}
	}
	r.OperationID = v.ID
	if v.Phase == "committed" {
		r.Status = "current"
		r.Published, r.Durable = true, true
		return r, nil
	}
	if v.Phase == "rolled-back" || v.Phase == "restored" {
		r.Status = v.Phase
		return r, nil
	}
	if v.Phase == "restoring" {
		return s.restoreOperation(ctx, v, w)
	}
	if v.After != nil && v.Before != nil {
		out, err := s.user.RecoverFixedPublication(ctx, *v.Before, *v.After)
		r.Published, r.Durable = out.Published, out.Durable
		if err != nil {
			r.Status = "RECOVERY_REQUIRED"
			r.RecoveryRequired = true
			return r, errors.Join(ErrRecovery, err)
		}
	}
	if v.After != nil && s.user.CheckPublication(ctx, *v.After) == nil {
		r.Published = true
		if err := s.user.ConfirmPublicationDurable(ctx, *v.After, maxProfileBytes); err != nil {
			r.Status = "RECOVERY_REQUIRED"
			r.RecoveryRequired = true
			return r, errors.Join(ErrRecovery, err)
		}
		r.Durable = true
		v.Phase = "committed"
		if err := s.saveOp(ctx, *v, w); err != nil {
			r.Status = "RECOVERY_REQUIRED"
			r.RecoveryRequired = true
			return r, errors.Join(ErrRecovery, err)
		}
		r.Status = "recovered"
		return r, nil
	}
	unchanged := false
	if v.Before != nil {
		unchanged = s.user.CheckPublication(ctx, *v.Before) == nil
	} else {
		_, e := s.user.EntryKind(s.profile)
		unchanged = errors.Is(e, fs.ErrNotExist)
	}
	if !unchanged {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, ErrRecovery
	}
	v.Phase = "rolled-back"
	if err := s.saveOp(ctx, *v, w); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, errors.Join(ErrRecovery, err)
	}
	r.Status = "rolled-back"
	return r, nil
}
func (s *selected) recoverPending(ctx context.Context) error {
	entries, err := s.home.ReadDirBounded(ctx, stateBase, 1025)
	if err != nil {
		return err
	}
	if len(entries) > 1024 {
		return errors.New("PATH transaction inventory exceeds its bounded journal capacity")
	}
	for _, e := range entries {
		if e.Name() == ".lock" {
			continue
		}
		if !e.IsDir() || !operationID.MatchString(e.Name()) {
			return ErrConflict
		}
		// Control metadata has an explicit selected path under this locked home.
		// Its fixed replacement may be settled only by the ordinary private reader.
		if _, err := s.home.RecoverFixed(ctx, opPath(e.Name())); err != nil {
			return err
		}
		v, w, err := s.readOp(ctx, e.Name())
		if errors.Is(err, fs.ErrNotExist) {
			m, e1 := s.home.SelectMetadata(ctx, stateBase+"/"+e.Name(), safeio.MetadataPrivateOwned)
			if e1 != nil {
				return e1
			}
			children, e2 := s.home.ReadDirBounded(ctx, stateBase+"/"+e.Name(), 1)
			check := m.CheckDirectory(ctx, s.home, stateBase+"/"+e.Name())
			m.Close()
			if e2 == nil && check == nil && len(children) == 0 {
				continue
			}
		}
		if err != nil {
			return err
		}
		if v.Phase == "prepared" || v.Phase == "restoring" {
			if s.retiring != (v.Format == retirementFormat) {
				err = errors.New("another PATH operation requires retrying its original action")
			} else if !s.retiring && (v.Profile != s.profile || v.Shell != s.kind) {
				err = errors.New("another shell PATH operation requires recovery; select its original shell")
			} else {
				if s.retiring {
					s.profile, s.kind = v.Profile, v.Shell
				}
				var recovered Result
				recovered, err = s.recoverOp(ctx, &v, &w)
				if err == nil && s.retiring && recovered.Status == "recovered" {
					s.reconciledProfiles = append(s.reconciledProfiles, ProfileRetirement{Profile: recovered.Profile, Status: "removed"})
				}
			}
		}
		closeErr := w.close()
		if err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
	}
	return nil
}

func configurePlatform(ctx context.Context, o Options) (r Result, returned error) {
	defer finishOperation(&r, &returned)
	s, err := selectInputs(ctx, o, !o.DryRun)
	if err != nil {
		return Result{Format: Format, Status: "BLOCKED", Home: o.Home, DryRun: o.DryRun}, err
	}
	defer func() { finishResult(&r, &returned, s.close()) }()
	r = s.result()
	if !o.DryRun && o.machineBefore == nil {
		if err := s.recoverPending(ctx); err != nil {
			r.Status = "RECOVERY_REQUIRED"
			r.RecoveryRequired = true
			return r, err
		}
	} else if err := s.assessPending(ctx); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	if err := s.selectProfile(ctx); err != nil {
		r.Status = "BLOCKED"
		return r, err
	}
	displayHome := s.o.DisplayHome
	if displayHome == "" {
		displayHome = s.o.Home
	}
	s.after, err = replaceBlock(s.raw, filepath.Join(displayHome, "bin"), s.kind)
	if err != nil {
		r.Status = "BLOCKED"
		return r, err
	}
	r.Changed = !bytes.Equal(s.raw, s.after)
	if o.machineBefore != nil {
		if err := s.matchMachineBefore(ctx, *o.machineBefore); err != nil || digest(s.after) != o.machineBefore.AfterSHA {
			return r, errors.Join(ErrConflict, err)
		}
	}
	if err := s.check(ctx); err != nil {
		r.Status = "BLOCKED"
		return r, err
	}
	if s.input != nil {
		if err := s.input.Check(ctx, s.user, s.profile); err != nil {
			r.Status = "BLOCKED"
			return r, err
		}
	}
	if !r.Changed {
		r.Status = "current"
		r.Durable = true
		return r, nil
	}
	if o.DryRun {
		r.Status = "DRY_RUN"
		return r, nil
	}
	return s.publishProfile(ctx, r)
}

func (s *selected) publishProfile(ctx context.Context, r Result) (result Result, returned error) {
	defer func() { finishOperation(&result, &returned) }()
	o := s.o
	if parent := path.Dir(s.profile); parent != "." {
		if !s.retiring {
			if err := s.user.EnsureDirectory(ctx, parent); err != nil {
				r.Status = "BLOCKED"
				return r, err
			}
		}
	}
	if err := s.check(ctx); err != nil {
		r.Status = "BLOCKED"
		return r, err
	}
	if s.input != nil {
		if err := s.input.Check(ctx, s.user, s.profile); err != nil {
			r.Status = "BLOCKED"
			return r, err
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return r, err
	}
	id := hex.EncodeToString(nonce[:])
	if o.machineBefore != nil {
		id = o.machineBefore.OperationID
	}
	r.OperationID = id
	v := operation{Format: operationFormat, ID: id, Home: s.o.Home, HomeID: s.homeID, UserHome: s.o.UserHome, UserID: s.userID, Profile: s.profile, Shell: s.kind, Phase: "prepared", BeforeSHA: digest(s.raw), AfterSHA: digest(s.after)}
	if s.retiring {
		v.Format = retirementFormat
	}
	if s.input != nil {
		p, err := s.user.AnchorInput(ctx, s.profile, v.BeforeSHA, s.mode, s.input)
		if err != nil {
			return r, err
		}
		v.Before = &p
	}
	if err := s.home.EnsureDirectory(ctx, path.Dir(opPath(id))); err != nil {
		return r, err
	}
	var w *wire
	defer func() {
		if w != nil {
			finishResult(&result, &returned, w.close())
		}
	}()
	if err := s.saveOp(ctx, v, &w); err != nil {
		return r, err
	}
	if err := checkpoint(ctx, o, "prepared"); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	authorize := func(p safeio.PublicationProof) error { v.After = &p; return s.saveOp(ctx, v, &w) }
	if err := s.check(ctx); err != nil {
		return r, err
	}
	var err error
	if s.input == nil {
		err = s.user.PublishModeContext(ctx, s.profile, s.after, s.mode, authorize)
	} else {
		err = s.user.ReplaceInput(ctx, s.profile, v.BeforeSHA, s.mode, s.input, s.after, s.mode, maxProfileBytes, authorize)
	}
	if err != nil {
		known, _ := safeio.FixedOutcomeFromError(err)
		r.Published, r.Durable = known.Published, known.Durable
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	r.Published = true
	if err := checkpoint(ctx, o, "published"); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	if v.After == nil {
		return r, ErrRecovery
	}
	if err := s.user.ConfirmPublicationDurable(ctx, *v.After, maxProfileBytes); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	r.Durable = true
	v.Phase = "committed"
	if err := s.saveOp(ctx, v, &w); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	r.Status = "configured"
	if s.retiring {
		r.Status = "removed"
	}
	return r, nil
}

func restorePlatform(ctx context.Context, o Options, id string) (r Result, returned error) {
	defer finishOperation(&r, &returned)
	if !operationID.MatchString(id) {
		return Result{Format: Format, Status: "BLOCKED"}, ErrConflict
	}
	s, err := selectInputs(ctx, o, !o.DryRun)
	if err != nil {
		return Result{Format: Format, Status: "BLOCKED"}, err
	}
	defer func() { finishResult(&r, &returned, s.close()) }()
	r = s.result()
	r.OperationID = id
	v, w, err := s.readOp(ctx, id)
	if err != nil {
		return r, err
	}
	if v.Format != operationFormat || v.Profile != s.profile || v.Shell != s.kind {
		w.close()
		return r, ErrConflict
	}
	defer func() {
		if w != nil {
			finishResult(&r, &returned, w.close())
		}
	}()
	if o.DryRun {
		if v.After == nil || s.user.CheckPublication(ctx, *v.After) != nil {
			return r, ErrConflict
		}
		r.Status = "DRY_RUN"
		r.Changed = true
		return r, nil
	}
	if v.Phase == "prepared" {
		if _, err := s.recoverOp(ctx, &v, &w); err != nil {
			return r, err
		}
	}
	return s.restoreOperation(ctx, &v, &w)
}
func (s *selected) restoreOperation(ctx context.Context, v *operation, w **wire) (r Result, err error) {
	r = s.result()
	if err := s.validateOperation(*v); err != nil {
		return r, err
	}
	r.OperationID = v.ID
	if v.Phase == "restored" {
		r.Status = "restored"
		r.Durable = true
		return r, nil
	}
	if v.Phase != "committed" && v.Phase != "restoring" || v.After == nil {
		return r, ErrConflict
	}
	if v.Phase == "restoring" && v.Before != nil {
		if _, err := s.user.RecoverFixedPublication(ctx, *v.After, *v.Before); err != nil {
			r.Status, r.RecoveryRequired = "RECOVERY_REQUIRED", true
			return r, err
		}
	}
	if v.Phase == "committed" {
		afterMatches := s.user.CheckPublication(ctx, *v.After) == nil
		beforeMatches := v.Before != nil && s.user.CheckPublication(ctx, *v.Before) == nil
		absent := false
		if v.Before == nil {
			_, e := s.user.EntryKind(s.profile)
			absent = errors.Is(e, fs.ErrNotExist)
		}
		if !afterMatches && !beforeMatches && !absent {
			r.Status = "BLOCKED"
			return r, ErrConflict
		}
	}
	v.Phase = "restoring"
	if err := s.saveOp(ctx, *v, w); err != nil {
		return r, err
	}
	if v.Removal != nil {
		if err := s.user.RecoverRemovalProof(ctx, *v.Removal); err != nil {
			r.Status = "RECOVERY_REQUIRED"
			r.RecoveryRequired = true
			return r, err
		}
	}
	if v.Before != nil {
		if s.user.CheckPublication(ctx, *v.Before) != nil {
			if err := s.user.RestorePreviousPublication(ctx, *v.Before, v.After); err != nil {
				r.Status = "RECOVERY_REQUIRED"
				r.RecoveryRequired = true
				return r, errors.Join(ErrConflict, err)
			}
		}
		if err := s.user.ConfirmPublicationDurable(ctx, *v.Before, maxProfileBytes); err != nil {
			r.Status = "RECOVERY_REQUIRED"
			r.RecoveryRequired = true
			return r, err
		}
	} else {
		if _, e := s.user.EntryKind(s.profile); !errors.Is(e, fs.ErrNotExist) {
			if err := s.user.RemovePublishedWithProof(ctx, *v.After, maxProfileBytes, func(p safeio.RemovalProof) error { v.Removal = &p; return s.saveOp(ctx, *v, w) }); err != nil {
				r.Status = "RECOVERY_REQUIRED"
				r.RecoveryRequired = true
				return r, errors.Join(ErrConflict, err)
			}
		}
	}
	r.Changed, r.Published, r.Durable = true, true, true
	v.Phase = "restored"
	if err := s.saveOp(ctx, *v, w); err != nil {
		r.Status = "RECOVERY_REQUIRED"
		r.RecoveryRequired = true
		return r, err
	}
	r.Status = "restored"
	return r, nil
}

// snapshot IDs are deliberately opaque to callers. Restore never accepts raw
// profile text, arbitrary paths, or a caller-created publication proof.
func SnapshotID(r Result) string { return r.OperationID }

// Read-only plans do not settle or ignore an incomplete owned PATH transaction.
func (s *selected) assessPending(ctx context.Context) error {
	entries, err := s.home.ReadDirBounded(ctx, stateBase, 1025)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) > 1024 {
		return ErrConflict
	}
	for _, e := range entries {
		if e.Name() == ".lock" {
			continue
		}
		if !e.IsDir() || !operationID.MatchString(e.Name()) {
			return ErrConflict
		}
		v, w, err := s.readOp(ctx, e.Name())
		if errors.Is(err, fs.ErrNotExist) {
			children, e2 := s.home.ReadDirBounded(ctx, stateBase+"/"+e.Name(), 1)
			if e2 == nil && len(children) == 0 {
				continue
			}
		}
		if err != nil {
			return err
		}
		w.close()
		if v.Phase == "prepared" || v.Phase == "restoring" {
			return ErrRecovery
		}
	}
	return s.check(ctx)
}
