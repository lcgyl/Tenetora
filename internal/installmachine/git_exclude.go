package installmachine

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const (
	excludeBeforeFormat = "tenetora-go-machine-git-exclude-v1"
	excludeMax          = 1024 * 1024
)

type excludeBefore struct {
	Format   string                    `json:"format"`
	Target   installcoord.TargetFacts  `json:"target"`
	Rules    []source.LifecycleExclude `json:"rules"`
	NativeID string                    `json:"native_id,omitempty"`
	SHA256   string                    `json:"sha256,omitempty"`
	AfterSHA string                    `json:"after_sha256"`
	Mode     uint32                    `json:"mode"`
}

type excludePublication struct {
	Key    string                   `json:"key"`
	Before *safeio.PublicationProof `json:"before,omitempty"`
	After  safeio.PublicationProof  `json:"after"`
}

type excludeRemoval struct {
	Key   string              `json:"key"`
	Proof safeio.RemovalProof `json:"proof"`
}

type GitExcludeOutcome struct {
	Repository       string `json:"repository"`
	Status           string `json:"status"`
	Changed          bool   `json:"changed"`
	Compensated      bool   `json:"compensated,omitempty"`
	RecoveryRequired bool   `json:"recovery_required,omitempty"`
}

type upgradeExcludeProjection struct {
	Before      excludeBefore       `json:"before"`
	Publication *excludePublication `json:"publication,omitempty"`
	Outcome     GitExcludeOutcome   `json:"outcome"`
}

func (p upgradeExcludeProjection) withSelected(ctx context.Context, act func(*gitExclude) error) (returned error) {
	selected, err := openGitExclude(ctx, p.Before.Target.Path)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, selected.close()) }()
	if !reflect.DeepEqual(selected.before.Target, p.Before.Target) || len(p.Before.Rules) == 0 {
		return safeio.ErrChanged
	}
	selected.before, selected.publication = p.Before, p.Publication
	if p.Publication != nil && (p.Publication.Key != selected.key() || p.Publication.After.Path != source.LifecycleExcludeFile ||
		p.Publication.After.SHA != p.Before.AfterSHA || p.Publication.After.Mode != p.Before.Mode) {
		return ErrRecovery
	}
	return act(selected)
}

type gitExclude struct {
	before      excludeBefore
	root        *safeio.Store
	target      *installcoord.Target
	original    *safeio.InputVersion
	rendered    []byte
	publication *excludePublication
	removal     *safeio.RemovalProof
	delegated   *governance.MachineKeep
}

// RequiresProjectMachine keeps an admitted single-surface project write in
// the same transaction when it also has governance or Git policy to maintain.
func RequiresProjectMachine(ctx context.Context, options installplan.Options, plan installplan.Plan) (bool, error) {
	requests, governance, err := selectUnitRequests(options, plan)
	if err != nil || len(requests) != 1 || requests[0].options.Scope != "project" {
		return false, nil
	}
	if len(governance) != 0 {
		return true, nil
	}
	request := requests[0]
	selection, err := source.InspectLifecycleExclude(ctx, request.project, projectSkillRoot(request.options))
	return selection.CommonDir != "", err
}

func projectSkillRoot(options installunit.Options) string {
	if options.Tool == "codex" && (options.CodexHooks == "project" || options.CodexHooks == "off") && filepath.Base(options.TargetRoot) == ".codex" {
		return filepath.Join(options.TargetRoot, "skills")
	}
	if slices.Contains([]string{"cursor", "opencode", "pi"}, options.Tool) {
		return filepath.Join(options.TargetRoot, "skills")
	}
	return options.TargetRoot
}

func projectRuntimeExclude(options installunit.Options) string {
	if options.RuntimeRole == installunit.RuntimeSkillsOnlyShadow {
		return ""
	}
	switch options.Tool {
	case "opencode":
		return filepath.Join(options.TargetRoot, "plugins", "tenetora.js")
	case "pi":
		return filepath.Join(options.TargetRoot, "extensions", "tenetora.ts")
	default:
		return ""
	}
}

func inspectExcludeRule(ctx context.Context, rule source.LifecycleExclude) (source.LifecycleExclude, error) {
	if rule.RuntimePath != "" {
		return source.InspectRuntimeExclude(ctx, rule.Project, rule.RuntimePath)
	}
	return source.InspectLifecycleExclude(ctx, rule.Project, rule.SkillRoot)
}

func (p *gitExclude) key() string { return "git-exclude:" + digest([]byte(p.before.Target.Path)) }

func (p *gitExclude) close() error {
	if p == nil {
		return nil
	}
	err := errors.Join(p.original.Close(), p.target.Close())
	if p.root != nil {
		err = errors.Join(err, p.root.Close())
	}
	return err
}

func selectGitExcludes(ctx context.Context, requests []unitRequest) ([]*gitExclude, error) {
	rules := map[string][]source.LifecycleExclude{}
	names := []string{}
	for _, request := range requests {
		if request.options.Scope != "project" {
			continue
		}
		selected, err := source.InspectLifecycleExclude(ctx, request.project, projectSkillRoot(request.options))
		if err != nil {
			return nil, err
		}
		if selected.CommonDir == "" {
			continue
		}
		if _, exists := rules[selected.CommonDir]; !exists {
			names = append(names, selected.CommonDir)
		}
		rules[selected.CommonDir] = append(rules[selected.CommonDir], selected)
		if name := projectRuntimeExclude(request.options); name != "" {
			runtimeRule, err := source.InspectRuntimeExclude(ctx, request.project, name)
			if err != nil || runtimeRule.CommonDir != selected.CommonDir {
				return nil, errors.Join(safeio.ErrChanged, err)
			}
			rules[selected.CommonDir] = append(rules[selected.CommonDir], runtimeRule)
		}
	}
	slices.Sort(names)
	result := make([]*gitExclude, 0, len(names))
	for _, name := range names {
		p, err := captureGitExclude(ctx, name, rules[name])
		if err != nil {
			for _, selected := range result {
				err = errors.Join(err, selected.close())
			}
			return nil, err
		}
		result = append(result, p)
	}
	return result, nil
}

func gitExcludeForGovernance(ctx context.Context, project string, excludes []*gitExclude) (*gitExclude, error) {
	if len(excludes) == 0 {
		return nil, nil
	}
	path, err := source.ProjectRepositoryExclude(ctx, project)
	if err != nil || path == "" {
		return nil, err
	}
	for _, exclude := range excludes {
		if exclude.path() == path {
			return exclude, nil
		}
	}
	return nil, nil
}

func (p *gitExclude) path() string {
	return filepath.Join(p.before.Target.Path, filepath.FromSlash(source.LifecycleExcludeFile))
}

func (p *gitExclude) governancePolicy() *governance.MachineGitPolicy {
	if p == nil {
		return nil
	}
	return &governance.MachineGitPolicy{Path: p.path(), Rules: p.before.Rules, CreationMode: fs.FileMode(p.before.Mode),
		Check: func(ctx context.Context, owner bool) error {
			if owner {
				return p.checkRules(ctx, false)
			}
			if p.delegated != nil {
				applied, err := p.delegated.CheckMigratedGitPolicy(ctx)
				if err != nil {
					return err
				}
				if applied {
					return p.checkRules(ctx, false)
				}
			}
			return p.checkAfter(ctx)
		}}
}

func openGitExclude(ctx context.Context, name string) (p *gitExclude, returned error) {
	p = &gitExclude{}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, p.close())
		}
	}()
	var err error
	p.target, err = installcoord.Capture(ctx, name)
	if err != nil {
		return p, err
	}
	facts, err := p.target.Facts()
	if err != nil || !facts.Present || facts.Path != name {
		return p, errors.Join(safeio.ErrChanged, err)
	}
	p.root, err = safeio.Open(name)
	if err != nil {
		return p, err
	}
	if err := p.target.Check(ctx); err != nil {
		return p, err
	}
	p.before.Target = facts
	return p, nil
}

func captureGitExclude(ctx context.Context, name string, rules []source.LifecycleExclude) (p *gitExclude, returned error) {
	p, err := openGitExclude(ctx, name)
	if err != nil {
		return p, err
	}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, p.close())
		}
	}()
	p.before.Format, p.before.Rules, p.before.Mode = excludeBeforeFormat, rules, 0644
	if runtime.GOOS == "windows" {
		// Windows first publication uses the native private-file profile.
		// An existing file keeps its originally selected authored profile.
		p.before.Mode = 0600
	}
	body, input, err := p.root.SelectInput(ctx, source.LifecycleExcludeFile, excludeMax, safeio.InputAuthored)
	if !genuineAbsence(err) {
		if err != nil {
			return p, err
		}
		p.original = input
		facts, err := input.Facts()
		if err != nil {
			return p, err
		}
		p.before.NativeID, p.before.SHA256, p.before.Mode = facts.NativeID, facts.SHA256, uint32(facts.Mode.Perm())
	}
	p.rendered = source.RenderLifecycleExclude(body, rules)
	if len(p.rendered) > excludeMax {
		return p, errors.New("project Git exclude exceeds its byte limit")
	}
	p.before.AfterSHA = digest(p.rendered)
	return p, p.checkBefore(ctx, true)
}

func genuineAbsence(err error) bool {
	return errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrFixedPending) && !errors.Is(err, safeio.ErrChanged)
}

func (p *gitExclude) changed() bool {
	if p.before.NativeID == "" {
		return p.before.AfterSHA != digest(nil)
	}
	return p.before.SHA256 != p.before.AfterSHA
}

func (p *gitExclude) checkRules(ctx context.Context, checkIgnored bool) error {
	if err := p.target.Check(ctx); err != nil {
		return err
	}
	for _, selected := range p.before.Rules {
		current, err := inspectExcludeRule(ctx, selected)
		if !checkIgnored {
			current.Ignored = selected.Ignored
		}
		if err != nil || current != selected {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	return ctx.Err()
}

func (p *gitExclude) checkBefore(ctx context.Context, checkRules bool) error {
	if checkRules {
		if err := p.checkRules(ctx, true); err != nil {
			return err
		}
	}
	if p.original != nil {
		return p.original.Check(ctx, p.root, source.LifecycleExcludeFile)
	}
	_, input, err := p.root.SelectInput(ctx, source.LifecycleExcludeFile, excludeMax, safeio.InputAuthored)
	defer input.Close()
	if p.before.NativeID == "" && genuineAbsence(err) {
		return nil
	}
	if err != nil || p.before.NativeID == "" {
		return errors.Join(safeio.ErrChanged, err)
	}
	facts, err := input.Facts()
	if err != nil || facts.NativeID != p.before.NativeID || facts.SHA256 != p.before.SHA256 || uint32(facts.Mode.Perm()) != p.before.Mode {
		return errors.Join(safeio.ErrChanged, err)
	}
	return input.Check(ctx, p.root, source.LifecycleExcludeFile)
}

func (p *gitExclude) apply(ctx context.Context, journal *machineJournal) (GitExcludeOutcome, error) {
	out := GitExcludeOutcome{Repository: p.before.Rules[0].Repository, Status: "CURRENT"}
	if err := p.checkBefore(ctx, true); err != nil {
		return out, err
	}
	if !p.changed() {
		if !slices.ContainsFunc(p.before.Rules, func(rule source.LifecycleExclude) bool { return !rule.Tracked }) {
			out.Status = "SKIPPED"
		}
		return out, nil
	}
	record := excludePublication{Key: p.key()}
	if p.original != nil {
		before, err := p.root.AnchorInput(ctx, source.LifecycleExcludeFile, p.before.SHA256, fs.FileMode(p.before.Mode), p.original)
		if err != nil {
			return out, err
		}
		record.Before = &before
	}
	defer func() {
		if p.publication == nil && record.Before != nil {
			_ = p.root.CleanupPublication(context.WithoutCancel(ctx), *record.Before)
		}
	}()
	authorize := func(after safeio.PublicationProof) error {
		record.After = after
		p.publication = &record
		if err := journal.append(ctx, "git-exclude-issued", record); err != nil {
			return safeio.RetainIssuedPublication(after, err)
		}
		return nil
	}
	mode := fs.FileMode(p.before.Mode)
	var err error
	if p.original == nil {
		err = p.root.PublishModeContext(ctx, source.LifecycleExcludeFile, p.rendered, mode, authorize)
	} else {
		err = p.root.ReplaceInput(ctx, source.LifecycleExcludeFile, p.before.SHA256, mode, p.original, p.rendered, mode, excludeMax, authorize)
	}
	if err != nil {
		return out, err
	}
	out.Status, out.Changed = "UPDATED", true
	if p.original == nil {
		out.Status = "INSTALLED"
	}
	return out, p.checkAfter(ctx)
}

func (p *gitExclude) checkAfter(ctx context.Context) error {
	if p.publication == nil {
		return p.checkBefore(ctx, true)
	}
	return errors.Join(p.checkRules(ctx, false), p.root.CheckPublication(ctx, p.publication.After))
}

func (p *gitExclude) cleanup(ctx context.Context) error {
	if p.publication == nil {
		return nil
	}
	err := p.root.CleanupPublication(ctx, p.publication.After)
	if p.publication.Before != nil {
		err = errors.Join(err, p.root.CleanupPublication(ctx, *p.publication.Before))
	}
	return err
}

func (p *gitExclude) compensate(ctx context.Context, journal *machineJournal) (restored bool, returned error) {
	if err := p.target.Check(ctx); err != nil {
		return false, err
	}
	if p.publication == nil {
		return false, p.checkBefore(ctx, false)
	}
	proof := p.publication
	if proof.Before != nil {
		_, err := p.root.RecoverFixedPublication(ctx, *proof.Before, proof.After)
		if err != nil {
			if _, reverseErr := p.root.RecoverFixedPublication(ctx, proof.After, *proof.Before); reverseErr != nil {
				return false, errors.Join(err, reverseErr)
			}
		}
	} else if p.removal != nil {
		if err := p.root.RecoverRemovalProof(ctx, *p.removal); err != nil {
			return false, err
		}
	}
	if err := p.checkBefore(ctx, false); err == nil {
		return false, nil
	}
	if err := p.root.CheckPublication(ctx, proof.After); err != nil {
		return false, err
	}
	if proof.Before != nil {
		if err := p.root.RestorePreviousPublication(ctx, *proof.Before, &proof.After); err != nil {
			return false, err
		}
	} else {
		if err := p.root.RemovePublishedWithProof(ctx, proof.After, excludeMax, func(removal safeio.RemovalProof) error {
			return journal.append(ctx, "git-exclude-removal-issued", excludeRemoval{Key: p.key(), Proof: removal})
		}); err != nil {
			return false, err
		}
	}
	return true, p.checkBefore(ctx, false)
}

func recoverGitExclude(ctx context.Context, raw []byte, key string, requests []unitRequest, events []machineEvent) (p *gitExclude, returned error) {
	var before excludeBefore
	if strictjson.DecodeBounded(raw, &before, strictjson.MaxBytes) != nil || before.Format != excludeBeforeFormat ||
		len(before.Rules) == 0 || len(before.Rules) > 1024 || before.AfterSHA == "" || (before.SHA256 == "") != (before.NativeID == "") ||
		before.Mode > 0777 || !filepath.IsAbs(before.Target.Path) {
		return nil, ErrRecovery
	}
	for _, rule := range before.Rules {
		if rule.CommonDir != before.Target.Path || !slices.ContainsFunc(requests, func(request unitRequest) bool {
			if request.options.Scope != "project" || request.project != rule.Project {
				return false
			}
			if rule.RuntimePath != "" {
				return rule.SkillRoot == "" && projectRuntimeExclude(request.options) == rule.RuntimePath
			}
			return projectSkillRoot(request.options) == rule.SkillRoot
		}) {
			return nil, ErrRecovery
		}
	}
	p, err := openGitExclude(ctx, before.Target.Path)
	if err != nil {
		return p, err
	}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, p.close())
		}
	}()
	if !reflect.DeepEqual(p.before.Target, before.Target) {
		return p, safeio.ErrChanged
	}
	p.before = before
	if p.key() != key {
		return p, ErrRecovery
	}
	for _, event := range events {
		switch event.Phase {
		case "git-exclude-issued":
			var record excludePublication
			if strictjson.Decode(event.Facts, &record) != nil {
				return p, ErrRecovery
			}
			if record.Key != key {
				continue
			}
			v := record.After
			if p.publication != nil || !p.changed() || v.Root != p.root.Fingerprint() || v.Path != source.LifecycleExcludeFile ||
				v.SHA != before.AfterSHA || v.Mode != before.Mode || (record.Before == nil) != (before.NativeID == "") {
				return p, ErrRecovery
			}
			if b := record.Before; b != nil && (b.Root != v.Root || b.Path != v.Path || b.ParentID != v.ParentID ||
				b.FileID != before.NativeID || b.SHA != before.SHA256 || b.Mode != before.Mode) {
				return p, ErrRecovery
			}
			p.publication = &record
		case "git-exclude-removal-issued":
			var record excludeRemoval
			if strictjson.Decode(event.Facts, &record) != nil {
				return p, ErrRecovery
			}
			if record.Key != key {
				continue
			}
			if p.removal != nil || p.publication == nil || p.publication.Before != nil ||
				record.Proof.Original != source.LifecycleExcludeFile || record.Proof.SHA256 != before.AfterSHA ||
				safeio.ValidateRemovalProof(record.Proof) != nil {
				return p, ErrRecovery
			}
			p.removal = &record.Proof
		}
	}
	return p, p.checkRules(ctx, false)
}

func (p *gitExclude) snapshot() (privateSnapshot, error) {
	raw, err := json.Marshal(p.before)
	return privateSnapshot{Key: p.key(), Kind: "git-exclude", Payload: raw}, err
}
