package governance

import (
	"bytes"
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/control"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/safeio"
)

const ProjectRepairFormat = "tenetora-go-project-repair-v1"

var projectRepairFixes = []string{"claude-entrypoint", "claude-local-entrypoint", "skeleton-first-planning", "alignment-lifecycle", "subagent-governance"}

type ProjectRepairOptions struct {
	Fix      string
	Actor    control.Identity
	boundary func(string, int) error
}
type ProjectRepairItem struct {
	Code         string `json:"code"`
	Source       string `json:"source"`
	Target       string `json:"target"`
	Reason       string `json:"reason"`
	Recoverable  bool   `json:"recoverable"`
	BackupSource string `json:"backup_source,omitempty"`
	Backup       string `json:"backup,omitempty"`
	Action       string `json:"action,omitempty"`
}
type ProjectRepairControl struct {
	Status string `json:"status"`
	Code   string `json:"code,omitempty"`
}
type ProjectRepairResult struct {
	Format               string               `json:"format"`
	Status               string               `json:"status"`
	Action               string               `json:"action"`
	Fix                  string               `json:"fix"`
	Repairs              []ProjectRepairItem  `json:"repairs"`
	Applied              []ProjectRepairItem  `json:"applied"`
	Actions              []string             `json:"actions"`
	Control              ProjectRepairControl `json:"control"`
	TransactionID        string               `json:"transaction_id,omitempty"`
	OperationCommitted   bool                 `json:"operation_committed"`
	PrivateStateRetained bool                 `json:"private_state_retained"`
	Limitations          []string             `json:"limitations"`
}

type projectRepairInput struct {
	path   string
	raw    []byte
	mode   fs.FileMode
	file   *os.File
	info   fs.FileInfo
	exists bool
}
type projectRepairPlan struct {
	ctx            context.Context
	store          *safeio.Store
	options        ProjectRepairOptions
	now            time.Time
	result         ProjectRepairResult
	inputs         map[string]*projectRepairInput
	writes         []initWrite
	selected       []ProjectRepairItem
	defaults       map[string][]byte
	protected      localenv.Snapshot
	private        []string
	backupListings map[string][]string
	bytes          int
}

func projectRepairResult(options ProjectRepairOptions, action string) ProjectRepairResult {
	fix := options.Fix
	if fix == "" {
		fix = "all"
	}
	if fix != "all" && !slices.Contains(projectRepairFixes, fix) {
		fix = "<invalid>"
	}
	return ProjectRepairResult{Format: ProjectRepairFormat, Status: "error", Action: action, Fix: fix, Repairs: []ProjectRepairItem{}, Applied: []ProjectRepairItem{}, Actions: []string{}, Control: ProjectRepairControl{Status: "unverified", Code: "not-inspected"}, Limitations: []string{"project fixed repairs only; machine repair is separate", "legacy execution state is preserved without native authority", "file repair is not semantic defaults review or operation authorization"}}
}

func projectRepairOptions(options ProjectRepairOptions) (ProjectRepairOptions, error) {
	if options.Fix == "" {
		options.Fix = "all"
	}
	if options.Fix != "all" && !slices.Contains(projectRepairFixes, options.Fix) {
		return options, errors.New("project repair fix is unsupported")
	}
	return options, nil
}
func (p *projectRepairPlan) close() {
	for _, input := range p.inputs {
		if input.file != nil {
			input.file.Close()
		}
	}
}
func (p *projectRepairPlan) read(path string) (*projectRepairInput, error) {
	if input := p.inputs[path]; input != nil {
		return input, nil
	}
	if !validReference(path) || len(p.inputs) >= 512 {
		return nil, errors.New("project repair input selection is invalid or exceeds its bound")
	}
	if protectedProjectPath(path, p.protected.Paths) {
		return nil, errors.New("project repair input overlaps registered local data")
	}
	input := &projectRepairInput{path: path}
	p.inputs[path] = input
	file, err := p.store.OpenReadFile(path, maxInitFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return input, nil
	}
	if err != nil {
		return nil, errors.New("project repair input is redirected, unreadable or not an ordinary file: " + publicFact(path))
	}
	input.file = file
	input.info, err = file.Stat()
	if err != nil {
		return nil, err
	}
	input.raw, err = p.store.ReadFileExpected(path, maxInitFileBytes, input.info)
	if err != nil {
		return nil, errors.New("project repair input changed while reading")
	}
	p.bytes += len(input.raw)
	if p.bytes > 32*1024*1024 {
		return nil, errors.New("project repair input bytes exceed their bound")
	}
	if !utf8.Valid(input.raw) {
		return nil, errors.New("project repair text input is not valid UTF-8: " + publicFact(path))
	}
	input.exists = true
	input.mode = input.info.Mode().Perm()
	return input, nil
}
func (p *projectRepairPlan) text(path string) (string, bool, error) {
	input, err := p.read(path)
	if err != nil {
		return "", false, err
	}
	return string(input.raw), input.exists, nil
}
func (p *projectRepairPlan) write(path string, raw []byte, entrypoint bool) error {
	if !initTargetAllowed(path) && !(entrypoint && sourceEntrypointPath(path)) {
		return errors.New("project repair target escaped its closed namespace")
	}
	if protectedProjectPath(path, p.protected.Paths) {
		return errors.New("project repair target overlaps registered local data")
	}
	input, err := p.read(path)
	if err != nil {
		return err
	}
	for n := range p.writes {
		if p.writes[n].Path == path {
			p.writes[n].After = append([]byte{}, raw...)
			return nil
		}
	}
	if bytes.Equal(input.raw, raw) && input.exists {
		return nil
	}
	mode := input.mode
	if !input.exists {
		mode = 0600
	}
	p.writes = append(p.writes, initWrite{Path: path, Before: append([]byte{}, input.raw...), After: append([]byte{}, raw...), BeforePresent: input.exists, BeforeMode: input.mode, AfterMode: mode, Entrypoint: entrypoint})
	return nil
}
func (p *projectRepairPlan) current(path string) ([]byte, error) {
	for _, write := range p.writes {
		if write.Path == path {
			return write.After, nil
		}
	}
	input, err := p.read(path)
	if err != nil {
		return nil, err
	}
	return input.raw, nil
}
func (p *projectRepairPlan) appendIgnore(path string, entries ...string) error {
	raw, err := p.current(path)
	if err != nil {
		return err
	}
	next := append([]byte{}, raw...)
	for _, entry := range entries {
		if !projectRepairIgnored(string(next), entry) {
			if len(next) > 0 && next[len(next)-1] != '\n' {
				next = append(next, '\n')
			}
			next = append(next, []byte(entry+"\n")...)
		}
	}
	if bytes.Equal(raw, next) {
		return nil
	}
	return p.write(path, next, false)
}
func projectRepairIgnored(text, entry string) bool {
	entry = strings.TrimRight(strings.TrimSpace(entry), "/")
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimRight(strings.TrimSpace(line), "/") == entry {
			return true
		}
	}
	return false
}
func (p *projectRepairPlan) add(item ProjectRepairItem) {
	p.result.Repairs = append(p.result.Repairs, item)
	if p.options.Fix == "all" || p.options.Fix == item.Code {
		p.selected = append(p.selected, item)
	}
}
func (p *projectRepairPlan) selectedFix(code string) bool {
	return p.options.Fix == "all" || p.options.Fix == code
}

func projectRepairControlStatus(ctx context.Context, store *safeio.Store, actor control.Identity, now time.Time) (ProjectRepairControl, string, error) {
	if _, err := history.ReadRetained(ctx, store); err != nil {
		return ProjectRepairControl{Status: "blocked", Code: "native-history-unverified"}, "", nil
	}
	view, inputSHA, err := control.ReadWithInputSHA(ctx, store, actor, now)
	if err != nil {
		return ProjectRepairControl{Status: "blocked", Code: "native-control-unverified"}, "", nil
	}
	if view.Status == "conflict" || view.SessionRebindRequired {
		return ProjectRepairControl{Status: "blocked", Code: "foreign-active-control"}, inputSHA, nil
	}
	if view.Revision == 0 {
		return ProjectRepairControl{Status: "ready", Code: "missing-native-is-valid-idle"}, inputSHA, nil
	}
	return ProjectRepairControl{Status: "ready", Code: "native-control-verified"}, inputSHA, nil
}

func buildProjectRepairPlan(ctx context.Context, store *safeio.Store, options ProjectRepairOptions, now time.Time) (*projectRepairPlan, error) {
	p := &projectRepairPlan{ctx: ctx, store: store, options: options, now: now, inputs: map[string]*projectRepairInput{}, writes: []initWrite{}, selected: []ProjectRepairItem{}, private: []string{}, backupListings: map[string][]string{}, result: projectRepairResult(options, "check")}
	p.result.Status = "pass"
	fail := func(err error) (*projectRepairPlan, error) { p.close(); return nil, err }
	if now.IsZero() {
		return fail(errors.New("project repair requires an observed time"))
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	mode, err := store.EntryKind(Canonical)
	if err != nil || !mode.IsDir() {
		return fail(errors.New("project repair requires an existing safe .tenetora directory"))
	}
	p.protected, err = localenv.ReadSnapshot(store)
	if err != nil {
		return fail(err)
	}
	_, p.defaults, err = tenetora.ProjectDefaultPack()
	if err != nil {
		return fail(err)
	}
	controlInput, err := p.read(control.Path)
	if err != nil {
		return fail(err)
	}
	if options.boundary != nil {
		if err := options.boundary("before-control-read", 0); err != nil {
			return fail(err)
		}
	}
	var controlSHA string
	p.result.Control, controlSHA, err = projectRepairControlStatus(ctx, store, options.Actor, now)
	if err != nil {
		return fail(err)
	}
	if options.boundary != nil {
		if err := options.boundary("after-control-read", 0); err != nil {
			return fail(err)
		}
	}
	if p.result.Control.Status == "ready" {
		expected := ""
		if controlInput.exists {
			expected = digest(controlInput.raw)
		}
		if controlSHA != expected {
			p.result.Control = ProjectRepairControl{Status: "blocked", Code: "native-control-input-changed"}
		} else if err := p.fence(nil, ""); err != nil {
			p.result.Control = ProjectRepairControl{Status: "blocked", Code: "native-control-input-changed"}
		}
	}
	if err := p.claudeRepairs(); err != nil {
		return fail(err)
	}
	if err := p.lifecycleRepairs(); err != nil {
		return fail(err)
	}
	if p.result.Control.Status == "blocked" {
		p.result.Status = "blocked"
	} else if len(p.result.Repairs) > 0 {
		p.result.Status = "needs-repair"
	}
	if err := localenv.ValidateSnapshot(store, p.protected); err != nil {
		return fail(err)
	}
	return p, nil
}

// CheckProjectRepairs is strictly read-only, including a missing native control
// namespace. A valid default idle loop needs no synthetic repair or old-state
// migration. Returned repair data is a proposal, never authority or a claim.
func CheckProjectRepairs(ctx context.Context, root string, options ProjectRepairOptions, now time.Time) (ProjectRepairResult, error) {
	result := projectRepairResult(options, "check")
	options, err := projectRepairOptions(options)
	if err != nil {
		return result, err
	}
	store, err := openClassificationRoot(root)
	if err != nil {
		return result, err
	}
	defer store.Close()
	p, err := buildProjectRepairPlan(ctx, store, options, now)
	if err != nil {
		return result, err
	}
	defer p.close()
	return p.result, ctx.Err()
}

var projectRepairClaude = lazypattern.New(`TENETORA_ENTRYPOINT_START name=claude(?:\s|>)`)
var projectRepairLegacyClaude = lazypattern.New(`AGENT_HARNESS_ENTRYPOINT_START name=claude(?:\s|>)`)

func projectRepairOmitted(text string) bool {
	if !strings.Contains(text, "Migrated from `CLAUDE.local.md`") {
		return false
	}
	for _, marker := range []string{"Content omitted because local-only.", "Content omitted because the source may contain credentials or local-only configuration.", "Content omitted because the local source is not targeted at an ignored harness location."} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}
