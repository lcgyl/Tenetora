package governance

import (
	"bytes"
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type CompatExportOptions struct {
	Check, Write, Adopt bool
	boundary            func(string, int) error
}
type CompatExportResult struct {
	Format               string `json:"format"`
	Path                 string `json:"path"`
	Managed              bool   `json:"managed"`
	Changed              bool   `json:"changed"`
	Mode                 string `json:"mode"`
	Status               string `json:"status"`
	Ownership            string `json:"ownership,omitempty"`
	Backup               string `json:"backup,omitempty"`
	TransactionID        string `json:"transaction_id,omitempty"`
	OperationCommitted   bool   `json:"operation_committed"`
	PrivateStateRetained bool   `json:"private_state_retained"`
	ActivityStatus       string `json:"activity_status"`
}
type compatExportInput struct {
	store                         *safeio.Store
	rootInfo, canonicalInfo, info fs.FileInfo
	canonical                     *os.Root
	file                          *os.File
	raw                           []byte
	mode                          fs.FileMode
	exists                        bool
	protection                    localenv.Snapshot
}

func (input *compatExportInput) close() {
	if input.file != nil {
		input.file.Close()
	}
	if input.canonical != nil {
		input.canonical.Close()
	}
}
func readCompatExportInput(store *safeio.Store) (*compatExportInput, error) {
	input := &compatExportInput{store: store}
	fail := func(err error) (*compatExportInput, error) { input.close(); return nil, err }
	var err error
	input.rootInfo, err = store.RootInfo()
	if err != nil {
		return fail(err)
	}
	input.canonical, err = store.OpenDirectory(Canonical)
	if err != nil {
		return fail(errors.New("compatibility export requires existing safe .tenetora governance"))
	}
	input.canonicalInfo, err = input.canonical.Stat(".")
	if err != nil {
		return fail(err)
	}
	input.protection, err = localenv.ReadSnapshot(store)
	if err != nil {
		return fail(err)
	}
	if protectedProjectPath("AGENTS.md", input.protection.Paths) {
		return fail(errors.New("AGENTS.md is registered protected local data"))
	}
	input.file, err = store.OpenReadFile("AGENTS.md", maxInitFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		input.file = nil
		return input, nil
	}
	if err != nil {
		return fail(errors.New("AGENTS.md is redirected, non-regular, unreadable or oversized"))
	}
	input.info, err = input.file.Stat()
	if err != nil {
		return fail(err)
	}
	input.raw, err = store.ReadFileExpected("AGENTS.md", maxInitFileBytes, input.info)
	if err != nil {
		return fail(err)
	}
	if !utf8.Valid(input.raw) {
		return fail(errors.New("AGENTS.md must be valid UTF-8; original bytes were preserved"))
	}
	input.exists = true
	input.mode = input.info.Mode().Perm()
	return input, nil
}
func (input *compatExportInput) check(own map[string]string) error {
	store := input.store
	if _, err := lexicalProjectRoot(store.Path()); err != nil {
		return err
	}
	live, err := os.Stat(store.Path())
	if err != nil || !os.SameFile(input.rootInfo, live) {
		return errors.New("compatibility export selected root changed")
	}
	directory, err := store.OpenDirectory(Canonical)
	if err != nil {
		return errors.New("compatibility export governance directory changed")
	}
	defer directory.Close()
	actual, err := directory.Stat(".")
	if err != nil || !os.SameFile(input.canonicalInfo, actual) {
		return errors.New("compatibility export governance identity changed")
	}
	if err := localenv.ValidateSnapshot(store, input.protection); err != nil {
		return err
	}
	if expected, done := own["AGENTS.md"]; done {
		expectedMode := input.mode
		if !input.exists {
			expectedMode = 0600
		}
		raw, mode, present, err := readInitExpectedVersion(context.Background(), store, "AGENTS.md", expectedMode)
		if err != nil || !present || digest(raw) != expected || mode != expectedMode {
			return errors.New("exported AGENTS.md changed before completion")
		}
		return nil
	}
	if !input.exists {
		if _, err := store.EntryKind("AGENTS.md"); !errors.Is(err, fs.ErrNotExist) {
			return errors.New("AGENTS.md appeared after export planning")
		}
		return nil
	}
	raw, err := store.ReadFileExpected("AGENTS.md", maxInitFileBytes, input.info)
	mode, modeErr := store.EntryKind("AGENTS.md")
	if err != nil || modeErr != nil || mode.Perm() != input.mode || !bytes.Equal(raw, input.raw) {
		return errors.New("AGENTS.md changed after export planning")
	}
	return nil
}

var compatAgentsStart = lazypattern.New(`^<!-- TENETORA_ENTRYPOINT_START name=agents hash=[0-9a-f]{12} -->\r?\n$`)
var compatAgentsEnd = lazypattern.New(`^<!-- TENETORA_ENTRYPOINT_END name=agents -->(?:\r?\n)?$`)

func compatMarkerLine(line, kind string) bool {
	prefix := "<!-- TENETORA_ENTRYPOINT_" + kind + " name=agents"
	if !strings.HasPrefix(line, prefix) {
		return false
	}
	tail := strings.TrimPrefix(line, prefix)
	return tail == "" || strings.ContainsRune(" \t\r\n", rune(tail[0]))
}

// Region boundaries are data ownership declarations, never execution proofs.
// Literal fenced examples are user text. Active malformed, repeated or missing
// boundaries refuse rather than selecting the first pair and dropping content.
func compatAgentsRegion(raw []byte) (int, int, bool, error) {
	start, end, starts, ends, offset := -1, -1, 0, 0, 0
	fence := updateFence{}
	for _, line := range strings.SplitAfter(string(raw), "\n") {
		inside := fence.width > 0
		if !inside {
			if compatMarkerLine(line, "START") {
				if !compatAgentsStart.MatchString(line) {
					return 0, 0, false, errors.New("AGENTS.md agents start marker is malformed")
				}
				starts++
				start = offset
			}
			if compatMarkerLine(line, "END") {
				if !compatAgentsEnd.MatchString(line) {
					return 0, 0, false, errors.New("AGENTS.md agents end marker is malformed")
				}
				ends++
				end = offset + len(line)
			}
		}
		fence.consume(line)
		offset += len(line)
	}
	if starts == 0 && ends == 0 {
		if fence.width != 0 {
			return 0, 0, false, errors.New("AGENTS.md has an unterminated user fence; preserve it and close that boundary before adoption")
		}
		return 0, 0, false, nil
	}
	if starts != 1 || ends != 1 || end <= start {
		return 0, 0, false, errors.New("AGENTS.md agents marker boundary is missing or ambiguous")
	}
	return start, end, true, nil
}
func compatAgentsExpected() []byte {
	return sourceEntryAdapter(MigrationCandidate{Source: "AGENTS.md", Scope: "project"}, Canonical+"/agents/generic.md")
}
func compatAgentsCandidate(ctx context.Context, input *compatExportInput) ([]byte, bool, string, error) {
	start, end, managed, err := compatAgentsRegion(input.raw)
	if err != nil {
		return nil, false, "", err
	}
	expected := compatAgentsExpected()
	if len(expected) == 0 {
		return nil, false, "", errors.New("canonical agents adapter is unavailable")
	}
	if managed {
		if bytes.Contains(input.raw[start:end], []byte("\r\n")) {
			expected = bytes.ReplaceAll(expected, []byte("\n"), []byte("\r\n"))
		}
		candidate := append(append(append([]byte{}, input.raw[:start]...), expected...), input.raw[end:]...)
		return candidate, true, "managed-region", nil
	}
	if !input.exists {
		return expected, true, "new-target", nil
	}
	owned, err := compatNativeAgentsOwned(ctx, input)
	if err != nil {
		return nil, false, "", err
	}
	if owned {
		return expected, true, "native-publication", nil
	}
	nl := []byte("\n")
	if bytes.Contains(input.raw, []byte("\r\n")) {
		nl = []byte("\r\n")
		expected = bytes.ReplaceAll(expected, []byte("\n"), nl)
	}
	candidate := append([]byte{}, input.raw...)
	candidate = append(candidate, nl...)
	if !bytes.HasSuffix(input.raw, nl) {
		candidate = append(candidate, nl...)
	}
	candidate = append(candidate, expected...)
	return candidate, false, "unmanaged", nil
}

func compatNativeAgentsOwned(ctx context.Context, input *compatExportInput) (bool, error) {
	if !bytes.Equal(input.raw, []byte(coreTemplateText["AGENTS.md"])) {
		return false, nil
	}
	_, _, plans, err := initDerivedProvenance(ctx, input.store)
	if err != nil {
		return false, err
	}
	for n := len(plans) - 1; n >= 0; n-- {
		plan := plans[n]
		for _, operation := range plan.Operations {
			if operation.Path != "AGENTS.md" || operation.Delete || operation.AfterSHA != digest(input.raw) || operation.AfterMode != uint32(input.mode) {
				continue
			}
			raw, err := input.store.ReadFile(initPlanPath(plan.ID), strictjson.MaxBytes)
			if err != nil {
				return false, err
			}
			proofs, err := initPublicationProofs(ctx, input.store, initPointer{ID: plan.ID, SHA: digest(raw)}, plan)
			if err != nil {
				return false, err
			}
			proof, exists := proofs[operation.Index]
			if exists && input.store.CheckPublication(ctx, proof) == nil && input.store.CheckPublicationFile(ctx, proof, "AGENTS.md") == nil {
				return true, nil
			}
		}
	}
	return false, nil
}

// ExportAgentsMD supports only the fixed canonical compatibility adapter and
// target. Default/check takes precedence over write; adopt alone never writes.
func ExportAgentsMD(ctx context.Context, root string, options CompatExportOptions, now time.Time) (CompatExportResult, error) {
	mode := "check"
	if options.Write && !options.Check {
		mode = "write"
	}
	result := CompatExportResult{Format: "agents-md", Path: "AGENTS.md", Mode: mode, Status: "error", ActivityStatus: "not-recorded"}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	store, err := openClassificationRoot(root)
	if err != nil {
		return result, err
	}
	defer store.Close()
	input, err := readCompatExportInput(store)
	if err != nil {
		return result, err
	}
	defer func() { input.close() }()
	candidate, owned, ownership, err := compatAgentsCandidate(ctx, input)
	if err != nil {
		return result, err
	}
	result.Managed, result.Ownership, result.Changed = owned, ownership, !bytes.Equal(candidate, input.raw)
	if mode == "check" {
		if !input.exists {
			result.Status = "missing"
			return result, errors.New("AGENTS.md is missing; run --write to create it")
		}
		if !owned {
			result.Status = "unmanaged"
			return result, errors.New("AGENTS.md is unmanaged; review it and explicitly use --write --adopt")
		}
		if result.Changed {
			result.Status = "drift"
			return result, errors.New("AGENTS.md managed region has drifted")
		}
		if err := input.check(nil); err != nil {
			return result, err
		}
		result.Status = "clean"
		return result, nil
	}
	if input.exists && !owned && !options.Adopt {
		result.Status = "unmanaged"
		return result, errors.New("AGENTS.md is unowned; --write requires explicit --adopt")
	}
	return applyCompatExport(ctx, input, options, now, candidate, result)
}
