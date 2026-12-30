package governance

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/projectrecap/facts"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
)

const recapProgress = Canonical + "/state/progress.md"

// Reuse the established governance selector, including its root-ancestor
// redirect policy. A caller's raw selected alias is not silently canonicalized
// into a different write location by the general-purpose safeio opener.
func OpenRecapStore(root string) (*safeio.Store, error) { return openClassificationRoot(root) }

type RecapWriteResult struct {
	Status               string             `json:"status"`
	TransactionID        string             `json:"transaction_id,omitempty"`
	Written              []string           `json:"written"`
	Backups              []string           `json:"backups"`
	PlannedBackups       []string           `json:"planned_backups"`
	OperationCommitted   bool               `json:"operation_committed"`
	PrivateStateRetained bool               `json:"private_state_retained"`
	RecoveredPrevious    bool               `json:"recovered_previous"`
	Maintenance          *ChangeMaintenance `json:"maintenance,omitempty"`
}
type recapInput struct {
	path    string
	raw     []byte
	mode    fs.FileMode
	file    *os.File
	info    fs.FileInfo
	present bool
}
type RecapWriteSession struct {
	store                   *safeio.Store
	now                     time.Time
	day, report             string
	rootInfo, canonicalInfo fs.FileInfo
	canonical               *os.Root
	release                 func() error
	inputs                  map[string]*recapInput
	priorReport             *safeio.PublicationProof
	protected               localenv.Snapshot
	result                  RecapWriteResult
	closed                  bool
	boundary                func(string, int) error
}

func (s *RecapWriteSession) Outcome() RecapWriteResult { return s.result }
func (s *RecapWriteSession) Close() error {
	if s == nil || s.closed {
		return nil
	}
	s.closed = true
	var result error
	for _, input := range s.inputs {
		if input.file != nil {
			result = errors.Join(result, input.file.Close())
		}
	}
	if s.canonical != nil {
		result = errors.Join(result, s.canonical.Close())
	}
	if s.release != nil {
		result = errors.Join(result, s.release())
	}
	return result
}
func (s *RecapWriteSession) checkRoot() error {
	if s == nil || s.closed || s.store == nil {
		return errors.New("recap write session is absent or closed")
	}
	if _, err := lexicalProjectRoot(s.store.Path()); err != nil {
		return err
	}
	current, err := os.Stat(s.store.Path())
	if err != nil || !os.SameFile(s.rootInfo, current) {
		return errors.New("recap selected project root changed")
	}
	directory, err := s.store.OpenDirectory(Canonical)
	if err != nil {
		return errors.New("recap governance root changed")
	}
	defer directory.Close()
	info, err := directory.Stat(".")
	if err != nil || !os.SameFile(s.canonicalInfo, info) {
		return errors.New("recap governance root identity changed")
	}
	return nil
}
func (s *RecapWriteSession) capture(path string) (*recapInput, error) {
	input := &recapInput{path: path}
	s.inputs[path] = input
	file, err := s.store.OpenReadFile(path, 2*1024*1024)
	if errors.Is(err, fs.ErrNotExist) {
		return input, nil
	}
	if err != nil {
		return nil, errors.New("recap target is redirected, unreadable or exceeds its bound")
	}
	input.file = file
	input.info, err = file.Stat()
	if err != nil {
		return nil, err
	}
	input.raw, err = s.store.ReadFileExpected(path, 2*1024*1024, input.info)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(input.raw) {
		return nil, errors.New("recap target is not valid UTF-8")
	}
	input.present = true
	input.mode = input.info.Mode().Perm()
	return input, nil
}
func (s *RecapWriteSession) checkInputs(ctx context.Context, own map[string]string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.checkRoot(); err != nil {
		return err
	}
	if err := localenv.ValidateSnapshot(s.store, s.protected); err != nil {
		return err
	}
	for path, input := range s.inputs {
		if expected, written := own[path]; written {
			expectedMode := input.mode
			if !input.present {
				expectedMode = 0600
			}
			if path == s.report && s.priorReport != nil {
				expectedMode = fs.FileMode(s.priorReport.Mode)
			}
			raw, mode, present, err := readInitExpectedVersion(ctx, s.store, path, expectedMode)
			if err != nil || !present || digest(raw) != expected || mode != expectedMode {
				return errors.New("recap publication changed")
			}
			continue
		}
		if !input.present {
			if _, err := s.store.EntryKind(path); !errors.Is(err, fs.ErrNotExist) {
				return errors.New("recap target appeared after observation")
			}
			continue
		}
		raw, err := s.store.ReadFileExpected(path, 2*1024*1024, input.info)
		mode, modeErr := s.store.EntryKind(path)
		if err != nil || modeErr != nil || mode.Perm() != input.mode || !bytes.Equal(raw, input.raw) {
			return errors.New("recap target changed after observation")
		}
	}
	if _, written := own[s.report]; !written && s.priorReport != nil {
		if err := s.store.CheckPublication(ctx, *s.priorReport); err != nil {
			return errors.New("same-day recap is no longer the original native publication")
		}
	}
	return nil
}

// BeginRecapWrite performs only the existing private recovery preparation and
// takes the shared writer lock. Recovery precedes the caller's ONE audit, so an
// interrupted prefix is never mistaken for an authored same-day collision.
// The caller owns store and closes this session after audit/publication.
func BeginRecapWrite(ctx context.Context, store *safeio.Store, now time.Time) (*RecapWriteSession, error) {
	return beginRecapWrite(ctx, store, now, nil)
}
func beginRecapWrite(ctx context.Context, store *safeio.Store, now time.Time, boundary func(string, int) error) (*RecapWriteSession, error) {
	s := &RecapWriteSession{store: store, now: now, inputs: map[string]*recapInput{}, boundary: boundary, result: RecapWriteResult{Status: "not-applied", Written: []string{}, Backups: []string{}, PlannedBackups: []string{}}}
	if store == nil || now.IsZero() || now.Year() < 1 || now.Year() > 9999 {
		return s, errors.New("recap requires a selected store and observation time")
	}
	if err := ctx.Err(); err != nil {
		return s, err
	}
	s.day = now.Format("2006-01-02")
	s.report = facts.ReportPath(s.day)
	var err error
	s.rootInfo, err = store.RootInfo()
	if err != nil {
		return s, err
	}
	s.canonical, err = store.OpenDirectory(Canonical)
	if err != nil {
		return s, errors.New("recap --write requires existing safe project governance")
	}
	s.canonicalInfo, err = s.canonical.Stat(".")
	if err != nil {
		return s, err
	}
	if err := s.checkRoot(); err != nil {
		return s, err
	}
	s.protected, err = localenv.ReadSnapshot(store)
	if err != nil {
		return s, err
	}
	for _, path := range []string{s.report, recapProgress, Canonical + "/.gitignore", stateformat.Directory} {
		if protectedProjectPath(path, s.protected.Paths) {
			return s, errors.New("recap target overlaps protected local data")
		}
	}
	// Refuse already-known document ambiguity before preparing private state or
	// ignore policy. This read-only preflight never grants write authority: the
	// recovered, locked snapshot is selected again below and before publication.
	if err := preflightRecapProgress(store); err != nil {
		return s, err
	}
	if boundary != nil {
		if err := boundary("before-prepare", 0); err != nil {
			return s, err
		}
	}
	if err := s.checkRoot(); err != nil {
		return s, err
	}
	if err := localenv.ValidateSnapshot(store, s.protected); err != nil {
		return s, err
	}
	s.result.PrivateStateRetained = true
	if err := ensureInitPrivacy(ctx, store); err != nil {
		return s, err
	}
	if err := source.VerifyLifecyclePrivateStorage(ctx, store.Path(), stateformat.Directory); err != nil {
		return s, err
	}
	s.release, err = store.Lock(ctx, initTransactions+"/.init.lock")
	if err != nil {
		return s, err
	}
	if err := s.checkRoot(); err != nil {
		return s, err
	}
	pointer, plan, _, err := loadInitTransaction(ctx, store)
	if err != nil {
		s.result.Status = "recovery-required"
		return s, err
	}
	if pointer.ID != "" && pointer.State != "applied" && pointer.State != "rolled-back" {
		for _, op := range plan.Operations {
			if protectedProjectPath(op.Path, s.protected.Paths) {
				s.result.Status = "recovery-required"
				return s, errors.New("prior native transaction overlaps protected data; preserve it for explicit recovery")
			}
		}
		err = rollbackInitTransaction(ctx, store, pointer, plan, func(op initOperation) error {
			if err := s.checkRoot(); err != nil {
				return err
			}
			if err := localenv.ValidateSnapshot(store, s.protected); err != nil {
				return err
			}
			if protectedProjectPath(op.Path, s.protected.Paths) {
				return errors.New("recap recovery target became protected")
			}
			return nil
		})
		if err == nil {
			s.result.RecoveredPrevious = true
		}
	} else {
		err = recoverPendingInit(ctx, store)
	}
	if err != nil {
		s.result.Status = "recovery-required"
		return s, err
	}
	if _, err := s.capture(s.report); err != nil {
		return s, err
	}
	if _, err := s.capture(recapProgress); err != nil {
		return s, err
	}
	if _, err := recapProgressSection(s.inputs[recapProgress].raw); err != nil {
		return s, err
	}
	if input := s.inputs[s.report]; input.present {
		owned, err := knownInitDerivedOutputs(ctx, store)
		if err != nil {
			return s, err
		}
		version, ok := owned[s.report]
		if !ok || version.SHA != digest(input.raw) || store.CheckPublication(ctx, version.Proof) != nil {
			return s, errors.New("same-day recap is authored or changed; existing report preserved")
		}
		proof := version.Proof
		s.priorReport = &proof
	}
	if err := s.checkInputs(ctx, nil); err != nil {
		return s, err
	}
	s.result.Status = "prepared"
	return s, nil
}

func preflightRecapProgress(store *safeio.Store) error {
	file, err := store.OpenReadFile(recapProgress, 2*1024*1024)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("progress document is redirected, unreadable or exceeds its bound")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	raw, err := store.ReadFileExpected(recapProgress, 2*1024*1024, info)
	if err != nil {
		return err
	}
	_, err = recapProgressSection(raw)
	return err
}

type recapSection struct {
	start, end int
	newline    string
}

// ATX sections end at a heading of the same or a higher level. Recognize the
// fixed managed H2 without interpreting code samples as headings. Setext-like
// boundaries inside the selected interval refuse: distinguishing those from
// thematic breaks needs more Markdown context than this bounded writer owns.
func recapProgressSection(original []byte) (recapSection, error) {
	selected := recapSection{start: -1, end: len(original), newline: "\n"}
	if !utf8.Valid(original) {
		return selected, errors.New("progress document is not valid UTF-8")
	}
	type line struct {
		start, end  int
		text, title string
		level       int
		maybeSetext bool
	}
	lines := []line{}
	offset := 0
	for _, raw := range strings.SplitAfter(string(original), "\n") {
		if raw == "" {
			continue
		}
		text := strings.TrimSuffix(raw, "\n")
		text = strings.TrimSuffix(text, "\r")
		lines = append(lines, line{start: offset, end: offset + len(raw), text: text})
		offset += len(raw)
	}
	var fence byte
	fenceWidth := 0
	for index, item := range lines {
		trimmed := strings.TrimLeft(item.text, " ")
		indent := len(item.text) - len(trimmed)
		if indent > 3 || strings.HasPrefix(trimmed, "\t") {
			continue
		}
		width := 0
		if len(trimmed) > 0 && (trimmed[0] == '`' || trimmed[0] == '~') {
			for width < len(trimmed) && trimmed[width] == trimmed[0] {
				width++
			}
		}
		if fence != 0 {
			if width >= fenceWidth && len(trimmed) > 0 && trimmed[0] == fence && strings.Trim(trimmed[width:], " \t") == "" {
				fence = 0
				fenceWidth = 0
			}
			continue
		}
		if width >= 3 && (trimmed[0] != '`' || !strings.Contains(trimmed[width:], "`")) {
			fence = trimmed[0]
			fenceWidth = width
			continue
		}
		lines[index].level, lines[index].title = recapATXHeading(trimmed)
		marker := strings.TrimRight(trimmed, " \t")
		if len(marker) > 0 && (marker[0] == '=' || marker[0] == '-') {
			lines[index].maybeSetext = strings.Trim(marker, string(marker[0])) == ""
		}
	}
	if fence != 0 {
		return selected, errors.New("progress has an unclosed code fence; managed section is ambiguous")
	}
	first, found := -1, 0
	for index, item := range lines {
		if item.level != 2 || item.title != "Last Recap" {
			continue
		}
		found++
		if first >= 0 {
			continue
		}
		first, selected.start = index, item.start
		if strings.HasSuffix(string(original[item.start:item.end]), "\r\n") {
			selected.newline = "\r\n"
		}
	}
	if found > 1 {
		return selected, errors.New("progress contains ambiguous duplicate Last Recap sections")
	}
	if first >= 0 {
		for _, next := range lines[first+1:] {
			if next.level > 0 && next.level <= 2 {
				selected.end = next.start
				break
			}
			if next.maybeSetext {
				return selected, errors.New("progress has a possible Setext heading or thematic break inside Last Recap; managed section is ambiguous")
			}
		}
	}
	return selected, nil
}

// The caller has already excluded fenced and four-column indented code. An
// escaped opening hash is not an ATX marker; a closing sequence needs preceding
// whitespace, so a literal hash attached to the title cannot rename a section.
func recapATXHeading(text string) (int, string) {
	width := 0
	for width < len(text) && text[width] == '#' {
		width++
	}
	if width == 0 || width > 6 || width < len(text) && text[width] != ' ' && text[width] != '\t' {
		return 0, ""
	}
	title := strings.Trim(text[width:], " \t")
	closing := len(title)
	for closing > 0 && title[closing-1] == '#' {
		closing--
	}
	if closing < len(title) && (closing == 0 || title[closing-1] == ' ' || title[closing-1] == '\t') {
		title = strings.TrimRight(title[:closing], " \t")
	}
	return width, title
}

// Replace only the selected section's exact byte interval. Outside bytes and
// newline choices are never normalized, including a following H1 user section.
func recapProgressContent(original, block []byte) ([]byte, error) {
	selected, err := recapProgressSection(original)
	if err != nil {
		return nil, err
	}
	replacement := bytes.ReplaceAll(block, []byte("\n"), []byte(selected.newline))
	if selected.start >= 0 {
		out := append([]byte{}, original[:selected.start]...)
		out = append(out, replacement...)
		out = append(out, original[selected.end:]...)
		return out, nil
	}
	out := append([]byte{}, original...)
	if len(out) == 0 {
		out = []byte("# Progress\n")
	}
	if !bytes.HasSuffix(out, []byte("\n")) {
		out = append(out, '\n')
	}
	if !bytes.HasSuffix(out, []byte("\n\n")) {
		out = append(out, '\n')
	}
	return append(out, block...), nil
}

func (s *RecapWriteSession) Record(ctx context.Context, document facts.Document) (RecapWriteResult, error) {
	if s == nil {
		return RecapWriteResult{Status: "not-applied", Written: []string{}, Backups: []string{}}, errors.New("recap session is missing")
	}
	if s.closed || s.release == nil || document.Day != s.day {
		return s.result, errors.New("recap session is closed or observation day changed")
	}
	report, err := facts.Markdown(document)
	if err != nil {
		return s.result, err
	}
	block, err := facts.ProgressBlock(document)
	if err != nil {
		return s.result, err
	}
	if err := s.checkInputs(ctx, nil); err != nil {
		return s.result, err
	}
	progress, err := recapProgressContent(s.inputs[recapProgress].raw, block)
	if err != nil {
		return s.result, err
	}
	if len(progress) > 2*1024*1024 {
		return s.result, errors.New("progress update exceeds its bound")
	}
	id, err := initIdentifier()
	if err != nil {
		return s.result, err
	}
	s.result.TransactionID = id
	writes := []initWrite{}
	for _, path := range []string{s.report, recapProgress} {
		input := s.inputs[path]
		if !input.present {
			continue
		}
		backup := Canonical + "/changes/backups/" + id + "/recap/" + map[bool]string{true: "progress.md", false: s.day + "-recap.md"}[path == recapProgress]
		if _, _, exists, err := readInitVersion(s.store, backup); err != nil || exists {
			return s.result, errors.New("recap backup collision; preserve existing data")
		}
		writes = append(writes, initWrite{Path: backup, After: append([]byte{}, input.raw...), AfterMode: 0600})
		s.result.PlannedBackups = append(s.result.PlannedBackups, backup)
	}
	for _, item := range []struct {
		path string
		raw  []byte
	}{{s.report, report}, {recapProgress, progress}} {
		input := s.inputs[item.path]
		mode := input.mode
		if !input.present {
			mode = 0600
		}
		write := initWrite{Path: item.path, Before: input.raw, After: item.raw, BeforePresent: input.present, BeforeMode: input.mode, AfterMode: mode}
		if item.path == s.report {
			write.BeforePublication = s.priorReport
			if s.priorReport != nil {
				write.BeforeMode = fs.FileMode(s.priorReport.Mode)
				write.AfterMode = write.BeforeMode
			}
			write.ChangeOriginID = id
		}
		writes = append(writes, write)
	}
	paths := append([]string{s.report, recapProgress}, s.result.PlannedBackups...)
	privacy, err := source.ObserveLifecyclePrivacy(ctx, s.store.Path(), paths)
	if err != nil {
		return s.result, err
	}
	fence := func(own map[string]string) error {
		if err := s.checkInputs(ctx, own); err != nil {
			return err
		}
		if err := source.ValidateLifecyclePrivacyIndex(ctx, s.store.Path(), privacy.Index); err != nil {
			return err
		}
		return source.VerifyLifecyclePrivateStorage(ctx, s.store.Path(), stateformat.Directory)
	}
	before := func(n int) error {
		if s.boundary != nil {
			if err := s.boundary("before-file", n); err != nil {
				return err
			}
		}
		own := map[string]string{}
		for _, write := range writes[:n] {
			own[write.Path] = digest(write.After)
		}
		return fence(own)
	}
	state, err := applyInitWritesReferenced(ctx, s.store, id, writes, nil, fence, before)
	s.result.Status = state
	s.result.OperationCommitted = state == "applied" || state == "applied-private-cleanup-required"
	if !s.result.OperationCommitted {
		if state == "recovery-required" {
			readCtx := context.WithoutCancel(ctx)
			if pointer, plan, _, loadErr := loadInitTransaction(readCtx, s.store); loadErr == nil && pointer.ID == id {
				if proofs, proofErr := initPublicationProofs(readCtx, s.store, pointer, plan); proofErr == nil {
					for _, op := range plan.Operations {
						if proof, ok := proofs[op.Index]; ok && strings.HasPrefix(op.Path, Canonical+"/changes/backups/"+id+"/recap/") && s.store.CheckPublication(readCtx, proof) == nil {
							s.result.Backups = append(s.result.Backups, op.Path)
						}
					}
				}
			}
		}
		return s.result, err
	}
	s.result.Written = []string{s.report, recapProgress}
	s.result.Backups = append([]string{}, s.result.PlannedBackups...)
	if err != nil {
		return s.result, err
	}
	s.result.Status = "written"
	// Every explicit recap publication, even identical same-day content, is the
	// newest native category group while this shared lock is held. The existing
	// active3/archive3 policy therefore protects the current recap without a new
	// global policy or deleting any unowned historical/user artifacts.
	maintenance := maintainChangeArtifacts(ctx, s.store, id, nil, InitOptions{}, true, nil)
	s.result.Maintenance = &maintenance
	if maintenance.Status == "partial" {
		s.result.Status = "written-maintenance-pending"
	}
	return s.result, nil
}
