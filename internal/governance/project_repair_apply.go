package governance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
)

func (p *projectRepairPlan) fence(own map[string]string, backupDirectory string) error {
	if err := p.ctx.Err(); err != nil {
		return err
	}
	if err := localenv.ValidateSnapshot(p.store, p.protected); err != nil {
		return err
	}
	for selected, input := range p.inputs {
		if sum, written := own[selected]; written {
			expectedMode := input.mode
			for _, write := range p.writes {
				if write.Path == selected {
					expectedMode = write.AfterMode
					break
				}
			}
			raw, mode, exists, err := readInitExpectedVersion(p.ctx, p.store, selected, expectedMode)
			if err != nil || !exists || digest(raw) != sum || mode != expectedMode {
				return errors.New("project repair publication changed")
			}
			continue
		}
		if !input.exists {
			if _, err := p.store.EntryKind(selected); !errors.Is(err, fs.ErrNotExist) {
				return errors.New("project repair missing input appeared after planning")
			}
			continue
		}
		raw, err := p.store.ReadFileExpected(selected, maxInitFileBytes, input.info)
		mode, modeErr := p.store.EntryKind(selected)
		if err != nil || modeErr != nil || mode.Perm() != input.mode || !bytes.Equal(raw, input.raw) {
			return errors.New("project repair input changed after planning")
		}
	}
	for directory, names := range p.backupListings {
		entries, err := p.store.ReadDirBounded(p.ctx, directory, 256)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return errors.New("project repair original backup selection changed")
		}
		actual := []string{}
		for _, entry := range entries {
			if backupDirectory != "" && entry.Name() == backupDirectory {
				continue
			}
			actual = append(actual, entry.Name())
		}
		if !slices.Equal(names, actual) {
			return errors.New("project repair backup inventory changed after selection")
		}
	}
	// control.Path was authenticated by the domain reader before publication
	// and its exact inode/bytes are fenced above. This callback also runs while
	// the shared journal lock is held, so it must never reacquire history locks.
	return nil
}

func (p *projectRepairPlan) preparePrivacy() error {
	selected := Canonical + "/.gitignore"
	input, err := p.read(selected)
	if err != nil {
		return err
	}
	before := append([]byte{}, input.raw...)
	if err := ensureInitPrivacyVersion(p.ctx, p.store, input.raw, input.mode, input.exists); err != nil {
		return err
	}
	after, mode, exists, err := readInitVersion(p.store, selected)
	if err != nil || !exists || !bytes.Equal(after, initPrivacyContent(before)) {
		return errors.New("project repair private preparation differs from the declared append")
	}
	if input.file != nil {
		input.file.Close()
	}
	p.bytes -= len(input.raw)
	delete(p.inputs, selected)
	if _, err := p.read(selected); err != nil {
		return err
	}
	filtered := []initWrite{}
	for _, write := range p.writes {
		if write.Path != selected {
			filtered = append(filtered, write)
			continue
		}
		if !bytes.HasPrefix(write.After, before) {
			return errors.New("project repair ignore proposal does not preserve authored input")
		}
		next := append([]byte{}, after...)
		for _, entry := range strings.Split(string(write.After[len(before):]), "\n") {
			entry = strings.TrimSpace(entry)
			if entry == "" || projectRepairIgnored(string(next), entry) {
				continue
			}
			if len(next) > 0 && next[len(next)-1] != '\n' {
				next = append(next, '\n')
			}
			next = append(next, []byte(entry+"\n")...)
		}
		if !bytes.Equal(after, next) {
			write.Before = after
			write.BeforePresent = true
			write.BeforeMode = mode
			write.AfterMode = mode
			write.After = next
			filtered = append(filtered, write)
		}
	}
	p.writes = filtered
	if !bytes.Equal(before, after) {
		p.result.Actions = append(p.result.Actions, "retained necessary native-private recovery exclusions without replacing authored ignore content")
	}
	return nil
}

func (p *projectRepairPlan) appendBackupsAndReport(id string) (string, error) {
	backupDirectory := p.now.UTC().Format("2006-01-02-150405.000000000") + "-" + id
	primary := append([]initWrite{}, p.writes...)
	for _, write := range primary {
		if !write.Entrypoint || !write.BeforePresent {
			continue
		}
		backup := projectRepairBackupPath(backupDirectory, write.Path)
		for _, item := range []struct {
			path string
			raw  []byte
		}{{backup, write.Before}, {backup + ".metadata.json", jsonDocument(map[string]any{"version": 1, "path": write.Path, "sha256": digest(write.Before), "mode": uint32(write.BeforeMode)})}} {
			input, err := p.read(item.path)
			if err != nil {
				return "", err
			}
			if input.exists {
				return "", errors.New("project repair backup collision; existing backup preserved")
			}
			if err := p.write(item.path, item.raw, false); err != nil {
				return "", err
			}
		}
		for n := range p.selected {
			if p.selected[n].Source == write.Path {
				p.selected[n].Backup = backup
			}
		}
	}
	// Recovery copies are public-path artifacts but always effectively private.
	// Publish them BEFORE replacing adapters or imported targets, so a partial
	// publication cannot discard the only ordinary original-source backup.
	backups, ordinary := []initWrite{}, []initWrite{}
	for _, write := range p.writes {
		if strings.HasPrefix(write.Path, Canonical+"/changes/backups/") {
			backups = append(backups, write)
		} else {
			ordinary = append(ordinary, write)
		}
	}
	p.writes = append(backups, ordinary...)
	var body strings.Builder
	body.WriteString("# Project Repair Report\n\nFixed repairs preserve original project guidance. This report is not semantic defaults review or execution authorization.\n\n| Code | Source | Result |\n| --- | --- | --- |\n")
	for _, item := range p.selected {
		action := "applied fixed repair"
		if !item.Recoverable {
			action = "skipped; original guidance requires explicit recovery"
		}
		fmt.Fprintf(&body, "| %s | %s | %s |\n", sourceCodeSpan(item.Code), sourceCodeSpan(item.Source), action)
	}
	report := Canonical + "/changes/" + id + "-repair-report.md"
	input, err := p.read(report)
	if err != nil {
		return "", err
	}
	if input.exists {
		return "", errors.New("project repair report collision; existing report preserved")
	}
	if err := p.write(report, []byte(body.String()), false); err != nil {
		return "", err
	}
	for n := range p.writes {
		if p.writes[n].Path == report {
			p.writes[n].ChangeOriginID = id
		}
	}
	return backupDirectory, nil
}

// ApplyProjectRepairs applies only the selected closed project repairs under
// the existing initialization lock/journal/recovery contract. It never calls
// Initialize, modifies the index, edits machine settings or resets loop state.
func ApplyProjectRepairs(ctx context.Context, root string, options ProjectRepairOptions, now time.Time) (ProjectRepairResult, error) {
	result := projectRepairResult(options, "apply")
	options, err := projectRepairOptions(options)
	if err != nil {
		return result, err
	}
	store, err := openClassificationRoot(root)
	if err != nil {
		return result, err
	}
	defer store.Close()
	rootInfo, err := store.RootInfo()
	if err != nil {
		return result, err
	}
	canonical, err := store.OpenDirectory(Canonical)
	if err != nil {
		return result, errors.New("project repair requires existing safe governance")
	}
	defer canonical.Close()
	canonicalInfo, err := canonical.Stat(".")
	if err != nil {
		return result, err
	}
	checkRoot := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := lexicalProjectRoot(store.Path()); err != nil {
			return err
		}
		live, err := os.Stat(store.Path())
		if err != nil || !os.SameFile(rootInfo, live) {
			return errors.New("project repair selected root changed")
		}
		current, err := store.OpenDirectory(Canonical)
		if err != nil {
			return errors.New("project repair governance directory changed")
		}
		defer current.Close()
		actual, err := current.Stat(".")
		if err != nil || !os.SameFile(canonicalInfo, actual) {
			return errors.New("project repair governance identity changed")
		}
		return nil
	}
	p, err := buildProjectRepairPlan(ctx, store, options, now)
	if err != nil {
		return result, err
	}
	defer func() { p.close() }()
	p.result.Action = "apply"
	if p.result.Control.Status == "blocked" {
		return p.result, nil
	}
	_, recoveryErr := store.EntryKind(initTransactions)
	possibleRecovery := recoveryErr == nil
	if recoveryErr != nil && !errors.Is(recoveryErr, fs.ErrNotExist) {
		return p.result, recoveryErr
	}
	if len(p.selected) == 0 && !possibleRecovery {
		return p.result, nil
	}
	recoverable := false
	for _, item := range p.selected {
		recoverable = recoverable || item.Recoverable
	}
	if !recoverable && !possibleRecovery {
		p.result.Status = "skipped"
		return p.result, nil
	}
	if err := checkRoot(); err != nil {
		return p.result, err
	}
	if err := p.fence(nil, ""); err != nil {
		return p.result, err
	}
	for _, selected := range append([]string{Canonical + "/.gitignore", stateformat.Directory}, func() []string {
		paths := []string{}
		for _, write := range p.writes {
			paths = append(paths, write.Path)
		}
		return paths
	}()...) {
		if protectedProjectPath(selected, p.protected.Paths) {
			return p.result, errors.New("project repair overlaps registered local data")
		}
	}
	if options.boundary != nil {
		if err := options.boundary("before-privacy", 0); err != nil {
			return p.result, err
		}
	}
	if err := checkRoot(); err != nil {
		return p.result, err
	}
	p.result.PrivateStateRetained = true
	if err := p.preparePrivacy(); err != nil {
		return p.result, err
	}
	if err := source.VerifyLifecyclePrivateStorage(ctx, store.Path(), stateformat.Directory); err != nil {
		return p.result, err
	}
	unlock, err := store.Lock(ctx, initTransactions+"/.init.lock")
	if err != nil {
		return p.result, err
	}
	defer unlock()
	if options.boundary != nil {
		if err := options.boundary("after-owner-lock", 0); err != nil {
			return p.result, err
		}
	}
	if err := checkRoot(); err != nil {
		return p.result, err
	}
	if err := p.fence(nil, ""); err != nil {
		return p.result, err
	}
	pointer, previousPlan, _, loadErr := loadInitTransaction(ctx, store)
	if loadErr != nil {
		p.result.Status = "recovery-required"
		return p.result, loadErr
	}
	pending := pointer.ID != "" && pointer.State != "applied" && pointer.State != "rolled-back"
	recoverErr := error(nil)
	if pending {
		p.result.TransactionID = pointer.ID
		for _, operation := range previousPlan.Operations {
			if protectedProjectPath(operation.Path, p.protected.Paths) {
				p.result.Status = "recovery-required"
				return p.result, errors.New("pending project transaction overlaps registered local data; explicit recovery is required")
			}
		}
		recoverErr = rollbackInitTransaction(ctx, store, pointer, previousPlan, func(operation initOperation) error {
			if err := checkRoot(); err != nil {
				return err
			}
			if err := localenv.ValidateSnapshot(store, p.protected); err != nil {
				return err
			}
			if protectedProjectPath(operation.Path, p.protected.Paths) {
				return errors.New("project recovery target became protected local data")
			}
			return nil
		})
	} else {
		recoverErr = recoverPendingInit(ctx, store)
	}
	if recoverErr != nil {
		p.result.Status = "recovery-required"
		return p.result, recoverErr
	}
	// Rebuild only after the shared recovery has validated/restored original
	// transaction lineage. No project mutation is performed by this planner.
	// Input drift before recovery is rejected by the initial descriptor fence.
	if pending {
		previous := p
		fresh, planErr := buildProjectRepairPlan(ctx, store, options, now)
		if planErr != nil {
			return previous.result, planErr
		}
		fresh.result.Action = "apply"
		fresh.result.PrivateStateRetained = true
		fresh.result.Actions = append(append([]string{}, previous.result.Actions...), "checked existing native transaction recovery before rebuilding the selected repair")
		p = fresh
		previous.close()
		if p.result.Control.Status == "blocked" {
			return p.result, nil
		}
		if len(p.selected) == 0 {
			return p.result, nil
		}
		recoverable = false
		for _, item := range p.selected {
			recoverable = recoverable || item.Recoverable
		}
		if !recoverable {
			p.result.Status = "skipped"
			return p.result, nil
		}
	}
	if len(p.selected) == 0 {
		return p.result, nil
	}
	recoverable = false
	for _, item := range p.selected {
		recoverable = recoverable || item.Recoverable
	}
	if !recoverable {
		p.result.Status = "skipped"
		return p.result, nil
	}
	if err := p.fence(nil, ""); err != nil {
		return p.result, err
	}
	id, err := initIdentifier()
	if err != nil {
		return p.result, err
	}
	p.result.TransactionID = id
	backupDirectory, err := p.appendBackupsAndReport(id)
	if err != nil {
		return p.result, err
	}
	paths, fenced := []string{}, []string{Canonical + "/.gitignore", ".gitignore"}
	for name := range p.inputs {
		paths = append(paths, name)
	}
	for _, write := range p.writes {
		fenced = append(fenced, write.Path)
	}
	privacy, err := source.ObserveLifecyclePrivacyWithFencedPolicies(ctx, store.Path(), uniqueSorted(paths), uniqueSorted(fenced))
	if err != nil {
		return p.result, err
	}
	fence := func(own map[string]string) error {
		if err := checkRoot(); err != nil {
			return err
		}
		if err := p.fence(own, backupDirectory); err != nil {
			return err
		}
		if err := source.ValidateLifecyclePrivacyIndex(ctx, store.Path(), privacy.Index); err != nil {
			return err
		}
		if err := source.VerifyLifecyclePrivateStorage(ctx, store.Path(), stateformat.Directory); err != nil {
			return err
		}
		private := []string{}
		for _, selected := range p.private {
			if _, done := own[selected]; done {
				private = append(private, selected)
			}
		}
		if len(private) > 0 {
			if err := source.VerifyLifecyclePrivateFiles(ctx, store.Path(), private); err != nil {
				return err
			}
		}
		return nil
	}
	before := func(n int) error {
		if options.boundary != nil {
			if err := options.boundary("before-file", n); err != nil {
				return err
			}
		}
		own := map[string]string{}
		for _, write := range p.writes[:n] {
			own[write.Path] = digest(write.After)
		}
		return fence(own)
	}
	state, err := applyInitWritesReferenced(ctx, store, id, p.writes, nil, fence, before)
	p.result.Status = state
	p.result.OperationCommitted = state == "applied" || state == "applied-private-cleanup-required"
	if p.result.OperationCommitted {
		p.result.Status = "repaired"
		for _, item := range p.selected {
			if item.Recoverable {
				item.Action = "applied fixed project repair"
				p.result.Applied = append(p.result.Applied, item)
			} else {
				p.result.Status = "partial"
				p.result.Actions = append(p.result.Actions, "skipped "+item.Code+": "+item.Reason)
			}
		}
		for _, write := range p.writes {
			p.result.Actions = append(p.result.Actions, "wrote "+publicFact(write.Path))
		}
		if state == "applied-private-cleanup-required" {
			p.result.Status = state
		}
	}
	return p.result, err
}
