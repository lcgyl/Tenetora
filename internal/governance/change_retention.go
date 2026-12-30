package governance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type ChangeMaintenance struct {
	Basis            string           `json:"basis"`
	Status           string           `json:"status"`
	TransactionID    string           `json:"transaction_id,omitempty"`
	PrimaryCommitted bool             `json:"primary_committed"`
	Planned          []InitFileResult `json:"planned"`
	Applied          []InitFileResult `json:"applied"`
	Preserved        []string         `json:"preserved"`
	Pending          int              `json:"pending"`
	Warnings         []string         `json:"warnings"`
	IndexSHA256      string           `json:"index_sha256,omitempty"`
}
type changeInput struct {
	SHA   string
	Mode  fs.FileMode
	Proof *safeio.PublicationProof
}
type changePlan struct {
	result    ChangeMaintenance
	writes    []initWrite
	inputs    map[string]changeInput
	inventory map[string]string
	view      map[string]string
}

func currentChangeReferences(store *safeio.Store, guidance []BaselineFile) (map[string]bool, map[string]changeInput, error) {
	refs := map[string]bool{}
	inputs := map[string]changeInput{}
	relative := Canonical + "/state/current-evidence.json"
	raw, mode, exists, err := readInitVersion(store, relative)
	if err != nil {
		return nil, nil, err
	}
	if exists {
		var pointer struct {
			Version int               `json:"version"`
			Current map[string]string `json:"current"`
		}
		if strictjson.Decode(raw, &pointer) != nil || pointer.Version != 1 || pointer.Current == nil {
			return nil, nil, errors.New("current evidence pointer is unavailable; preserve change artifacts")
		}
		inputs[relative] = changeInput{SHA: digest(raw), Mode: mode}
		for _, key := range []string{"evidence", "report"} {
			target := pointer.Current[key]
			info, ok := classifyChange(target)
			if !ok || info.Archived || info.Category != "evidence" {
				return nil, nil, errors.New("current evidence pointer has an invalid artifact reference")
			}
			if !strings.HasSuffix(target, "-extraction-"+map[string]string{"evidence": "evidence.json", "report": "report.md"}[key]) {
				return nil, nil, errors.New("current evidence pointer artifact kind differs from its field")
			}
			if kind, err := store.EntryKind(target); err != nil || !kind.IsRegular() {
				return nil, nil, errors.New("current evidence pointer target is absent or unsafe; preserve change history")
			}
			refs[target] = true
		}
	}
	budget := 0
	for _, file := range guidance {
		if !semanticUpdatePath(file.Path) {
			continue
		}
		raw, mode, exists, err := readInitVersion(store, file.Path)
		if err != nil {
			return nil, nil, err
		}
		if !exists {
			continue
		}
		budget += len(raw)
		if budget > 16*1024*1024 {
			return nil, nil, errors.New("change reference scan exceeds byte bound")
		}
		inputs[file.Path] = changeInput{SHA: digest(raw), Mode: mode}
		for _, reference := range generatedEvidenceReference.FindAllString(string(raw), -1) {
			refs[reference] = true
		}
	}
	return refs, inputs, nil
}

func nativeChangeVersion(ctx context.Context, store *safeio.Store, relative string, version initDerivedVersion) (int64, bool) {
	raw, selected, err := store.SelectPublicationInput(ctx, version.Proof, relative, maxInitFileBytes)
	if err != nil {
		return 0, false
	}
	if err := selected.Close(); err != nil || digest(raw) != version.SHA || ctx.Err() != nil {
		return 0, false
	}
	return int64(len(raw)), true
}

func candidateCohorts(plans []initTransaction) (map[string]bool, map[string]bool) {
	cohorts := [][]string{}
	for _, plan := range plans {
		refs := slices.Clone(plan.CandidateRefs)
		if refs == nil {
			for _, op := range plan.Operations {
				if !op.Delete && candidatePath(op.Path) {
					refs = append(refs, op.Path)
				}
			}
		}
		if len(refs) > 0 {
			cohorts = append(cohorts, uniqueSorted(refs))
		}
	}
	active, archive := map[string]bool{}, map[string]bool{}
	for n := len(cohorts) - 1; n >= 0 && n >= len(cohorts)-4; n-- {
		target := archive
		if n >= len(cohorts)-2 {
			target = active
		}
		for _, reference := range cohorts[n] {
			target[reference] = true
		}
	}
	return active, archive
}

func planChangeMaintenance(ctx context.Context, store *safeio.Store, primaryID string, guidance []BaselineFile, options InitOptions, limits ...int) (changePlan, error) {
	plan := changePlan{result: ChangeMaintenance{Status: "planned", Planned: []InitFileResult{}, Applied: []InitFileResult{}, Preserved: []string{}, Warnings: []string{}}, writes: []initWrite{}, inputs: map[string]changeInput{}}
	operationLimit := 400
	if len(limits) > 0 {
		operationLimit = limits[0]
	}
	if operationLimit < 1 || operationLimit > 400 {
		return plan, errors.New("invalid change maintenance batch limit")
	}
	inventory, err := inventoryChanges(ctx, store)
	if err != nil {
		return plan, err
	}
	plan.inventory = inventory
	plan.view = map[string]string{}
	for p, k := range inventory {
		plan.view[p] = k
	}
	refs, referenceInputs, err := currentChangeReferences(store, guidance)
	if err != nil {
		return plan, err
	}
	for p, input := range referenceInputs {
		plan.inputs[p] = input
	}
	versions, _, applied, err := initDerivedProvenance(ctx, store)
	if err != nil {
		return plan, err
	}
	activeCandidates, archivedCandidates := candidateCohorts(applied)
	owned := map[string]initDerivedVersion{}
	sizes := map[string]int64{}
	infos := map[string]changeArtifact{}
	for relative, version := range versions {
		info, artifact := classifyChange(relative)
		if !artifact && relative != changesIndex {
			continue
		}
		size, valid := nativeChangeVersion(ctx, store, relative, version)
		if !valid {
			if _, exists := inventory[relative]; exists {
				plan.result.Preserved = append(plan.result.Preserved, relative)
			}
			continue
		}
		owned[relative] = version
		sizes[relative] = size
		if artifact {
			infos[relative] = info
		}
	}
	// Keep citations from pending native candidates usable as actual files.
	for relative := range activeCandidates {
		raw, mode, exists, err := readInitVersion(store, relative)
		if err != nil {
			return plan, err
		}
		if !exists {
			continue
		}
		plan.inputs[relative] = changeInput{SHA: digest(raw), Mode: mode}
		for _, reference := range generatedEvidenceReference.FindAllString(string(raw), -1) {
			refs[reference] = true
		}
	}
	orders := map[string]uint64{}
	for n, transaction := range applied {
		orders[transaction.ID] = uint64(n + 1)
	}
	groups := map[string]map[string]uint64{}
	for relative, info := range infos {
		if info.Category == "update-candidates" {
			continue
		}
		if groups[info.Category] == nil {
			groups[info.Category] = map[string]uint64{}
		}
		order := orders[info.Group]
		if order == 0 {
			order = owned[relative].Order
		}
		groups[info.Category][info.Group] = max(groups[info.Category][info.Group], order)
	}
	activeGroups, archiveGroups := map[string]map[string]bool{}, map[string]map[string]bool{}
	for category, groupOrders := range groups {
		keys := []string{}
		for key := range groupOrders {
			keys = append(keys, key)
		}
		slices.SortFunc(keys, func(a, b string) int {
			if groupOrders[a] < groupOrders[b] {
				return -1
			}
			if groupOrders[a] > groupOrders[b] {
				return 1
			}
			return strings.Compare(a, b)
		})
		currentKeep, archivedKeep := 3, 3
		if category == "bootstrap" {
			currentKeep, archivedKeep = 1, 1
		}
		activeGroups[category], archiveGroups[category] = map[string]bool{}, map[string]bool{}
		if category == "evidence" {
			for _, info := range infos {
				if info.Category == category && (refs[info.ActivePath] || info.Group == primaryID) {
					activeGroups[category][info.Group] = true
				}
			}
		} else {
			for n := max(0, len(keys)-currentKeep); n < len(keys); n++ {
				activeGroups[category][keys[n]] = true
			}
		}
		remaining := []string{}
		for _, key := range keys {
			if !activeGroups[category][key] {
				remaining = append(remaining, key)
			}
		}
		for n := max(0, len(remaining)-archivedKeep); n < len(remaining); n++ {
			archiveGroups[category][remaining[n]] = true
		}
	}
	paths := []string{}
	for relative := range infos {
		paths = append(paths, relative)
	}
	slices.SortFunc(paths, func(a, b string) int {
		if owned[a].Order < owned[b].Order {
			return -1
		}
		if owned[a].Order > owned[b].Order {
			return 1
		}
		return strings.Compare(a, b)
	})
	writeBytes := 0
	for _, relative := range paths {
		info, version := infos[relative], owned[relative]
		keepActive, keepArchive := activeGroups[info.Category][info.Group], archiveGroups[info.Category][info.Group]
		if info.Category == "update-candidates" {
			keepActive, keepArchive = activeCandidates[info.ActivePath], archivedCandidates[info.ActivePath]
		}
		if !info.Archived && keepActive || info.Archived && (keepActive || keepArchive || refs[info.ActivePath]) {
			continue
		}
		move := !info.Archived && keepArchive
		destination := ""
		extra := 1
		cost := int(sizes[relative])
		if move {
			destination = archiveChangePath(info)
			if kind, present := plan.view[destination]; present {
				other, known := owned[destination]
				if kind != "file" || !known || other.SHA != version.SHA || other.Mode != version.Mode {
					plan.result.Preserved = append(plan.result.Preserved, relative)
					plan.result.Warnings = append(plan.result.Warnings, "archive destination belongs to different or unverified data")
					continue
				}
				proof := other.Proof
				plan.inputs[destination] = changeInput{SHA: other.SHA, Mode: other.Mode, Proof: &proof}
			} else {
				extra++
				cost += int(sizes[relative])
			}
		}
		stageCopy := move && cost > 24*1024*1024 && extra == 2
		if stageCopy {
			extra = 1
			cost = int(sizes[relative])
		}
		if len(plan.writes)+extra > operationLimit || writeBytes+cost > 24*1024*1024 {
			plan.result.Pending++
			continue
		}
		writeBytes += cost
		body, selected, err := store.SelectPublicationInput(ctx, version.Proof, relative, maxInitFileBytes)
		if err != nil {
			return plan, err
		}
		if err := selected.Close(); err != nil || digest(body) != version.SHA {
			return plan, errors.New("selected change artifact changed before bounded batch planning")
		}
		if move {
			if _, exists := plan.view[destination]; !exists {
				plan.writes = append(plan.writes, initWrite{Path: destination, After: body, AfterMode: version.Mode, ChangeOriginID: version.OriginID})
				plan.view[destination] = "file"
				owned[destination] = version
			}
			if stageCopy {
				proof := version.Proof
				plan.inputs[relative] = changeInput{SHA: version.SHA, Mode: version.Mode, Proof: &proof}
				plan.result.Pending++
				plan.result.Planned = append(plan.result.Planned, InitFileResult{relative, "stage-archive-copy -> " + destination})
				continue
			}
			plan.result.Planned = append(plan.result.Planned, InitFileResult{relative, "archive -> " + destination})
		} else {
			plan.result.Planned = append(plan.result.Planned, InitFileResult{relative, "prune-native-change-artifact"})
		}
		proof := version.Proof
		plan.inputs[relative] = changeInput{SHA: version.SHA, Mode: version.Mode, Proof: &proof}
		plan.writes = append(plan.writes, initWrite{Path: relative, Before: body, After: body, BeforePresent: true, BeforeMode: version.Mode, AfterMode: version.Mode, Delete: true, BeforePublication: &proof})
		delete(plan.view, relative)
		delete(owned, relative)
	}
	index := renderChangeIndex(plan.view, owned, refs)
	if len(index) > maxInitFileBytes {
		return plan, errors.New("change index exceeds byte bound")
	}
	before, mode, exists, err := readInitVersion(store, changesIndex)
	if err != nil {
		return plan, err
	}
	if !bytes.Equal(before, index) {
		version, native := owned[changesIndex]
		if exists && !native {
			plan.result.Preserved = append(plan.result.Preserved, changesIndex)
			plan.result.Warnings = append(plan.result.Warnings, "user-owned changes index preserved")
			plan.result.IndexSHA256 = digest(before)
		} else {
			var proof *safeio.PublicationProof
			if native {
				value := version.Proof
				proof = &value
				mode = version.Mode
			}
			plan.writes = append(plan.writes, initWrite{Path: changesIndex, Before: before, After: index, BeforePresent: exists, BeforeMode: mode, AfterMode: 0600, BeforePublication: proof})
			plan.result.Planned = append(plan.result.Planned, InitFileResult{changesIndex, "refresh-changes-index"})
			plan.result.IndexSHA256 = digest(index)
		}
	} else {
		plan.result.IndexSHA256 = digest(index)
	}
	slices.SortStableFunc(plan.writes, func(a, b initWrite) int {
		if a.Delete != b.Delete {
			if a.Delete {
				return 1
			}
			return -1
		}
		return strings.Compare(a.Path, b.Path)
	})
	return plan, nil
}

func checkChangeInputs(ctx context.Context, store *safeio.Store, plan changePlan, own map[string]string) error {
	for relative, input := range plan.inputs {
		expected := input.SHA
		if after, ok := own[relative]; ok {
			expected = after
		}
		raw, mode, exists, err := readInitVersion(store, relative)
		if expected == "" {
			if err != nil || exists {
				return errors.New("change maintenance input changed")
			}
			continue
		}
		if err != nil || !exists || digest(raw) != expected {
			return errors.New("change maintenance input changed")
		}
		if _, changed := own[relative]; !changed {
			if input.Proof != nil {
				if err := store.CheckPublication(ctx, *input.Proof); err != nil {
					return err
				}
			} else if mode != input.Mode {
				return errors.New("change maintenance input mode changed")
			}
		}
	}
	current, err := inventoryChanges(ctx, store)
	if err != nil {
		return err
	}
	for relative, kind := range plan.inventory {
		if _, changed := own[relative]; changed {
			continue
		}
		if current[relative] != kind {
			return errors.New("change maintenance inventory changed")
		}
	}
	for relative, kind := range current {
		if _, changed := own[relative]; changed {
			continue
		}
		if kind == "directory" {
			continue
		}
		if plan.inventory[relative] != kind {
			return errors.New("change maintenance gained an unplanned file")
		}
	}
	return source.VerifyLifecyclePrivateStorage(ctx, store.Path(), stateformat.Directory)
}

// Housekeeping is a separate recoverable transaction after the primary result.
// A maintenance failure must never ask callers to replay committed semantics.
func maintainChangeArtifacts(ctx context.Context, store *safeio.Store, primaryID string, guidance []BaselineFile, options InitOptions, apply bool, beforeFile func(int) error, limits ...int) ChangeMaintenance {
	plan, err := planChangeMaintenance(ctx, store, primaryID, guidance, options, limits...)
	if err != nil {
		return ChangeMaintenance{Status: "partial", PrimaryCommitted: apply, Planned: []InitFileResult{}, Applied: []InitFileResult{}, Preserved: []string{}, Warnings: []string{err.Error()}}
	}
	result := plan.result
	result.PrimaryCommitted = apply
	result.Basis = "current state; recalculated after primary commit"
	if apply {
		result.Basis = "after primary commit"
	}
	if !apply {
		return result
	}
	if len(plan.writes) == 0 {
		result.Status = "unchanged"
		if len(result.Warnings) > 0 || result.Pending > 0 {
			result.Status = "partial"
		}
		return result
	}
	id, err := initIdentifier()
	if err != nil {
		result.Status = "partial"
		result.Warnings = append(result.Warnings, err.Error())
		return result
	}
	result.TransactionID = id
	state, err := applyInitWrites(ctx, store, id, plan.writes, func(own map[string]string) error { return checkChangeInputs(ctx, store, plan, own) }, beforeFile)
	if err != nil {
		result.Status = "partial"
		result.Warnings = append(result.Warnings, fmt.Sprintf("maintenance %s: %s", state, err.Error()))
		result.IndexSHA256 = ""
		if actual, _, exists, readErr := readInitVersion(store, changesIndex); readErr == nil && exists {
			result.IndexSHA256 = digest(actual)
		}
		return result
	}
	result.Status = "applied"
	result.Applied = append(result.Applied, result.Planned...)
	if len(result.Warnings) > 0 || result.Pending > 0 {
		result.Status = "partial"
	}
	return result
}
