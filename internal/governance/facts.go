package governance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

const maxFactFileBytes = 1024 * 1024
const maxFactParseBytes = 4 * 1024 * 1024

var reportName = lazypattern.New(`(?i)(?:^|[-_])(?:acceptance|report|patch|proposal|验收|报告|补丁|建议)(?:[-_]|$)`)

func reportArtifact(relative string) bool {
	if strings.HasPrefix(relative, "reports/") {
		return true
	}
	return !strings.Contains(relative, "/") && slices.Contains([]string{".md", ".txt", ".json"}, strings.ToLower(path.Ext(relative))) && reportName.MatchString(strings.TrimSuffix(path.Base(relative), path.Ext(relative)))
}
func (e *Evidence) command(name, command, source string) {
	e.Commands = append(e.Commands, FactCommand{name, command, source})
}
func publicFact(raw string) string                                  { return inputguard.RedactData(raw) }
func rawField(fields map[string]json.RawMessage, key string) string { return stringField(fields, key) }
func isCI(relative string) bool {
	return relative == ".gitlab-ci.yml" || relative == "Jenkinsfile" || strings.HasPrefix(relative, ".github/workflows/") && (strings.HasSuffix(relative, ".yml") || strings.HasSuffix(relative, ".yaml"))
}

// CollectFacts never executes discovered project commands. Source text remains
// transient, sensitive paths are not opened, and output hashes cover real bytes.
func CollectFacts(ctx context.Context, root, mode string) (Evidence, error) {
	return collectFacts(ctx, root, mode, digest)
}
func collectFacts(ctx context.Context, root, mode string, compute func([]byte) string) (Evidence, error) {
	return collectFactsView(ctx, root, mode, compute, nil)
}
func collectFactsView(ctx context.Context, root, mode string, compute func([]byte) string, overlay map[string][]byte) (Evidence, error) {
	if !slices.Contains([]string{"auto", "extract", "scaffold"}, mode) {
		return Evidence{}, errors.New("unknown initialization extraction mode")
	}
	store, err := openClassificationRoot(root)
	if err != nil {
		return Evidence{}, err
	}
	defer store.Close()
	classification := "empty"
	if mode != "scaffold" {
		entries, err := store.ReadRootDirBounded(ctx, 10000)
		if err != nil {
			return Evidence{}, err
		}
		for _, entry := range entries {
			if !slices.Contains([]string{".git", ".gitignore", ".DS_Store", Canonical}, entry.Name()) {
				classification = "existing"
				break
			}
		}
	}
	evidence := newEvidence(classification)
	evidence.inputRoot = store.Fingerprint()
	protection, err := localenv.ReadSnapshot(store)
	if err != nil {
		return evidence, err
	}
	evidence.inputProtection = protection

	if classification == "empty" {
		units, err := repositoryFactUnits(ctx, root, store)
		if err != nil {
			return evidence, err
		}
		evidence.Units = units
		if mode != "scaffold" {
			inventory, err := inventoryProject(ctx, root, store)
			if err != nil {
				return evidence, err
			}
			evidence.inputPaths = slices.Clone(inventory.Files)
			if evidence.inputPaths == nil {
				evidence.inputPaths = []string{}
			}
		}
		evidence.Unknowns = []string{"项目尚无可分析构建文件", "项目尚无源码结构", "项目尚无验证命令"}
		finalizeFacts(&evidence)
		return evidence, ctx.Err()
	}
	inventory, err := inventoryProject(ctx, root, store)
	if err != nil {
		return evidence, err
	}
	realFiles := slices.Clone(inventory.Files)
	for relative := range overlay {
		if !validReference(relative) || strings.HasPrefix(relative, Canonical+"/") {
			return evidence, errors.New("fact overlay is not a selected project source")
		}
		inventory.Files = append(inventory.Files, relative)
	}
	inventory.Files = uniqueSorted(inventory.Files)
	readSource := func(relative string) ([]byte, error) {
		if raw, ok := overlay[relative]; ok {
			if len(raw) > maxFactParseBytes {
				return nil, errors.New("projected source exceeds fact byte bound")
			}
			return raw, nil
		}
		return store.ReadFile(relative, maxFactParseBytes)
	}
	evidence.Units = inventory.Units
	evidence.inputs = map[string]string{}
	evidence.inputPaths = slices.Clone(inventory.Files)
	evidence.inputProtection = inventory.Protection
	previousCache, cacheWritable, err := loadFactCache(ctx, store, inventory.Protection)
	if err != nil {
		return evidence, err
	}
	if cacheWritable {
		evidence.factCache = newFactCache(store.Fingerprint())
	}
	texts := map[string]string{}
	rawFiles := map[string][]byte{}
	hashEligible := map[string]bool{}
	signatures := map[string]string{}
	total := 0
	for _, relative := range inventory.Files {
		if err := ctx.Err(); err != nil {
			return evidence, err
		}
		if publicFact(relative) != relative {
			return evidence, errors.New("project source path cannot be represented safely in shared evidence")
		}
		evidence.ScannedFiles = append(evidence.ScannedFiles, relative)
		base := path.Base(relative)
		if slices.Contains([]string{"README.md", "README", "CHANGELOG.md", "CONTRIBUTING.md"}, base) || strings.HasPrefix(relative, "docs/") {
			evidence.Docs = append(evidence.Docs, relative)
		}
		if isCI(relative) {
			evidence.CIFiles = append(evidence.CIFiles, relative)
		}
		if base == "AGENTS.md" || base == "CLAUDE.md" || strings.HasPrefix(relative, ".cursor/rules/") || strings.HasPrefix(relative, ".claude/rules/") {
			evidence.RuleSources = append(evidence.RuleSources, relative)
		}
		if sensitiveProjectFile(relative) {
			evidence.risk(relative, "sensitive-file", "Sensitive file should not be copied into .tenetora.")
			continue
		}
		info, statErr := store.StatWithinRoot(relative)
		projected, virtual := overlay[relative]
		if statErr != nil && !virtual {
			evidence.risk(relative, "source-unreadable", "Source metadata changed or is unavailable; contents omitted.")
			continue
		}
		size := int64(len(projected))
		if !virtual {
			size = info.Size()
			signatures[relative] = factSignature(info)
		}
		if size > maxFactFileBytes {
			evidence.risk(relative, "hash-skipped-large-file", "Large source file skipped from source_hashes to keep evidence compact.")
		}
		if size > maxFactParseBytes {
			evidence.risk(relative, "fact-scan-skipped-large-file", "Source exceeds the separate fact parsing and secret-scan budget; those checks are not covered.")
			continue
		}
		raw, err := readSource(relative)
		if err != nil {
			evidence.risk(relative, "source-unreadable-or-large", "Source could not be safely read within its bounded size; contents omitted.")
			continue
		}
		total += len(raw)
		if total > 32*1024*1024 {
			return evidence, errors.New("project fact extraction exceeds total byte bound")
		}
		if textpolicy.ContainsCredential(string(raw)) {
			evidence.risk(relative, "secret-pattern", "Potential secret pattern detected; value omitted.")
		}
		if utf8.Valid(raw) {
			texts[relative] = string(raw)
		} else {
			evidence.risk(relative, "invalid-encoding", "Source is not valid UTF-8; inferred text facts omitted.")
		}
		rawFiles[relative] = raw
		if len(raw) > maxFactFileBytes {
			continue
		}
		if reportArtifact(relative) {
			evidence.risk(relative, "hash-skipped-report-file", "Report files are not hashed into extraction evidence.")
			continue
		}
		sample := raw
		if len(sample) > 4096 {
			sample = sample[:4096]
		}
		if bytes.ContainsRune(sample, 0) {
			evidence.risk(relative, "hash-skipped-binary-file", "Binary source file skipped from source_hashes.")
			continue
		}
		hashEligible[relative] = true
	}
	for _, relative := range inventory.Files {
		raw, exists := rawFiles[relative]
		if !exists {
			continue
		}
		again, err := readSource(relative)
		if err != nil || !bytes.Equal(raw, again) {
			evidence.risk(relative, "transient-source-jitter", "Source changed during extraction; source hash and inferred text facts omitted until stable.")
			delete(texts, relative)
			continue
		}
		afterSignature := ""
		if info, err := store.StatWithinRoot(relative); err == nil && overlay[relative] == nil {
			afterSignature = factSignature(info)
		}
		sha, reused := previousCache.lookup(relative, signatures[relative], afterSignature)
		if !reused || !hashEligible[relative] {
			sha = compute(raw)
			evidence.hashesComputed++
		} else {
			evidence.hashCacheHits++
		}
		evidence.inputs[relative] = sha
		if hashEligible[relative] {
			evidence.SourceHashes = append(evidence.SourceHashes, SourceHash{relative, "project-source", "sha256", "worktree-bytes", sha, int64(len(raw)), "scanned project evidence source"})
			if signatures[relative] == afterSignature {
				evidence.factCache.record(relative, afterSignature, sha)
			}
		}
	}
	for _, relative := range inventory.Files {
		text, exists := texts[relative]
		if !exists {
			continue
		}
		if err := ctx.Err(); err != nil {
			return evidence, err
		}
		if err := addBuildFacts(store, relative, text, texts, &evidence); err != nil {
			return evidence, err
		}
		if len(evidence.Commands)+len(evidence.Technologies)+len(evidence.TestFrameworks) > 20000 {
			return evidence, errors.New("project fact record count exceeds bound")
		}
	}
	directorySet := map[string]bool{}
	for _, relative := range inventory.Files {
		parts := strings.Split(relative, "/")
		for n := 1; n < len(parts) && n <= 2; n++ {
			directorySet[strings.Join(parts[:n], "/")] = true
		}
	}
	directories := []string{}
	for relative := range directorySet {
		directories = append(directories, relative)
	}
	slices.Sort(directories)
	for _, relative := range directories {
		evidence.Directories = append(evidence.Directories, Directory{relative, "filesystem"})
	}
	if len(evidence.Technologies) == 0 {
		evidence.Unknowns = append(evidence.Unknowns, "项目尚无可分析构建文件")
	}
	if len(evidence.Commands) == 0 {
		evidence.Unknowns = append(evidence.Unknowns, "项目尚无验证命令")
	}
	finalizeFacts(&evidence)
	if err := localenv.ValidateSnapshot(store, inventory.Protection); err != nil {
		return evidence, err
	}
	final, err := inventoryProject(ctx, root, store)
	if err != nil {
		return evidence, err
	}
	if !slices.Equal(final.Files, realFiles) || !slices.Equal(final.Units, inventory.Units) {
		return evidence, errors.New("project inventory changed during extraction")
	}
	raw, err := json.Marshal(evidence)
	if err != nil || len(raw) > 16*1024*1024 {
		return evidence, errors.New("project evidence exceeds encoded byte bound")
	}
	return evidence, ctx.Err()
}
