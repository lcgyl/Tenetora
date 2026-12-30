package installunit

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/codexintegration"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const codexRetirementFormat = "tenetora-go-codex-retirement-v1"

type CodexRetirement struct {
	Status           string   `json:"status"`
	Documents        []string `json:"documents"`
	Changed          bool     `json:"changed"`
	RecoveryRequired bool     `json:"recovery_required"`
	UnitID           string   `json:"-"`
}

type codexRetirementRecord struct {
	Format     string                   `json:"format"`
	ReceiptSHA string                   `json:"receipt_sha256"`
	Before     safeio.PublicationProof  `json:"before"`
	After      *safeio.PublicationProof `json:"after,omitempty"`
	Verified   bool                     `json:"verified"`
	Detached   bool                     `json:"detached"`
	Settled    bool                     `json:"settled,omitempty"`
}

func InspectCodexRetirement(ctx context.Context, options Options, projects []string) (CodexRetirement, error) {
	return retireCodex(ctx, options, projects, false)
}

func ApplyCodexRetirement(ctx context.Context, options Options, projects []string) (CodexRetirement, error) {
	return retireCodex(ctx, options, projects, true)
}

func retireCodex(ctx context.Context, options Options, projects []string, apply bool) (out CodexRetirement, returned error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	defer func() {
		if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
			out.Status, out.RecoveryRequired = "recovery-required", true
			returned = errors.Join(returned, err)
		}
	}()
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return out, err
	}
	out = CodexRetirement{Status: "unverified", Documents: []string{}}
	options.Tool, options.Scope, options.Action, options.CodexHooks = "codex", "global", "update", "native"
	options.RequireFull, options.Force, options.CodexLegacyRepair = false, false, false
	if options.Mode == "" {
		options.Mode = "auto"
	}
	s, err := selectRecoveryAssessmentUnit(ctx, options)
	if err != nil {
		return out, err
	}
	defer s.close()
	if apply {
		s.unlockTarget, err = s.target.LockExisting(ctx, path.Join(s.binding.Target, ".tenetora-install.lock"))
		if err != nil {
			return out, err
		}
		s.unlockHome, err = s.home.LockExisting(ctx, s.unitDir+"/.lock")
		if err != nil {
			return out, err
		}
	}
	current, err := readWire(ctx, s.home, s.currentPath)
	if err != nil {
		return out, err
	}
	defer current.close()
	if !current.present {
		return out, errors.New("Codex has no authenticated native installation receipt for this home")
	}
	receipt, err := s.decodeReceipt(current.raw)
	if err != nil || receipt.Codex == nil {
		return out, errors.Join(err, errors.New("Codex receipt does not authorize native detachment"))
	}
	out.UnitID = s.binding.UnitID
	receiptSHA := digest(current.raw)
	floor, err := s.floor(ctx)
	if err != nil || floor.Revision != receipt.Revision || floor.ID != receipt.TransactionID || floor.ReceiptSHA256 != receiptSHA {
		return out, errors.Join(err, ErrConflict)
	}
	operation, err := s.readOperationReadonly(ctx)
	if operation != nil {
		defer operation.wire.close()
	}
	if err != nil || operation == nil || operation.Status != "committed" && operation.Status != "rolled-back" {
		return out, errors.Join(err, ErrRecovery)
	}
	intent, err := s.codexIntentForReceipt(ctx, receipt)
	if err != nil {
		return out, err
	}
	config := path.Join(s.binding.Target, "config.toml")
	if intent.Document.Path != config {
		return out, ErrConflict
	}
	projects = append(slices.Clone(projects), s.options.Root)
	slices.Sort(projects)
	projects = slices.Compact(projects)
	fence := func() error {
		return errors.Join(s.checkRoots(ctx, true), current.version.Check(ctx, s.home, s.currentPath),
			operation.wire.version.Check(ctx, s.home, s.operationPath),
			s.verifyReceiptResources(ctx, receipt, false), s.verifyCodexInventory(ctx, receipt, nil),
			s.checkCodexRetirementProjects(ctx, projects, intent))
	}
	if err := fence(); err != nil {
		return out, err
	}
	journalPath := path.Join(s.unitDir, "codex-retirement.json")
	journal, err := readWire(ctx, s.home, journalPath)
	if err != nil {
		return out, err
	}
	defer func() { journal.close() }()
	record := codexRetirementRecord{}
	if journal.present {
		if err := strictjson.Decode(journal.raw, &record); err != nil || record.Format != codexRetirementFormat ||
			(!record.Settled && record.ReceiptSHA != receiptSHA) || !s.validProof(record.Before, config) ||
			record.After != nil && !s.validProof(*record.After, config) ||
			record.Detached && (!record.Verified || record.After == nil) || record.Settled && !record.Verified {
			return out, ErrRecovery
		}
	}
	if journal.present && !record.Settled {
		out.Status, out.RecoveryRequired = "recovery-required", true
		out.Documents = []string{"config.toml"}
		if !apply {
			return out, nil
		}
		if err := s.resumeCodexRetirement(ctx, &record, &journal, intent); err != nil {
			return out, err
		}
		out.Changed = record.Detached
	}
	raw, input, err := s.target.SelectInput(ctx, config, codexintegration.MaxConfigBytes, safeio.InputAuthored)
	if recoveryInputMissing(err) {
		out.Status, out.RecoveryRequired = "detached", false
		return out, fence()
	}
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	next, err := s.codexRetirementConfig(raw, intent)
	if err != nil {
		return out, err
	}
	if next == nil {
		out.Status, out.RecoveryRequired = "detached", false
		return out, errors.Join(input.Check(ctx, s.target, config), fence())
	}
	out.Status, out.Documents = "ready", []string{"config.toml"}
	if !apply {
		return out, errors.Join(input.Check(ctx, s.target, config), fence())
	}
	facts, err := input.Facts()
	if err != nil {
		return out, err
	}
	mode := facts.Mode.Perm()
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return out, err
	}
	before, err := s.target.AnchorInput(ctx, config, digest(raw), mode, input)
	if err != nil {
		return out, err
	}
	record = codexRetirementRecord{Format: codexRetirementFormat, ReceiptSHA: receiptSHA, Before: before}
	out.RecoveryRequired = true
	if err := saveWire(ctx, s.home, journalPath, &journal, encode(record)); err != nil {
		return out, err
	}
	if err := s.target.ReplaceInput(ctx, config, before.SHA, mode, input, next, mode, codexintegration.MaxConfigBytes, func(proof safeio.PublicationProof) error {
		if err := fence(); err != nil {
			return err
		}
		record.After = &proof
		if err := saveWire(ctx, s.home, journalPath, &journal, encode(record)); err != nil {
			return err
		}
		return checkpoint(ctx, options, "codex-retirement-issued")
	}); err != nil {
		outcome, _ := safeio.FixedOutcomeFromError(err)
		out.Changed = outcome.Published
		return out, err
	}
	out.Changed = true
	if err := checkpoint(ctx, options, "codex-retirement-published"); err != nil {
		return out, err
	}
	if err := s.resumeCodexRetirement(ctx, &record, &journal, intent); err != nil {
		return out, err
	}
	if err := fence(); err != nil {
		return out, err
	}
	out.Status, out.RecoveryRequired = "detached", false
	return out, nil
}

func (s *selected) resumeCodexRetirement(ctx context.Context, record *codexRetirementRecord, journal **wire, intent *codexIntent) (returned error) {
	name := (*journal).path
	if !record.Verified {
		raw, original, err := s.target.SelectPublicationAnchorInput(ctx, record.Before, codexintegration.MaxConfigBytes)
		if err != nil {
			return err
		}
		next, err := s.codexRetirementConfig(raw, intent)
		checkErr := original.Check(ctx, s.target, record.Before.Anchor)
		if err := errors.Join(err, checkErr, original.Close()); err != nil {
			return err
		}
		if next == nil || digest(raw) != record.Before.SHA || record.After != nil &&
			(record.After.SHA != digest(next) || record.After.Mode != record.Before.Mode || record.After.ParentID != record.Before.ParentID) {
			return ErrRecovery
		}
		proof := record.Before
		if record.After != nil {
			if _, err := s.target.RecoverFixedPublication(ctx, record.Before, *record.After); err != nil {
				return err
			}
			if s.target.CheckPublication(ctx, *record.After) == nil {
				proof = *record.After
				record.Detached = true
			}
		}
		if err := s.target.ConfirmPublicationDurable(ctx, proof, codexintegration.MaxConfigBytes); err != nil {
			return err
		}
		record.Verified = true
		if err := saveWire(ctx, s.home, name, journal, encode(record)); err != nil {
			return err
		}
	}
	if err := s.target.CleanupPublication(ctx, record.Before); err != nil {
		return err
	}
	if record.After != nil {
		if err := s.target.CleanupPublication(ctx, *record.After); err != nil {
			return err
		}
	}
	if runtime.GOOS == "windows" {
		// Keep the authenticated terminal record, as for Claude detachment.
		// Ordinary content-only removal is deliberately unavailable here.
		// A settled record skips publication recovery, while every request
		// still checks the current receipt, SDK inventory and authored config.
		record.Settled = true
		return saveWire(ctx, s.home, name, journal, encode(record))
	}
	sha := digest((*journal).raw)
	(*journal).close()
	if err := s.home.RemoveIfDigest(ctx, name, sha, maxMetadataBytes); err != nil {
		return err
	}
	*journal = &wire{path: name}
	return nil
}

func (s *selected) codexRetirementConfig(raw []byte, intent *codexIntent) ([]byte, error) {
	config, err := codexintegration.DecodeConfig(raw)
	if err != nil {
		return nil, err
	}
	managed, _, err := codexintegration.SplitNativeConfig(raw)
	if err != nil {
		return nil, err
	}
	empty, _, _ := codexintegration.SplitNativeConfig(nil)
	if !bytes.Equal(managed, empty) {
		if !bytes.Equal(managed, intent.Document.ManagedJSON) {
			return nil, errors.New("Codex registration was edited or belongs to another runtime home")
		}
		markets := config["marketplaces"].(map[string]any)
		plugins := config["plugins"].(map[string]any)
		// Check remaining authored settings after removing our own rows from
		// this in-memory observation. The actual edit uses the source bytes.
		delete(markets, codexintegration.MarketplaceID)
		delete(plugins, codexintegration.PluginID)
	}
	if s.codexRetirementReference(config, intent) {
		return nil, errors.New("Codex profile still contains a shared registration or another reference to this home")
	}
	if bytes.Equal(managed, empty) {
		return nil, nil
	}
	return removeCodexRegistration(raw, intent.Document.ManagedJSON)
}

func (s *selected) codexRetirementReference(value any, intent *codexIntent) bool {
	switch item := value.(type) {
	case string:
		return codexMentionsRetiredPath(item, s.options.Homes.RuntimeHome) ||
			codexMentionsRetiredPath(item, s.codexActualPath(intent.Spec.SourceRoot)) ||
			codexMentionsRetiredPath(item, s.codexActualPath(intent.Spec.CacheRoot))
	case map[string]any:
		for name, child := range item {
			entries, _ := child.(map[string]any)
			switch name {
			case "marketplaces":
				if _, found := entries[codexintegration.MarketplaceID]; found {
					return true
				}
			case "plugins":
				for id := range entries {
					if strings.HasSuffix(id, "@"+codexintegration.MarketplaceID) {
						return true
					}
				}
			}
			if s.codexRetirementReference(child, intent) {
				return true
			}
		}
	case []any:
		for _, child := range item {
			if s.codexRetirementReference(child, intent) {
				return true
			}
		}
	}
	return false
}

func codexMentionsRetiredPath(value, root string) bool {
	if runtime.GOOS == "windows" {
		value = strings.ToLower(strings.ReplaceAll(value, "\\", "/"))
		root = strings.ToLower(filepath.ToSlash(root))
	}
	delimited := func(char rune) bool {
		return unicode.IsSpace(char) || strings.ContainsRune("\"'=:,;|&<>()[]", char)
	}
	for offset := 0; offset < len(value); {
		index := strings.Index(value[offset:], root)
		if index < 0 {
			return false
		}
		start := offset + index
		end := start + len(root)
		left, _ := utf8.DecodeLastRuneInString(value[:start])
		right, _ := utf8.DecodeRuneInString(value[end:])
		if (start == 0 || delimited(left)) && (end == len(value) || right == '/' || delimited(right)) {
			return true
		}
		offset = start + 1
	}
	return false
}

func (s *selected) checkCodexRetirementProjects(ctx context.Context, projects []string, intent *codexIntent) error {
	for _, project := range projects {
		if err := s.checkCodexRetirementProject(ctx, project, intent); err != nil {
			return err
		}
	}
	return nil
}

func (s *selected) checkCodexRetirementProject(ctx context.Context, project string, intent *codexIntent) (returned error) {
	store, err := safeio.OpenInput(project)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	if store.Path() != filepath.Clean(project) {
		return safeio.ErrChanged
	}
	for _, name := range []string{".codex/config.toml", ".codex/hooks.json"} {
		raw, err := store.ReadFile(name, codexintegration.MaxConfigBytes)
		if errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrChanged) {
			continue
		}
		if err != nil {
			return err
		}
		var document map[string]any
		if strings.HasSuffix(name, ".toml") {
			document, err = codexintegration.DecodeConfig(raw)
		} else {
			err = strictjson.Decode(raw, &document)
		}
		if err != nil || document == nil {
			return errors.Join(ErrConflict, err)
		}
		if s.codexRetirementReference(document, intent) {
			return errors.New("Codex project configuration still references the selected runtime or marketplace")
		}
	}
	return nil
}
