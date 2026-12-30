package installunit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const claudeRetirementFormat = "tenetora-go-claude-retirement-v1"

type ClaudeRetirement struct {
	Status           string   `json:"status"`
	Documents        []string `json:"documents"`
	Changed          bool     `json:"changed"`
	RecoveryRequired bool     `json:"recovery_required"`
	UnitID           string   `json:"-"`
}

type claudeRetirementRecord struct {
	Format     string                   `json:"format"`
	ReceiptSHA string                   `json:"receipt_sha256"`
	Kind       string                   `json:"kind"`
	Before     safeio.PublicationProof  `json:"before"`
	After      *safeio.PublicationProof `json:"after,omitempty"`
	Verified   bool                     `json:"verified"`
	Detached   bool                     `json:"detached"`
	Settled    bool                     `json:"settled,omitempty"`
}

type claudeRetirementDocument struct {
	kind, name string
	raw, next  []byte
	input      *safeio.InputVersion
	mode       fs.FileMode
}

func InspectClaudeRetirement(ctx context.Context, options Options, projects []string) (ClaudeRetirement, error) {
	return retireClaude(ctx, options, projects, false)
}

func ApplyClaudeRetirement(ctx context.Context, options Options, projects []string) (ClaudeRetirement, error) {
	return retireClaude(ctx, options, projects, true)
}

func retireClaude(ctx context.Context, options Options, projects []string, apply bool) (out ClaudeRetirement, returned error) {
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
	out = ClaudeRetirement{Status: "unverified", Documents: []string{}}
	options.Tool, options.Scope, options.Action = "claude", "global", "update"
	options.RequireFull, options.Force = false, false
	if options.Mode == "" {
		options.Mode = "auto"
	}
	s, err := selectRecoveryAssessmentUnit(ctx, options)
	if err != nil {
		return out, err
	}
	defer s.close()
	projects = append(slices.Clone(projects), s.options.Root)
	slices.Sort(projects)
	projects = slices.Compact(projects)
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
		return out, errors.New("Claude has no authenticated native installation receipt for this home")
	}
	r, err := s.decodeReceipt(current.raw)
	if err != nil || r.Claude == nil {
		return out, errors.Join(err, errors.New("Claude receipt does not authorize native detachment"))
	}
	out.UnitID = s.binding.UnitID
	floor, err := s.floor(ctx)
	if err != nil || floor.Revision != r.Revision || floor.ID != r.TransactionID || floor.ReceiptSHA256 != digest(current.raw) {
		return out, errors.Join(err, ErrConflict)
	}
	operation, err := s.readOperationReadonly(ctx)
	if operation != nil {
		defer operation.wire.close()
	}
	if err != nil || operation == nil || operation.Status != "committed" && operation.Status != "rolled-back" {
		return out, errors.Join(err, ErrRecovery)
	}
	intent, err := s.claudeIntentForReceipt(ctx, r)
	if err != nil {
		return out, err
	}
	if err := s.verifyReceiptResources(ctx, r, false); err != nil {
		return out, err
	}
	if err := s.verifyClaudeInventory(ctx, r, nil); err != nil {
		return out, err
	}
	names := claudeDocumentNames(s.binding.Target)
	journalPath := path.Join(s.unitDir, "claude-retirement.json")
	journal, err := readWire(ctx, s.home, journalPath)
	if err != nil {
		return out, err
	}
	defer func() { journal.close() }()
	record := claudeRetirementRecord{}
	if journal.present {
		if err := strictjson.Decode(journal.raw, &record); err != nil || record.Format != claudeRetirementFormat ||
			(!record.Settled && record.ReceiptSHA != digest(current.raw)) || !s.validClaudeRetirementProof(record.Before, names[record.Kind]) ||
			record.After != nil && !s.validClaudeRetirementProof(*record.After, names[record.Kind]) ||
			record.Detached && (!record.Verified || record.After == nil) || record.Settled && !record.Verified {
			return out, ErrRecovery
		}
	}
	if journal.present && !record.Settled {
		out.RecoveryRequired = true
		if !apply {
			out.Status = "recovery-required"
			return out, nil
		}
		if err := s.checkClaudeRetirementProjectReferences(ctx, projects); err != nil {
			return out, err
		}
		if err := s.checkClaudeRetirementPeers(ctx, record.Kind, names, intent); err != nil {
			return out, err
		}
		if !record.Verified {
			if err := s.verifyClaudeRetirementBefore(ctx, record, intent); err != nil {
				return out, err
			}
		}
		if err := s.resumeClaudeRetirement(ctx, &record, &journal); err != nil {
			return out, err
		}
		out.Changed = record.Detached
	}
	documents := []claudeRetirementDocument{}
	defer func() {
		for _, doc := range documents {
			returned = errors.Join(returned, doc.input.Close())
		}
	}()
	for _, kind := range []string{"installed", "settings", "marketplaces"} {
		doc, err := s.inspectClaudeRetirementDocument(ctx, kind, names[kind], intent)
		if err != nil {
			return out, err
		}
		documents = append(documents, doc)
		if doc.next != nil {
			out.Documents = append(out.Documents, kind)
		}
	}
	if err := s.checkClaudeRetirementProjectReferences(ctx, projects); err != nil {
		return out, err
	}
	if len(out.Documents) == 0 {
		out.Status, out.RecoveryRequired = "detached", false
		return out, nil
	}
	out.Status = "ready"
	if !apply {
		return out, nil
	}
	for _, doc := range documents {
		if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
			return out, err
		}
		if doc.next == nil {
			continue
		}
		if err := errors.Join(s.checkRoots(ctx, false), s.checkClaudeRetirementProjectReferences(ctx, projects),
			s.checkClaudeRetirementPeers(ctx, doc.kind, names, intent), current.version.Check(ctx, s.home, s.currentPath)); err != nil {
			return out, err
		}
		out.RecoveryRequired = true
		if err := s.publishClaudeRetirementDocument(ctx, doc, digest(current.raw), &journal); err != nil {
			return out, err
		}
		out.Changed = true
		if err := checkpoint(ctx, options, "claude-retirement-after-"+doc.kind); err != nil {
			return out, err
		}
	}
	for _, kind := range []string{"installed", "settings", "marketplaces"} {
		doc, err := s.inspectClaudeRetirementDocument(ctx, kind, names[kind], intent)
		if err != nil {
			return out, err
		}
		if err := doc.input.Close(); err != nil || doc.next != nil {
			return out, errors.Join(err, ErrRecovery)
		}
	}
	out.Status, out.RecoveryRequired = "detached", false
	return out, nil
}

func (s *selected) checkClaudeRetirementPeers(ctx context.Context, excluded string, names map[string]string, intent *claudeIntent) error {
	for _, kind := range []string{"installed", "settings", "marketplaces"} {
		if excluded == kind {
			continue
		}
		doc, err := s.inspectClaudeRetirementDocument(ctx, kind, names[kind], intent)
		if err != nil {
			return err
		}
		if err := doc.input.Close(); err != nil {
			return err
		}
	}
	return nil
}

func (s *selected) verifyClaudeRetirementBefore(ctx context.Context, r claudeRetirementRecord, intent *claudeIntent) (returned error) {
	if r.After == nil {
		_, selected, err := s.target.SelectInput(ctx, r.Before.Path, claudeMetadataBytes, safeio.InputAuthored)
		if err != nil {
			return err
		}
		_, err = s.target.EnsureJournaledInputAnchor(ctx, r.Before.Path, r.Before.SHA, fs.FileMode(r.Before.Mode), selected, &r.Before, nil)
		if err := errors.Join(err, selected.Close()); err != nil {
			return err
		}
	}
	raw, input, err := s.target.SelectPublicationAnchorInput(ctx, r.Before, claudeMetadataBytes)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	managed, _, err := claudeSplitMetadata(r.Kind, raw)
	if err != nil || !slices.ContainsFunc(intent.Documents, func(doc claudeDocumentIntent) bool {
		return doc.Kind == r.Kind && doc.Path == r.Before.Path && bytes.Equal(doc.ManagedJSON, managed)
	}) {
		return errors.Join(err, ErrRecovery)
	}
	next, err := claudeMergeMetadata(r.Kind, raw, nil)
	if err != nil || r.After != nil && r.After.SHA != digest(next) {
		return errors.Join(err, ErrRecovery)
	}
	return input.Check(ctx, s.target, r.Before.Anchor)
}

func (s *selected) inspectClaudeRetirementDocument(ctx context.Context, kind, name string, intent *claudeIntent) (doc claudeRetirementDocument, returned error) {
	doc.kind, doc.name = kind, name
	raw, input, err := s.target.SelectInput(ctx, name, claudeMetadataBytes, safeio.InputAuthored)
	if errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrChanged) {
		return doc, nil
	}
	if err != nil {
		return doc, err
	}
	doc.raw, doc.input = raw, input
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, input.Close())
		}
	}()
	facts, err := input.Facts()
	if err != nil {
		return doc, err
	}
	doc.mode = facts.Mode.Perm()
	root, err := claudeMetadataDocument(kind, raw)
	if err != nil {
		return doc, err
	}
	_, foreign, err := claudeMetadataParts(kind, root)
	if err != nil {
		return doc, err
	}
	if hasSharedClaudeMarket(kind, root) || claudeForeignPathReference(foreign, s.claudeActualPath(intent.Spec.SourceRoot), s.claudeActualPath(intent.Spec.CacheRoot)) {
		return doc, errors.New("Claude marketplace has other plugin or project registrations")
	}
	managed, _, err := claudeSplitMetadata(kind, raw)
	if err != nil {
		return doc, err
	}
	data, err := claudeMetadataDesired(kind, managed)
	if err != nil || len(data) == 0 {
		return doc, err
	}
	matching := slices.ContainsFunc(intent.Documents, func(d claudeDocumentIntent) bool {
		return d.Kind == kind && d.Path == name && bytes.Equal(d.ManagedJSON, managed)
	})
	if !matching {
		return doc, errors.New("Claude managed metadata was changed or belongs to another home")
	}
	doc.next, err = claudeMergeMetadata(kind, raw, nil)
	return doc, err
}

func hasSharedClaudeMarket(kind string, root map[string]any) bool {
	var plugins map[string]any
	switch kind {
	case "installed":
		plugins, _ = root["plugins"].(map[string]any)
	case "settings":
		plugins, _ = root["enabledPlugins"].(map[string]any)
	}
	for name, value := range plugins {
		if strings.HasSuffix(name, "@"+claudeMetadataMarket) && name != claudeMetadataPlugin {
			return true
		}
		if name == claudeMetadataPlugin && kind == "installed" {
			for _, row := range value.([]any) {
				if row.(map[string]any)["scope"] != "user" {
					return true
				}
			}
		}
	}
	return false
}

func claudeForeignPathReference(value any, source, cache string) bool {
	switch value := value.(type) {
	case string:
		path := filepath.Clean(filepath.FromSlash(value))
		return filepath.IsAbs(path) && (inside(source, path) || inside(cache, path))
	case map[string]any:
		for _, child := range value {
			if claudeForeignPathReference(child, source, cache) {
				return true
			}
		}
	case []any:
		for _, child := range value {
			if claudeForeignPathReference(child, source, cache) {
				return true
			}
		}
	}
	return false
}

func (s *selected) checkClaudeRetirementProjectReferences(ctx context.Context, projects []string) error {
	for _, project := range projects {
		if err := checkClaudeProjectReferences(ctx, project); err != nil {
			return err
		}
	}
	return nil
}

func checkClaudeProjectReferences(ctx context.Context, project string) (returned error) {
	store, err := safeio.Open(project)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	if store.Path() != filepath.Clean(project) {
		return safeio.ErrChanged
	}
	for _, name := range []string{".claude/settings.json", ".claude/settings.local.json"} {
		raw, err := store.ReadFile(name, claudeMetadataBytes)
		if errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrChanged) {
			continue
		}
		if err != nil {
			return err
		}
		var document map[string]any
		if err := strictjson.Decode(raw, &document); err != nil || document == nil {
			return errors.Join(err, ErrConflict)
		}
		enabled, err := claudeOptionalObject(document, "enabledPlugins")
		if err != nil {
			return err
		}
		for name := range enabled {
			if strings.HasSuffix(name, "@"+claudeMetadataMarket) {
				return errors.New("Claude project plugin still references the selected marketplace")
			}
		}
		markets, err := claudeOptionalObject(document, "extraKnownMarketplaces")
		if err != nil {
			return err
		}
		if _, found := markets[claudeMetadataMarket]; found {
			return errors.New("Claude project marketplace remains configured")
		}
	}
	return nil
}

func (s *selected) validClaudeRetirementProof(proof safeio.PublicationProof, name string) bool {
	return name != "" && s.validProof(proof, name)
}

func (s *selected) publishClaudeRetirementDocument(ctx context.Context, doc claudeRetirementDocument, receiptSHA string, journal **wire) error {
	record := claudeRetirementRecord{Format: claudeRetirementFormat, ReceiptSHA: receiptSHA, Kind: doc.kind}
	name := (*journal).path
	prior, err := s.target.EnsureJournaledInputAnchor(ctx, doc.name, digest(doc.raw), doc.mode, doc.input, nil, func(proof safeio.PublicationProof) error {
		record.Before = proof
		return saveWire(ctx, s.home, name, journal, encode(record))
	})
	if err != nil {
		return err
	}
	if err := s.target.ReplaceInput(ctx, doc.name, prior.SHA, doc.mode, doc.input, doc.next, doc.mode, claudeMetadataBytes, func(proof safeio.PublicationProof) error {
		record.After = &proof
		if err := saveWire(ctx, s.home, name, journal, encode(record)); err != nil {
			return err
		}
		return checkpoint(ctx, s.options, "claude-retirement-issued-"+doc.kind)
	}); err != nil {
		return err
	}
	return s.resumeClaudeRetirement(ctx, &record, journal)
}

func (s *selected) resumeClaudeRetirement(ctx context.Context, record *claudeRetirementRecord, journal **wire) error {
	return s.finishMetadataRetirement(ctx, record, journal, claudeMetadataBytes)
}

func (s *selected) finishMetadataRetirement(ctx context.Context, record *claudeRetirementRecord, journal **wire, limit int64) error {
	name := (*journal).path
	if !record.Verified {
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
		if err := s.target.ConfirmPublicationDurable(ctx, proof, limit); err != nil {
			return fmt.Errorf("host detachment has unconfirmed publication: %w", err)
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
	record.Settled = true
	return saveWire(ctx, s.home, name, journal, encode(record))
}
