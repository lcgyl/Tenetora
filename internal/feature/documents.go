package feature

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"sort"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/statepublication"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const documentFormat = "tenetora-go-feature-document-v1"
const documentKind = "feature-document-published-v1"

var generationID = lazypattern.New(`^docg-[0-9a-f]{32}$`)

type documentProbeKey struct{}

func documentProbe(ctx context.Context, p DocumentPlan, stage string) error {
	if check, ok := ctx.Value(documentProbeKey{}).(func(DocumentPlan, string) error); ok {
		return check(p, stage)
	}
	return ctx.Err()
}

// DocumentPlan is native generation input authenticated by the business wire.
// It is not a plan approval and is never reconstructed from an authored file.
type DocumentPlan struct {
	Format     string `json:"format"`
	Generation string `json:"generation_id"`
	Path       string `json:"path"`
	Content    string `json:"content"`
	SHA256     string `json:"sha256"`
}
type documentRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type documentGeneration struct {
	ID    string        `json:"generation_id"`
	Files []documentRef `json:"files"`
}
type documentProof struct {
	Format  string                  `json:"format"`
	PlanSHA string                  `json:"plan_sha256"`
	Proof   safeio.PublicationProof `json:"publication"`
}
type documentFact struct {
	Path               string `json:"path"`
	PlanSHA            string `json:"plan_sha256"`
	GenerationEvent    string `json:"generation_event_id"`
	GenerationRevision uint64 `json:"generation_revision"`
	GenerationSHA      string `json:"generation_state_sha256"`
	ProofSHA           string `json:"proof_sha256"`
}

type generationSourceRecord struct {
	event    history.Event
	revision uint64
	sha      string
	files    map[string]string
}
type documentIndex struct {
	sources map[string]generationSourceRecord
	claims  map[string]documentFact
	events  map[string]history.Event
}

func indexDocuments(ctx context.Context, store *safeio.Store, snapshot history.Snapshot) (documentIndex, error) {
	index := documentIndex{sources: map[string]generationSourceRecord{}, claims: map[string]documentFact{}, events: map[string]history.Event{}}
	validator, err := statepublication.PrepareCandidateValidator(ctx, snapshot, publicationConfig())
	if err != nil {
		return index, err
	}
	for _, event := range snapshot.Events {
		if err := ctx.Err(); err != nil {
			return index, err
		}
		if event.Body.Kind != eventKind {
			continue
		}
		var fields map[string]json.RawMessage
		if strictjson.Decode(event.Body.Data, &fields) != nil {
			return index, errors.New("invalid document generation source")
		}
		raw, exists := fields["document_generation"]
		if !exists {
			continue
		}
		var group documentGeneration
		if strictjson.DecodeFields(raw, &group, "generation_id", "files") != nil || !generationID.MatchString(group.ID) || len(group.Files) == 0 || len(group.Files) > 3 {
			return index, errors.New("invalid native document generation")
		}
		canonical, canonicalErr := history.CanonicalMetadata(marshal(group))
		if canonicalErr != nil || !bytes.Equal(canonical, raw) {
			return index, errors.New("noncanonical native document generation")
		}
		var revision uint64
		var sha, action string
		json.Unmarshal(fields["revision"], &revision)
		json.Unmarshal(fields["state_sha256"], &sha)
		json.Unmarshal(fields["action"], &action)
		if action != "start" && action != "task-add" {
			return index, errors.New("unexpected document generation action")
		}
		if _, err := validator.Validate(event.Body.EventID, revision, sha); err != nil {
			continue
		}
		if _, duplicate := index.sources[group.ID]; duplicate {
			return index, errors.New("duplicate committed document generation")
		}
		source := generationSourceRecord{event, revision, sha, map[string]string{}}
		for _, file := range group.Files {
			if file.Path == "" || !digestPattern.MatchString(file.SHA256) || source.files[file.Path] != "" {
				return index, errors.New("invalid native document generation path")
			}
			source.files[file.Path] = file.SHA256
		}
		index.sources[group.ID] = source
	}
	for _, event := range snapshot.Events {
		if err := ctx.Err(); err != nil {
			return index, err
		}
		if event.Body.Kind != documentKind {
			continue
		}
		var fact documentFact
		if strictjson.DecodeFields(event.Body.Data, &fact, "path", "plan_sha256", "generation_event_id", "generation_revision", "generation_state_sha256", "proof_sha256") != nil || event.Body.OwnerID != "feature-document-publisher" || event.Body.SessionID != "" || !digestPattern.MatchString(fact.PlanSHA) || !digestPattern.MatchString(fact.ProofSHA) {
			return index, errors.New("invalid native document publication fact")
		}
		if _, duplicate := index.claims[fact.Path]; duplicate {
			return index, errors.New("duplicate document publication ownership")
		}
		index.claims[fact.Path], index.events[fact.Path] = fact, event
	}
	return index, nil
}
func (index documentIndex) source(p DocumentPlan) (generationSourceRecord, error) {
	source, exists := index.sources[p.Generation]
	if !exists || source.files[p.Path] != p.SHA256 {
		return source, errors.New("document has no unique committed native generation")
	}
	return source, nil
}
func (index documentIndex) owned(ctx context.Context, store *safeio.Store, p DocumentPlan) (bool, error) {
	fact, exists := index.claims[p.Path]
	if !exists {
		return false, nil
	}
	source, err := index.source(p)
	if err != nil {
		return false, err
	}
	if fact.PlanSHA != hash(marshal(p)) || fact.GenerationEvent != source.event.Body.EventID || fact.GenerationRevision != source.revision || fact.GenerationSHA != source.sha {
		return false, errors.New("document publication belongs to another native generation")
	}
	proof, err := readDocumentProof(ctx, store, p)
	if err != nil || fact.ProofSHA != hash(marshal(proof)) {
		return false, errors.New("document publication proof changed")
	}
	return true, nil
}

func templates(f Feature) map[string]string {
	result := map[string]string{
		f.Package + "/00-plan.md":       "# Feature Plan: " + f.Title + "\n\n## Goal\n\n## Scope\n\n## Non-goals\n\n## Decisions\n\n## Dependencies\n\n## Skeleton\n\n## Status\n\n" + managed("Plan approval: unrecorded\nExecution status: planned") + "\n",
		f.Package + "/90-acceptance.md": "# Acceptance: " + f.Title + "\n\n## Status\n\n" + managed("Status: planned") + "\n\n## Evidence\n\n## Open Risks\n\n",
	}
	for _, task := range f.Tasks {
		result[f.Package+"/"+task.ID+"-task.md"] = taskDocument(task)
	}
	return result
}
func validateDocuments(s State) error {
	expected := map[string]string{}
	for _, f := range s.Features {
		for target, content := range templates(f) {
			expected[target] = content
		}
	}
	if len(expected) != len(s.Documents) {
		return errors.New("native document generation plans are incomplete")
	}
	seen := map[string]bool{}
	for _, p := range s.Documents {
		if p.Format != documentFormat || !generationID.MatchString(p.Generation) || seen[p.Path] || expected[p.Path] != p.Content || hash([]byte(p.Content)) != p.SHA256 || len(p.Content) > 64*1024 {
			return errors.New("native document generation binding differs")
		}
		seen[p.Path] = true
	}
	return nil
}
func addDocuments(s *State, target Feature, taskID string) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	id := "docg-" + hex.EncodeToString(nonce[:])
	values := templates(target)
	keys := []string{}
	for name := range values {
		if taskID == "" || name == target.Package+"/"+taskID+"-task.md" {
			keys = append(keys, name)
		}
	}
	sort.Strings(keys)
	for _, name := range keys {
		s.Documents = append(s.Documents, DocumentPlan{documentFormat, id, name, values[name], hash([]byte(values[name]))})
	}
	return nil
}
func addedGeneration(prior, next State) (*documentGeneration, error) {
	known := map[string]bool{}
	for _, p := range prior.Documents {
		known[p.Path] = true
	}
	var group *documentGeneration
	for _, p := range next.Documents {
		if known[p.Path] {
			continue
		}
		if group == nil {
			group = &documentGeneration{ID: p.Generation, Files: []documentRef{}}
		}
		if group.ID != p.Generation {
			return nil, errors.New("one feature mutation cannot mix document generations")
		}
		group.Files = append(group.Files, documentRef{p.Path, p.SHA256})
	}
	return group, nil
}
func generationSource(ctx context.Context, store *safeio.Store, p DocumentPlan, snapshot history.Snapshot) (history.Event, uint64, string, error) {
	index, err := indexDocuments(ctx, store, snapshot)
	if err != nil {
		return history.Event{}, 0, "", err
	}
	source, err := index.source(p)
	return source.event, source.revision, source.sha, err
}
func proofPath(p DocumentPlan) string {
	return Directory + "/documents/" + hash([]byte(p.Path)) + ".json"
}
func readDocumentProof(ctx context.Context, store *safeio.Store, p DocumentPlan) (documentProof, error) {
	var value documentProof
	raw, input, err := store.SelectInput(ctx, proofPath(p), 8192, safeio.InputPrivateState)
	if err != nil {
		return value, err
	}
	defer input.Close()
	if strictjson.DecodeFields(raw, &value, "format", "plan_sha256", "publication") != nil || !bytes.Equal(raw, marshal(value)) || value.Format != documentFormat || value.PlanSHA != hash(marshal(p)) || store.ValidatePublicationProof(value.Proof) != nil || value.Proof.Path != p.Path || value.Proof.SHA != p.SHA256 || value.Proof.Mode != 0600 {
		return value, errors.New("document provenance differs from native plan")
	}
	return value, input.Check(ctx, store, proofPath(p))
}
func documentOwned(ctx context.Context, store *safeio.Store, p DocumentPlan, snapshot history.Snapshot) (bool, error) {
	index, err := indexDocuments(ctx, store, snapshot)
	if err != nil {
		return false, err
	}
	return index.owned(ctx, store, p)
}
func finalizeDocument(ctx context.Context, store *safeio.Store, p DocumentPlan, proof documentProof) error {
	if err := store.CheckPublication(ctx, proof.Proof); err != nil {
		return err
	}
	snapshot, err := history.ReadRetainedAuthority(ctx, store)
	if err != nil {
		return err
	}
	if owned, err := documentOwned(ctx, store, p, snapshot); err != nil {
		return err
	} else if owned {
		return store.CleanupPublication(ctx, proof.Proof)
	}
	source, r, sha, err := generationSource(ctx, store, p, snapshot)
	if err != nil {
		return err
	}
	fact := documentFact{p.Path, hash(marshal(p)), source.Body.EventID, r, sha, hash(marshal(proof))}
	event, appendErr := history.AppendChecked(ctx, store, "feature-document-publisher", "", documentKind, marshal(fact), func(current history.Snapshot) error {
		if _, _, _, err := generationSource(ctx, store, p, current); err != nil {
			return err
		}
		return store.CheckPublication(ctx, proof.Proof)
	})
	if event.Body.EventID == "" {
		return appendErr
	}
	confirmed, err := history.ConfirmRetainedEvent(ctx, store, event.Body.EventID, event.SHA256)
	if err != nil || !confirmed.Committed || !confirmed.Durable {
		return errors.Join(appendErr, err, errors.New("document publication fact is unconfirmed"))
	}
	if err := documentProbe(ctx, p, "after-document-fact"); err != nil {
		return err
	}
	return store.CleanupPublication(ctx, proof.Proof)
}

// repairDocuments creates only missing paths from genuine committed plans.
// A present file is never adopted from marker shape; only the prepared native
// inode proof can close an interrupted first publication.
func repairDocuments(ctx context.Context, store *safeio.Store, s State, prefix string) (bool, []string) {
	changed := false
	warnings := []string{}
	if _, err := store.RecoverRemovals(ctx, Directory+"/documents"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, []string{"document provenance cleanup conflict retained"}
	}
	snapshot, err := history.ReadRetainedAuthority(ctx, store)
	if err != nil {
		return false, []string{"document generation history unavailable"}
	}
	index, err := indexDocuments(ctx, store, snapshot)
	if err != nil {
		return false, []string{"document generation provenance conflict"}
	}
	for _, p := range s.Documents {
		if prefix != "" && p.Path != prefix && path.Dir(p.Path) != prefix {
			continue
		}
		owned, err := index.owned(ctx, store, p)
		if err != nil {
			warnings = append(warnings, "document provenance conflict; authored data preserved: "+p.Path)
			continue
		}
		if owned {
			if _, err := store.RecoverFixed(ctx, p.Path); err != nil {
				warnings = append(warnings, "owned document recovery conflict preserved: "+p.Path)
				continue
			}
		}
		_, existsErr := store.EntryKind(p.Path)
		if existsErr == nil {
			if owned {
				proof, err := readDocumentProof(ctx, store, p)
				if err == nil {
					_, anchorErr := store.EntryKind(proof.Proof.Anchor)
					var durabilityErr error
					if anchorErr == nil {
						event := index.events[p.Path]
						confirmed, err := history.ConfirmRetainedEvent(ctx, store, event.Body.EventID, event.SHA256)
						if err != nil || !confirmed.Committed || !confirmed.Durable {
							durabilityErr = errors.Join(err, errors.New("document fact durability unconfirmed"))
						}
					}
					if durabilityErr != nil {
						warnings = append(warnings, "document provenance retained for durability: "+p.Path)
					} else if err := store.CleanupPublication(ctx, proof.Proof); err != nil {
						warnings = append(warnings, "document cleanup conflict retained: "+p.Path)
					} else if anchorErr == nil {
						changed = true
					}
				}
				continue
			}
			proof, err := readDocumentProof(ctx, store, p)
			if err == nil && finalizeDocument(ctx, store, p, proof) == nil {
				changed = true
				continue
			}
			warnings = append(warnings, "unowned existing document preserved; manual conflict: "+p.Path)
			continue
		}
		if !errors.Is(existsErr, fs.ErrNotExist) {
			warnings = append(warnings, "unsafe document preserved: "+p.Path)
			continue
		}
		if err := documentProbe(ctx, p, "before-document"); err != nil {
			warnings = append(warnings, "native document publication interrupted: "+p.Path)
			continue
		}
		if owned {
			if err := store.PublishNewContext(ctx, p.Path, []byte(p.Content)); err != nil {
				warnings = append(warnings, "missing native document publication unconfirmed: "+p.Path)
			} else {
				changed = true
			}
			continue
		}
		if _, err := index.source(p); err != nil {
			warnings = append(warnings, "document has no committed generation: "+p.Path)
			continue
		}
		proof, proofErr := readDocumentProof(ctx, store, p)
		if proofErr == nil {
			// Restore only the exact pinned native generated image, exclusively.
			// An occupied foreign name is never adopted or overwritten.
			if err := store.RestorePreviousPublication(ctx, proof.Proof, nil); err == nil && finalizeDocument(ctx, store, p, proof) == nil {
				changed = true
				continue
			}
			if _, err := store.EntryKind(proof.Proof.Anchor); errors.Is(err, fs.ErrNotExist) {
				// A failed authorizer can clean its never-published image.
				// Retire only the exact private receipt, then make a fresh
				// exclusive image from the genuine native generation plan.
				if err := store.RemoveIfDigest(ctx, proofPath(p), hash(marshal(proof)), 8192); err != nil {
					warnings = append(warnings, "document preparation cleanup conflict retained: "+p.Path)
					continue
				}
				proofErr = fs.ErrNotExist
			} else {
				warnings = append(warnings, "interrupted document preparation retained; manual conflict: "+p.Path)
				continue
			}
		}
		if !errors.Is(proofErr, fs.ErrNotExist) {
			warnings = append(warnings, "document provenance conflict: "+p.Path)
			continue
		}
		err = store.PublishModeContext(ctx, p.Path, []byte(p.Content), 0600, func(value safeio.PublicationProof) error {
			proof = documentProof{documentFormat, hash(marshal(p)), value}
			if err := store.PublishNewContext(ctx, proofPath(p), marshal(proof)); err != nil {
				return err
			}
			return documentProbe(ctx, p, "after-document-proof")
		})
		if err != nil {
			warnings = append(warnings, "native document publication unconfirmed: "+p.Path)
			continue
		}
		changed = true
		if err := documentProbe(ctx, p, "after-document-link"); err != nil {
			warnings = append(warnings, "native document provenance interrupted: "+p.Path)
			continue
		}
		if err := finalizeDocument(ctx, store, p, proof); err != nil {
			warnings = append(warnings, "native document provenance finalization unconfirmed: "+p.Path)
		}
	}
	return changed, warnings
}
