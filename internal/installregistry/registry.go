package installregistry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"path/filepath"
	"slices"
	"time"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

var fingerprintPattern = lazypattern.New(`^[0-9a-f]{64}$`)

func hash(raw []byte) string       { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func projectID(path string) string { return hash([]byte(path))[:20] }
func tools(raw []string) ([]string, error) {
	_, known, err := tenetora.PlatformResource()
	if err != nil {
		return nil, err
	}
	result := append([]string{}, raw...)
	for _, tool := range result {
		if !slices.Contains(known, tool) {
			return nil, errors.New("unsupported installation registry platform")
		}
	}
	slices.Sort(result)
	return slices.Compact(result), nil
}
func surfaces(raw map[string][]string, scope string) (map[string][]string, error) {
	if raw == nil {
		return nil, errors.New("installation surfaces must be an object")
	}
	result := map[string][]string{}
	for tool, scopes := range raw {
		if _, err := tools([]string{tool}); err != nil {
			return nil, err
		}
		if len(scopes) == 0 {
			return nil, errors.New("installation surface scopes must be non-empty")
		}
		for _, s := range scopes {
			if s != scope {
				return nil, errors.New("installation surface scope does not match its registry section")
			}
		}
		result[tool] = []string{scope}
	}
	return result, nil
}
func governance(raw *Governance) (*Governance, error) {
	if raw == nil {
		return nil, nil
	}
	value := *raw
	if !slices.Contains([]string{"canonical", "legacy-owned", "needs-review"}, value.State) || !slices.Contains([]string{".tenetora", ".harness"}, value.Layout) || value.Classification == "" || len(value.Classification) > 128 || value.SourceFingerprint != "" && !fingerprintPattern.MatchString(value.SourceFingerprint) {
		return nil, errors.New("invalid project governance registration")
	}
	return &value, nil
}
func normalizeProject(value ProjectRegistration, h Homes) (ProjectRegistration, error) {
	var err error
	value.Path, err = CanonicalProjectPath(value.Path, h)
	if err != nil {
		return value, err
	}
	value.Surfaces, err = surfaces(value.Surfaces, "project")
	if err != nil {
		return value, err
	}
	value.Governance, err = governance(value.Governance)
	return value, err
}
func empty(h Homes) Snapshot {
	return Snapshot{RegistryPath: filepath.Join(h.RegistryHome, filepath.FromSlash(RegistryPath)), Document: Document{Format: Format, SchemaVersion: SchemaVersion, HomeFingerprint: hash([]byte(h.RegistryHome)), Global: Global{Surfaces: map[string][]string{}, IgnoredTools: []string{}}, Projects: []ProjectEntry{}}}
}

type registryInput struct {
	snapshot Snapshot
	raw      []byte
	version  *safeio.InputVersion
}

func (i *registryInput) close() {
	if i.version != nil {
		i.version.Close()
	}
}
func exactObject(raw json.RawMessage, required []string, optional string) error {
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(raw, &fields); err != nil {
		return err
	}
	if fields == nil {
		return errors.New("registry entry must be an object")
	}
	for _, name := range required {
		if v, ok := fields[name]; !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return errors.New("registry entry is missing an exact non-null field")
		}
		delete(fields, name)
	}
	if optional != "" {
		if v, ok := fields[optional]; ok {
			if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return errors.New("optional registry entry cannot be null")
			}
			delete(fields, optional)
		}
	}
	if len(fields) != 0 {
		return errors.New("registry entry has unknown or differently cased fields")
	}
	return nil
}
func decode(raw []byte, h Homes) (Document, error) {
	var doc Document
	if err := strictjson.DecodeFields(raw, &doc, "format", "schema_version", "home_fingerprint", "revision", "updated_at", "global", "projects"); err != nil {
		return doc, err
	}
	if doc.Format != Format || doc.SchemaVersion != SchemaVersion || doc.HomeFingerprint != hash([]byte(h.RegistryHome)) || doc.Revision == 0 || doc.Projects == nil || len(doc.Projects) > MaxProjects || doc.Global.IgnoredTools == nil {
		return doc, errors.New("installation registry format, home binding, revision or collection is invalid")
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	if err := exactObject(fields["global"], []string{"surfaces", "ignored_tools", "last_seen_at"}, ""); err != nil {
		return doc, err
	}
	var err error
	if doc.Global.Surfaces, err = surfaces(doc.Global.Surfaces, "global"); err != nil {
		return doc, err
	}
	if doc.Global.IgnoredTools, err = tools(doc.Global.IgnoredTools); err != nil {
		return doc, err
	}
	for _, tool := range doc.Global.IgnoredTools {
		if _, ok := doc.Global.Surfaces[tool]; ok {
			return doc, errors.New("global platform cannot be both registered and ignored")
		}
	}
	if _, err := time.Parse(time.RFC3339, doc.UpdatedAt); err != nil {
		return doc, errors.New("registry update timestamp is invalid")
	}
	if _, err := time.Parse(time.RFC3339, doc.Global.LastSeenAt); err != nil {
		return doc, errors.New("global registration timestamp is invalid")
	}
	var projects []json.RawMessage
	_ = json.Unmarshal(fields["projects"], &projects)
	seen := map[string]bool{}
	for i := range doc.Projects {
		if err := exactObject(projects[i], []string{"project_id", "path", "surfaces", "last_seen_at"}, "governance"); err != nil {
			return doc, err
		}
		var entryFields map[string]json.RawMessage
		_ = json.Unmarshal(projects[i], &entryFields)
		if rawGov, ok := entryFields["governance"]; ok {
			if err := exactObject(rawGov, []string{"state", "layout", "classification"}, "source_fingerprint"); err != nil {
				return doc, err
			}
		}
		entry := &doc.Projects[i]
		value, err := normalizeProject(ProjectRegistration{Path: entry.Path, Surfaces: entry.Surfaces, Governance: entry.Governance}, h)
		if err != nil {
			return doc, err
		}
		if value.Path != entry.Path || seen[value.Path] || entry.ProjectID != projectID(value.Path) || len(value.Surfaces) == 0 && value.Governance == nil {
			return doc, errors.New("registry project identity, duplicate path or inventory is invalid")
		}
		if _, err := time.Parse(time.RFC3339, entry.LastSeenAt); err != nil {
			return doc, errors.New("project registration timestamp is invalid")
		}
		seen[value.Path] = true
		entry.Surfaces = value.Surfaces
		entry.Governance = value.Governance
	}
	slices.SortFunc(doc.Projects, func(a, b ProjectEntry) int {
		if a.Path < b.Path {
			return -1
		}
		if a.Path > b.Path {
			return 1
		}
		return 0
	})
	return doc, nil
}
func readInput(ctx context.Context, s *storageSelection) (*registryInput, error) {
	value := &registryInput{snapshot: empty(s.homes)}
	if err := s.check(ctx); err != nil {
		return value, err
	}
	var err error
	value.raw, value.version, err = s.selectOwnedInput(ctx, s.target(), MaxBytes)
	if absent(err) {
		return value, s.check(ctx)
	}
	if err != nil {
		return value, err
	}
	value.raw, err = s.store.ReadInput(ctx, s.target(), MaxBytes, value.version)
	if err != nil {
		return value, err
	}
	value.snapshot.Document, err = decode(value.raw, s.homes)
	if err != nil {
		return value, err
	}
	value.snapshot.Present = true
	return value, s.check(ctx)
}

func Read(ctx context.Context, options Options) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	h, err := normalizedHomes(options.Homes)
	if err != nil {
		return Snapshot{}, err
	}
	s, err := selectStorage(ctx, h)
	if err != nil {
		return Snapshot{}, err
	}
	defer s.close()
	value, err := readInput(ctx, s)
	if value != nil {
		defer value.close()
	}
	if err != nil {
		return Snapshot{}, err
	}
	return value.snapshot, ctx.Err()
}
