// Package localenv owns user-authored path-only protection data. It does not
// read, hash, copy, delete or otherwise open the contents of registered files.
package localenv

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const Path = ".tenetora/state/local-env.json"
const lockPath = ".tenetora/state/.local-env.json.lock"
const Format = "tenetora-go-local-environment-v1"

type registry struct {
	Version int      `json:"schema_version"`
	Paths   []string `json:"paths"`
}
type Result struct {
	Format                string               `json:"format"`
	Status                string               `json:"status"`
	Action                string               `json:"action"`
	Registry              string               `json:"registry"`
	Paths                 []string             `json:"paths"`
	AuthorizationEligible bool                 `json:"authorization_eligible"`
	Assurance             string               `json:"assurance"`
	MutationStatus        string               `json:"mutation_status"`
	AuditStatus           string               `json:"audit_status"`
	Error                 string               `json:"error,omitempty"`
	Publication           *safeio.FixedOutcome `json:"publication,omitempty"`
}

func pythonSpace(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f }

// Normalize preserves the existing native consumer's strict lexical contract.
// It normalizes separators/dot segments but never folds path case or strips
// a leading dot, which would broaden protection to a different path.
func Normalize(raw string) (string, error) {
	value := strings.ReplaceAll(strings.TrimFunc(raw, pythonSpace), "\\", "/")
	if value == "" || !utf8.ValidString(value) || len(value) > 4096 || strings.HasPrefix(value, "/") || len(value) > 1 && value[1] == ':' {
		return "", errors.New("local environment path must be project-relative")
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return "", errors.New("local environment path contains controls")
		}
	}
	parts := []string{}
	for _, part := range strings.Split(value, "/") {
		if part == ".." {
			return "", errors.New("local environment path escapes project")
		}
		if part != "" && part != "." {
			parts = append(parts, part)
		}
	}
	clean := strings.Join(parts, "/")
	if clean == "" || clean == ".tenetora" || strings.HasPrefix(clean, ".tenetora/") {
		return "", errors.New("governance cannot be registered as local environment")
	}
	return clean, nil
}

func read(store *safeio.Store) ([]string, string, error) {
	raw, err := store.ReadFile(Path, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return []string{}, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	var value registry
	if err := strictjson.DecodeFields(raw, &value, "schema_version", "paths"); err != nil {
		return nil, "", err
	}
	if value.Version != 1 || value.Paths == nil || len(value.Paths) > 4096 {
		return nil, "", errors.New("local environment safety registry has unsupported shape")
	}
	result := []string{}
	for _, item := range value.Paths {
		clean, err := Normalize(item)
		if err != nil {
			return nil, "", err
		}
		if err := confinedMetadata(store, clean); err != nil {
			return nil, "", err
		}
		result = append(result, clean)
	}
	slices.Sort(result)
	result = slices.Compact(result)
	sum := sha256.Sum256(raw)
	return result, hex.EncodeToString(sum[:]), nil
}

// Read is the same producer/consumer decoder for preserved user safety data;
// it does not interpret the old file as executable Python evidence.
func Read(store *safeio.Store) ([]string, error) { values, _, err := read(store); return values, err }

// Snapshot binds raw safety bytes (including absence), not contents of protected files.
type Snapshot struct {
	Paths  []string
	Digest string
}

func ReadSnapshot(store *safeio.Store) (Snapshot, error) {
	values, digest, err := read(store)
	return Snapshot{values, digest}, err
}
func ValidateSnapshot(store *safeio.Store, expected Snapshot) error {
	current, err := ReadSnapshot(store)
	if err != nil {
		return err
	}
	if current.Digest != expected.Digest || !slices.Equal(current.Paths, expected.Paths) {
		return errors.New("local environment safety registry changed")
	}
	return nil
}
func confinedMetadata(store *safeio.Store, relative string) error {
	_, err := store.StatWithinRoot(relative)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("local environment path resolves outside project or is unreadable")
	}
	return nil
}
func Mutate(ctx context.Context, root, action, rawPath string) (Result, error) {
	return mutate(ctx, root, action, rawPath, nil)
}
func mutate(ctx context.Context, root, action, rawPath string, beforeAudit func() error) (result Result, returned error) {
	result = Result{Format: Format, Status: "pass", Action: action, Registry: Path, Paths: []string{}, Assurance: "path-only-user-safety-data; not-operation-authority", MutationStatus: "unchanged", AuditStatus: "not-recorded"}
	defer func() {
		if returned != nil {
			if outcome, ok := safeio.FixedOutcomeFromError(returned); ok {
				result.Publication = &outcome
			}
			result.Status = "error"
			result.Error = returned.Error()
		}
	}()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if action != "allow" && action != "list" && action != "revoke" {
		return result, errors.New("unknown local environment action")
	}
	store, err := safeio.Open(root)
	if err != nil {
		return result, err
	}
	defer store.Close()
	kind, err := store.EntryKind(".tenetora")
	if err != nil || !kind.IsDir() {
		return result, errors.New("project governance is missing or unsafe")
	}
	if action == "list" {
		result.Paths, err = Read(store)
		if err != nil {
			return result, err
		}
		return result, ctx.Err()
	}
	clean, err := Normalize(rawPath)
	if err != nil {
		return result, err
	}
	if err := confinedMetadata(store, clean); err != nil {
		return result, err
	}
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return result, err
	}
	defer release()
	if _, err := store.RecoverFixed(ctx, Path); err != nil {
		return result, err
	}
	values, digest, err := read(store)
	if err != nil {
		return result, err
	}
	original := Snapshot{Paths: slices.Clone(values), Digest: digest}
	changed := false
	if action == "allow" && !slices.Contains(values, clean) {
		if len(values) >= 4096 {
			return result, errors.New("local environment registry is full")
		}
		values = append(values, clean)
		changed = true
	}
	if action == "revoke" {
		index := slices.Index(values, clean)
		if index >= 0 {
			values = append(values[:index], values[index+1:]...)
			changed = true
		}
	}
	slices.Sort(values)
	if err := stateformat.Ensure(store); err != nil {
		return result, err
	}
	metadata, _ := json.Marshal(map[string]any{"action": action, "status": "pass", "path": clean, "registered_count": len(values), "attribution": "component-path-registry-not-user-approval"})
	_, err = history.AppendChecked(ctx, store, "local-env-registry", "", "local-env", metadata, func(_ history.Snapshot) error {
		marker, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
		if err != nil {
			return err
		}
		if err = stateformat.Validate(marker, store); err != nil {
			return err
		}
		if err = ValidateSnapshot(store, original); err != nil {
			return err
		}
		for _, path := range values {
			if err := confinedMetadata(store, path); err != nil {
				return err
			}
		}
		result.Paths = values
		if changed {
			body, err := json.MarshalIndent(registry{1, values}, "", "  ")
			if err != nil {
				return err
			}
			body = append(body, '\n')
			if len(body) > strictjson.MaxBytes {
				return errors.New("local environment registry exceeds size limit")
			}
			result.MutationStatus = "unknown"
			if digest == "" {
				err = store.PublishNewContext(ctx, Path, body)
			} else {
				err = store.ReplaceIfDigest(ctx, Path, digest, body, strictjson.MaxBytes)
			}
			if err != nil {
				if outcome, ok := safeio.FixedOutcomeFromError(err); ok && outcome.Committed {
					result.MutationStatus = "applied"
				}
				return err
			}
		}
		if changed {
			result.MutationStatus = "applied"
		}
		if beforeAudit != nil {
			return beforeAudit()
		}
		return nil
	})
	if err != nil {
		result.AuditStatus = "unknown"
		return result, err
	}
	result.AuditStatus = "recorded"
	return result, nil
}
