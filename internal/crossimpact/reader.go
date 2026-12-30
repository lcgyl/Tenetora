package crossimpact

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

type reader struct {
	fileFailed map[string]string
	store      *safeio.Store
	hashes     map[string]string
	regular    map[string]bool
	bytes      int
	exhausted  bool
	paths      map[string]bool
	parsed     map[string]map[string]any
	failed     map[string]string
}

func (r *reader) admit(path string) bool {
	if r.exhausted {
		return false
	}
	if r.paths == nil {
		r.paths = map[string]bool{}
	}
	if r.paths[path] {
		return true
	}
	if len(r.paths) >= 512 {
		r.exhausted = true
		return false
	}
	r.paths[path] = true
	return true
}
func digest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func relative(raw any) string {
	value, ok := raw.(string)
	if !ok {
		return ""
	}
	value = strings.ReplaceAll(strings.TrimSpace(value), "\\", "/")
	if strings.HasPrefix(value, "/") || strings.HasPrefix(value, "~/") {
		return ""
	}
	parts := []string{}
	for _, part := range strings.Split(value, "/") {
		if part == ".." {
			return ""
		}
		if part != "" && part != "." {
			parts = append(parts, part)
		}
	}
	value = strings.Join(parts, "/")
	if !source.CanonicalGitPath(value) {
		return ""
	}
	return value
}

// readBudgeted is the only byte-reading ingress, including final fences.
// Failed/oversized reads still return consumed bytes; charge before inspecting
// the error. Each scan/fence pass is <=16MiB plus one oversize detection byte.
func (r *reader) readBudgeted(path string, used *int) ([]byte, error, bool) {
	if *used >= 16*1024*1024 {
		return nil, errors.New("relationship evidence read budget exhausted"), true
	}
	limit := int64(16*1024*1024 - *used)
	if limit > strictjson.MaxBytes {
		limit = strictjson.MaxBytes
	}
	raw, err := r.store.ReadFile(path, limit)
	*used += len(raw)
	return raw, err, *used > 16*1024*1024
}
func (r *reader) json(path string) (map[string]any, string) {
	if r.exhausted {
		return nil, "relationship-evidence-budget-exceeded"
	}
	if r.parsed == nil {
		r.parsed = map[string]map[string]any{}
		r.failed = map[string]string{}
	}
	if value, ok := r.parsed[path]; ok {
		return value, ""
	}
	if code := r.failed[path]; code != "" {
		return nil, code
	}
	if !r.admit(path) || r.bytes >= 16*1024*1024 {
		r.exhausted = true
		return nil, "relationship-evidence-budget-exceeded"
	}
	raw, err, exhausted := r.readBudgeted(path, &r.bytes)
	if exhausted {
		r.exhausted = true
		return nil, "relationship-evidence-budget-exceeded"
	}
	if err != nil {
		r.failed[path] = "relationship-evidence-missing-or-unsafe"
		return nil, r.failed[path]
	}
	var value map[string]any
	if err := strictjson.Decode(raw, &value); err != nil || value == nil {
		r.failed[path] = "relationship-evidence-invalid"
		return nil, r.failed[path]
	}
	r.hashes[path] = digest(raw)
	r.parsed[path] = value
	return value, ""
}
func (r *reader) file(path string) string {
	if !r.admit(path) {
		return "relationship-evidence-budget-exceeded"
	}
	if r.regular[path] {
		return ""
	}
	if r.fileFailed == nil {
		r.fileFailed = map[string]string{}
	}
	if code := r.fileFailed[path]; code != "" {
		return code
	}
	mode, err := r.store.EntryKind(path)
	if err != nil || !mode.IsRegular() {
		r.fileFailed[path] = "relationship-evidence-missing-or-unsafe"
		return r.fileFailed[path]
	}
	r.regular[path] = true
	return ""
}
func (r *reader) fence(ctx context.Context) error {
	if r.exhausted {
		return ctx.Err()
	}
	fenceBytes := 0
	for path, sum := range r.hashes {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, err, exhausted := r.readBudgeted(path, &fenceBytes)
		if err != nil || exhausted || digest(raw) != sum {
			return errors.New("declared relationship input changed during query")
		}
	}
	for path := range r.regular {
		if err := ctx.Err(); err != nil {
			return err
		}
		mode, err := r.store.EntryKind(path)
		if err != nil || !mode.IsRegular() {
			return errors.New("declared relationship evidence path changed during query")
		}
	}
	return ctx.Err()
}
func publicText(value any) (string, bool) {
	raw, ok := value.(string)
	if !ok || textpolicy.Content(raw, 4096) != nil {
		return "", false
	}
	result := strings.TrimSpace(raw)
	if result == "" {
		return "", false
	}
	return result, true
}
func absoluteLocator(value string) bool {
	allowed := func(c byte) bool {
		return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("_.-", rune(c))
	}
	for i, c := range []byte(value) {
		if c == '/' && (i == 0 || !allowed(value[i-1])) {
			return true
		}
		if i+2 < len(value) && (c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') && value[i+1] == ':' && value[i+2] == '\\' && (i == 0 || !allowed(value[i-1])) {
			return true
		}
	}
	return false
}
