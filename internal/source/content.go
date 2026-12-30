package source

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const ContentFormat = "tenetora-go-source-v3"
const maxEvidenceFiles = 10000
const maxInventoryFiles = 100000

// ContentEntry describes verified bytes or verified absence. Git object
// subjects used for review are separate: staging cannot change these bytes.
type ContentEntry struct {
	Kind          string `json:"kind"`
	Mode          uint32 `json:"mode"`
	SHA256        string `json:"sha256"`
	SubmoduleHead string `json:"submodule_head,omitempty"`
}

type ContentSnapshot struct {
	Format        string                  `json:"format"`
	ProjectSHA256 string                  `json:"project_sha256"`
	Scope         []string                `json:"scope"`
	Entries       map[string]ContentEntry `json:"entries"`
	Fingerprint   string                  `json:"fingerprint"`
}

// NormalizeContentScope accepts only canonical, bounded relative paths. A
// root scope cannot silently be narrowed by mixing it with module scopes.
func NormalizeContentScope(scopes []string) ([]string, error) {
	seen := map[string]bool{}
	root := false
	if len(scopes) > 128 {
		return nil, errors.New("too many verification scopes")
	}
	for _, path := range scopes {
		path = strings.ReplaceAll(path, "\\", "/")
		if path == "." {
			root = true
			continue
		}
		if path == "" || strings.TrimSpace(path) != path || strings.HasPrefix(path, "~/") || !contentPath(path) {
			return nil, errors.New("verification scope must be a canonical project-relative source path")
		}
		seen[path] = true
	}
	if root && len(seen) != 0 {
		return nil, errors.New("root verification scope must not be mixed with narrower scopes")
	}
	result := []string{}
	for path := range seen {
		result = append(result, path)
	}
	sort.Strings(result)
	return result, nil
}

func contentPath(path string) bool {
	if !reviewPath(path) || privateStatePath(path) {
		return false
	}
	for part := range strings.SplitSeq(path, "/") {
		if strings.EqualFold(part, ".git") {
			return false
		}
	}
	return true
}

func privateStatePath(path string) bool {
	lower := strings.ToLower(path)
	return lower == stateformat.Directory || strings.HasPrefix(lower, stateformat.Directory+"/")
}

func contentSelected(path string, scopes []string) bool {
	if len(scopes) == 0 {
		return true
	}
	for _, scope := range scopes {
		if path == scope || strings.HasPrefix(path, scope+"/") || strings.HasPrefix(scope, path+"/") {
			return true
		}
	}
	return false
}

func (value ContentSnapshot) fingerprint() string {
	if value.Entries == nil {
		return contentFingerprint(value, nil)
	}
	keys := make([]string, 0, len(value.Entries))
	for path, entry := range value.Entries {
		if entry.Kind != "missing" {
			keys = append(keys, path)
		}
	}
	slices.Sort(keys)
	return contentFingerprint(value, func(yield func(string, ContentEntry) bool) {
		for _, path := range keys {
			if !yield(path, value.Entries[path]) {
				return
			}
		}
	})
}

func contentFingerprint(value ContentSnapshot, entries iter.Seq2[string, ContentEntry]) string {
	// The v3 digest hashes compact encoding/json output, with lexicographically
	// sorted map keys and tombstones omitted.
	header, _ := json.Marshal(struct {
		Format  string   `json:"format"`
		Project string   `json:"project"`
		Scope   []string `json:"scope"`
	}{value.Format, value.ProjectSHA256, value.Scope})
	digest := sha256.New()
	digest.Write(header[:len(header)-1])
	if entries == nil {
		digest.Write([]byte(`,"entries":null}`))
		return hex.EncodeToString(digest.Sum(nil))
	}
	digest.Write([]byte(`,"entries":{`))
	first := true
	for path, fact := range entries {
		if !first {
			digest.Write([]byte{','})
		}
		first = false
		key, _ := json.Marshal(path)
		entry, _ := json.Marshal(fact)
		digest.Write(key)
		digest.Write([]byte{':'})
		digest.Write(entry)
	}
	digest.Write([]byte("}}"))
	return hex.EncodeToString(digest.Sum(nil))
}

func (value ContentSnapshot) Validate() error {
	if err := value.validateShape(maxEvidenceFiles); err != nil {
		return err
	}
	if value.Fingerprint != value.fingerprint() {
		return errors.New("content snapshot integrity mismatch")
	}
	return nil
}

func (value ContentSnapshot) validateShape(fileLimit int) error {
	entryCount := -1
	if value.Entries != nil {
		entryCount = len(value.Entries)
	}
	if err := value.validateHeader(fileLimit, entryCount); err != nil {
		return err
	}
	for path, entry := range value.Entries {
		if !contentPath(path) || !contentSelected(path, value.Scope) {
			return errors.New("content snapshot path is unsafe or outside its declared scope")
		}
		switch entry.Kind {
		case "missing":
			if entry.Mode != 0 || entry.SHA256 != "" || entry.SubmoduleHead != "" {
				return errors.New("missing source entry claims content")
			}
		case "file", "symlink":
			if entry.Mode > 0o7777 || !reviewDigest.MatchString(entry.SHA256) {
				return errors.New("invalid content entry digest or mode")
			}
			if entry.SubmoduleHead != "" {
				return errors.New("ordinary content entry carries submodule identity")
			}
		case "submodule":
			if entry.Mode > 0o7777 || !reviewDigest.MatchString(entry.SHA256) || entry.SubmoduleHead != "" && !objectID.MatchString(entry.SubmoduleHead) {
				return errors.New("invalid submodule content digest or identity")
			}
		default:
			return errors.New("unsupported content entry kind")
		}
	}
	return nil
}

func (value ContentSnapshot) validateHeader(fileLimit, entryCount int) error {
	if value.Format != ContentFormat || !reviewDigest.MatchString(value.ProjectSHA256) || value.Scope == nil || entryCount < 0 || entryCount > fileLimit {
		return errors.New("invalid Go content snapshot shape")
	}
	scopes, err := NormalizeContentScope(value.Scope)
	if err != nil || !bytes.Equal(mustMarshal(scopes), mustMarshal(value.Scope)) {
		return errors.New("invalid Go content snapshot scope")
	}
	return nil
}

// EncodeContent enforces the same wire limit the reader will apply, before
// a verifier starts its process. Snapshot producers cannot publish unreadable
// evidence even when the entry-count or path-length limit allows more bytes.
func EncodeContent(value ContentSnapshot) ([]byte, error) {
	if err := value.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	if len(raw) > strictjson.MaxBytes {
		return nil, errors.New("serialized content snapshot exceeds its wire limit")
	}
	return raw, nil
}

func DecodeContent(raw []byte) (ContentSnapshot, error) {
	var value ContentSnapshot
	if err := strictjson.DecodeFields(raw, &value, "format", "project_sha256", "scope", "entries", "fingerprint"); err != nil {
		return value, err
	}
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(raw, &fields); err != nil {
		return value, err
	}
	var entries map[string]json.RawMessage
	if err := strictjson.Decode(fields["entries"], &entries); err != nil {
		return value, err
	}
	for _, entry := range entries {
		var decoded ContentEntry
		var entryFields map[string]json.RawMessage
		if err := strictjson.Decode(entry, &entryFields); err != nil || len(entryFields) < 3 || len(entryFields) > 4 {
			return value, errors.New("content entry has missing or unknown fields")
		}
		for _, field := range []string{"kind", "mode", "sha256"} {
			if raw, ok := entryFields[field]; !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
				return value, errors.New("content entry requires exact non-null fields")
			}
		}
		for field := range entryFields {
			if field != "kind" && field != "mode" && field != "sha256" && field != "submodule_head" {
				return value, errors.New("content entry has unknown fields")
			}
		}
		if err := strictjson.Decode(entry, &decoded); err != nil {
			return value, err
		}
	}
	return value, value.Validate()
}

func (value ContentSnapshot) KnownPaths() []string {
	paths := make([]string, 0, len(value.Entries))
	for path := range value.Entries {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

type captureBudget struct {
	files, bytes int
	fileLimit    int
}

func (b captureBudget) limit() int {
	if b.fileLimit == 0 {
		return maxEvidenceFiles
	}
	return b.fileLimit
}

func contentMode(mode fs.FileMode) uint32 {
	value := uint32(mode.Perm())
	for flag, bit := range map[fs.FileMode]uint32{os.ModeSetuid: 0o4000, os.ModeSetgid: 0o2000, os.ModeSticky: 0o1000} {
		if mode&flag != 0 {
			value |= bit
		}
	}
	return value
}

type contentCatalog struct {
	names       map[string]bool
	links       map[string]string
	hasGitlinks bool
}

func readContentCatalog(root string, known []string) (contentCatalog, error) {
	return readContentCatalogContext(context.Background(), root, known)
}
func readContentCatalogContext(ctx context.Context, root string, known []string) (contentCatalog, error) {
	head, err := gitContext(ctx, root, "ls-tree", "-r", "-z", "--full-tree", "HEAD")
	if err != nil {
		return contentCatalog{}, err
	}
	return readContentCatalogWithTree(ctx, root, known, head)
}

func readContentCatalogWithTree(ctx context.Context, root string, known []string, tree []byte) (contentCatalog, error) {
	result := contentCatalog{names: map[string]bool{}, links: map[string]string{}}
	separateUntracked := false
	for _, head := range []bool{true, false} {
		// HEAD keeps deletion tombstones. Only the current index declares a
		// child repository whose content must still be available to verify.
		if !head {
			result.links = map[string]string{}
		}
		raw := tree
		var err error
		if !head {
			raw, err = gitContext(ctx, root, "ls-files", "-t", "--stage", "--cached", "--others", "--exclude-standard", "-z")
		}
		if !head && errors.Is(err, errGitOutputLimit) {
			// Each original stream had its own output bound.
			separateUntracked = true
			raw, err = gitContext(ctx, root, "ls-files", "--stage", "-z")
		}
		if err != nil {
			return result, err
		}
		for record := range bytes.SplitSeq(raw, []byte{0}) {
			if len(record) == 0 {
				continue
			}
			if !head && !separateUntracked {
				if len(record) < 3 || record[1] != ' ' {
					return result, errors.New("invalid tagged Git source catalog")
				}
				tag := record[0]
				record = record[2:]
				switch tag {
				case '?':
					if !reviewPath(string(record)) {
						return result, errors.New("invalid untracked content source path")
					}
					result.names[string(record)] = true
					continue
				case 'H', 'S', 'M': // Cached, skip-worktree and unmerged index entries.
				default:
					return result, errors.New("unknown tagged Git source catalog entry")
				}
			}
			meta, name, separated := bytes.Cut(record, []byte{'\t'})
			var fields [3][]byte
			count := 0
			for field := range bytes.FieldsSeq(meta) {
				if count == len(fields) {
					return result, errors.New("invalid or conflicted content source catalog")
				}
				fields[count] = field
				count++
			}
			if !separated || count != len(fields) || !reviewPath(string(name)) || (!head && !bytes.Equal(fields[2], []byte("0"))) {
				return result, errors.New("invalid or conflicted content source catalog")
			}
			mode, oid := string(fields[0]), fields[1]
			if head {
				oid = fields[2]
			}
			if !catalogObjectID(oid) || !strings.Contains("|100644|100755|120000|160000|", "|"+mode+"|") {
				return result, errors.New("unsupported content catalog object")
			}
			if !result.names[string(name)] {
				result.names[string(name)] = true
			}
			if mode == "160000" {
				result.hasGitlinks = true
				result.links[string(name)] = string(oid)
			} else {
				delete(result.links, string(name))
			}
		}
	}
	if separateUntracked {
		raw, err := gitContext(ctx, root, "ls-files", "--others", "--exclude-standard", "-z")
		if err != nil {
			return result, err
		}
		for name := range bytes.SplitSeq(raw, []byte{0}) {
			if len(name) != 0 {
				if !reviewPath(string(name)) {
					return result, errors.New("invalid untracked content source path")
				}
				result.names[string(name)] = true
			}
		}
	}
	if len(known) > maxEvidenceFiles {
		return result, errors.New("known source inventory exceeds its limit")
	}
	for _, name := range known {
		if !contentPath(name) {
			return result, errors.New("unsafe known content path")
		}
		result.names[name] = true
	}
	if len(result.names) > maxInventoryFiles {
		return result, errors.New("source inventory exceeds its limit")
	}
	return result, nil
}

func catalogObjectID(value []byte) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	for _, char := range value {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

// Independent paths have exactly one observation per catalog name. Gitlinks
// and overlapping names can add or shadow entries during nested capture.
func (catalog contentCatalog) independentPaths(ctx context.Context) bool {
	if catalog.hasGitlinks {
		return false
	}
	for name := range catalog.names {
		if ctx.Err() != nil {
			return false
		}
		for end := strings.LastIndexByte(name, '/'); end >= 0; end = strings.LastIndexByte(name[:end], '/') {
			if catalog.names[name[:end]] {
				return false
			}
		}
	}
	return true
}

func canonicalContentRoot(root string) (string, error) {
	return canonicalContentRootContext(context.Background(), root)
}
func canonicalContentRootContext(ctx context.Context, root string) (string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	top, err := gitContext(ctx, root, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", err
	}
	canonicalTop, err := filepath.EvalSymlinks(strings.TrimSpace(string(top)))
	if err != nil || canonicalTop != root {
		return "", errors.New("content source must be the selected Git worktree root")
	}
	return root, nil
}

func captureContentOnce(root string, scopes, known []string, depth int, budget *captureBudget) (ContentSnapshot, error) {
	return captureContentOnceContext(context.Background(), root, scopes, known, depth, budget)
}
func captureContentOnceContext(ctx context.Context, root string, scopes, known []string, depth int, budget *captureBudget) (ContentSnapshot, error) {
	value, err := captureContentInventory(ctx, root, scopes, known, depth, budget)
	if err == nil {
		value.Fingerprint = value.fingerprint()
	}
	return value, err
}

func captureContentInventory(ctx context.Context, root string, scopes, known []string, depth int, budget *captureBudget) (ContentSnapshot, error) {
	if depth > 8 {
		return ContentSnapshot{}, errors.New("nested source repositories exceed depth limit")
	}
	catalog, err := readContentCatalogContext(ctx, root, known)
	if err != nil {
		return ContentSnapshot{}, err
	}
	return captureContentCatalog(ctx, root, scopes, known, depth, budget, catalog, nil)
}

func captureContentCatalog(ctx context.Context, root string, scopes, known []string, depth int, budget *captureBudget, catalog contentCatalog, expected map[string]ContentEntry) (ContentSnapshot, error) {
	return scanContentCatalog(ctx, root, scopes, known, depth, budget, catalog, expected, nil)
}

func scanContentCatalog(ctx context.Context, root string, scopes, known []string, depth int, budget *captureBudget, catalog contentCatalog, expected map[string]ContentEntry, compact *compactContentScan) (returnedSnapshot ContentSnapshot, returned error) {
	value := ContentSnapshot{Format: ContentFormat, ProjectSHA256: reviewHash([]byte(root)), Scope: scopes, Entries: expected}
	if expected == nil && compact == nil {
		value.Entries = map[string]ContentEntry{}
	}
	store, err := safeio.Open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	reader := store.SourceReader()
	if compact != nil {
		reader = store.FingerprintSourceReader()
	} else if !catalog.hasGitlinks {
		reader = store.BatchedSourceReader()
	}
	defer func() {
		if closeErr := reader.Close(); closeErr != nil {
			returned = errors.Join(returned, closeErr)
		}
	}()
	ordered := []string{}
	for name := range catalog.names {
		if privateStatePath(name) {
			continue
		}
		if !contentPath(name) {
			return value, errors.New("unsafe content inventory path")
		}
		if contentSelected(name, scopes) {
			ordered = append(ordered, name)
		}
	}
	sort.Strings(ordered)
	changed := expected != nil && len(ordered) != len(expected)
	if compact != nil {
		changed = compact.start(ordered)
	}
	for index, name := range ordered {
		if err := ctx.Err(); err != nil {
			return value, err
		}
		budget.files++
		if budget.files > budget.limit() {
			return value, errors.New("nested source inventory exceeds its file limit")
		}
		if catalog.links[name] != "" {
			nestedKnown := []string{}
			nestedScopes := []string{}
			prefix := name + "/"
			for _, knownPath := range known {
				if strings.HasPrefix(knownPath, prefix) {
					nestedKnown = append(nestedKnown, strings.TrimPrefix(knownPath, prefix))
				}
			}
			for _, scope := range scopes {
				if scope == name {
					break
				}
				if strings.HasPrefix(scope, prefix) {
					nestedScopes = append(nestedScopes, strings.TrimPrefix(scope, prefix))
				}
			}
			entry, nested, err := captureSubmoduleContext(ctx, root, store, name, catalog.links[name], nestedScopes, nestedKnown, depth, budget)
			if err != nil {
				return value, err
			}
			value.Entries[name] = entry
			for nestedPath, nestedEntry := range nested.Entries {
				value.Entries[name+"/"+nestedPath] = nestedEntry
			}
			continue
		}
		fact, err := captureRegularContentFact(ctx, reader.Read, name, budget)
		if err != nil {
			return value, err
		}
		if compact != nil {
			changed = compact.record(index, name, fact) || changed
			continue
		}
		entry := fact.entry()
		if expected == nil {
			value.Entries[name] = entry
		} else if prior, found := expected[name]; !found || prior != entry {
			changed = true
		}
	}
	if err := reader.Finish(ctx); err != nil {
		return value, err
	}
	if compact != nil {
		if err := value.validateHeader(budget.limit(), len(ordered)); err != nil {
			return value, fmt.Errorf("capture content snapshot: %w", err)
		}
	} else if err := value.validateShape(budget.limit()); err != nil {
		return value, fmt.Errorf("capture content snapshot: %w", err)
	}
	if changed {
		return ContentSnapshot{}, errors.New("content source changed during capture")
	}
	return value, nil
}

func captureContentEntry(root string, store *safeio.Store, name, gitlink string, depth int, budget *captureBudget) (ContentEntry, error) {
	return captureContentEntryContext(context.Background(), root, store, name, gitlink, depth, budget)
}
func captureContentEntryContext(ctx context.Context, root string, store *safeio.Store, name, gitlink string, depth int, budget *captureBudget) (ContentEntry, error) {
	if err := ctx.Err(); err != nil {
		return ContentEntry{}, err
	}
	if gitlink != "" {
		entry, _, err := captureSubmoduleContext(ctx, root, store, name, gitlink, []string{}, nil, depth, budget)
		return entry, err
	}
	return captureRegularContentEntry(ctx, store.ReadSource, name, budget)
}

func captureSubmoduleContext(ctx context.Context, root string, store *safeio.Store, name, gitlink string, scopes, known []string, depth int, budget *captureBudget) (ContentEntry, ContentSnapshot, error) {
	kind, err := store.EntryKind(name)
	if errors.Is(err, fs.ErrNotExist) {
		return ContentEntry{}, ContentSnapshot{}, errors.New("submodule content is missing or uninitialized")
	}
	if err != nil || !kind.IsDir() {
		return ContentEntry{}, ContentSnapshot{}, errors.New("submodule source is redirected or has an unexpected type")
	}
	nestedRoot := filepath.Join(root, filepath.FromSlash(name))
	// A Gitlink identifies a reference, not verified child content. An
	// empty checkout cannot inherit the initialized repository guarantee.
	if _, err := canonicalContentRootContext(ctx, nestedRoot); err != nil {
		return ContentEntry{}, ContentSnapshot{}, errors.New("submodule content is uninitialized or cannot be safely resolved")
	}
	nested, err := captureContentOnceContext(ctx, nestedRoot, scopes, known, depth+1, budget)
	if err != nil {
		return ContentEntry{}, ContentSnapshot{}, err
	}
	head, err := gitContext(ctx, nestedRoot, "rev-parse", "--verify", "HEAD")
	if err != nil || !objectID.Match(bytes.TrimSpace(head)) {
		return ContentEntry{}, ContentSnapshot{}, errors.New("submodule HEAD is invalid")
	}
	return ContentEntry{Kind: "submodule", Mode: contentMode(kind), SHA256: nested.Fingerprint, SubmoduleHead: strings.TrimSpace(string(head))}, nested, nil
}

func captureRegularContentEntry(ctx context.Context, read func(context.Context, string, int64) (fs.FileMode, []byte, error), name string, budget *captureBudget) (ContentEntry, error) {
	fact, err := captureRegularContentFact(ctx, read, name, budget)
	if err != nil {
		return ContentEntry{}, err
	}
	return fact.entry(), nil
}

type contentKind uint8

const (
	missingContent contentKind = iota
	regularContent
	symlinkContent
)

type regularContentFact struct {
	digest [sha256.Size]byte
	mode   uint16
	kind   contentKind
}

func (fact regularContentFact) entry() ContentEntry {
	if fact.kind == missingContent {
		return ContentEntry{Kind: "missing"}
	}
	entry := ContentEntry{Kind: "file", Mode: uint32(fact.mode), SHA256: hex.EncodeToString(fact.digest[:])}
	if fact.kind == symlinkContent {
		entry.Kind = "symlink"
	}
	return entry
}

func captureRegularContentFact(ctx context.Context, read func(context.Context, string, int64) (fs.FileMode, []byte, error), name string, budget *captureBudget) (regularContentFact, error) {
	mode, raw, err := read(ctx, name, 64*1024*1024)
	if errors.Is(err, fs.ErrNotExist) && !safeio.HasGateCompletionFailure(err) {
		return regularContentFact{}, nil
	}
	if err != nil {
		return regularContentFact{}, err
	}
	fact := regularContentFact{kind: regularContent, mode: uint16(contentMode(mode))}
	if mode&os.ModeSymlink != 0 {
		fact.kind = symlinkContent
	}
	budget.bytes += len(raw)
	if budget.bytes > 256*1024*1024 {
		return regularContentFact{}, errors.New("source capture exceeds its aggregate byte limit")
	}
	fact.digest = contentDigest(raw)
	return fact, nil
}

func contentHash(raw []byte) string {
	digest := contentDigest(raw)
	return hex.EncodeToString(digest[:])
}

// Text content uses CRLF normalization. NUL marks binary data.
func contentDigest(raw []byte) [sha256.Size]byte {
	if bytes.Contains(raw, []byte("\r\n")) && bytes.IndexByte(raw, 0) < 0 {
		raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	}
	return sha256.Sum256(raw)
}

// CaptureWorktree retains known absence independently from the content digest.
// Two complete captures must agree, including tombstones, before publication.
func CaptureWorktree(root string, scopes, knownPaths []string) (ContentSnapshot, error) {
	return CaptureWorktreeContext(context.Background(), root, scopes, knownPaths)
}

// CaptureWorktreeContext propagates cancellation through nested Git source reads.
func CaptureWorktreeContext(ctx context.Context, root string, scopes, knownPaths []string) (ContentSnapshot, error) {
	return captureWorktree(ctx, root, scopes, knownPaths, maxEvidenceFiles)
}

func captureWorktree(ctx context.Context, root string, scopes, knownPaths []string, fileLimit int) (ContentSnapshot, error) {
	canonical, err := canonicalContentRootContext(ctx, root)
	if err != nil {
		return ContentSnapshot{}, err
	}
	normalized, err := NormalizeContentScope(scopes)
	if err != nil {
		return ContentSnapshot{}, err
	}
	firstCatalog, err := readContentCatalogContext(ctx, canonical, knownPaths)
	if err != nil {
		return ContentSnapshot{}, err
	}
	independent := firstCatalog.independentPaths(ctx)
	first, err := captureContentCatalog(ctx, canonical, normalized, knownPaths, 0, &captureBudget{fileLimit: fileLimit}, firstCatalog, nil)
	if err != nil {
		return ContentSnapshot{}, err
	}
	secondCatalog, err := readContentCatalogContext(ctx, canonical, knownPaths)
	if err != nil {
		return ContentSnapshot{}, err
	}
	var expected map[string]ContentEntry
	if independent && secondCatalog.independentPaths(ctx) {
		// Compare the second scan as it reads, keeping both the path count
		// and exact entries, including tombstones, in the equality check.
		expected = first.Entries
	}
	second, err := captureContentCatalog(ctx, canonical, normalized, knownPaths, 0, &captureBudget{fileLimit: fileLimit}, secondCatalog, expected)
	if err != nil {
		return ContentSnapshot{}, err
	}
	if first.ProjectSHA256 != second.ProjectSHA256 || !slices.Equal(first.Scope, second.Scope) || expected == nil && !maps.Equal(first.Entries, second.Entries) {
		return ContentSnapshot{}, errors.New("content source changed during capture")
	}
	second.Fingerprint = second.fingerprint()
	return second, ctx.Err()
}
