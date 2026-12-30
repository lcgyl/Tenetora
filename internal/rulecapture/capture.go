// Package rulecapture appends only an explicit caller-requested rule. Apply is
// declared write intent, never authenticated proof of a real chat approval.
package rulecapture

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
	"golang.org/x/text/unicode/norm"

	"github.com/lcgyl/tenetora/internal/safeio"
)

const Format = "tenetora-go-rule-capture-v1"
const maxFileBytes = 1024 * 1024

var searchFiles = []string{"AGENTS.md", "AGENTS.override.md", "CLAUDE.md", "CLAUDE.local.md"}
var searchDirs = []string{".tenetora/rules", ".tenetora/workflows", ".tenetora/agents", ".cursor/rules", ".claude/rules"}

type Request struct {
	Text, Source string
	Destination  *string
	Apply        bool
}
type Result struct {
	Format                string               `json:"format"`
	Status                string               `json:"status"`
	Rule                  string               `json:"rule"`
	Target                string               `json:"target,omitempty"`
	MatchedPath           string               `json:"matched_path,omitempty"`
	Assurance             string               `json:"assurance"`
	AuthorizationEligible bool                 `json:"authorization_eligible"`
	OperationCommitted    bool                 `json:"operation_committed"`
	Publication           *safeio.FixedOutcome `json:"publication,omitempty"`
}

func pythonSpace(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f }
func clean(raw string) string { return strings.Join(strings.FieldsFunc(raw, pythonSpace), " ") }

func CleanText(raw string) string { return clean(raw) }

// Frozen capture deliberately retains only ASCII words after lowercase.
// This is not semantic deduplication: pure Chinese text yields no needle.
func Normalize(raw string) string {
	var out strings.Builder
	for _, r := range raw {
		lower := unicode.ToLower(r)
		if lower >= 'a' && lower <= 'z' || lower >= '0' && lower <= '9' {
			out.WriteRune(lower)
		} else {
			out.WriteByte(' ')
		}
		if r == 'İ' {
			out.WriteByte(' ')
		}
	}
	return strings.Join(strings.Fields(out.String()), " ")
}
func ChooseDestination(text string) string {
	words := " " + Normalize(text) + " "
	groups := []struct {
		words []string
		path  string
	}{
		{[]string{"commit", "push", "branch", "merge", "rebase", "git"}, ".tenetora/rules/git.md"},
		{[]string{"secret", "token", "password", "credential", "private key", "api key"}, ".tenetora/rules/security.md"},
		{[]string{"test", "tests", "verify", "verification", "coverage", "ci", "lint"}, ".tenetora/rules/testing.md"},
		{[]string{"doc", "docs", "readme", "changelog", "comment"}, ".tenetora/rules/documentation.md"},
		{[]string{"build", "dependency", "dependencies", "gradle", "maven", "npm", "pnpm", "yarn", "pip"}, ".tenetora/rules/build-and-deps.md"},
	}
	for _, group := range groups {
		for _, word := range group.words {
			if strings.Contains(words, " "+word+" ") {
				return group.path
			}
		}
	}
	return ".tenetora/rules/project.md"
}
func Destination(raw string) (string, error) {
	if !utf8.ValidString(raw) || len(raw) == 0 || len(raw) > 4096 {
		return "", errors.New("rule destination is invalid")
	}
	for _, r := range raw {
		if r < 32 {
			return "", errors.New("rule destination contains control characters")
		}
	}
	raw = strings.ReplaceAll(raw, "\\", "/")
	parts := strings.Split(raw, "/")
	if strings.HasPrefix(raw, "/") || strings.Contains(parts[0], ":") || len(parts) < 3 || parts[0] != ".tenetora" || parts[1] != "rules" && parts[1] != "workflows" && parts[1] != "agents" {
		return "", errors.New("rule destination must stay in project governance rules, workflows or agents")
	}
	normal := []string{}
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return "", errors.New("rule destination escapes governance")
		}
		normal = append(normal, part)
	}
	if len(normal) < 3 {
		return "", errors.New("rule destination does not name a file")
	}
	for _, part := range normal[2:] {
		if strings.HasPrefix(part, ".") {
			return "", errors.New("hidden rule destination component is forbidden")
		}
	}
	value := strings.Join(normal, "/")
	extension := strings.ToLower(path.Ext(value))
	if extension != "" && extension != ".md" && extension != ".mdc" {
		return "", errors.New("rule destination extension is invalid")
	}
	return value, nil
}
func Source(raw string) (string, error) {
	if !utf8.ValidString(raw) || utf8.RuneCountInString(raw) > 200 || strings.TrimSpace(raw) == "" {
		return "", errors.New("rule source must be a nonempty bounded printable line")
	}
	for _, r := range raw {
		if r != ' ' && (!unicode.IsPrint(r) || unicode.Is(unicode.Z, r)) {
			return "", errors.New("rule source must be a printable single line")
		}
	}
	return strings.TrimSpace(raw), nil
}
func LockKey(destination string) string {
	sum := sha256.Sum256([]byte(cases.Fold().String(norm.NFKC.String(destination))))
	return hex.EncodeToString(sum[:])
}
func suffixAllowed(pathValue string) bool {
	extension := path.Ext(pathValue)
	return extension == "" || extension == ".md" || extension == ".mdc"
}
func coverage(ctx context.Context, store *safeio.Store, rule string) (string, error) {
	needle := Normalize(rule)
	if needle == "" {
		return "", nil
	}
	files := []string{}
	total := 0
	entriesSeen := 0
	for _, file := range searchFiles {
		kind, err := store.EntryKind(file)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if kind.IsRegular() {
			files = append(files, file)
		}
	}
	var walk func(string, int) error
	walk = func(directory string, depth int) error {
		if depth > 32 {
			return errors.New("rule coverage directory depth exceeds limit")
		}
		entries, err := store.ReadDirBounded(ctx, directory, 10000-entriesSeen)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		entriesSeen += len(entries)
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			// Atomic publication scratch bytes are not authored rule input.
			if suffix, ok := strings.CutPrefix(entry.Name(), ".tenetora-write-"); ok && len(suffix) == 32 {
				if _, err := hex.DecodeString(suffix); err == nil {
					continue
				}
			}
			relative := directory + "/" + entry.Name()
			kind, err := store.EntryKind(relative)
			if err != nil {
				return err
			}
			if kind.IsDir() {
				if err := walk(relative, depth+1); err != nil {
					return err
				}
			} else if suffixAllowed(relative) {
				files = append(files, relative)
				if len(files) > 10000 {
					return errors.New("rule coverage inventory exceeds limit")
				}
			}
		}
		return nil
	}
	for _, directory := range searchDirs {
		if err := walk(directory, 0); err != nil {
			return "", err
		}
	}
	sort.Strings(files)
	last := ""
	for _, file := range files {
		if file == last {
			continue
		}
		last = file
		raw, err := store.ReadFile(file, maxFileBytes)
		if err != nil {
			return "", err
		}
		total += len(raw)
		if total > 16*maxFileBytes {
			return "", errors.New("rule coverage bytes exceed limit")
		}
		if strings.Contains(Normalize(strings.ToValidUTF8(string(raw), "")), needle) {
			return file, nil
		}
	}
	return "", nil
}
func Capture(ctx context.Context, root string, request Request, now time.Time) (Result, error) {
	return captureWithCheckpoint(ctx, root, request, now, nil)
}
func captureWithCheckpoint(ctx context.Context, root string, request Request, now time.Time, afterRead func() error) (Result, error) {
	value := Result{Format: Format, Status: "fail", Assurance: "explicit-caller-apply; not-authenticated-chat-confirmation"}
	if !utf8.ValidString(request.Text) || len(request.Text) > maxFileBytes {
		return value, errors.New("rule text is invalid or exceeds size limit")
	}
	value.Rule = clean(request.Text)
	if value.Rule == "" {
		return value, errors.New("rule text must not be empty")
	}
	destination := ChooseDestination(value.Rule)
	if request.Destination != nil {
		destination = *request.Destination
	}
	destination, err := Destination(destination)
	if err != nil {
		return value, err
	}
	source, err := Source(request.Source)
	if err != nil {
		return value, err
	}
	store, err := safeio.Open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	needsRecovery := false
	if kind, err := store.EntryKind(destination); err == nil {
		if !kind.IsRegular() {
			return value, errors.New("existing rule destination must be a regular file")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		if !request.Apply || !errors.Is(err, safeio.ErrFixedPending) {
			return value, err
		}
		needsRecovery = true
	}
	matched, err := coverage(ctx, store, value.Rule)
	if err != nil {
		if !request.Apply || !errors.Is(err, safeio.ErrFixedPending) {
			return value, err
		}
		needsRecovery = true
	}
	if matched != "" && !needsRecovery {
		value.Status, value.MatchedPath = "covered", matched
		return value, nil
	}
	value.Target = destination
	if !request.Apply {
		value.Status = "new"
		return value, ctx.Err()
	}
	release, err := store.Lock(ctx, ".tenetora/.cache/rule-capture-locks/."+LockKey(destination)+".lock")
	if err != nil {
		return value, err
	}
	defer release()
	if _, err := store.RecoverFixed(ctx, destination); err != nil {
		return value, err
	}
	if needsRecovery {
		matched, err := coverage(ctx, store, value.Rule)
		if err != nil {
			return value, err
		}
		if matched != "" {
			value.Status, value.MatchedPath = "covered", matched
			return value, nil
		}
	}
	raw, err := store.ReadFile(destination, maxFileBytes)
	missing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !missing {
		return value, err
	}
	current := string(raw)
	if missing {
		stem := strings.TrimSuffix(path.Base(destination), path.Ext(destination))
		stem = strings.ReplaceAll(stem, "-", " ")
		current = "# " + cases.Title(language.Und).String(stem) + " Rules\n"
	}
	if !utf8.ValidString(current) {
		return value, errors.New("existing rule text is invalid UTF-8; preserve it for explicit repair")
	}
	if needle := Normalize(value.Rule); needle != "" && strings.Contains(Normalize(current), needle) {
		value.Status = "covered"
		return value, nil
	}
	if current != "" && !strings.HasSuffix(current, "\n") {
		current += "\n"
	}
	if !strings.Contains(current, "## Captured Rules") {
		current += "\n## Captured Rules\n"
	}
	current += "\n- " + value.Rule + "\n  Source: " + source + "\n  Captured: " + now.In(time.Local).Format("2006-01-02") + "\n"
	if len(current) > maxFileBytes {
		return value, errors.New("captured rule file would exceed size limit")
	}
	if afterRead != nil {
		if err := afterRead(); err != nil {
			return value, err
		}
	}
	if missing {
		err = store.PublishNewContext(ctx, destination, []byte(current))
	} else {
		sum := sha256.Sum256(raw)
		err = store.ReplaceIfDigest(ctx, destination, hex.EncodeToString(sum[:]), []byte(current), maxFileBytes)
	}
	if err != nil {
		if outcome, ok := safeio.FixedOutcomeFromError(err); ok {
			value.Publication = &outcome
			if outcome.Committed {
				value.OperationCommitted = true
				value.Status = "written-unconfirmed"
			}
		}
		return value, err
	}
	value.Status = "written"
	value.OperationCommitted = true
	return value, ctx.Err()
}
