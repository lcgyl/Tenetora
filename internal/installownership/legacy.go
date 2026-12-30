package installownership

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const legacyFormat = "tenetora-release-zip-v1"
const legacyReadBudget = int64(256 * 1024 * 1024)

var stableLegacyVersion = lazypattern.New(`^[0-9]+\.[0-9]+\.[0-9]+$`)
var previewLegacyVersion = lazypattern.New(`^([0-9]+\.[0-9]+\.[0-9]+)\.([0-9]{3})-preview$`)

type legacyManifest struct {
	Version, AdapterVersion string
	Files                   []string
	Hashes                  map[string]string
}
type legacySource struct {
	manifest legacyManifest
	base     string
	eligible bool
}

type observedBytes struct {
	raw []byte
	err error
}

func smallLegacyWrapper(name string) bool {
	return name == "bin/tenetora" || name == "bin/tenetora.cmd" || name == "bin/agent-harness" || name == "bin/agent-harness.cmd"
}

// selectObservedLegacy is the first byte selection of an explicit candidate.
// A live native version binds bytes through the immediate metadata observation
// and Check. Ordinary source files are hashed then closed by the caller; only
// four small wrappers and three <=4KiB runtime parameters can retain raw bytes.
func (i *inspection) selectObservedLegacy(name string, limit int64, keepSmall bool) ([]byte, *safeio.InputVersion, error) {
	if keepSmall {
		if prior, exists := i.smallBytes[name]; exists {
			return prior.raw, nil, prior.err
		}
		if !smallLegacyWrapper(name) && name != "runtime/VERSION" && name != "runtime/hooks/VERSION" && name != "runtime/python" {
			return nil, nil, errors.New("candidate is outside the fixed small-byte observation set")
		}
		if smallLegacyWrapper(name) && limit > 64*1024 || !smallLegacyWrapper(name) && limit > 4096 {
			return nil, nil, errors.New("small candidate observation exceeds its fixed byte bound")
		}
	}
	remember := func(raw []byte, err error) {
		if keepSmall {
			if i.smallBytes == nil {
				i.smallBytes = map[string]observedBytes{}
			}
			i.smallBytes[name] = observedBytes{raw, err}
		}
	}
	remaining := legacyReadBudget - i.legacyBytes
	if remaining < limit {
		limit = remaining
	}
	if limit <= 0 {
		err := errors.New("historical execution input exceeds its bounded read budget")
		remember(nil, err)
		return nil, nil, err
	}
	// This is a no-follow kind hint only, never an identity proof. Pre-existing
	// links remain protected diagnostics rather than being mistaken for a
	// concurrent change or passed to a byte consumer.
	kind, kindErr := i.store.SourceKind(name)
	if kindErr != nil || kind&os.ModeSymlink != 0 {
		_, _ = i.observeLegacy(name)
		err := kindErr
		if err == nil {
			err = errors.New("historical byte candidate is a protected link")
		}
		remember(nil, err)
		return nil, nil, err
	}
	raw, version, err := i.store.SelectInput(i.ctx, name, limit, safeio.InputAuthored)
	if err != nil {
		remember(nil, err)
		return nil, nil, err
	}
	failed := func(err error) ([]byte, *safeio.InputVersion, error) {
		_ = version.Close()
		remember(nil, err)
		return nil, nil, err
	}
	i.legacyBytes += int64(len(raw))
	res, err := i.observeLegacy(name)
	if err != nil {
		return failed(err)
	}
	if res.Kind != "file" || res.Ownership == Redirected {
		return failed(ErrChanged)
	}
	if err := version.Check(i.ctx, i.store, name); err != nil {
		return failed(err)
	}
	res.SHA256 = hash(raw)
	remember(raw, nil)
	return raw, version, nil
}

func legacyVersion(s string) bool {
	if stableLegacyVersion.MatchString(s) {
		return true
	}
	m := previewLegacyVersion.FindStringSubmatch(s)
	return m != nil && m[2] != "000"
}

func parseLegacyManifest(raw []byte) (legacyManifest, error) {
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(raw, &fields); err != nil {
		return legacyManifest{}, err
	}
	bad := func() (legacyManifest, error) {
		return legacyManifest{}, errors.New("invalid historical release manifest contract")
	}
	for _, key := range []string{"name", "version", "commit", "format", "installer_protocol", "bridge_protocol", "minimum_bridge_version", "upgrade_entrypoint", "state_schemas", "zip_root", "files", "file_sha256"} {
		if fields[key] == nil || bytes.Equal(bytes.TrimSpace(fields[key]), []byte("null")) {
			return bad()
		}
	}
	text := func(key string) string { var v string; _ = json.Unmarshal(fields[key], &v); return v }
	number := func(key string) int { var v int; _ = json.Unmarshal(fields[key], &v); return v }
	version := text("version")
	if text("name") != "tenetora" || text("format") != legacyFormat || !legacyVersion(version) || strings.TrimSpace(text("commit")) == "" || number("installer_protocol") < 3 || number("bridge_protocol") != 1 || !legacyVersion(text("minimum_bridge_version")) || text("upgrade_entrypoint") != "skills/tenetora/scripts/upgrade_skill.py" || text("zip_root") != "tenetora" {
		return bad()
	}
	channel := "stable"
	if fields["channel"] != nil {
		channel = text("channel")
	}
	adapter := version
	if channel == "stable" {
		if !stableLegacyVersion.MatchString(version) {
			return bad()
		}
		for _, key := range []string{"stable_version", "preview_sequence", "adapter_version"} {
			if v := text(key); v != "" && v != version {
				return bad()
			}
			if fields[key] != nil && !bytes.Equal(bytes.TrimSpace(fields[key]), []byte("null")) {
				var v string
				if json.Unmarshal(fields[key], &v) != nil {
					return bad()
				}
			}
		}
	} else if channel == "preview" {
		parts := previewLegacyVersion.FindStringSubmatch(version)
		if parts == nil || parts[2] == "000" {
			return bad()
		}
		sequence, _ := strconv.Atoi(parts[2])
		adapter = parts[1] + "-preview." + strconv.Itoa(sequence)
		if text("stable_version") != parts[1] || text("preview_sequence") != parts[2] || text("adapter_version") != adapter {
			return bad()
		}
	} else {
		return bad()
	}
	var schemas map[string]int
	if json.Unmarshal(fields["state_schemas"], &schemas) != nil || len(schemas) == 0 {
		return bad()
	}
	for key, value := range schemas {
		if key == "" || value < 1 {
			return bad()
		}
	}
	if v := fields["project_defaults_version"]; v != nil && !bytes.Equal(bytes.TrimSpace(v), []byte("null")) && number("project_defaults_version") < 1 {
		return bad()
	}
	var files []string
	var hashes map[string]string
	if json.Unmarshal(fields["files"], &files) != nil || json.Unmarshal(fields["file_sha256"], &hashes) != nil || len(files) == 0 || len(files) != len(hashes) || len(files) > maxEntries {
		return bad()
	}
	previous := ""
	for _, name := range files {
		if name <= previous || !legacyRelative(name) || name == "manifest.json" || !validHash(hashes[name]) {
			return bad()
		}
		previous = name
	}
	// Historical extension fields (created_at, skills, artifact, sha256, etc.)
	// are allowed just as normalize_manifest allowed them. In particular sha256
	// is the ZIP artifact digest, never the manifest's own content identity.
	return legacyManifest{version, adapter, files, hashes}, nil
}

func legacyRelative(name string) bool {
	if name == "" || len(name) > 4096 || strings.ContainsAny(name, "\\\x00:") || strings.HasPrefix(name, "/") || path.Clean(name) != name {
		return false
	}
	parts := strings.Split(name, "/")
	if len(parts) > 64 {
		return false
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func (i *inspection) inspectLegacy() error {
	bases := []string{}
	for name, res := range i.resources {
		if path.Dir(name) == "releases" && res.Kind == "directory" && res.Ownership != Redirected && legacyVersion(path.Base(name)) {
			bases = append(bases, name)
		}
	}
	sort.Strings(bases)
	sources := []legacySource{}
	for _, base := range bases {
		if err := i.ctx.Err(); err != nil {
			return err
		}
		manifestPath := base + "/manifest.json"
		raw, manifestVersion, err := i.selectObservedLegacy(manifestPath, strictjson.MaxBytes, false)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if errors.Is(err, safeio.ErrChanged) || errors.Is(err, context.Canceled) {
				return errors.Join(ErrChanged, err)
			}
			i.diagnose(manifestPath, "legacy-manifest-unreadable", "historical source manifest is unreadable or redirected; preserve the source")
			continue
		}
		manifest, err := parseLegacyManifest(raw)
		if err != nil || path.Base(base) != manifest.Version {
			_ = manifestVersion.Close()
			i.fail(manifestPath, Incomplete, "legacy-manifest-invalid", "historical manifest fields, versioned home relationship or inventory are invalid")
			continue
		}
		i.legacy = true
		expected := map[string]string{base: "directory", manifestPath: "file"}
		for _, name := range manifest.Files {
			if expected[base+"/"+name] == "directory" {
				expected = nil
				break
			}
			expected[base+"/"+name] = "file"
			for parent := path.Dir(base + "/" + name); parent != base && strings.HasPrefix(parent, base+"/"); parent = path.Dir(parent) {
				if expected[parent] == "file" {
					expected = nil
					break
				}
				expected[parent] = "directory"
			}
			if expected == nil {
				break
			}
		}
		if expected == nil {
			_ = manifestVersion.Close()
			i.fail(manifestPath, Incomplete, "legacy-manifest-path-conflict", "historical source inventory has file/directory conflicts")
			continue
		}
		consume := func(name string) (bool, error) {
			if name == manifestPath {
				return true, nil
			}
			data, version, err := i.selectObservedLegacy(name, 64*1024*1024, false)
			if version != nil {
				_ = version.Close()
			}
			if err != nil && errors.Is(err, safeio.ErrChanged) || errors.Is(err, context.Canceled) {
				return false, errors.Join(ErrChanged, err)
			}
			if err != nil || hash(data) != manifest.Hashes[strings.TrimPrefix(name, base+"/")] {
				i.fail(name, Modified, "legacy-source-content-mismatch", "historical source file differs from its original selected release inventory")
				return false, nil
			}
			return true, nil
		}
		complete, err := i.walkLegacyExpected(base, expected, consume)
		if err != nil {
			_ = manifestVersion.Close()
			return err
		}
		if err := manifestVersion.Check(i.ctx, i.store, manifestPath); err != nil {
			_ = manifestVersion.Close()
			return errors.Join(ErrChanged, err)
		}
		_ = manifestVersion.Close()
		if !complete {
			i.diagnose(base, "legacy-source-not-verified", "missing, redirected, extra or changed source resources remain protected")
			continue
		}
		eligible := true
		for name := range expected {
			eligible = eligible && i.legacyEligible(name)
		}
		source := legacySource{manifest, base, eligible}
		sources = append(sources, source)
		i.report.LegacySources = append(i.report.LegacySources, LegacySource{legacyFormat, manifest.Version, manifest.AdapterVersion, base, hash(raw)})
		for name := range expected {
			if eligible {
				i.ownLegacy(name, "legacy-source", "complete historical release manifest and immediate home/releases/version relationship verify")
			} else {
				item := i.resources[name]
				item.Role, item.Ownership, item.Reason = "legacy-source", SourceVerifiedUnclaimed, "historical source bytes verify but ownership/mode/platform fences do not"
			}
		}
	}
	if len(sources) == 0 {
		return nil
	}
	if err := i.inspectLegacyPointers(sources); err != nil {
		return err
	}
	if err := i.inspectLegacyRuntimeAndWrappers(sources); err != nil {
		return err
	}
	i.aggregateLegacyDirectories()
	return nil
}

func (i *inspection) observeLegacy(name string) (*Resource, error) {
	if res := i.resources[name]; res != nil {
		return res, nil
	}
	if len(i.resources) >= maxEntries {
		return nil, errors.New("installation ownership inventory exceeds its bounded entry limit")
	}
	info, err := i.root.Lstat(filepath.FromSlash(name))
	if err != nil {
		return nil, err
	}
	res := &Resource{Path: name, Role: role(name), Kind: "file", Ownership: Unknown, Reason: "unregistered resource is preserved", Mode: observedMode(info), Size: info.Size()}
	i.resources[name], i.infos[name] = res, info
	if info.Mode()&os.ModeSymlink != 0 {
		res.Kind, res.Ownership, res.Reason = "link", Redirected, "link target is not followed or adopted"
		res.LinkTarget, _ = i.store.ReadLink(name)
	} else if !info.Mode().IsRegular() && !info.IsDir() {
		res.Kind, res.Reason = "special", "special entry is not opened"
	} else if _, err := i.store.EntryKind(name); err != nil {
		res.Ownership, res.Reason = Redirected, "entry or parent is redirected, unreadable or changed; preserved"
	} else if info.IsDir() {
		res.Kind, res.Opaque = "directory", true
	}
	return res, nil
}

func (i *inspection) readLegacy(name string, limit int64) ([]byte, error) {
	return i.read(name, limit)
}

func (i *inspection) walkLegacyExpected(base string, expected map[string]string, consume func(string) (bool, error)) (bool, error) {
	res := i.resources[base]
	if res == nil || res.Kind != "directory" || res.Ownership == Redirected {
		return false, nil
	}
	res.Opaque = false
	file, err := i.root.Open(filepath.FromSlash(base))
	if err != nil {
		return false, err
	}
	defer file.Close()
	entries, err := file.ReadDir(maxEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	if len(entries) > maxEntries {
		return false, errors.New("historical source directory exceeds its bounded inventory")
	}
	sort.Slice(entries, func(a, b int) bool { return entries[a].Name() < entries[b].Name() })
	complete := true
	for _, entry := range entries {
		if err := i.ctx.Err(); err != nil {
			return false, err
		}
		name := base + "/" + entry.Name()
		if expected[name] == "file" && consume != nil && !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
			valid, err := consume(name)
			if err != nil {
				return false, err
			}
			complete = complete && valid
		}
		item, err := i.observeLegacy(name)
		if err != nil {
			return false, err
		}
		if expected[name] != item.Kind || item.Ownership == Redirected {
			complete = false
			continue
		}
		if item.Kind == "directory" {
			valid, err := i.walkLegacyExpected(name, expected, consume)
			if err != nil {
				return false, err
			}
			complete = complete && valid
		}
	}
	for name, kind := range expected {
		if path.Dir(name) == base {
			if item := i.resources[name]; item == nil || item.Kind != kind || item.Ownership == Redirected {
				complete = false
			}
		}
	}
	return complete, nil
}

func (i *inspection) ownLegacy(name, role, reason string) {
	res := i.resources[name]
	if res == nil {
		return
	}
	res.Role = role
	if !i.legacyEligible(name) {
		res.Ownership, res.Reason, res.BackupEligible, res.ReplaceEligible = SourceVerifiedUnclaimed, "historical content verifies but its owner, mode or platform ownership fence does not", false, false
		return
	}
	res.Ownership, res.Reason, res.BackupEligible, res.ReplaceEligible = OwnedLegacy, reason, true, true
}

func (i *inspection) legacyEligible(name string) bool {
	for current := name; ; current = path.Dir(current) {
		res, info := i.resources[current], i.infos[current]
		if res == nil || info == nil || res.Kind == "special" || res.Ownership == Redirected || res.Mode&uint32(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || res.Kind != "link" && res.Mode&0022 != 0 || !ownedByCurrentUser(info) {
			return false
		}
		if current == "." {
			return true
		}
	}
}

func (i *inspection) aggregateLegacyDirectories() {
	paths := []string{}
	for name, res := range i.resources {
		if name != "." && res.Kind == "directory" && !res.Opaque && res.Ownership != OwnedNative && res.Ownership != Redirected {
			paths = append(paths, name)
		}
	}
	sort.Slice(paths, func(a, b int) bool { return len(paths[a]) > len(paths[b]) })
	for _, name := range paths {
		all, seen := true, 0
		for child, item := range i.resources {
			if path.Dir(child) == name {
				seen++
				all = all && item.Ownership == OwnedLegacy && item.BackupEligible && item.ReplaceEligible
			}
		}
		if all && seen > 0 {
			i.ownLegacy(name, "legacy-execution-directory", "every child independently matches the historical managed execution contract")
		}
	}
}
