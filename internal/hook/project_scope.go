package hook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// claudeSessionWorktree finds the nearest worktree boundary. Git must confirm
// the directory owning the marker before its governance can be inherited.
// A broken or redirected marker still stops discovery at that directory.
func claudeSessionWorktree(ctx context.Context, cwd string) string {
	for directory := cwd; ctx.Err() == nil; directory = filepath.Dir(directory) {
		marker, err := os.Lstat(filepath.Join(directory, ".git"))
		if !errors.Is(err, fs.ErrNotExist) {
			if err != nil || !machineOrdinary(marker, marker.IsDir()) {
				return cwd
			}
			raw, err := precommitGit(ctx, cwd, "rev-parse", "--show-toplevel")
			root := strings.TrimSuffix(string(raw), "\n")
			if runtime.GOOS == "windows" {
				root = strings.TrimSuffix(root, "\r")
			}
			if err != nil || !filepath.IsAbs(root) {
				return cwd
			}
			actual, err := filepath.EvalSymlinks(root)
			if err != nil || actual != directory {
				return cwd
			}
			return directory
		}
		if filepath.Dir(directory) == directory {
			break
		}
	}
	return ""
}

// machineGovernance only excludes a proved machine home from project Hooks.
// It never authorizes a runtime, imports a legacy package, or writes/locks state.
//
// Exit matrix, matching the frozen Python machine-home boundary:
//   - harness and explicitly configured/default machine home canonicalize to the
//     same directory: machine, even if that home also has project-looking names;
//   - otherwise any present/redirected/unreadable project marker: keep project;
//   - otherwise only an unredirected release store, current link to its direct
//     active child, and bounded manifest/VERSION identity: machine;
//   - missing, malformed, foreign, ambiguous or unreadable evidence: keep project.
//
// A false result is not execution permission: callers retain the ordinary
// governance and input checks. Cancellation is the one error propagated here.
func machineGovernance(ctx context.Context, store *safeio.Store, environment map[string]string) (machine bool, err error) {
	defer func() {
		if canceled := ctx.Err(); canceled != nil {
			machine, err = false, canceled
		}
	}()
	if ctx.Err() != nil || store == nil {
		return false, nil
	}
	held, e := store.RootInfo()
	if e != nil {
		return false, nil
	}
	root, e := os.OpenRoot(store.Path())
	if e != nil {
		return false, nil
	}
	defer root.Close()
	checkRoot := func() bool {
		named, e := os.Lstat(store.Path())
		opened, e2 := root.Stat(".")
		return e == nil && e2 == nil && machineOrdinary(named, true) && os.SameFile(held, named) && os.SameFile(held, opened)
	}
	if !checkRoot() {
		return false, nil
	}
	harnessPath := filepath.Join(store.Path(), ".tenetora")
	configured := machineHome(environment)
	if configured != "" {
		harness, e := filepath.EvalSymlinks(harnessPath)
		home, e2 := filepath.EvalSymlinks(configured)
		kind, e3 := os.Stat(harnessPath)
		if e == nil && e2 == nil && e3 == nil && kind.IsDir() {
			if harness == home && checkRoot() {
				return true, nil
			}
			// A Windows/case-insensitive locator can retain different spelling
			// after canonicalization. Prove directory identity, never EqualFold
			// distinct directories on a case-sensitive filesystem.
			if machineConfiguredDirectory(harness, home) && checkRoot() {
				return true, nil
			}
		}
	}
	harness, e := machineOpenDirectory(root, ".tenetora")
	if e != nil {
		return false, nil
	}
	defer harness.Close()
	projectMarker := func() bool {
		for _, name := range []string{"manifest.json", "README.md", "rules", "workflows"} {
			// Lstat also preserves dangling links and inaccessible markers.
			if _, e := harness.Lstat(name); !errors.Is(e, fs.ErrNotExist) {
				return true
			}
		}
		return false
	}
	if projectMarker() {
		return false, nil
	}
	releasesPath := filepath.Join(harnessPath, "releases")
	canonicalReleases, e := installregistry.NormalizePath(releasesPath, "")
	if e != nil || canonicalReleases != releasesPath {
		return false, nil
	}
	releases, e := machineOpenDirectory(harness, "releases")
	if e != nil {
		return false, nil
	}
	defer releases.Close()
	current, e := harness.Lstat("current")
	if e != nil || current.Mode()&os.ModeSymlink == 0 {
		return false, nil
	}
	link, e := harness.Readlink("current")
	if e != nil || len(link) == 0 || len(link) > 4096 {
		return false, nil
	}
	active, e := filepath.EvalSymlinks(filepath.Join(harnessPath, "current"))
	if e != nil || filepath.Dir(active) != releasesPath {
		return false, nil
	}
	releaseName := filepath.Base(active)
	release, e := machineOpenDirectory(releases, releaseName)
	if e != nil {
		return false, nil
	}
	defer release.Close()
	raw, e := machineReadIdentity(ctx, release, "manifest.json", 1024*1024)
	if e != nil {
		return false, nil
	}
	var manifest map[string]any
	if strictjson.Decode(raw, &manifest) != nil || manifest["name"] != "tenetora" || manifest["format"] != "tenetora-release-zip-v1" || manifest["version"] != releaseName {
		return false, nil
	}
	skills, e := machineOpenDirectory(release, "skills")
	if e != nil {
		return false, nil
	}
	defer skills.Close()
	mainSkill, e := machineOpenDirectory(skills, "tenetora")
	if e != nil {
		return false, nil
	}
	defer mainSkill.Close()
	version, e := machineReadIdentity(ctx, mainSkill, "VERSION", 128)
	if e != nil || !utf8.Valid(version) || strings.TrimSpace(string(version)) != releaseName {
		return false, nil
	}
	hashes, ok := manifest["file_sha256"].(map[string]any)
	sum := sha256.Sum256(version)
	if !ok || hashes["skills/tenetora/VERSION"] != hex.EncodeToString(sum[:]) {
		return false, nil
	}
	// Recheck the selected names, not just the retained descriptors. This is a
	// read-only classification snapshot, never a package-authentication proof.
	actual, e := harness.Lstat("current")
	actualLink, e2 := harness.Readlink("current")
	actualActive, e3 := filepath.EvalSymlinks(filepath.Join(harnessPath, "current"))
	if e != nil || e2 != nil || e3 != nil || !os.SameFile(current, actual) || actualLink != link || actualActive != active || projectMarker() || !checkRoot() {
		return false, nil
	}
	for _, entry := range []struct {
		parent, child *os.Root
		name          string
	}{{root, harness, ".tenetora"}, {harness, releases, "releases"}, {releases, release, releaseName}, {release, skills, "skills"}, {skills, mainSkill, "tenetora"}} {
		named, e := entry.parent.Lstat(entry.name)
		opened, e2 := entry.child.Stat(".")
		if e != nil || e2 != nil || !machineOrdinary(named, true) || !os.SameFile(named, opened) {
			return false, nil
		}
	}
	return true, nil
}

func machineConfiguredDirectory(harness, configured string) bool {
	left, err := os.OpenRoot(harness)
	if err != nil {
		return false
	}
	defer left.Close()
	right, err := os.OpenRoot(configured)
	if err != nil {
		return false
	}
	defer right.Close()
	// Root.Stat(".") uses each retained directory handle. In particular these
	// are eager Windows identities, not two lazy pathname Stat snapshots.
	a, err := left.Stat(".")
	b, otherErr := right.Stat(".")
	return err == nil && otherErr == nil && machineOrdinary(a, true) && machineOrdinary(b, true) && os.SameFile(a, b)
}

// The explicit environment prevents tests/embedded callers from accidentally
// consulting the running agent's real home or credentials.
func machineHome(environment map[string]string) string {
	home := environment["HOME"]
	if runtime.GOOS == "windows" {
		home = environment["USERPROFILE"]
		if home == "" {
			home = environment["HOMEDRIVE"] + environment["HOMEPATH"]
		}
	}
	configured := environment["TENETORA_HOME"]
	if configured == "" && home != "" {
		configured = home + string(filepath.Separator) + ".tenetora"
	} else if configured == "~" {
		configured = home
	} else if strings.HasPrefix(configured, "~/") || runtime.GOOS == "windows" && strings.HasPrefix(configured, `~\`) {
		if home == "" {
			return ""
		}
		configured = home + string(filepath.Separator) + configured[2:]
	} else if strings.HasPrefix(configured, "~") {
		// User-account lookup is not an implicit installed-runtime dependency.
		return ""
	}
	if configured == "" || !utf8.ValidString(configured) || len(configured) > 4096 || strings.ContainsRune(configured, 0) {
		return ""
	}
	// Do not Abs/Join/Clean before canonical identity: symlink/.. components
	// have physical meaning in the configured locator, including ~ expansion.
	if !filepath.IsAbs(configured) {
		cwd, err := os.Getwd()
		if err != nil {
			return ""
		}
		configured = cwd + string(filepath.Separator) + configured
	}
	return configured
}

func machineOrdinary(info fs.FileInfo, directory bool) bool {
	if info == nil || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 || directory && !info.IsDir() || !directory && !info.Mode().IsRegular() {
		return false
	}
	if runtime.GOOS == "windows" {
		// Win32FileAttributeData is OS-specific. Inspect its exported attribute
		// field without importing a Windows-only syscall type into this file.
		data := reflect.ValueOf(info.Sys())
		if data.Kind() != reflect.Pointer || data.IsNil() || data.Elem().Kind() != reflect.Struct {
			return false
		}
		attributes := data.Elem().FieldByName("FileAttributes")
		if !attributes.IsValid() || attributes.Kind() != reflect.Uint32 || attributes.Uint()&0x400 != 0 {
			return false
		}
	}
	return true
}

func machineOpenDirectory(parent *os.Root, name string) (*os.Root, error) {
	before, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !machineOrdinary(before, true) {
		return nil, safeio.ErrChanged
	}
	child, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	opened, err := child.Stat(".")
	if err != nil || !os.SameFile(before, opened) {
		child.Close()
		return nil, safeio.ErrChanged
	}
	return child, nil
}

func machineReadIdentity(ctx context.Context, root *os.Root, name string, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !machineOrdinary(before, false) || before.Size() > limit {
		return nil, safeio.ErrChanged
	}
	file, err := root.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !machineOrdinary(opened, false) || !os.SameFile(before, opened) {
		return nil, safeio.ErrChanged
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	after, err := file.Stat()
	named, e := root.Lstat(name)
	if err != nil || e != nil || int64(len(raw)) > limit || !machineOrdinary(named, false) || !os.SameFile(opened, named) || !os.SameFile(opened, after) || opened.Size() != after.Size() || !opened.ModTime().Equal(after.ModTime()) {
		return nil, safeio.ErrChanged
	}
	return raw, ctx.Err()
}
