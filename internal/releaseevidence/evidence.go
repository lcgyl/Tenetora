package releaseevidence

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

// selected uses a filesystem volume as pinned anchor so all explicit path
// components are checked. It preserves absolute/relative artifact/output CLI
// selection while rejecting redirected ancestors, including project aliases.
func selected(root, raw string) (*safeio.Store, string, string, error) {
	path := raw
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, "", "", err
	}
	path = filepath.Clean(path)
	anchor := filepath.VolumeName(path) + string(filepath.Separator)
	store, err := safeio.Open(anchor)
	if err != nil {
		return nil, "", "", err
	}
	rel, err := filepath.Rel(anchor, path)
	if err != nil || rel == "." {
		store.Close()
		return nil, "", "", errors.New("selected path must name a file or project")
	}
	return store, filepath.ToSlash(rel), path, nil
}
func project(root string) (*safeio.Store, string, error) {
	anchor, rel, path, err := selected(root, ".")
	if err != nil {
		return nil, "", err
	}
	defer anchor.Close()
	mode, err := anchor.EntryKind(rel)
	if err != nil || !mode.IsDir() {
		return nil, "", errors.New("release evidence project is missing or redirected")
	}
	store, err := safeio.Open(path)
	return store, path, err
}
func hashFile(ctx context.Context, file *os.File) (string, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	sum := sha256.New()
	buffer := make([]byte, 64*1024)
	var count int64
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := file.Read(buffer)
		count += int64(n)
		if count > MaxArtifactBytes {
			return "", errors.New("release artifact grew past its byte limit")
		}
		if n > 0 {
			sum.Write(buffer[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}
func manifestVersion(ctx context.Context, file *os.File, size int64) (string, error) {
	if err := preflightZIP(ctx, file, size); err != nil {
		return "", err
	}
	archive, err := zip.NewReader(contextReaderAt{ctx: ctx, source: file}, size)
	if err != nil {
		return "", errors.New("artifact is not a readable release ZIP")
	}
	if len(archive.File) > 10000 {
		return "", errors.New("release ZIP entry count exceeds limit")
	}
	var selected *zip.File
	for _, entry := range archive.File {
		name := strings.TrimSuffix(entry.Name, "/")
		if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\:\x00") {
			return "", errors.New("release ZIP contains an unsafe entry path")
		}
		if name == "manifest.json" || strings.HasSuffix(name, "/manifest.json") {
			if selected != nil {
				return "", errors.New("release ZIP requires exactly one manifest.json")
			}
			selected = entry
		}
	}
	if selected == nil || !selected.Mode().IsRegular() || selected.UncompressedSize64 > strictjson.MaxBytes {
		return "", errors.New("release ZIP requires one bounded regular manifest.json")
	}
	reader, err := selected.Open()
	if err != nil {
		return "", err
	}
	defer reader.Close()
	raw, err := io.ReadAll(io.LimitReader(reader, strictjson.MaxBytes+1))
	if err != nil || len(raw) > strictjson.MaxBytes {
		return "", errors.New("release manifest is unreadable or too large")
	}
	var value map[string]json.RawMessage
	if err := strictjson.Decode(raw, &value); err != nil {
		return "", err
	}
	var version string
	if err := json.Unmarshal(value["version"], &version); err != nil || strings.TrimSpace(version) == "" || textpolicy.Content(version, 256) != nil {
		return "", errors.New("release manifest has no valid version")
	}
	return version, nil
}

type built struct {
	Index                     Index
	Encoded                   []byte
	ArtifactPath, ProjectPath string
	ArtifactSHA, VersionSHA   string
}

func build(ctx context.Context, request Request, now time.Time) (built, error) {
	result := built{}
	if err := validate(request, now); err != nil {
		return result, err
	}
	root, canonical, err := project(request.Root)
	if err != nil {
		return result, err
	}
	defer root.Close()
	versionRaw, err := root.ReadFile("skills/tenetora/VERSION", 1024)
	if err != nil {
		return result, errors.New("Tenetora VERSION is missing or unsafe")
	}
	version := strings.TrimSpace(string(versionRaw))
	if version == "" || textpolicy.Content(version, 256) != nil {
		return result, errors.New("Tenetora VERSION is invalid")
	}
	artifactStore, rel, artifactPath, err := selected(canonical, request.Artifact)
	if err != nil {
		return result, err
	}
	defer artifactStore.Close()
	file, err := artifactStore.OpenReadFile(rel, MaxArtifactBytes)
	if err != nil {
		return result, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return result, err
	}
	first, err := hashFile(ctx, file)
	if err != nil {
		return result, err
	}
	artifactVersion, err := manifestVersion(ctx, file, info.Size())
	if err != nil {
		return result, err
	}
	if artifactVersion != version {
		return result, errors.New("artifact version does not match current VERSION")
	}
	last, err := hashFile(ctx, file)
	if err != nil || last != first {
		return result, errors.New("artifact changed during evidence generation")
	}
	value := Index{Schema: 1, Status: "verified", Product: "tenetora", Version: version, Commit: request.Commit, Workflow: Workflow{Status: "passed", URL: request.WorkflowURL}, Artifact: Artifact{Name: filepath.Base(artifactPath), URL: request.ArtifactURL, SHA256: first}, Platforms: Platforms{Linux: Platform{Status: "passed"}, MacOS: Platform{Status: "passed"}, Windows: Platform{Status: "passed"}}, VerifiedAt: request.VerifiedAt}
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return result, err
	}
	encoded = append(encoded, '\n')
	sum := sha256.Sum256(versionRaw)
	result = built{Index: value, Encoded: encoded, ArtifactPath: artifactPath, ProjectPath: canonical, ArtifactSHA: first, VersionSHA: hex.EncodeToString(sum[:])}
	return result, ctx.Err()
}
func Build(ctx context.Context, request Request, now time.Time) (Index, error) {
	value, err := build(ctx, request, now)
	return value.Index, err
}
func Publish(ctx context.Context, request Request, now time.Time) (Result, error) {
	return publish(ctx, request, now, nil)
}
func publish(ctx context.Context, request Request, now time.Time, beforeFinal func() error) (Result, error) {
	result := Result{Format: Format, Status: "error", Assurance: "artifact-bytes-verified; workflow/platform-results-declared-not-attested"}
	value, err := build(ctx, request, now)
	if err != nil {
		return result, err
	}
	output, rel, outputPath, err := selected(value.ProjectPath, request.Output)
	if err != nil {
		return result, err
	}
	defer output.Close()
	if request.Output == "" || outputPath == value.ArtifactPath || outputPath == filepath.Join(value.ProjectPath, "skills/tenetora/VERSION") {
		return result, errors.New("evidence output must be a separate explicit file")
	}
	if beforeFinal != nil {
		if err := beforeFinal(); err != nil {
			return result, err
		}
	}
	// Reopen the selected artifact/version after earlier I/O; a path replacement
	// cannot inherit the first descriptor's valid bytes or a stale version.
	check, err := build(ctx, request, now)
	if err != nil || check.ArtifactSHA != value.ArtifactSHA || check.VersionSHA != value.VersionSHA || string(check.Encoded) != string(value.Encoded) {
		return result, errors.New("release inputs changed before evidence publication")
	}
	existing, readErr := output.ReadFile(rel, strictjson.MaxBytes)
	if readErr == nil {
		if string(existing) != string(value.Encoded) {
			return result, errors.New("output exists with different evidence; choose a new path")
		}
	} else if !errors.Is(readErr, fs.ErrNotExist) {
		return result, readErr
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if readErr != nil {
		if err := output.PublishNew(rel, value.Encoded); err != nil {
			concurrent, readErr := output.ReadFile(rel, strictjson.MaxBytes)
			if readErr != nil || string(concurrent) != string(value.Encoded) {
				return result, err
			}
		}
	}
	result.Status, result.Output, result.Version, result.SHA256 = "verified", filepath.Base(outputPath), value.Index.Version, value.ArtifactSHA
	return result, ctx.Err()
}
