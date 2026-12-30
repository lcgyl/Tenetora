package cisetup

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"io/fs"
	"path"
	"runtime"

	"github.com/lcgyl/tenetora/internal/safeio"
)

const fileLimit = 256 * 1024

//go:embed templates/*.yml
var templates embed.FS

type Options struct {
	Root, Provider      string
	Write, Force, Check bool
}

type Result struct {
	Root     string  `json:"root"`
	Provider string  `json:"provider"`
	Status   string  `json:"status"`
	Entries  []Entry `json:"entries"`
}

type Entry struct {
	Provider string `json:"provider"`
	Path     string `json:"path"`
	Status   string `json:"status"`
}

type selectedFile struct {
	entry        Entry
	raw, desired []byte
	input        *safeio.InputVersion
	mode         fs.FileMode
}

func Run(ctx context.Context, options Options) (result Result, returned error) {
	result = Result{Provider: options.Provider, Status: "blocked", Entries: []Entry{}}
	if options.Write && options.Check {
		return result, errors.New("--write and --check are mutually exclusive")
	}
	providers := []string{options.Provider}
	switch options.Provider {
	case "github", "gitlab", "pre-commit":
	case "all":
		providers = []string{"github", "gitlab", "pre-commit"}
	default:
		return result, errors.New("unknown CI provider")
	}
	store, err := safeio.Open(options.Root)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	result.Root = store.Path()
	files := make([]selectedFile, 0, len(providers))
	defer func() {
		for _, file := range files {
			if file.input != nil {
				returned = errors.Join(returned, file.input.Close())
			}
		}
	}()
	for _, provider := range providers {
		name, err := target(ctx, store, provider)
		if err != nil {
			return result, err
		}
		desired, err := templates.ReadFile("templates/" + provider + ".yml")
		if err != nil {
			return result, err
		}
		file := selectedFile{entry: Entry{Provider: provider, Path: name}, desired: desired, mode: 0600}
		file.raw, file.input, err = store.SelectInput(ctx, name, fileLimit, safeio.InputAuthored)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return result, err
		}
		if file.input != nil {
			facts, err := file.input.Facts()
			if err != nil {
				return result, errors.Join(err, file.input.Close())
			}
			file.mode = facts.Mode.Perm()
			if runtime.GOOS == "windows" && file.mode == 0666 {
				file.mode = 0644
			}
		}
		files = append(files, file)
	}
	result.Status = "planned"
	if options.Write {
		result.Status = "written"
	} else if options.Check {
		result.Status = "pass"
	}
	for _, file := range files {
		entry, err := apply(ctx, store, file, options)
		result.Entries = append(result.Entries, entry)
		if err != nil {
			result.Status = "partial"
			return result, err
		}
		if options.Check && entry.Status != "current" {
			result.Status = "drift"
		}
	}
	return result, ctx.Err()
}

func target(ctx context.Context, store *safeio.Store, provider string) (string, error) {
	switch provider {
	case "github":
		return preferredFile(ctx, store, ".github/workflows/tenetora.yml", ".github/workflows/agent-harness.yml")
	case "gitlab":
		return preferredFile(ctx, store, ".gitlab-ci-tenetora.yml", ".gitlab-ci-agent-harness.yml")
	default:
		exists, err := fileExists(ctx, store, ".pre-commit-config.yaml")
		if err != nil || !exists {
			return ".pre-commit-config.yaml", err
		}
		raw, err := store.ReadFile(".pre-commit-config.yaml", fileLimit)
		if err != nil {
			return "", err
		}
		desired, err := templates.ReadFile("templates/pre-commit.yml")
		if err != nil {
			return "", err
		}
		if bytes.Equal(raw, desired) {
			return ".pre-commit-config.yaml", nil
		}
		return preferredFile(ctx, store, ".pre-commit-config.tenetora.yaml", ".pre-commit-config.agent-harness.yaml")
	}
}

func preferredFile(ctx context.Context, store *safeio.Store, canonical, legacy string) (string, error) {
	exists, err := fileExists(ctx, store, canonical)
	if err != nil || exists {
		return canonical, err
	}
	exists, err = fileExists(ctx, store, legacy)
	if exists {
		return legacy, err
	}
	return canonical, err
}

func fileExists(ctx context.Context, store *safeio.Store, name string) (bool, error) {
	mode, err := store.EntryMode(ctx, name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !mode.IsRegular() {
		return false, safeio.ErrChanged
	}
	return true, nil
}

func apply(ctx context.Context, store *safeio.Store, file selectedFile, options Options) (Entry, error) {
	entry := file.entry
	if bytes.Equal(file.raw, file.desired) {
		entry.Status = "current"
		return entry, nil
	}
	if options.Check {
		entry.Status = "missing"
		if file.input != nil {
			entry.Status = "different"
		}
		return entry, nil
	}
	if file.input != nil && !options.Force {
		entry.Status = "skip-existing"
		return entry, nil
	}
	if !options.Write {
		entry.Status = "would-write"
		if file.input != nil {
			entry.Status = "would-overwrite"
		}
		return entry, nil
	}
	entry.Status = "error"
	if file.input == nil {
		if dir := path.Dir(entry.Path); dir != "." {
			if err := store.EnsureDirectory(ctx, dir); err != nil {
				return entry, err
			}
		}
		if err := store.PublishModeContext(ctx, entry.Path, file.desired, file.mode); err != nil {
			return entry, err
		}
	} else {
		facts, err := file.input.Facts()
		if err != nil {
			return entry, err
		}
		if err := store.ReplaceInput(ctx, entry.Path, facts.SHA256, file.mode, file.input, file.desired, file.mode, fileLimit); err != nil {
			return entry, err
		}
	}
	entry.Status = "wrote"
	return entry, nil
}
