package githooks

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// Binding retains the exact configured native Hook sources while an app emits
// an advisory that Git's later Hook will check its actual effective index. It
// is not a successful commit guard, claim proof or execution authorization.
type Binding struct {
	options      Options
	result       Result
	project      *safeio.Store
	projectInfo  fs.FileInfo
	hooks        *safeio.Store
	stores       []*safeio.Store
	files        []*selectedFile
	git, common  string
	gitDirectory string
	directories  []boundDirectory
	closed       bool
}

type boundDirectory struct {
	store *safeio.Store
	info  fs.FileInfo
}

// BindStatus collects one normal readonly status. An uninstalled result has no
// Binding and no error. An installed result is returned only with held native
// source versions that the caller closes after its final output/activity fence.
func BindStatus(ctx context.Context, options Options) (*Binding, Result, error) {
	if options.Now.IsZero() {
		options.Now = time.Now().UTC()
	}
	result, err := Status(ctx, options)
	if err != nil || !result.Installed {
		return nil, result, err
	}
	options.Root = result.Path
	binding := &Binding{options: options, result: result}
	fail := func(err error) (*Binding, Result, error) { _ = binding.Close(); return nil, result, err }
	binding.project, err = safeio.Open(result.Path)
	if err != nil {
		return fail(err)
	}
	binding.stores = append(binding.stores, binding.project)
	binding.projectInfo, err = binding.project.RootInfo()
	if err != nil {
		return fail(err)
	}
	binding.hooks, err = safeio.Open(result.Git.HooksDir)
	if err != nil {
		return fail(err)
	}
	binding.stores = append(binding.stores, binding.hooks)
	binding.git, err = selectGit()
	if err != nil {
		return fail(err)
	}
	binding.common, err = gitMetadata(ctx, result.Path, binding.git, "--git-common-dir")
	if err != nil {
		return fail(err)
	}
	binding.gitDirectory, err = gitMetadata(ctx, result.Path, binding.git, "--absolute-git-dir")
	if err != nil {
		return fail(err)
	}
	for _, path := range []string{binding.common, binding.gitDirectory} {
		store, err := safeio.Open(path)
		if err != nil {
			return fail(err)
		}
		binding.stores = append(binding.stores, store)
		info, err := store.RootInfo()
		if err != nil {
			return fail(err)
		}
		binding.directories = append(binding.directories, boundDirectory{store, info})
	}
	runtimes := map[string]bool{}
	for _, name := range hookNames {
		file, err := selectFile(binding.hooks, "hooks", name)
		if err != nil {
			return fail(err)
		}
		binding.files = append(binding.files, file)
		config, err := parseTemplate(file.content)
		if err != nil {
			return fail(err)
		}
		identity := options
		identity.CLICommand = config.Command
		command, sha, err := selectRuntime(identity)
		if err != nil || command != config.Command || sha != config.CommandSHA256 {
			return fail(errors.New("configured native Hook runtime changed while binding"))
		}
		if !runtimes[command] {
			store, err := safeio.Open(filepath.Dir(command))
			if err != nil {
				return fail(err)
			}
			binding.stores = append(binding.stores, store)
			runtimeFile, err := selectFileLimit(store, "runtime", filepath.Base(command), 64*1024*1024)
			if err != nil {
				return fail(err)
			}
			binding.files = append(binding.files, runtimeFile)
			runtimes[command] = true
		}
		if config.Backup != "" {
			file, err := selectFile(binding.hooks, "hooks", config.Backup)
			if err != nil {
				return fail(err)
			}
			binding.files = append(binding.files, file)
		}
	}
	if err := binding.Validate(ctx); err != nil {
		return fail(err)
	}
	return binding, result, nil
}

func (binding *Binding) Close() error {
	if binding == nil || binding.closed {
		return nil
	}
	binding.closed = true
	for _, file := range binding.files {
		file.close()
	}
	var result error
	for index := len(binding.stores) - 1; index >= 0; index-- {
		result = errors.Join(result, binding.stores[index].Close())
	}
	return result
}

// Validate requires the same named root, Hook files, original backups and native
// executable versions, plus the current caller's effective Hook configuration.
// It performs fixed readonly Git metadata queries and never runs the launcher.
func (binding *Binding) Validate(ctx context.Context) error {
	if binding == nil || binding.closed {
		return errors.New("configured native Git Hook binding is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkRoot(binding.project); err != nil {
		return err
	}
	root, err := binding.project.RootInfo()
	if err != nil || !os.SameFile(binding.projectInfo, root) || binding.projectInfo.Mode() != root.Mode() {
		return safeio.ErrChanged
	}
	for _, file := range binding.files {
		if err := file.check(); err != nil {
			return err
		}
	}
	for _, directory := range binding.directories {
		if err := checkRoot(directory.store); err != nil {
			return err
		}
		current, err := directory.store.RootInfo()
		if err != nil || !os.SameFile(directory.info, current) || directory.info.Mode() != current.Mode() {
			return safeio.ErrChanged
		}
	}
	git, err := selectGit()
	if err != nil || git != binding.git {
		return errors.New("configured Git command changed")
	}
	common, err := gitMetadata(ctx, binding.result.Path, git, "--git-common-dir")
	if err != nil || common != binding.common {
		return errors.New("configured Git common directory changed")
	}
	gitDirectory, err := gitMetadata(ctx, binding.result.Path, git, "--absolute-git-dir")
	if err != nil || gitDirectory != binding.gitDirectory {
		return errors.New("configured Git directory changed")
	}
	directory, status := environmentstatus.EffectiveHooksDirectory(ctx, queryOptions(binding.options))
	if status != "ready" || directory != binding.result.Git.HooksDir {
		return errors.New("configured native Git Hook directory changed")
	}
	current, err := StatusFromSnapshot(ctx, binding.options, environmentstatus.CommitHookSnapshot{Directory: directory, Decision: binding.result.Decision})
	if err != nil || !current.Installed || current.Git.Scope != binding.result.Git.Scope || current.Git.Shared != binding.result.Git.Shared || current.commandHint != binding.result.commandHint {
		return errors.New("configured native Git Hook source changed")
	}
	return ctx.Err()
}
