package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/runlog"
	"github.com/lcgyl/tenetora/internal/safeio"
)

type installBootstrapLog struct {
	policy             *runlog.Policy
	stdout, stderr     *runlog.Capture
	attempted, settled bool
	runtimeHome        string
}

type runtimeSetupLogKey struct{}

func captureInstallBootstrapLog(stdout, stderr io.Writer) (*installBootstrapLog, io.Writer, io.Writer) {
	log := &installBootstrapLog{}
	policy, err := runlog.NewPolicy(os.Environ())
	if err != nil {
		return log, stdout, stderr
	}
	log.policy = policy
	log.stdout = policy.Capture()
	log.stderr = policy.Capture()
	return log, io.MultiWriter(log.stdout, stdout), io.MultiWriter(log.stderr, stderr)
}

func (log *installBootstrapLog) finish(ctx context.Context, homes installregistry.Homes, lang string, stderr io.Writer, exitCode int) {
	if !log.attempted {
		return
	}
	if log.settled && log.policy != nil {
		if path, err := log.publish(ctx, homes, exitCode); err == nil {
			fmt.Fprintf(stderr, "%s %s\n", localized(lang, "Detailed log:", "详细日志："), installregistry.DisplayPath(path))
			return
		}
	}
	fmt.Fprintln(stderr, localized(lang, "Detailed installation log is unavailable. See the installation result above.", "详细安装日志暂不可用，请查看上方安装结果。"))
}

func (log *installBootstrapLog) publish(ctx context.Context, homes installregistry.Homes, exitCode int) (string, error) {
	stdout, _, _, err := log.policy.Finish(log.stdout)
	if err != nil {
		return "", err
	}
	stderr, _, _, err := log.policy.Finish(log.stderr)
	if err != nil {
		return "", err
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	now := time.Now().UTC()
	name := "logs/install-" + now.Format("20060102T150405Z") + "-" + hex.EncodeToString(random[:]) + ".log"
	var payload bytes.Buffer
	fmt.Fprintf(&payload, "%s native installation exit=%d\n[stdout]\n", now.Format(time.RFC3339), exitCode)
	payload.Write(stdout)
	payload.WriteString("\n[stderr]\n")
	payload.Write(stderr)

	options := installownership.Options{Home: homes.RuntimeHome}
	selected, err := installownership.Inspect(ctx, options)
	if err != nil {
		return "", err
	}
	defer selected.Close()
	if err := installunit.VerifyMachineExecutingSource(ctx, selected); err != nil {
		return "", err
	}
	err = installmachine.WithStandaloneLease(ctx, homes, nil, func() (returned error) {
		current, err := installownership.Revalidate(ctx, options, selected.Snapshot)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, current.Close()) }()
		store, err := safeio.Open(current.Home)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, store.Close()) }()
		root, err := store.SelectMetadata(ctx, ".", safeio.MetadataOwnedDirectory)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, root.Close()) }()
		rechecked, err := installownership.Revalidate(ctx, options, current.Snapshot)
		if err != nil {
			return err
		}
		if err := rechecked.Close(); err != nil {
			return err
		}
		if err := root.CheckDirectory(ctx, store, "."); err != nil {
			return err
		}
		if err := store.EnsureDirectory(ctx, "logs"); err != nil {
			return err
		}
		folder, err := selectInstallBootstrapLogDirectory(ctx, store)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, folder.Close()) }()
		return store.PublishModeCheckedContext(ctx, name, payload.Bytes(), 0600, func(checkCtx context.Context) error {
			return errors.Join(root.CheckDirectory(checkCtx, store, "."), folder.CheckDirectory(checkCtx, store, "logs"))
		})
	})
	if err != nil {
		return "", err
	}
	return filepath.Join(selected.Home, filepath.FromSlash(name)), nil
}

// Log privacy is a separate policy from ordinary directory ownership. The
// original private selection remains live through publication; Windows DACLs
// provide its proof, while POSIX also requires the actual private directory mode.
func selectInstallBootstrapLogDirectory(ctx context.Context, store *safeio.Store) (*safeio.MetadataVersion, error) {
	selected, err := store.SelectMetadata(ctx, "logs", safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	facts, err := selected.Facts()
	if err != nil || !facts.OwnerVerified || facts.Kind != "directory" || runtime.GOOS != "windows" && facts.Mode.Perm() != 0700 {
		return nil, errors.Join(errors.New("installation log directory is not private"), err, selected.Close())
	}
	if err := selected.CheckDirectory(ctx, store, "logs"); err != nil {
		return nil, errors.Join(err, selected.Close())
	}
	return selected, nil
}
