package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/source"
)

const verificationFingerprintFormat = "tenetora-go-worktree-fingerprint-v1"

func runVerificationFingerprint(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora verify fingerprint", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected Git worktree root")
	flags.StringVar(root, "p", ".", "Selected Git worktree root")
	jsonOutput := flags.Bool("json", false, "JSON output")
	help := flags.Bool("help", false, "Show help")
	if flags.Parse(args) != nil {
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora verify fingerprint [--path <project>] [--json]"); err != nil {
			return 1
		}
		return 0
	}
	if flags.NArg() != 0 || *root == "" {
		return 2
	}
	// The digest-only CLI leaf scans sequentially. Keep its default scheduler
	// and allocator state bounded without changing concurrent hooks/workers or
	// a caller's explicit Go runtime configuration. This context is process-owned.
	native, _ := ctx.Value(nativeCLIInvocation{}).(bool)
	if _, configured := os.LookupEnv("GOMAXPROCS"); native && !configured {
		runtime.GOMAXPROCS(1)
	}
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return operationError(stdout, stderr, *jsonOutput, errors.New(inputguard.RedactOutput(err.Error())))
	}
	head, fingerprint, clean, err := source.WorktreeFingerprint(ctx, selected)
	if err != nil {
		return operationError(stdout, stderr, *jsonOutput, errors.New(inputguard.RedactOutput(err.Error())))
	}
	if *jsonOutput {
		value := struct {
			Format        string `json:"format"`
			Head          string `json:"head"`
			Fingerprint   string `json:"fingerprint"`
			SourceFormat  string `json:"source_format"`
			Clean         bool   `json:"clean"`
			Authorization bool   `json:"authorization_eligible"`
		}{
			Format: verificationFingerprintFormat, Head: head, Fingerprint: fingerprint,
			SourceFormat: source.ContentFormat, Clean: clean,
		}
		err = json.NewEncoder(stdout).Encode(value)
	} else {
		_, err = fmt.Fprintf(stdout, "%s %s\n", head, fingerprint)
	}
	if err != nil {
		return 1
	}
	return 0
}
