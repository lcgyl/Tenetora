package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/releasefetch"
)

func archiveSetupRequested(args []string) bool {
	for i := 0; i < len(args); i++ {
		key, _, has := strings.Cut(args[i], "=")
		if key == "--zip-file" || key == "--zip-url" {
			return true
		}
		if !has && (key == "--home" || key == "--shell" || key == "--source-dir" || key == "--sha256") {
			i++
		}
	}
	return false
}

// Private dependency seam for in-process consumer tests. Production always
// calls DownloadZIP with its ordinary TLS roots; no CLI/environment bypass or
// alternate transport can select this function.
var setupZIPDownload = releasefetch.DownloadZIP

func runSetupArchive(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("tenetora setup --zip-file/--zip-url", flag.ContinueOnError)
	f.SetOutput(stderr)
	only := f.Bool("runtime-only", false, "Install native runtime only / 仅安装原生运行时")
	archive := f.String("zip-file", "", "Explicit offline native ZIP / 明确的离线原生ZIP")
	archiveURL := f.String("zip-url", "", "Explicit HTTPS native ZIP / 明确的HTTPS原生ZIP")
	source := f.String("source-dir", "", "Mutually exclusive source directory / 互斥的来源目录")
	home := f.String("home", "", "Explicit runtime home / 明确的运行时目录")
	sha := f.String("sha256", "", "Expected manifest SHA256, not ZIP SHA256 / manifest摘要，不是ZIP摘要")
	dry := f.Bool("dry-run", false, "Verify source only; no target assessment / 仅验证来源，不评估目标")
	output := f.Bool("json", false, "JSON output / JSON输出")
	help := f.Bool("help", false, "Help / 帮助")
	if f.Parse(args) != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora setup --runtime-only (--zip-file <native.zip> | --zip-url <https-url>) --home <home> --sha256 <manifest-sha256> [--dry-run] [--json]")
		return 0
	}
	sources := 0
	f.Visit(func(value *flag.Flag) {
		if value.Name == "zip-file" || value.Name == "zip-url" || value.Name == "source-dir" {
			sources++
		}
	})
	if !*only || sources != 1 || (*archive == "" && *archiveURL == "") || *source != "" || *home == "" || *sha == "" || f.NArg() != 0 {
		fmt.Fprintln(stderr, localized(lang, "Use runtime-only setup with exactly one native ZIP source, explicit home and manifest SHA256; --source-dir, --zip-file and --zip-url are mutually exclusive.", "请明确指定runtime-only、单一原生ZIP来源、home和manifest摘要；--source-dir、--zip-file与--zip-url互斥。"))
		return 2
	}
	a, err := acquireSetupArchive(ctx, *archive, *archiveURL, *sha)
	if err != nil {
		return setupArchiveAcquisitionError(stdout, stderr, *output, err)
	}
	sourceKind := "native-zip"
	if *archiveURL != "" {
		sourceKind = "native-zip-url"
	}
	platform, _, err := tenetora.PlatformResource()
	if err != nil || a.ResourceSHA256() != platform {
		return finishArchiveSetup(a, nativeinstall.Result{}, errors.New("native bundle resource contract does not match this bootstrap runtime"), stdout, stderr, *output)
	}
	if *dry {
		target, err := filepath.Abs(*home)
		if err != nil || target == filepath.Dir(target) {
			return finishArchiveSetup(a, nativeinstall.Result{}, errors.New("invalid runtime home"), stdout, stderr, *output)
		}
		if err := a.Check(ctx); err != nil {
			return finishArchiveSetup(a, nativeinstall.Result{}, err, stdout, stderr, *output)
		}
		value := map[string]any{"status": "verified", "dry_run": true, "source_verified": true, "source_kind": sourceKind, "target_writes": false, "target_home": target, "target_assessment": "not-requested", "host_integrations": "not-requested", "authorization_eligible": false, "version": a.Version(), "manifest_sha256": a.ManifestSHA256(), "source_sha256": a.SourceSHA256()}
		if err := a.Close(); err != nil {
			return archiveCloseError(stdout, stderr, *output, nativeinstall.Result{}, nil, err)
		}
		if *output {
			if json.NewEncoder(stdout).Encode(value) != nil {
				return 1
			}
		} else {
			if _, err := fmt.Fprintln(stdout, localized(lang, "Native ZIP source verified; no installation changes made.", "原生ZIP来源已验证；未写入安装变更。")); err != nil {
				return 1
			}
		}
		return 0
	}
	dir, err := a.Materialize(ctx)
	if err != nil {
		return finishArchiveSetup(a, nativeinstall.Result{}, err, stdout, stderr, *output)
	}
	result, installErr := setupNativeRuntime(ctx, dir, *home, *sha)
	if code := finishArchiveSetup(a, result, installErr, stdout, stderr, *output); code != 0 {
		return code
	}
	if *output {
		if json.NewEncoder(stdout).Encode(result) != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "%s: %s\n%s\n", localized(lang, "Native runtime", "原生运行时"), result.Status, localized(lang, "Host integrations were not requested.", "本次未请求安装宿主集成。")); err != nil {
			return 1
		}
	}
	return 0
}

func finishArchiveSetup(a *releasefetch.LocalArchive, result nativeinstall.Result, operationErr error, stdout, stderr io.Writer, output bool) int {
	closeErr := a.Close()
	if closeErr != nil {
		return archiveCloseError(stdout, stderr, output, result, operationErr, closeErr)
	}
	if operationErr != nil {
		return setupRuntimeResultError(stdout, stderr, output, result, operationErr)
	}
	return 0
}

// Cleanup is part of synchronous delivery. A close failure cannot be emitted
// after success, and cannot erase a known installed/publication result.
func archiveCloseError(stdout, stderr io.Writer, output bool, result nativeinstall.Result, operationErr, closeErr error) int {
	joined := errors.Join(operationErr, closeErr)
	value := setupRuntimeFailureValue(result, operationErr)
	value["message"] = joined.Error()
	value["acquisition_close_failed"] = true
	var cleanup *releasefetch.CleanupError
	if errors.As(closeErr, &cleanup) {
		value["source_cleanup_required"] = true
		value["source_recovery_path"] = cleanup.Path
	}
	if output {
		json.NewEncoder(stdout).Encode(value)
	} else {
		fmt.Fprintln(stderr, joined.Error())
		writeSetupRuntimeKnownFacts(stderr, result, operationErr)
	}
	return 1
}

func acquireSetupArchive(ctx context.Context, filename, rawURL, expected string) (*releasefetch.LocalArchive, error) {
	if rawURL == "" {
		return releasefetch.OpenLocalArchive(ctx, filename, expected)
	}
	// A malformed or absent pin cannot cause a transfer. A syntactically valid
	// but nonmatching pin can only be rejected after acquiring the manifest.
	if len(expected) != 64 || strings.Trim(expected, "0123456789abcdef") != "" {
		return nil, errors.New("an explicit lowercase manifest SHA256 is required for the HTTPS native ZIP")
	}
	raw, err := setupZIPDownload(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	return releasefetch.OpenZIPBytes(ctx, raw, expected)
}

func setupArchiveAcquisitionError(stdout, stderr io.Writer, output bool, err error) int {
	var failure *releasefetch.DownloadError
	if !errors.As(err, &failure) {
		return setupRuntimeError(stdout, stderr, output, err)
	}
	if output {
		value := setupRuntimeFailureValue(nativeinstall.Result{}, err)
		value["source_kind"] = "native-zip-url"
		value["error_code"] = "download." + failure.Code
		if failure.HTTPStatus != 0 {
			value["http_status"] = failure.HTTPStatus
		}
		json.NewEncoder(stdout).Encode(value)
	} else {
		fmt.Fprintln(stderr, err.Error())
	}
	return 1
}
