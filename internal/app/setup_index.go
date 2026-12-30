package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/releasefetch"
)

var setupMetadataDownload = releasefetch.DownloadMetadata

func setupSourceEnvironment() map[string]string {
	values := map[string]string{}
	for _, key := range []string{"TENETORA_RELEASE_INDEX_BASE", "TENETORA_RELEASE_MIRROR", "TENETORA_RELEASE_MANIFEST_URL", "TENETORA_RELEASE_ZIP_URL", "TENETORA_CHANNEL"} {
		values[key] = os.Getenv(key)
	}
	return values
}
func indexSetupRequested(args []string) bool {
	explicitSource := false
	pathAction := false
	runtimeOnly := false
	for i := 0; i < len(args); i++ {
		key, _, has := strings.Cut(args[i], "=")
		switch key {
		case "--runtime-only":
			runtimeOnly = true
		case "--configure-path":
			pathAction = true
		case "--release-index-base", "--mirror-url", "--manifest-url", "--release-descriptor-file", "--channel":
			return true
		case "--zip-file", "--source-dir", "--zip-url":
			explicitSource = true
		}
		if !has {
			switch key {
			case "--home", "--shell", "--source-dir", "--sha256", "--zip-file", "--zip-url":
				i++
			}
		}
	}
	return runtimeOnly && !explicitSource && !pathAction && releasefetch.SourceEnvironmentConfigured(setupSourceEnvironment())
}

type selectedRuntimeInput interface {
	Version() string
	ManifestSHA256() string
	SourceSHA256() string
	ResourceSHA256() string
	Check(context.Context) error
	Materialize(context.Context) (string, error)
	Close() error
}

func runSetupIndex(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("tenetora setup --release-index-base", flag.ContinueOnError)
	f.SetOutput(stderr)
	only := f.Bool("runtime-only", false, "Native runtime only / 仅原生运行时")
	base := f.String("release-index-base", "", "Explicit trusted native index base / 明确可信的原生索引基址")
	mirror := f.String("mirror-url", "", "Native mirror base with the same index layout / 同原生索引布局的镜像")
	manifestURL := f.String("manifest-url", "", "Native9-field descriptor URL; pair with zip-url / 原生描述符URL，与zip-url成对")
	zipURL := f.String("zip-url", "", "Explicit descriptor-paired ZIP URL / 与描述符成对的ZIP地址")
	descriptorFile := f.String("release-descriptor-file", "", "Prepared local native descriptor / 已冻结本地原生描述符")
	zipFile := f.String("zip-file", "", "Prepared local ZIP / 已冻结本地ZIP")
	sourceDir := f.String("source-dir", "", "Mutually exclusive prebuilt directory / 互斥的预构建目录")
	channel := f.String("channel", "", "stable|preview; new install defaults stable / 新装默认stable")
	sha := f.String("sha256", "", "Optional independent manifest pin / 可选独立manifest摘要")
	home := f.String("home", "", "Explicit runtime home / 明确运行时目录")
	dry := f.Bool("dry-run", false, "Verify selected source only / 仅验证选中来源")
	output := f.Bool("json", false, "JSON output / JSON输出")
	help := f.Bool("help", false, "Help / 帮助")
	if f.Parse(args) != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora setup --runtime-only (--release-index-base <HTTPS-base> | --mirror-url <HTTPS-base> | --manifest-url <descriptor-url> --zip-url <zip-url> | --release-descriptor-file <local.json> --zip-file <local.zip>) --home <home> [--channel stable|preview] [--sha256 <manifest-pin>] [--dry-run] [--json]")
		return 0
	}
	visited := map[string]bool{}
	f.Visit(func(value *flag.Flag) { visited[value.Name] = true })
	groups := 0
	if visited["release-index-base"] {
		groups++
	}
	if visited["mirror-url"] {
		groups++
	}
	if visited["manifest-url"] || visited["zip-url"] {
		groups++
	}
	if visited["release-descriptor-file"] || visited["zip-file"] {
		groups++
	}
	if visited["source-dir"] {
		groups++
	}
	if !*only || *home == "" || f.NArg() != 0 || groups > 1 || visited["source-dir"] || *sourceDir != "" {
		fmt.Fprintln(stderr, localized(lang, "Select exactly one complete native release source and an explicit runtime home.", "请明确选择一个完整的原生发布来源与运行时目录。"))
		return 2
	}
	if visited["sha256"] && (len(*sha) != 64 || strings.Trim(*sha, "0123456789abcdef") != "") {
		return setupRuntimeError(stdout, stderr, *output, errors.New("an explicit lowercase manifest SHA256 is required"))
	}
	if visited["channel"] && *channel == "" {
		fmt.Fprintln(stderr, "Explicit channel must be stable or preview.")
		return 2
	}
	var a selectedRuntimeInput
	var facts releasefetch.SelectionFacts
	var err error
	if visited["release-descriptor-file"] || visited["zip-file"] {
		if *descriptorFile == "" || *zipFile == "" {
			fmt.Fprintln(stderr, "Prepared descriptor and ZIP files must be supplied together.")
			return 2
		}
		selected := *channel
		if selected == "" {
			selected = "stable"
		}
		prepared, prepareErr := releasefetch.OpenPreparedRelease(ctx, *descriptorFile, *zipFile, selected, *sha)
		if prepareErr != nil {
			return setupIndexError(stdout, stderr, *output, prepareErr)
		}
		a = prepared
		facts = prepared.Facts()
		facts.ChannelExplicit = visited["channel"]
	} else {
		// Explicit flags select a whole family; an explicitly empty field is not
		// repaired by unrelated environment state.
		if groups != 0 && (visited["release-index-base"] && *base == "" || visited["mirror-url"] && *mirror == "" || visited["manifest-url"] && *manifestURL == "" || visited["zip-url"] && *zipURL == "") {
			fmt.Fprintln(stderr, "Explicit native source values must not be empty.")
			return 2
		}
		o := releasefetch.SourceOptions{IndexBase: *base, MirrorURL: *mirror, ManifestURL: *manifestURL, ZIPURL: *zipURL, Channel: *channel, Environment: setupSourceEnvironment()}
		resolved, resolveErr := releasefetch.ResolveRelease(ctx, o, setupMetadataDownload)
		if resolveErr != nil {
			return setupIndexError(stdout, stderr, *output, resolveErr)
		}
		d := resolved.Descriptor()
		if *sha != "" && *sha != d.ManifestSHA256 {
			return setupIndexError(stdout, stderr, *output, errors.New("selected descriptor does not match the explicit manifest pin"))
		}
		raw, downloadErr := setupZIPDownload(ctx, resolved.ZIPURL())
		if downloadErr != nil {
			return setupIndexError(stdout, stderr, *output, downloadErr)
		}
		a, err = resolved.OpenZIP(ctx, raw)
		if err != nil {
			return setupIndexError(stdout, stderr, *output, err)
		}
		facts = resolved.Facts()
	}
	return applySelectedRuntime(ctx, a, facts, *home, *dry, *output, lang, stdout, stderr)
}
func applySelectedRuntime(ctx context.Context, a selectedRuntimeInput, facts releasefetch.SelectionFacts, home string, dry, output bool, lang string, stdout, stderr io.Writer) int {
	finish := func(result nativeinstall.Result, operationErr error) int {
		closeErr := a.Close()
		if closeErr != nil {
			return archiveCloseError(stdout, stderr, output, result, operationErr, closeErr)
		}
		if operationErr != nil {
			return setupRuntimeResultError(stdout, stderr, output, result, operationErr)
		}
		return 0
	}
	platform, _, err := tenetora.PlatformResource()
	if err != nil || a.ResourceSHA256() != platform {
		return finish(nativeinstall.Result{}, errors.New("native bundle resource contract does not match this bootstrap runtime"))
	}
	if dry {
		target, err := filepath.Abs(home)
		if err != nil || target == filepath.Dir(target) {
			return finish(nativeinstall.Result{}, errors.New("invalid runtime home"))
		}
		if err := a.Check(ctx); err != nil {
			return finish(nativeinstall.Result{}, err)
		}
		value := map[string]any{"status": "verified", "dry_run": true, "source_verified": true, "source_kind": facts.SourceKind, "selection": facts, "target_writes": false, "target_home": target, "target_assessment": "not-requested", "host_integrations": "not-requested", "authorization_eligible": false, "version": a.Version(), "manifest_sha256": a.ManifestSHA256(), "source_sha256": a.SourceSHA256()}
		if code := finish(nativeinstall.Result{}, nil); code != 0 {
			return code
		}
		if output {
			if json.NewEncoder(stdout).Encode(value) != nil {
				return 1
			}
		} else {
			if _, err := fmt.Fprintln(stdout, localized(lang, "Native release source verified; no target assessment or installation changes.", "原生发布来源已验证；未评估目标或写入安装变更。")); err != nil {
				return 1
			}
		}
		return 0
	}
	dir, err := a.Materialize(ctx)
	if err != nil {
		return finish(nativeinstall.Result{}, err)
	}
	result, installErr := setupNativeRuntime(ctx, dir, home, a.ManifestSHA256())
	if code := finish(result, installErr); code != 0 {
		return code
	}
	if output {
		value := struct {
			nativeinstall.Result
			Selection releasefetch.SelectionFacts `json:"selection"`
		}{result, facts}
		if json.NewEncoder(stdout).Encode(value) != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Native runtime", "原生运行时"), result.Status); err != nil {
			return 1
		}
	}
	return 0
}
func setupIndexError(stdout, stderr io.Writer, output bool, err error) int {
	var source *releasefetch.SourceError
	if !errors.As(err, &source) {
		return setupArchiveAcquisitionError(stdout, stderr, output, err)
	}
	if output {
		value := setupRuntimeFailureValue(nativeinstall.Result{}, err)
		value["error_code"] = "release-source." + source.Code
		var dl *releasefetch.DownloadError
		if errors.As(err, &dl) {
			value["download_error_code"] = dl.Code
			if dl.HTTPStatus != 0 {
				value["http_status"] = dl.HTTPStatus
			}
		}
		json.NewEncoder(stdout).Encode(value)
	} else {
		fmt.Fprintln(stderr, err.Error())
	}
	return 1
}
