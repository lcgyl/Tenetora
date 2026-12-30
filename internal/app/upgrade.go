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
	"strconv"
	"strings"
	"time"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/clipath"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/releasefetch"
)

type upgradeSourceOptions struct {
	index, mirror, descriptorURL, zipURL, descriptorFile, zipFile, sha, channel string
	observation                                                                 *upgradeHintObservation
}

type upgradeCheck struct {
	upgradeProjectUpdates
	Format         string `json:"format"`
	Status         string `json:"status"`
	ReadOnly       bool   `json:"read_only"`
	Phase          string `json:"phase"`
	SourceVerified bool   `json:"source_verified"`
	// Always present: consumers (including the native Windows acceptance
	// driver) read this field on every blocked or refused outcome.
	RecoveryRequired bool                         `json:"recovery_required"`
	NoOp             bool                         `json:"no_op,omitempty"`
	Current          *installownership.Identity   `json:"current,omitempty"`
	Source           *releasefetch.SelectionFacts `json:"selection,omitempty"`
	ManifestSHA256   string                       `json:"manifest_sha256,omitempty"`
	SourceSHA256     string                       `json:"source_sha256,omitempty"`
	Machine          *installplan.Plan            `json:"machine,omitempty"`
	PATH             *clipath.Result              `json:"path,omitempty"`
	Reason           string                       `json:"error,omitempty"`
}

func runUpgrade(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) (exitCode int) {
	f := flag.NewFlagSet("tenetora upgrade", flag.ContinueOnError)
	f.SetOutput(stderr)
	var options installplan.Options
	var source upgradeSourceOptions
	var check, dryRun, apply, help, jsonOutput bool
	var global, project, both, noCLI, enablePath, skipPath, noProgress, verbose, noPrune bool
	var progress string
	for _, alias := range []string{"path", "project", "p"} {
		f.StringVar(&options.Root, alias, ".", "Project directory")
	}
	for _, alias := range []string{"tools", "t"} {
		f.StringVar(&options.Tools, alias, "auto", "Tool selection")
	}
	for _, alias := range []string{"mode", "m"} {
		f.StringVar(&options.Mode, alias, "auto", "Installation mode")
	}
	for _, alias := range []string{"scope", "s"} {
		f.StringVar(&options.Scope, alias, "", "Install scope")
	}
	f.BoolVar(&global, "global", false, "Global scope")
	f.BoolVar(&global, "g", false, "Global scope")
	f.BoolVar(&project, "in-project", false, "Project scope")
	f.BoolVar(&project, "i", false, "Project scope")
	f.BoolVar(&both, "both", false, "Global and project scope")
	f.BoolVar(&both, "b", false, "Global and project scope")
	f.BoolVar(&options.Force, "force", false, "Allow replacement of conflicting skills")
	f.BoolVar(&options.Force, "f", false, "Allow replacement of conflicting skills")
	f.BoolVar(&options.AllowSkillsOnly, "allow-skills-only", false, "Explicitly accept skills-only capability")
	f.BoolVar(&options.RequireFull, "require-full", false, "Require full capability")
	f.BoolVar(&options.PruneShadowed, "prune-shadowed", false, "Plan managed shadow removal")
	f.BoolVar(&noPrune, "no-prune-shadowed", false, "Leave existing shadowed integrations")
	f.StringVar(&options.CodexHooks, "codex-hooks", "auto", "Codex Hook mode")
	f.BoolVar(&options.AllowTrackedCodexHooks, "allow-tracked-codex-hooks", false, "Allow tracked Codex Hook update")
	f.BoolVar(&noCLI, "no-cli", false, "Skip launcher maintenance")
	f.BoolVar(&enablePath, "configure-path", false, "Maintain the user PATH entry")
	f.BoolVar(&skipPath, "no-configure-path", false, "Skip user PATH maintenance")
	f.StringVar(&progress, "progress", "auto", "auto|always|never")
	f.BoolVar(&noProgress, "no-progress", false, "Disable progress output")
	f.BoolVar(&verbose, "verbose", false, "Print detailed plan")
	f.StringVar(&source.zipFile, "zip-file", "", "Offline native ZIP")
	f.StringVar(&source.sha, "sha256", "", "SHA256 for an offline ZIP")
	f.StringVar(&source.descriptorFile, "release-descriptor-file", "", "Prepared native release descriptor")
	f.StringVar(&source.index, "release-index-base", "", "Explicit native release index")
	f.StringVar(&source.mirror, "mirror-url", "", "Explicit native release mirror")
	f.StringVar(&source.descriptorURL, "manifest-url", "", "Native release descriptor URL")
	f.StringVar(&source.zipURL, "zip-url", "", "Native release ZIP URL")
	f.StringVar(&source.channel, "channel", "", "stable|preview")
	f.BoolVar(&check, "check", false, "Read-only upgrade assessment")
	f.BoolVar(&dryRun, "dry-run", false, "Read-only upgrade assessment")
	f.BoolVar(&apply, "apply", false, "Apply the upgrade")
	f.BoolVar(&help, "help", false, "Show help")
	f.BoolVar(&jsonOutput, "json", false, "JSON output")
	f.BoolVar(&jsonOutput, "j", false, "JSON output")
	if err := f.Parse(args); err != nil {
		return 2
	}
	if help {
		_, err := fmt.Fprintln(stdout, "tenetora upgrade [--check|--apply] [--channel stable|preview] [--zip-file <native.zip> --sha256 <zip-sha256>] [--in-project|--global|--both] [--progress auto|always|never | --no-progress] [--json]")
		if err != nil {
			return 1
		}
		return 0
	}
	result := upgradeCheck{Format: "tenetora-go-upgrade-check-v1", Status: "BLOCKED", Phase: "options", ReadOnly: true}
	finish := func(err error, code int) int {
		if err != nil {
			result.Reason = installmachine.FailureDiagnostic(err)
			result.Status = "BLOCKED"
		}
		if jsonOutput {
			if json.NewEncoder(stdout).Encode(result) != nil {
				return 1
			}
			return code
		}
		if _, e := fmt.Fprintln(stdout, localized(lang, "Upgrade check", "升级检查"), result.Status); e != nil {
			return 1
		}
		if result.Source != nil {
			fmt.Fprintln(stdout, localized(lang, "Selected release", "已选发布版本"), result.Source.Version)
		}
		if result.NoOp {
			fmt.Fprintln(stdout, localized(lang, "The installed release is current. No ZIP download or installation was required.", "已是最新版本。未下载 ZIP，未执行安装。"))
			fmt.Fprintln(stdout, localized(lang, "Next: tenetora doctor", "下一步：tenetora doctor"))
		}
		if result.Machine != nil && verbose {
			for _, unit := range result.Machine.Units {
				fmt.Fprintln(stdout, unit.Kind, inputguard.RedactOutput(unit.ProjectPath), unit.Overall)
			}
		}
		if result.Reason != "" {
			reason := result.Reason
			if lang == "zh" && errors.Is(err, releasefetch.ErrOfflineZIPDigestMismatch) {
				reason = "升级被阻断：发布包 ZIP SHA256 不匹配"
			}
			if _, err := fmt.Fprintln(stderr, reason); err != nil {
				return 1
			}
		}
		if result.Machine != nil && !result.Machine.Ready {
			if err := writeUpgradePreflightBlockers(stderr, lang, *result.Machine); err != nil {
				return 1
			}
		}
		return code
	}
	if f.NArg() != 0 || options.AllowSkillsOnly && options.RequireFull || options.PruneShadowed && noPrune || enablePath && skipPath ||
		apply && check || progress != "auto" && progress != "always" && progress != "never" {
		return finish(errors.New("conflicting or unexpected upgrade arguments"), 2)
	}
	var emptySource string
	f.Visit(func(value *flag.Flag) {
		switch value.Name {
		case "release-index-base", "mirror-url", "manifest-url", "zip-url", "release-descriptor-file", "zip-file", "sha256", "channel":
			if strings.TrimSpace(value.Value.String()) == "" {
				emptySource = value.Name
			}
		}
	})
	if emptySource != "" {
		return finish(fmt.Errorf("explicit --%s requires a value", emptySource), 2)
	}
	for _, scope := range []struct {
		selected bool
		name     string
	}{{global, "global"}, {project, "project"}, {both, "both"}} {
		if scope.selected {
			if options.Scope != "" {
				return finish(errors.New("upgrade scope flags conflict"), 2)
			}
			options.Scope = scope.name
		}
	}
	readOnly := check || dryRun
	showApply, finishProgress := beginInstallProgress(stderr, lang, !readOnly && !noProgress &&
		!jsonOutput && wantsInstallProgress(progress, stderr), true)
	defer func() { finishProgress(exitCode) }()
	if !readOnly && runtime.GOOS != "darwin" && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		return finish(errors.New("Go upgrade application is unavailable for this platform"), 2)
	}
	var err error
	options.Homes, err = installationHomes()
	if err == nil {
		options.Root, err = expandSelectedDirectory(options.Root)
	}
	if err != nil {
		return finish(err, 1)
	}
	options.Root, err = installregistry.NormalizePath(options.Root, options.Homes.UserHome)
	if err != nil {
		return finish(err, 1)
	}
	if info, err := os.Lstat(options.Root); err != nil || !info.IsDir() {
		return finish(errors.New("selected project directory is unavailable"), 1)
	}
	options.Action, options.DryRun, options.Existing, options.Now = "update", true, true, time.Now().UTC()
	options.Environment = map[string]string{}
	for _, entry := range os.Environ() {
		if key, value, ok := strings.Cut(entry, "="); ok {
			options.Environment[key] = value
		}
	}
	result.Phase = "current-runtime"
	maintainPATH := !noCLI && !skipPath
	if !readOnly {
		request, err := installmachine.ObserveReservedUpgradeRequest(ctx, options.Homes.RuntimeHome)
		if err != nil {
			return finish(err, 1)
		}
		if request != nil {
			result.RecoveryRequired = true
			if request.Fresh() {
				return finish(errors.New(localized(lang, "A fresh installation is pending. Repeat the original installation command to recover it.", "首装事务待恢复。请重试原安装命令。")), 1)
			}
			if err := request.CheckRequest(options, maintainPATH, options.Environment["SHELL"]); err != nil {
				return finish(err, 1)
			}
		}
	}
	if !readOnly {
		recovered, err := recoverRuntimeHint(ctx, options.Homes)
		if recovered {
			result.ReadOnly = false
		}
		if err != nil {
			result.RecoveryRequired = true
			return finish(err, 1)
		}
	}
	if err := installcoord.CheckMaintenance(ctx, options.Homes.RuntimeHome); err != nil {
		result.RecoveryRequired = errors.Is(err, installcoord.ErrPendingMaintenance)
		return finish(err, 1)
	}
	current, err := installownership.Inspect(ctx, installownership.Options{Home: options.Homes.RuntimeHome})
	if err != nil {
		return finish(err, 1)
	}
	defer current.Close()
	executionErr := installunit.VerifyMachineExecutingSource(ctx, current)
	pending, err := installmachine.Pending(ctx, options.Homes.RuntimeHome)
	result.RecoveryRequired = pending
	if err != nil || pending && readOnly {
		return finish(errors.Join(errors.New("the installed runtime requires original machine recovery"), err), 1)
	}
	var resume *installmachine.UpgradeResume
	if pending && !readOnly {
		resume, err = installmachine.ObserveReservedUpgrade(ctx, options.Homes.RuntimeHome)
		if err != nil || resume == nil {
			return finish(errors.Join(errors.New("the installed runtime requires original machine recovery"), err), 1)
		}
		if resume.Identity.Fresh {
			return finish(errors.New(localized(lang, "A fresh installation is pending. Repeat the original installation command to recover it.", "首装事务待恢复。请重试原安装命令。")), 1)
		}
		if err := resume.CheckRequest(options, maintainPATH, options.Environment["SHELL"]); err != nil {
			return finish(err, 1)
		}
	}
	activeIdentity := current.Identity
	if resume != nil {
		selected := resume.Identity
		activeIdentity = &installownership.Identity{Version: selected.BeforeVersion, ManifestSHA256: selected.BeforeManifest, SourceSHA256: selected.BeforeSourceSHA}
	} else if executionErr != nil {
		return finish(executionErr, 1)
	}
	result.Current = activeIdentity
	result.Phase = "release-source"
	allowCurrent := !readOnly && resume == nil && !options.Force && !enablePath
	observation := upgradeHintObservation{}
	source.observation = &observation
	a, selection, err := acquireUpgradeCheckSource(ctx, source, *activeIdentity, resume, allowCurrent)
	if err != nil {
		if !readOnly && resume == nil && source.zipFile == "" && source.descriptorFile == "" && upgradeHintNetworkFailure(err) {
			if maintainUpgradeHint(ctx, options.Homes, current, nil) {
				result.ReadOnly = false
			}
		}
		if resume != nil {
			err = fmt.Errorf("active machine upgrade requires release %s: %w", resume.Identity.TargetVersion, err)
		}
		return finish(err, 1)
	}
	if a == nil {
		rechecked, err := installownership.Revalidate(ctx, installownership.Options{Home: options.Homes.RuntimeHome}, current.Snapshot)
		if err != nil {
			return finish(err, 1)
		}
		if err := rechecked.Close(); err != nil {
			return finish(err, 1)
		}
		pending, err := installmachine.Pending(ctx, options.Homes.RuntimeHome)
		result.RecoveryRequired = pending
		if err != nil || pending {
			return finish(errors.Join(errors.New("the installed runtime requires original machine recovery"), err), 1)
		}
		result.Status, result.Phase, result.NoOp = "CURRENT", "already-current", true
		result.SourceVerified, result.Source = true, &selection
		result.ManifestSHA256 = activeIdentity.ManifestSHA256
		result.SourceSHA256 = activeIdentity.SourceSHA256
		if !readOnly && resume == nil && observation.release != nil && activeIdentity.Version == buildinfo.Version {
			release := observation.hint(buildinfo.Commit)
			if maintainUpgradeHint(ctx, options.Homes, current, &release) {
				result.ReadOnly = false
			}
		}
		if jsonOutput {
			revision, _, _ := tenetora.ProjectDefaultPack()
			result.upgradeProjectUpdates = readUpgradeProjectUpdates(ctx, options, revision)
		}
		return finish(nil, 0)
	}
	hint := observation.inputHint(a)
	withSource := func(err error, code int) int {
		if !readOnly && resume == nil && hint != nil && maintainUpgradeHint(ctx, options.Homes, current, hint) {
			result.ReadOnly = false
		}
		if closeErr := a.Close(); closeErr != nil {
			err, code = errors.Join(err, closeErr), 1
		}
		return finish(err, code)
	}
	result.SourceVerified, result.Source = true, &selection
	result.ManifestSHA256, result.SourceSHA256 = a.ManifestSHA256(), a.SourceSHA256()
	result.Phase = "machine-preflight"
	options.Version = a.Version()
	var plan installplan.Plan
	if resume != nil {
		if resume.Identity.TargetManifest != a.ManifestSHA256() || resume.Identity.TargetSourceSHA != a.SourceSHA256() {
			return withSource(errors.New("active machine upgrade requires its original candidate"), 1)
		}
		plan = resume.Plan
	} else {
		plan, err = planUpgradeWithTarget(ctx, a, options)
		if err != nil {
			return withSource(err, 1)
		}
	}
	result.Machine = &plan
	result.Status = plan.Overall
	if plan.Ready && maintainPATH && (readOnly || resume == nil) {
		path, err := clipath.Configure(ctx, clipath.Options{Home: options.Homes.RuntimeHome, UserHome: options.Homes.UserHome,
			Shell: options.Environment["SHELL"], DryRun: true})
		result.PATH = &path
		if err != nil {
			return withSource(err, 1)
		}
	}
	if err := a.Check(ctx); err != nil {
		return withSource(err, 1)
	}
	if !readOnly {
		if !plan.Ready {
			return withSource(errors.New("the verified target's machine plan is blocked"), 1)
		}
		revision := targetDefaultsRevision(ctx, a, plan.ProjectPath)
		options.DryRun = false
		showApply()
		outcome, err := applyVerifiedUpgrade(ctx, a, options, plan, current, maintainPATH)
		if closeErr := a.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
			outcome.RecoveryRequired = outcome.RecoveryRequired || outcome.Committed
		}
		if err != nil && outcome.Error == "" {
			outcome.Error = installmachine.FailureDiagnostic(err)
		}
		if machineResultExit(outcome, err) == 0 {
			maintainUpgradeResultHint(ctx, options.Homes, result.ManifestSHA256, hint)
			updates := readUpgradeProjectUpdates(ctx, options, revision)
			return writeUpgradeSuccess(outcome, updates, lang, jsonOutput, stdout, stderr)
		}
		return writeMachineResult(outcome, err, lang, jsonOutput, stdout, stderr)
	}
	rechecked, err := installownership.Revalidate(ctx, installownership.Options{Home: options.Homes.RuntimeHome}, current.Snapshot)
	if err != nil {
		return withSource(err, 1)
	}
	result.Phase = "assessed"
	return withSource(rechecked.Close(), 0)
}

func writeUpgradePreflightBlockers(out io.Writer, lang string, plan installplan.Plan) error {
	if len(plan.Units) == 0 {
		_, err := fmt.Fprintln(out, localized(lang, "No existing installation surfaces matched the selected scope.", "所选范围内没有匹配的现有安装面。"))
		return err
	}
	for _, limitation := range plan.Limitations {
		if detail, ok := strings.CutPrefix(limitation, upgradeCoverageLimitation); ok {
			if _, err := fmt.Fprintf(out, "- %s %s\n",
				localized(lang, "The selected participants cannot upgrade the shared runtime.", "所选安装面无法升级共享运行时。"),
				inputguard.RedactOutput(detail)); err != nil {
				return err
			}
		}
	}
	for _, unit := range plan.Units {
		if unit.Governance.Planned == "BLOCKED" {
			g := unit.Governance
			if _, err := fmt.Fprintf(out, "- %s %s (%s): %s\n", localized(lang, "Project governance", "项目治理"),
				strconv.QuoteToGraphic(unit.ProjectPath), inputguard.RedactOutput(g.Code), inputguard.RedactOutput(g.Blocker)); err != nil {
				return err
			}
		}
		for _, check := range unit.Checks {
			mismatch := check.VersionMatchesPackage != nil && !*check.VersionMatchesPackage
			recovery := check.Recovery != nil && check.Recovery.Eligible && check.Recovery.Status == "required"
			if check.Planned != "BLOCKED" && !check.NeedsConfirmation && !mismatch && !recovery {
				continue
			}
			detail := check.Blocker
			if check.DegradedReason == "zcode-standalone-transfer-required" {
				detail = localized(lang,
					"With the selected ZCode environment, run tenetora update --tools zcode --global, then retry the upgrade.",
					"请在当前 ZCode 环境先执行 tenetora update --tools zcode --global，再重试升级。")
			}
			if detail == "" {
				switch {
				case recovery:
					detail = localized(lang, "Owned installation recovery is required.", "需要恢复已有的受管安装。")
				case mismatch:
					detail = localized(lang, "The installed version does not match the package.", "已安装版本与发布包不匹配。")
				default:
					detail = check.Planned
				}
			}
			if _, err := fmt.Fprintf(out, "- %s:%s: %s\n", check.Scope, check.Tool, inputguard.RedactOutput(detail)); err != nil {
				return err
			}
		}
	}
	return nil
}

func acquireUpgradeCheckSource(ctx context.Context, o upgradeSourceOptions, current installownership.Identity, resume *installmachine.UpgradeResume, allowCurrent bool) (selectedRuntimeInput, releasefetch.SelectionFacts, error) {
	var facts releasefetch.SelectionFacts
	version, _ := releasefetch.ParseNativeVersion(current.Version)
	if o.zipFile != "" {
		if o.index != "" || o.mirror != "" || o.descriptorURL != "" || o.zipURL != "" {
			return nil, facts, errors.New("offline and remote upgrade sources are mutually exclusive")
		}
		var a selectedRuntimeInput
		var err error
		if o.descriptorFile != "" {
			var prepared *releasefetch.PreparedRelease
			prepared, err = releasefetch.OpenPreparedRelease(ctx, o.descriptorFile, o.zipFile, o.channel, "")
			if err == nil && o.sha != "" && prepared.Descriptor().ZIPHash != o.sha {
				err = errors.Join(errors.New("prepared ZIP does not match the explicit transport SHA256"), prepared.Close())
			}
			a = prepared
		} else {
			a, err = releasefetch.OpenUpgradeArchive(ctx, o.zipFile, o.sha)
		}
		if err != nil {
			return nil, facts, err
		}
		next, err := releasefetch.ParseNativeVersion(a.Version())
		if err != nil || o.channel != "" && next.Channel() != o.channel {
			return nil, facts, errors.Join(errors.New("offline source does not match the selected release channel"), err, a.Close())
		}
		facts = releasefetch.SelectionFacts{SourceKind: "offline-native-zip", RequestedChannel: o.channel, EffectiveChannel: next.Channel(),
			ChannelExplicit: o.channel != "", Version: a.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH}
		if prepared, ok := a.(*releasefetch.PreparedRelease); ok {
			facts = prepared.Facts()
			facts.ChannelExplicit = o.channel != ""
		}
		if order, err := releasefetch.CompareNativeVersions(a.Version(), current.Version); err == nil {
			switch {
			case order < 0:
				return nil, facts, errors.Join(errors.New("selected offline release is older than the active runtime"), a.Close())
			case order == 0 && a.ManifestSHA256() != current.ManifestSHA256:
				return nil, facts, errors.Join(errors.New("release version is already bound to a different native manifest"), a.Close())
			case order == 0:
				facts.VersionComparison, facts.AlreadyCurrent = "same-version", true
			default:
				facts.VersionComparison = "newer"
			}
		} else if strings.HasSuffix(current.Version, "-go-dev") {
			facts.VersionComparison = "unreleased-current"
		} else {
			return nil, facts, errors.Join(err, a.Close())
		}
		return a, facts, nil
	}
	if o.descriptorFile != "" || o.sha != "" {
		return nil, facts, errors.New("offline release inputs require --zip-file")
	}
	options := releasefetch.SourceOptions{IndexBase: o.index, MirrorURL: o.mirror, ManifestURL: o.descriptorURL,
		ZIPURL: o.zipURL, Channel: o.channel, CurrentChannel: version.Channel(), CurrentVersion: current.Version,
		CurrentManifestSHA256: current.ManifestSHA256, DefaultIndexBase: buildinfo.ReleaseIndexBase,
		Environment: setupSourceEnvironment()}
	var resolved releasefetch.ResolvedRelease
	var err error
	if resume != nil {
		resolved, err = releasefetch.ResolveReservedRelease(ctx, options, resume.Identity.TargetVersion, resume.Identity.TargetManifest, setupMetadataDownload)
	} else {
		resolved, err = releasefetch.ResolveRelease(ctx, options, setupMetadataDownload)
	}
	if err != nil {
		return nil, facts, err
	}
	facts = resolved.Facts()
	if facts.VersionComparison == "same-version" && !facts.AlreadyCurrent {
		return nil, facts, errors.New("release version is already bound to a different native manifest")
	}
	if o.observation != nil {
		descriptor := resolved.Descriptor()
		o.observation.release = &descriptor
	}
	if allowCurrent && facts.AlreadyCurrent {
		return nil, facts, nil
	}
	raw, err := setupZIPDownload(ctx, resolved.ZIPURL())
	if err != nil {
		return nil, facts, err
	}
	a, err := resolved.OpenZIP(ctx, raw)
	return a, facts, err
}
