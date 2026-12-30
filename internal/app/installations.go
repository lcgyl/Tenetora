package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/projectdiscovery"
	"github.com/lcgyl/tenetora/internal/safeio"
)

type installationProjectView struct {
	installregistry.ProjectEntry
	Exists           bool                `json:"exists"`
	CurrentSurfaces  map[string][]string `json:"current_surfaces"`
	GovernanceExists bool                `json:"governance_exists"`
	Stale            bool                `json:"stale"`
	Expired          bool                `json:"expired"`
}

func installationHomes() (installregistry.Homes, error) {
	osHome, err := os.UserHomeDir()
	if err != nil {
		return installregistry.Homes{}, err
	}
	userHome := os.Getenv("HOME")
	if userHome == "" {
		userHome = os.Getenv("USERPROFILE")
	}
	if userHome == "" {
		userHome = osHome
	}
	return installregistry.ResolveHomes(installregistry.Config{UserHome: userHome, OSUserHome: osHome, RuntimeHome: os.Getenv("TENETORA_HOME"), RegistryHome: os.Getenv("TENETORA_REGISTRY_HOME")})
}

func installationView(ctx context.Context, entry installregistry.ProjectEntry, homes installregistry.Homes, now time.Time) (installationProjectView, error) {
	view := installationProjectView{ProjectEntry: entry, CurrentSurfaces: map[string][]string{}}
	selected, err := installregistry.CanonicalProjectPath(entry.Path, homes)
	if err != nil {
		return view, errors.New("registered project path is redirected or unsafe")
	}
	info, err := os.Lstat(selected)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return view, errors.New("registered project cannot be observed")
	}
	if err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return view, errors.New("registered project is no longer an ordinary directory")
		}
		view.Exists = true
		view.CurrentSurfaces, err = projectdiscovery.DetectSurfaces(ctx, selected)
		if err != nil {
			return view, err
		}
		if entry.Governance != nil {
			store, openErr := safeio.Open(selected)
			if openErr != nil {
				return view, openErr
			}
			kind, readErr := store.EntryKind(entry.Governance.Layout)
			closeErr := store.Close()
			if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
				return view, errors.New("registered governance directory cannot be observed safely")
			}
			if closeErr != nil {
				return view, closeErr
			}
			view.GovernanceExists = readErr == nil && kind.IsDir()
		}
	}
	view.Stale = len(view.CurrentSurfaces) == 0 && !view.GovernanceExists
	last, parseErr := time.Parse(time.RFC3339Nano, entry.LastSeenAt)
	view.Expired = view.Stale && parseErr == nil && now.Sub(last) >= 30*24*time.Hour
	return view, nil
}

func runInstallations(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	top := flag.NewFlagSet("tenetora installations", flag.ContinueOnError)
	top.SetOutput(stderr)
	output := top.Bool("json", false, "JSON output / JSON输出")
	help := top.Bool("help", false, "Help / 帮助")
	if top.Parse(args) != nil {
		return 2
	}
	rest := top.Args()
	usage := "tenetora installations [--json] <list|discover|prune|forget-global> [--help]"
	if *help {
		if _, err := fmt.Fprintln(stdout, usage); err != nil {
			return 1
		}
		return 0
	}
	if len(rest) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	operation := rest[0]
	flags := flag.NewFlagSet("tenetora installations "+operation, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.BoolVar(output, "json", *output, "JSON output / JSON输出")
	flags.BoolVar(help, "help", false, "Help / 帮助")
	var roots, paths alignmentStrings
	auto, dry, stale, expired := false, false, false, false
	depth, limit := projectdiscovery.DefaultDepth, projectdiscovery.DefaultCandidates
	tools := ""
	switch operation {
	case "list":
	case "discover":
		flags.Var(&roots, "root", "Root to scan (repeatable) / 扫描根，可重复")
		flags.BoolVar(&auto, "auto", false, "Bounded automatic roots / 有界自动发现")
		flags.BoolVar(&dry, "dry-run", false, "Do not write the registry / 不写登记")
		flags.IntVar(&depth, "max-depth", depth, "Maximum depth / 最大深度")
		flags.IntVar(&limit, "max-candidates", limit, "Maximum visited directories / 目录访问上限")
	case "prune":
		flags.Var(&paths, "path", "Registered path to remove (repeatable) / 删除登记路径，可重复")
		flags.BoolVar(&stale, "stale", false, "Remove stale registrations / 清理失效登记")
		flags.BoolVar(&expired, "expired", false, "Remove expired stale registrations / 清理过期失效登记")
	case "forget-global":
		flags.StringVar(&tools, "tools", "", "Comma-separated tools or all / 逗号分隔工具或 all")
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if flags.Parse(rest[1:]) != nil || flags.NArg() != 0 {
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, usage+"\nInventory changes do not install, uninstall, or authorize execution. / 登记变更不会安装、卸载或授权执行。"); err != nil {
			return 1
		}
		return 0
	}
	requestedTools := []string{}
	if operation == "forget-global" {
		provided := false
		flags.Visit(func(value *flag.Flag) { provided = provided || value.Name == "tools" })
		if !provided {
			fmt.Fprintln(stderr, "--tools is required. / 必须提供 --tools。")
			return 2
		}
		for _, tool := range strings.Split(tools, ",") {
			if strings.TrimSpace(tool) != "" {
				requestedTools = append(requestedTools, strings.TrimSpace(tool))
			}
		}
		if len(requestedTools) == 0 {
			return operationError(stdout, stderr, *output, errors.New("global tool selection must not be empty"))
		}
		if slices.Contains(requestedTools, "all") {
			_, names, resourceErr := tenetora.PlatformResource()
			if resourceErr != nil {
				return operationError(stdout, stderr, *output, resourceErr)
			}
			requestedTools = names
		}
	}
	homes, err := installationHomes()
	if err != nil {
		return operationError(stdout, stderr, *output, err)
	}
	now := time.Now().UTC()
	options := installregistry.Options{Homes: homes}
	snapshot, err := installregistry.Read(ctx, options)
	if err != nil {
		return operationError(stdout, stderr, *output, err)
	}
	payload := map[string]any{"format": "tenetora-go-installations-view-v1", "operation": operation, "registry": snapshot.RegistryPath, "authorization_eligible": false, "read_only": operation == "list" || dry, "status": "pass"}
	var operationErr error
	switch operation {
	case "list":
		projects := []installationProjectView{}
		for _, entry := range snapshot.Document.Projects {
			view, viewErr := installationView(ctx, entry, homes, now)
			if viewErr != nil {
				operationErr = errors.Join(operationErr, viewErr)
			}
			projects = append(projects, view)
		}
		payload["project_count"], payload["projects"] = len(projects), projects
		payload["global"] = map[string]any{"registered_surfaces": snapshot.Document.Global.Surfaces, "effective_surfaces": snapshot.Document.Global.Surfaces, "ignored_tools": snapshot.Document.Global.IgnoredTools, "recovered_legacy_surfaces": map[string][]string{}}
		payload["legacy_inventory_adopted"] = false
		payload["legacy_recovery_status"] = "not-used-by-native-registry"
	case "discover":
		selected := append([]string{}, roots...)
		if auto {
			registered := []string{}
			for _, entry := range snapshot.Document.Projects {
				registered = append(registered, entry.Path)
			}
			automatic, rootErr := projectdiscovery.AutoRoots(ctx, projectdiscovery.AutoRequest{Homes: homes, EnvRoots: os.Getenv("TENETORA_DISCOVERY_ROOTS"), RegisteredProjects: registered, IncludeHome: true})
			if rootErr != nil {
				operationErr = rootErr
				break
			}
			selected = append(selected, automatic...)
			depth, limit = projectdiscovery.AutoDepth, projectdiscovery.AutoCandidates
		}
		plan, planErr := projectdiscovery.Plan(ctx, projectdiscovery.Request{Homes: homes, Roots: selected, MaxDepth: depth, MaxCandidates: limit})
		if planErr != nil {
			operationErr = planErr
			break
		}
		payload["dry_run"], payload["mode"] = dry, "explicit"
		if auto {
			payload["mode"] = "auto"
		}
		payload["roots"], payload["projects"], payload["discovered_count"] = plan.Roots, plan.Discoveries, len(plan.Discoveries)
		payload["governance_only_count"], payload["needs_review_count"], payload["ignored_foreign_count"] = plan.GovernanceOnlyCount, plan.NeedsReviewCount, plan.IgnoredForeignCount
		payload["warnings"], payload["visited_directories"] = plan.Warnings, plan.VisitedDirectories
		if !dry && len(plan.Discoveries) > 0 {
			observations := plan.Discoveries
			options.BeforeCommit = func(ctx context.Context) error {
				for _, entry := range observations {
					if err := projectdiscovery.Revalidate(ctx, entry); err != nil {
						return err
					}
				}
				return nil
			}
			requests := []installregistry.ProjectRegistration{}
			for _, entry := range observations {
				requests = append(requests, installregistry.ProjectRegistration{Path: entry.Path, Surfaces: entry.Surfaces, Governance: entry.Governance})
			}
			publication, writeErr := installregistry.RegisterProjects(ctx, options, requests, now)
			payload["publication"] = publication
			operationErr = writeErr
		}
	case "prune":
		selected := map[string]bool{}
		explicit := map[string]bool{}
		for _, path := range paths {
			canonical, pathErr := installregistry.CanonicalProjectPath(path, homes)
			if pathErr != nil {
				operationErr = pathErr
				break
			}
			selected[canonical] = true
			explicit[canonical] = true
		}
		if operationErr != nil {
			break
		}
		implicit := []installregistry.ProjectEntry{}
		if stale || expired {
			for _, entry := range snapshot.Document.Projects {
				view, viewErr := installationView(ctx, entry, homes, now)
				if viewErr != nil {
					operationErr = viewErr
					break
				}
				if stale && view.Stale || expired && view.Expired {
					selected[entry.Path] = true
					if !explicit[entry.Path] {
						implicit = append(implicit, entry)
					}
				}
			}
		}
		if operationErr != nil {
			break
		}
		if len(selected) == 0 {
			operationErr = errors.New("select --path or matching --stale/--expired registrations before pruning")
			break
		}
		requested := []string{}
		matched := []string{}
		for path := range selected {
			requested = append(requested, path)
		}
		slices.Sort(requested)
		for _, entry := range snapshot.Document.Projects {
			if selected[entry.Path] {
				matched = append(matched, entry.Path)
			}
		}
		slices.Sort(matched)
		payload["requested_count"], payload["pruned_count"], payload["paths"] = len(requested), len(matched), matched
		if len(matched) > 0 {
			revision := snapshot.Document.Revision
			options.ExpectedRevision = &revision
			options.BeforeCommit = func(ctx context.Context) error {
				for _, entry := range implicit {
					view, err := installationView(ctx, entry, homes, now)
					if err != nil {
						return err
					}
					if !(stale && view.Stale || expired && view.Expired) {
						return errors.New("prune input is no longer stale or expired")
					}
				}
				return nil
			}
			publication, writeErr := installregistry.Prune(ctx, options, matched, now)
			payload["publication"] = publication
			operationErr = writeErr
		}
	case "forget-global":
		publication, writeErr := installregistry.ForgetGlobals(ctx, options, requestedTools, now)
		payload["publication"] = publication
		operationErr = writeErr
		payload["tools"], payload["ignored_tools"] = publication.Selected, publication.Snapshot.Document.Global.IgnoredTools
	}
	if operationErr != nil {
		payload["status"] = "error"
		payload["error"] = inputguard.RedactOutput(operationErr.Error())
	}
	if *output {
		if json.NewEncoder(stdout).Encode(payload) != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Installation inventory", "安装登记"), payload["status"]); err != nil {
			return 1
		}
		if projects, ok := payload["projects"].([]installationProjectView); ok {
			for _, entry := range projects {
				if _, err := fmt.Fprintf(stdout, "- %s (stale=%t)\n", entry.Path, entry.Stale); err != nil {
					return 1
				}
			}
		}
		if projects, ok := payload["projects"].([]projectdiscovery.Discovery); ok {
			for _, entry := range projects {
				if _, err := fmt.Fprintln(stdout, "- "+entry.Path); err != nil {
					return 1
				}
			}
		}
		for _, field := range []string{"project_count", "discovered_count", "pruned_count"} {
			if count, ok := payload[field]; ok {
				if _, err := fmt.Fprintf(stdout, "%s: %v\n", field, count); err != nil {
					return 1
				}
			}
		}
		if publication, ok := payload["publication"].(installregistry.Mutation); ok {
			if _, err := fmt.Fprintf(stdout, "%s: %s; committed=%t\n", localized(lang, "Registry publication", "登记写入"), publication.Status, publication.OperationCommitted); err != nil {
				return 1
			}
		}
		if operationErr != nil {
			fmt.Fprintln(stderr, inputguard.RedactOutput(operationErr.Error()))
		}
	}
	if operationErr != nil {
		return 1
	}
	return 0
}
