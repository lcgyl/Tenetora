package verificationplan

import (
	"encoding/json"
	"path"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

// RequiredChecks recommends data only; callers never execute it implicitly.
// Project-owned release checks are discovered instead of guessed from this
// product repository. Native core does not acquire a Python dependency merely
// by recommending an explicitly present user-project Python test module.
func RequiredChecks(root string, nonImpact, rerun []string, mode string) []RequiredCheck {
	checks := []RequiredCheck{}
	if len(nonImpact) > 0 {
		argv := []string{"git", "diff", "--check"}
		if mode == "index" {
			argv = append(argv, "--cached")
		} else if mode == "head" {
			argv = []string{"git", "show", "--format=", "--check", "HEAD"}
		} else {
			argv = append(argv, "HEAD")
		}
		argv = append(argv, "--")
		argv = append(argv, nonImpact...)
		checks = append(checks, RequiredCheck{Kind: "targeted", Paths: nonImpact, Argv: argv, Reason: "check-changed-documentation-or-metadata"})
	}
	changelog, release := []string{}, []string{}
	for _, name := range nonImpact {
		if strings.HasPrefix(strings.ToUpper(path.Base(name)), "CHANGELOG") {
			changelog = append(changelog, name)
		} else if Classify(name) == "release-metadata" {
			release = append(release, name)
		}
	}
	store, err := safeio.Open(root)
	if err == nil {
		defer store.Close()
	}
	if len(changelog) > 0 && store != nil {
		modules := []string{}
		for _, name := range []string{"test_private_changelog", "test_release_notes"} {
			if mode, err := store.EntryKind("tests/" + name + ".py"); err == nil && mode.IsRegular() {
				modules = append(modules, "tests."+name)
			}
		}
		if len(modules) > 0 {
			checks = append(checks, RequiredCheck{Kind: "targeted", Paths: changelog, Argv: append([]string{"python3", "-m", "unittest"}, modules...), Reason: "project-changelog-contract"})
		}
	}
	if len(release) > 0 {
		var command *string
		if store != nil {
			if raw, err := store.ReadFile(".tenetora/manifest.json", strictjson.MaxBytes); err == nil {
				var manifest map[string]json.RawMessage
				if strictjson.Decode(raw, &manifest) == nil {
					var verification map[string]json.RawMessage
					if strictjson.Decode(manifest["verification"], &verification) == nil {
						var contract struct {
							Command string   `json:"command"`
							Paths   []string `json:"paths"`
						}
						if strictjson.Decode(verification["release_metadata"], &contract) == nil && strings.TrimSpace(contract.Command) != "" && textpolicy.Content(contract.Command, 128*1024) == nil {
							valid, matched := len(contract.Paths) > 0, false
							for _, configured := range contract.Paths {
								configured = strings.TrimSpace(strings.ReplaceAll(configured, "\\", "/"))
								for strings.HasPrefix(configured, "./") {
									configured = strings.TrimPrefix(configured, "./")
								}
								if !source.CanonicalGitPath(configured) {
									valid = false
									break
								}
								for _, changed := range release {
									if changed == configured {
										matched = true
									}
								}
							}
							if valid && matched {
								value := contract.Command
								command = &value
							}
						}
					}
				}
			}
		}
		reason := "project-release-metadata-check-not-configured"
		if command != nil {
			reason = "project-release-metadata-contract"
		}
		checks = append(checks, RequiredCheck{Kind: "targeted", Paths: release, Command: command, Argv: []string{}, Reason: reason})
	}
	if len(rerun) > 0 {
		checks = append(checks, RequiredCheck{Kind: "rerun", Paths: rerun, Argv: []string{}, Reason: "run-project-checks-covering-these-paths"})
	}
	return checks
}
