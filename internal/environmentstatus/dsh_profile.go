package environmentstatus

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const dshBundlePackage = "@lcgyl/tenetora-dsh"
const dshPatchStart = "# --- tenetora-dsh managed (do not edit) ---"
const dshPatchEnd = "# --- end tenetora-dsh managed ---"

// dshLocalPath accepts bounded local locators, without resolving imports,
// invoking a package manager, or interpreting a YAML/JavaScript expression.
func dshLocalPath(value, profile, user string) (string, error) {
	if value == "" || len(value) > 4096 || !utf8.ValidString(value) {
		return "", errors.New("invalid DSH bundle locator")
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return "", errors.New("invalid DSH bundle locator")
		}
	}
	if strings.HasPrefix(value, "file://") {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Scheme != "file" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" || (parsed.Host != "" && parsed.Host != "localhost") || parsed.Path == "" {
			return "", errors.New("DSH file URL is not local")
		}
		value = filepath.FromSlash(parsed.Path)
		if runtime.GOOS == "windows" && len(value) > 2 && (value[0] == '/' || value[0] == '\\') && value[2] == ':' {
			value = value[1:]
		}
		if !filepath.IsAbs(value) {
			return "", errors.New("DSH file URL is not absolute")
		}
	} else if strings.Contains(value, ":") && filepath.VolumeName(value) == "" {
		return "", errors.New("DSH bundle locator is not a local path")
	}
	if value == "~" {
		value = user
	} else if strings.HasPrefix(value, "~/") || strings.HasPrefix(value, "~\\") {
		value = filepath.Join(user, value[2:])
	} else if !filepath.IsAbs(value) {
		value = filepath.Join(profile, value)
	}
	return installregistry.NormalizePath(filepath.Clean(value), user)
}

func dshPatchScalar(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 4096 {
		return "", errors.New("invalid DSH patch name")
	}
	if value[0] == '"' {
		var decoded string
		if json.Unmarshal([]byte(value), &decoded) != nil || decoded == "" {
			return "", errors.New("invalid DSH patch string")
		}
		return decoded, nil
	}
	if value[0] == '\'' {
		if len(value) < 2 || value[len(value)-1] != '\'' {
			return "", errors.New("invalid DSH patch string")
		}
		inner := value[1 : len(value)-1]
		if strings.Contains(strings.ReplaceAll(inner, "''", ""), "'") {
			return "", errors.New("invalid DSH patch string")
		}
		return strings.ReplaceAll(inner, "''", "'"), nil
	}
	if strings.ContainsAny(value, "\"'{}[]&*!|>#`") || strings.Contains(value, " #") {
		return "", errors.New("DSH patch name is not a plain local scalar")
	}
	return value, nil
}

// dshManagedPatch deliberately handles only the producer's small managed block,
// not general YAML. Unmanaged IDs and substring mentions do not select a bundle.
func dshManagedPatch(raw []byte, profile, user string) (bool, string, error) {
	if len(raw) > 512*1024 || !utf8.Valid(raw) {
		return false, "", errors.New("invalid DSH patch source")
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	start, end := -1, -1
	for index, line := range lines {
		switch line {
		case dshPatchStart:
			if start != -1 {
				return false, "", errors.New("duplicate DSH managed patch")
			}
			start = index
		case dshPatchEnd:
			if end != -1 {
				return false, "", errors.New("duplicate DSH managed patch end")
			}
			end = index
		}
	}
	if start == -1 && end == -1 {
		return false, "", nil
	}
	if start < 0 || end <= start || end-start > 128 {
		return false, "", errors.New("incomplete DSH managed patch")
	}
	name, id, insert, config := "", false, false, false
	for _, line := range lines[start+1 : end] {
		stripped := strings.TrimSpace(line)
		if line == "- insert:" {
			if insert {
				return false, "", errors.New("duplicate DSH insertion")
			}
			insert = true
		}
		if strings.HasPrefix(stripped, "- id:") {
			if !insert || id || line != "    - id: tenetora-dsh" {
				return false, "", errors.New("duplicate DSH managed row")
			}
			id = true
		}
		if line == "      config:" {
			config = true
		}
		if strings.HasPrefix(line, "      name:") {
			if !id || config || name != "" {
				return false, "", errors.New("duplicate DSH managed name")
			}
			var err error
			name, err = dshPatchScalar(strings.TrimPrefix(stripped, "name:"))
			if err != nil {
				return false, "", err
			}
		}
	}
	if !id || name == "" {
		return false, "", errors.New("DSH managed row lacks its exact identity or name")
	}
	path, err := dshLocalPath(name, profile, user)
	if err == nil && filepath.Base(path) == "index.js" {
		// The current managed row names the ESM file, while inventory and
		// native provenance belong to the selected package directory. Only
		// this exact managed layout can nominate its parent as a bundle.
		bundle, rootErr := dshLocalPath("./tenetora-bundles/tenetora", profile, user)
		if rootErr != nil {
			return true, "", rootErr
		}
		if path == filepath.Join(bundle, "index.js") {
			path = bundle
		}
	}
	return true, path, err
}

func dshProfileSelection(fields map[string]json.RawMessage) (string, bool, error) {
	spec := ""
	if raw, exists := fields["dependencies"]; exists {
		var dependencies map[string]json.RawMessage
		if json.Unmarshal(raw, &dependencies) != nil || dependencies == nil {
			return "", false, errors.New("invalid DSH profile dependencies")
		}
		if raw, exists := dependencies[dshBundlePackage]; exists {
			if json.Unmarshal(raw, &spec) != nil || strings.TrimSpace(spec) == "" || len(spec) > 4096 {
				return "", false, errors.New("invalid DSH dependency")
			}
		}
	}
	var dsh, profile map[string]json.RawMessage
	if raw, exists := fields["dsh"]; !exists {
		return spec, false, nil
	} else if json.Unmarshal(raw, &dsh) != nil || dsh == nil {
		return "", false, errors.New("invalid DSH profile selection")
	}
	if raw, exists := dsh["profile"]; !exists {
		return spec, false, nil
	} else if json.Unmarshal(raw, &profile) != nil || profile == nil {
		return "", false, errors.New("invalid DSH profile selection")
	}
	if raw, exists := profile["bundles"]; exists {
		var bundles []json.RawMessage
		if json.Unmarshal(raw, &bundles) != nil || bundles == nil || len(bundles) > 256 {
			return "", false, errors.New("invalid DSH bundle selection")
		}
		for _, raw := range bundles {
			var name string
			if json.Unmarshal(raw, &name) == nil && name == dshBundlePackage {
				return spec, true, nil
			}
		}
	}
	return spec, false, nil
}

func inspectDSHProfile(row ToolInstall, profile string, options Options, current Runtime) ToolInstall {
	// DSH owns one selected global profile even for a project status query.
	profile = toolHome("dsh", "global", options.Root, options.Homes, options.Environment)
	row.Mode, row.HookMode = "cordis-bundle", "none"
	row.HooksState, row.RuntimeState = "not-applicable", "inactive"
	row.PluginState, row.State = "missing", "missing"
	row.RegistrationState, row.ActivationState = "profile-missing", "unknown"
	row.DegradedReason, row.PackageFingerprint = "", ""
	row.Path, row.InstallRoot = profile, profile
	row.Skills = []SkillInstall{}
	row.Source = SourceBinding{Platform: "dsh", Scope: row.Scope, Kind: "cordis-bundle"}
	if row.Observation.Status == "" {
		row.Observation.Status = "not-observed"
	}
	conflict := func(reason string) ToolInstall {
		row.State, row.PluginState, row.RegistrationState = "conflict", "conflict", "conflict"
		row.DegradedReason = reason
		return row
	}
	canonicalProfile, err := installregistry.NormalizePath(profile, options.Homes.UserHome)
	if err != nil {
		return conflict("dsh-profile-locator-invalid")
	}
	profile = canonicalProfile
	row.Path, row.InstallRoot = profile, profile
	var raw []byte
	if options.DSHLooseSkills {
		err = fs.ErrNotExist
	} else {
		raw, err = readAbsolute(filepath.Join(profile, "package.json"), options.Homes.UserHome, 1024*1024)
	}
	if absent(err) {
		// A native profile and the one global lifecycle fallback are separate
		// surfaces. Selecting a missing profile must not hide an existing
		// fallback from status or existing-only update planning.
		home := envPath(options.Environment, "DSH_HOME", filepath.Join(options.Homes.UserHome, ".dsh"), options.Homes.UserHome)
		home, err := installregistry.NormalizePath(home, options.Homes.UserHome)
		if err != nil {
			return conflict("dsh-fallback-locator-invalid")
		}
		fallback := filepath.Join(home, "skills")
		skills, state, fingerprint := skillPackage(fallback, options.Homes.UserHome)
		if state != "missing" {
			row.Mode, row.RuntimeState = "skills-only", "skills-only"
			row.InstallRoot, row.Path = fallback, filepath.Join(fallback, "tenetora")
			row.Skills, row.State, row.PackageFingerprint = skills, state, fingerprint
			version := ""
			for _, skill := range skills {
				if skill.Version != "" {
					version = skill.Version
					break
				}
			}
			row.Source = SourceBinding{Platform: "dsh", Scope: row.Scope, Kind: "skills-only", Present: true, Version: version, Fingerprint: fingerprint, Locator: fallback}
		}
		return row
	}
	if err != nil {
		return conflict("dsh-profile-unreadable")
	}
	var fields map[string]json.RawMessage
	if strictjson.Decode(raw, &fields) != nil || fields == nil {
		return conflict("dsh-profile-invalid")
	}
	spec, listed, err := dshProfileSelection(fields)
	if err != nil {
		return conflict("dsh-profile-selection-invalid")
	}
	patch, patchErr := readAbsolute(filepath.Join(profile, "cordis.patch.yml"), options.Homes.UserHome, 512*1024)
	if patchErr != nil && !absent(patchErr) {
		return conflict("dsh-profile-patch-unreadable")
	}
	sideLoaded, patchPath, err := dshManagedPatch(patch, profile, options.Homes.UserHome)
	if err != nil {
		return conflict("dsh-profile-patch-invalid")
	}
	row.RegistrationState, row.ActivationState = "missing", "disabled"
	if listed {
		row.RegistrationState = "profile-bundle"
	} else if sideLoaded {
		row.RegistrationState = "profile-patch"
	} else if spec != "" {
		row.RegistrationState, row.State = "profile-dependency", "disabled"
	}
	bundle := ""
	if strings.HasPrefix(spec, "link:") || strings.HasPrefix(spec, "file:") {
		value := strings.TrimSpace(strings.SplitN(spec, ":", 2)[1])
		if strings.HasPrefix(spec, "file://") {
			value = spec
		}
		bundle, err = dshLocalPath(value, profile, options.Homes.UserHome)
		if err != nil {
			return conflict("dsh-dependency-locator-invalid")
		}
	} else if sideLoaded {
		// An explicit profile row is the SDK's selected module. An installed
		// but unselected node_modules package must not shadow that source.
		bundle = patchPath
	} else {
		candidate := filepath.Join(profile, "node_modules/@lcgyl/tenetora-dsh")
		if ordinaryDirectory(candidate, options.Homes.UserHome) {
			bundle = candidate
		}
	}
	if bundle == "" {
		if listed {
			row.RegistrationState = "dependency-missing"
		}
		return row
	}
	row.Path = bundle
	manifest, err := readAbsolute(filepath.Join(bundle, "package.json"), options.Homes.UserHome, 1024*1024)
	if absent(err) {
		return row
	}
	if err != nil {
		return conflict("dsh-bundle-unreadable")
	}
	var packageFields map[string]json.RawMessage
	if strictjson.Decode(manifest, &packageFields) != nil || packageFields == nil || stringField(packageFields, "name") != dshBundlePackage {
		return conflict("dsh-bundle-manifest-invalid")
	}
	version := stringField(packageFields, "version")
	if len(version) > 128 || !versionPattern.MatchString(version) {
		return conflict("dsh-bundle-version-invalid")
	}
	row.PluginState = "present"
	row.Source = SourceBinding{Platform: "dsh", Scope: row.Scope, Kind: "cordis-bundle", Present: true, Version: version, Fingerprint: sourceTupleFingerprint([]byte("dsh"), []byte(profile), []byte(bundle), raw, patch, manifest), Locator: bundle}
	row.PackageFingerprint = digest(manifest)
	if inspectMaterializedDSH(&row, packageFields, options, current) {
		return row
	}
	if row.RegistrationState == "profile-dependency" {
		return row
	}
	expected := current.Version
	if expected == "" {
		expected = buildinfo.Version
	}
	row.State = "ok"
	if version != expected {
		row.State = "stale"
	}
	if listed || sideLoaded {
		row.ActivationState = "enabled"
		row.RuntimeState = "configured-partial"
		// T41 supplies the Go bundle process producer. Profile selection is a
		// configuration fact, without current-Go execution/trust provenance.
		row.DegradedReason = "go-bundle-runtime-source-contract-unavailable"
	}
	return row
}
