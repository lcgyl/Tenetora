package installownership

import (
	"context"
	"encoding/base64"
	"errors"
	"path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func (i *inspection) inspectLegacyPointers(sources []legacySource) error {
	if res := i.resources["source"]; res != nil && res.Kind == "directory" && res.Ownership != Redirected {
		_, err := i.walkLegacyExpected("source", map[string]string{"source": "directory", "source/tenetora": "link", "source/agent-harness": "link"}, nil)
		if err != nil {
			return err
		}
	}
	for _, name := range []string{"current", "source/tenetora", "source/agent-harness"} {
		res := i.resources[name]
		if res == nil || res.Kind != "link" || res.LinkTarget == "" {
			continue
		}
		for _, source := range sources {
			target := filepath.Join(i.report.Home, filepath.FromSlash(source.base))
			relative, err := filepath.Rel(filepath.Join(i.report.Home, filepath.FromSlash(path.Dir(name))), target)
			if err != nil || (res.LinkTarget != target && res.LinkTarget != relative) {
				continue
			}
			res.Ownership = LegacyUnverified // Only this proven relation may lift the link's protected default.
			i.claimLegacy(name, "legacy-source-pointer", source, "exact historical pointer relation to a complete release in this home verifies")
			break
		}
	}
	return nil
}

func (i *inspection) claimLegacy(name, role string, source legacySource, reason string) {
	res := i.resources[name]
	if res == nil {
		return
	}
	if !source.eligible {
		res.Role, res.Ownership, res.Reason, res.BackupEligible, res.ReplaceEligible = role, SourceVerifiedUnclaimed, "historical source identity verifies but source/home ownership or platform fence does not", false, false
		return
	}
	i.ownLegacy(name, role, reason)
}

func (i *inspection) inspectLegacyRuntimeAndWrappers(sources []legacySource) error {
	expected := map[string]string{"runtime": "directory", "runtime/VERSION": "file", "runtime/python": "file", "runtime/hooks/VERSION": "file"}
	origins := map[string]map[string]legacySource{}
	add := func(name, digest string, source legacySource) {
		expected[name] = "file"
		if origins[name] == nil {
			origins[name] = map[string]legacySource{}
		}
		if previous, exists := origins[name][digest]; !exists || source.eligible && !previous.eligible {
			origins[name][digest] = source
		}
		for parent := path.Dir(name); parent != "runtime"; parent = path.Dir(parent) {
			expected[parent] = "directory"
		}
	}
	hookFiles := map[string]bool{"run-hook": true, "run-hook.cmd": true, "tenetora_hook.py": true, "hook_timing.py": true, "platform-contracts.json": true}
	for _, source := range sources {
		for name, digest := range source.manifest.Hashes {
			if strings.HasPrefix(name, "skills/tenetora/cli/") {
				add("runtime/cli/"+strings.TrimPrefix(name, "skills/tenetora/cli/"), digest, source)
			}
			if strings.HasPrefix(name, "skills/tenetora/") {
				add("runtime/"+name, digest, source)
			}
			if strings.HasPrefix(name, "hooks/") && hookFiles[strings.TrimPrefix(name, "hooks/")] {
				add("runtime/"+name, digest, source)
			}
		}
		for _, newline := range []string{"\n", "\r\n"} {
			add("runtime/VERSION", hash([]byte(source.manifest.Version+newline)), source)
			add("runtime/hooks/VERSION", hash([]byte(source.manifest.Version+newline)), source)
		}
	}
	runtime := i.resources["runtime"]
	if runtime != nil && runtime.Kind == "directory" && runtime.Ownership != Redirected {
		consume := func(name string) (bool, error) {
			keepSmall := name == "runtime/python" || name == "runtime/VERSION" || name == "runtime/hooks/VERSION"
			limit := int64(64 * 1024 * 1024)
			if keepSmall {
				limit = 4096
			}
			data, version, err := i.selectObservedLegacy(name, limit, keepSmall)
			if version != nil {
				_ = version.Close()
			}
			if errors.Is(err, safeio.ErrChanged) || errors.Is(err, context.Canceled) {
				return false, errors.Join(ErrChanged, err)
			}
			if err != nil {
				i.diagnose(name, "legacy-runtime-input-unreadable", "known historical runtime candidate could not be read safely; preserved")
				return false, nil
			}
			if name == "runtime/python" {
				return true, nil
			}
			if source, ok := origins[name][hash(data)]; ok {
				i.claimLegacy(name, "legacy-runtime-file", source, "exact historical source projection or generated VERSION bytes verify; this does not reactivate the old runtime")
			} else {
				i.fail(name, Modified, "legacy-runtime-content-mismatch", "historical runtime candidate differs from every verified local source projection")
			}
			return true, nil
		}
		if _, err := i.walkLegacyExpected("runtime", expected, consume); err != nil {
			return err
		}
	}
	python, pointerPresent, pointerValid := "", false, false
	if res := i.resources["runtime/python"]; res != nil {
		pointerPresent = true
		if raw, err := i.readLegacy("runtime/python", 4096); err == nil {
			python = strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
			pointerValid = validInterpreterParameter(python) && (string(raw) == python+"\n" || string(raw) == python+"\r\n")
		}
	}
	matchedPython := map[string]legacySource{}
	for _, name := range []string{"bin/tenetora", "bin/agent-harness", "bin/tenetora.cmd", "bin/agent-harness.cmd"} {
		res := i.resources[name]
		if res == nil || res.Kind != "file" || res.Ownership == Redirected {
			continue
		}
		raw, err := i.readLegacy(name, 64*1024)
		if err != nil {
			continue
		}
		for _, source := range sources {
			parameter, ok := matchLegacyWrapper(string(raw), i.report.Home, source.base, path.Base(name))
			if !ok {
				continue
			}
			if pointerPresent && (!pointerValid || parameter != python) {
				i.fail(name, Modified, "legacy-wrapper-python-mismatch", "complete historical wrapper disagrees with the recorded interpreter parameter; preserved")
				break
			}
			i.claimLegacy(name, "legacy-wrapper", source, "exact historical generated wrapper binds this home, command, interpreter parameter and verified release source; not execution authority")
			matchedPython[parameter] = source
			break
		}
	}
	if pointerPresent && pointerValid {
		if source, ok := matchedPython[python]; ok {
			i.claimLegacy("runtime/python", "legacy-generated-parameter", source, "canonical historical interpreter record agrees with an exact source-bound wrapper; external interpreter is neither opened nor owned")
		} else if version := i.resources["runtime/VERSION"]; version != nil && version.Ownership == OwnedLegacy {
			if data, err := i.readLegacy("runtime/VERSION", 4096); err == nil {
				for _, source := range sources {
					if strings.TrimSpace(string(data)) == source.manifest.Version {
						i.claimLegacy("runtime/python", "legacy-generated-parameter", source, "canonical historical interpreter parameter is bound to the independently verified runtime version; no interpreter access or execution")
						break
					}
				}
			}
		}
	}
	return i.ctx.Err()
}

func validInterpreterParameter(value string) bool {
	if value == "" || len(value) > 4096 || !utf8.ValidString(value) || !filepath.IsAbs(value) {
		return false
	}
	for _, ch := range value {
		if unicode.IsControl(ch) {
			return false
		}
	}
	return true
}

func legacyIsolatedCode(cli string) string {
	return "import base64,os,runpy,sys;sys.path.insert(0,os.fsdecode(base64.b64decode('" + base64.StdEncoding.EncodeToString([]byte(cli)) + "')));runpy.run_module('tenetora.cli',run_name='__main__')"
}

// legacyShellQuote is the exact shlex.quote transformation used by the
// historical renderer, not a shell parser and never an execution mechanism.
func legacyShellQuote(value string) string {
	if value == "" {
		return "''"
	}
	safe := true
	for _, ch := range value {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.ContainsRune("_@%+=:,./-", ch)) {
			safe = false
			break
		}
	}
	if safe {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func legacyUnquote(value string) (string, error) {
	decoded := value
	if strings.HasPrefix(value, "'") && strings.HasSuffix(value, "'") && len(value) >= 2 {
		decoded = strings.ReplaceAll(value[1:len(value)-1], "'\"'\"'", "'")
	}
	if legacyShellQuote(decoded) != value || !validInterpreterParameter(decoded) {
		return "", errors.New("noncanonical historical interpreter token")
	}
	return decoded, nil
}

func renderLegacyWrapper(home, source, command, python string) string {
	cli := filepath.Join(home, filepath.FromSlash(source), "skills", "tenetora", "cli")
	code := legacyIsolatedCode(cli)
	if strings.HasSuffix(command, ".cmd") {
		command = strings.TrimSuffix(command, ".cmd")
		return "@echo off\nif not defined TENETORA_HOME set \"TENETORA_HOME=" + home + "\"\nset \"TENETORA_INVOKED_AS=" + command + "\"\n\"" + strings.ReplaceAll(python, "%", "%%") + "\" -B -I -c \"" + code + "\" %*\n"
	}
	return "#!/bin/sh\nif [ -z \"${TENETORA_HOME:-}\" ]; then\n  TENETORA_HOME=" + legacyShellQuote(home) + "\n  export TENETORA_HOME\nfi\nTENETORA_INVOKED_AS=" + legacyShellQuote(command) + "\nexport TENETORA_INVOKED_AS\nexec " + legacyShellQuote(python) + " -B -I -c " + legacyShellQuote(code) + " \"$@\"\n"
}

func matchLegacyWrapper(raw, home, source, command string) (string, bool) {
	text := raw
	if strings.HasSuffix(command, ".cmd") {
		text = strings.ReplaceAll(text, "\r\n", "\n")
	}
	template := renderLegacyWrapper(home, source, command, "/tenetora-interpreter-selection")
	needle := legacyShellQuote("/tenetora-interpreter-selection")
	if strings.HasSuffix(command, ".cmd") {
		needle = "/tenetora-interpreter-selection"
	}
	index := strings.LastIndex(template, needle)
	if index < 0 {
		return "", false
	}
	prefix, suffix := template[:index], template[index+len(needle):]
	if !strings.HasPrefix(text, prefix) || !strings.HasSuffix(text, suffix) || len(text) < len(prefix)+len(suffix) {
		return "", false
	}
	parameter := text[len(prefix) : len(text)-len(suffix)]
	var err error
	if strings.HasSuffix(command, ".cmd") {
		parameter = strings.ReplaceAll(parameter, "%%", "%")
		if !validInterpreterParameter(parameter) {
			return "", false
		}
	} else {
		parameter, err = legacyUnquote(parameter)
		if err != nil {
			return "", false
		}
	}
	rendered := renderLegacyWrapper(home, source, command, parameter)
	if rendered != text {
		return "", false
	}
	if strings.HasSuffix(command, ".cmd") && raw != rendered && raw != strings.ReplaceAll(rendered, "\n", "\r\n") {
		return "", false
	}
	return parameter, true
}
