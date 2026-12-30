package verification

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// The original Windows wrapper uses subprocess.list2cmdline. This is its
// inner argv formatter, not a general CMD escaping function. Validation below
// admits only the domain whose complete tokens CMD can retain unchanged.
func windowsList2Cmdline(argv []string) string {
	return windowsFormatCommand(argv, false)
}

func windowsArgumentQuoted(arg string, batch bool) bool {
	return arg == "" || strings.ContainsAny(arg, " \t") || batch && strings.ContainsAny(arg, "&|<>^()!")
}

func windowsFormatCommand(argv []string, batch bool) string {
	var result strings.Builder
	for n, arg := range argv {
		if n > 0 {
			result.WriteByte(' ')
		}
		quote := windowsArgumentQuoted(arg, batch)
		if quote {
			result.WriteByte('"')
		}
		slashes := 0
		for _, c := range arg {
			switch c {
			case '\\':
				slashes++
			case '"':
				result.WriteString(strings.Repeat("\\", slashes*2+1))
				result.WriteByte('"')
				slashes = 0
			default:
				result.WriteString(strings.Repeat("\\", slashes))
				slashes = 0
				result.WriteRune(c)
			}
		}
		result.WriteString(strings.Repeat("\\", slashes))
		if quote {
			result.WriteString(strings.Repeat("\\", slashes))
			result.WriteByte('"')
		}
	}
	return result.String()
}

type windowsScriptInvocation struct {
	processor   string
	args        []string
	commandLine string
}

func windowsCommandEnvValue(env []string, key string) string {
	value := ""
	for _, item := range env {
		if name, v, ok := strings.Cut(item, "="); ok && strings.EqualFold(name, key) {
			value = v
		}
	}
	return value
}
func windowsDriveAbsolute(name string) bool {
	return len(name) >= 3 && ((name[0] >= 'A' && name[0] <= 'Z') || (name[0] >= 'a' && name[0] <= 'z')) && name[1] == ':' && (name[2] == '\\' || name[2] == '/')
}
func windowsCommandBase(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	if n := strings.LastIndexByte(name, '/'); n >= 0 {
		return name[n+1:]
	}
	return name
}
func windowsUNCFile(name string) bool {
	if !strings.HasPrefix(name, "\\\\") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(name, "\\\\"), "\\")
	if len(parts) < 3 {
		return false
	}
	switch strings.ToLower(parts[1]) {
	case "ipc$", "pipe", "mailslot":
		return false
	}
	for _, part := range parts {
		if part == "" || strings.TrimRight(part, ". ") != part || strings.ContainsAny(part, "<>:\"|?*") {
			return false
		}
	}
	return true
}
func windowsCommandArgument(arg string) error {
	if !utf8.ValidString(arg) {
		return errors.New("invalid Unicode")
	}
	for _, c := range arg {
		if unicode.IsControl(c) && c != '\t' {
			return errors.New("control character")
		}
	}
	// CMD expands %NAME% before the selected batch runs. That expansion is the
	// frozen Python 0.4.3 behaviour this adapter must match: a literal 100%
	// stays literal, while a paired name expands (and may split on spaces).
	return nil
}
func windowsFormattedCommandUnits(arg string) int {
	return windowsArgumentUnits(arg, false)
}

func windowsArgumentUnits(arg string, batch bool) int {
	units := 0
	for _, c := range arg {
		units += utf16.RuneLen(c)
		if units > 8191 {
			return units
		}
	}
	if windowsArgumentQuoted(arg, batch) {
		units += 2
		for i := len(arg) - 1; i >= 0 && arg[i] == '\\'; i-- {
			units++
		}
	}
	return units
}
func prepareWindowsScriptInvocation(script string, args []string, cwd string, env []string, fallback string) (windowsScriptInvocation, error) {
	reject := func(reason string) (windowsScriptInvocation, error) {
		return windowsScriptInvocation{}, fmt.Errorf("Windows command-processor invocation is not implemented for %s", reason)
	}
	base := strings.ToLower(windowsCommandBase(script))
	if !strings.HasSuffix(base, ".cmd") && !strings.HasSuffix(base, ".bat") {
		return reject("a non-batch selected script")
	}
	// A UNC working directory is not rejected: the frozen Python 0.4.3 adapter
	// lets cmd.exe warn and fall back to the Windows directory, and the child
	// argv is still preserved. Match that contract rather than refusing.
	uncCwd := strings.HasPrefix(cwd, `\\`) || strings.HasPrefix(cwd, "//")
	scriptPath := strings.ReplaceAll(script, "/", "\\")
	if strings.HasPrefix(scriptPath, "\\\\") {
		// CMD can run a batch file on an SMB share from a local or UNC cwd.
		if !windowsUNCFile(scriptPath) {
			return reject("a non-file UNC script")
		}
		script = scriptPath
	} else if !windowsDriveAbsolute(script) {
		relative := strings.ReplaceAll(script, "/", `\`)
		if !windowsDriveAbsolute(cwd) && !uncCwd || strings.HasPrefix(relative, `\`) ||
			strings.Contains(relative, ":") || !strings.Contains(relative, `\`) {
			return reject("an unanchored selected script")
		}
		// Resolve an explicit path against the child's working directory
		// before building the CMD invocation.
		directory := strings.ReplaceAll(cwd, "/", `\`)
		script = strings.TrimRight(directory, `\`) + `\` + strings.TrimPrefix(relative, `.\`)
	}
	if len(args) > 8191 {
		return reject("an argument vector exceeding CMD's length limit")
	}
	argv := append([]string{script}, args...)
	for _, arg := range argv {
		if err := windowsCommandArgument(arg); err != nil {
			return reject(err.Error())
		}
	}
	processor := windowsCommandEnvValue(env, "ComSpec")
	if processor == "" {
		processor = fallback
	}
	if !windowsDriveAbsolute(processor) || !strings.EqualFold(windowsCommandBase(processor), "cmd.exe") {
		return reject("a nonabsolute or non-CMD ComSpec")
	}
	if err := windowsCommandArgument(processor); err != nil {
		return reject("ComSpec " + err.Error())
	}
	units := windowsFormattedCommandUnits(processor) + len(` /d /v:off /s /c ""`)
	for n, arg := range argv {
		if n > 0 {
			units++
		}
		units += windowsArgumentUnits(arg, true)
		if units > 8191 {
			return reject("a command exceeding CMD's UTF-16 length limit")
		}
	}
	inner := windowsFormatCommand(argv, true)
	// /s removes exactly this outer quote pair. The inner tokens are the
	// original formatter output; no CALL, percent transport or extra parse is
	// added. This raw Win32 command line avoids CRT-requoting the /c payload.
	raw := windowsList2Cmdline([]string{processor}) + ` /d /v:off /s /c "` + inner + `"`
	if len(utf16.Encode([]rune(raw))) > 8191 {
		return reject("a command exceeding CMD's UTF-16 length limit")
	}
	return windowsScriptInvocation{processor: processor, args: []string{processor, "/d", "/v:off", "/s", "/c", inner}, commandLine: raw}, nil
}
