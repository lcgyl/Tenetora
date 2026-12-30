package environmentstatus

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unicode"
)

// SDKEnvironmentValue retains POSIX key semantics and Windows' case-insensitive
// environment keys. A selected path/value is data, not ownership authority.
func SDKEnvironmentValue(env map[string]string, key string) string {
	return sdkEnvironmentValue(env, key, runtime.GOOS == "windows")
}
func sdkEnvironmentValue(env map[string]string, key string, windows bool) string {
	if !windows {
		return env[key]
	}
	// A Windows environment cannot contain distinct case-only keys. For an
	// explicitly assembled map, choose one stable value for every caller case.
	if value, ok := env[strings.ToUpper(key)]; ok {
		return value
	}
	names := make([]string, 0, len(env))
	for name := range env {
		if strings.EqualFold(name, key) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) > 0 {
		return env[names[0]]
	}
	return ""
}
func windowsSDKPathList(value string) []string {
	result := []string{}
	quoted := false
	start := 0
	for i, c := range value {
		if c == '"' {
			quoted = !quoted
		}
		if c == ';' && !quoted {
			result = append(result, strings.ReplaceAll(value[start:i], `"`, ""))
			start = i + 1
		}
	}
	return append(result, strings.ReplaceAll(value[start:], `"`, ""))
}
func windowsSDKExtensions(value string) []string {
	if value == "" {
		value = ".COM;.EXE;.BAT;.CMD"
	}
	result := []string{}
	seen := map[string]bool{}
	for _, extension := range strings.Split(value, ";") {
		extension = strings.TrimSpace(extension)
		if len(extension) < 2 || extension[0] != '.' || strings.ContainsAny(extension, "/\\:") || strings.TrimRight(extension, " .") != extension {
			continue
		}
		invalid := false
		for _, c := range extension {
			if unicode.IsControl(c) {
				invalid = true
				break
			}
		}
		if invalid {
			continue
		}
		folded := strings.ToLower(extension)
		if seen[folded] {
			continue
		}
		seen[folded] = true
		result = append(result, extension)
	}
	return result
}

// ResolveSDKExecutable is the shared reader/writer SDK choice. Windows checks
// PATH directories, then PATHEXT order, without an implicit current directory
// or preferring an NPM Unix shell shim. POSIX keeps the original bare executable
// and0111 check. Leaf writers still resolve links and retain native metadata.
func ResolveSDKExecutable(name string, env map[string]string) string {
	return sdkExecutableForPlatform(name, env, runtime.GOOS == "windows")
}
func sdkExecutableForPlatform(name string, env map[string]string, windows bool) string {
	if name == "" || strings.ContainsAny(name, "/\\") {
		return ""
	}
	pathValue := sdkEnvironmentValue(env, "PATH", windows)
	directories := filepath.SplitList(pathValue)
	names := []string{name}
	if windows {
		directories = windowsSDKPathList(pathValue)
		extensions := windowsSDKExtensions(sdkEnvironmentValue(env, "PATHEXT", true))
		names = nil
		lower := strings.ToLower(name)
		hasExtension := false
		for _, extension := range extensions {
			if strings.HasSuffix(lower, strings.ToLower(extension)) {
				hasExtension = true
				break
			}
		}
		if hasExtension {
			names = []string{name}
		} else {
			for _, extension := range extensions {
				names = append(names, name+extension)
			}
		}
	}
	for _, directory := range directories {
		if directory == "" {
			continue
		}
		for _, base := range names {
			path := filepath.Join(directory, base)
			info, err := os.Stat(path)
			if err == nil && info.Mode().IsRegular() && (windows || info.Mode().Perm()&0111 != 0) {
				return path
			}
		}
	}
	return ""
}

// Private SDK HOME overrides cannot leave a differently-cased Windows alias
// behind and let map iteration select the original profile accidentally.
func setSDKEnvironmentValue(env map[string]string, key, value string) {
	if runtime.GOOS == "windows" {
		for name := range env {
			if strings.EqualFold(name, key) {
				delete(env, name)
			}
		}
	}
	env[key] = value
}
