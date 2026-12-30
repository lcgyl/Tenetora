package environmentstatus

import (
	"path/filepath"
	"strings"
	"unicode"
)

// A private metadata query does not need Git's include mechanism. Standard
// SDK clones use ordinary core/remote sections; keep their opaque bytes, but
// refuse includes and syntax outside this bounded single-line grammar rather
// than treating an unrecognized header/value as harmless.
func codexGitConfigStaysPrivate(raw []byte, root string) bool {
	if len(raw) > codexQueryMaxBytes || strings.IndexByte(string(raw), 0) >= 0 {
		return false
	}
	section, subsection := "", false
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line, ok := codexGitSingleLine(rawLine)
		if !ok {
			return false
		}
		if line == "" {
			continue
		}
		if line[0] == '[' {
			section, subsection, ok = codexGitHeader(line)
			if !ok || section == "include" || section == "includeif" {
				return false
			}
			continue
		}
		if section == "" {
			return false
		}
		key, value, assigned := strings.Cut(line, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		if !codexGitVariable(key) {
			return false
		}
		if !assigned {
			value = ""
		}
		decoded, ok := codexGitValue(value)
		if !ok {
			return false
		}
		if section == "extensions" && !subsection && key == "worktreeconfig" {
			return false // a second worktree config is outside this one-file contract
		}
		if section != "core" || subsection || key != "worktree" && key != "hookspath" {
			continue
		}
		if decoded == "" || filepath.IsAbs(decoded) || filepath.VolumeName(decoded) != "" || strings.HasPrefix(decoded, "/") || strings.HasPrefix(decoded, "\\") || strings.HasPrefix(decoded, "~") || strings.HasPrefix(decoded, "%(") {
			return false
		}
		for _, char := range decoded {
			if unicode.IsControl(char) {
				return false
			}
		}
		base := filepath.Join(root, ".git")
		if key == "hookspath" {
			base = root
		}
		selected := filepath.Clean(filepath.Join(base, decoded))
		relative, err := filepath.Rel(root, selected)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return false
		}
	}
	return true
}

// Git's # and ; comments begin only outside quotes. A physical continuation
// or open quote is deliberately unsupported, including when otherwise valid:
// accepting it would require interpreting a different logical line.
func codexGitSingleLine(raw string) (string, bool) {
	quoted, escaped := false, false
	for index := 0; index < len(raw); index++ {
		char := raw[index]
		if escaped {
			escaped = false
			continue
		}
		if char == '\\' {
			escaped = true
			continue
		}
		if char == '"' {
			quoted = !quoted
			continue
		}
		if !quoted && (char == '#' || char == ';') {
			return strings.TrimSpace(raw[:index]), true
		}
	}
	if quoted || escaped {
		return "", false
	}
	return strings.TrimSpace(raw), true
}

func codexGitHeader(line string) (string, bool, bool) {
	if len(line) < 3 || line[len(line)-1] != ']' {
		return "", false, false
	}
	inner := strings.TrimSpace(line[1 : len(line)-1])
	end := 0
	for end < len(inner) && inner[end] != ' ' && inner[end] != '\t' && inner[end] != '"' {
		end++
	}
	if end == 0 {
		return "", false, false
	}
	name := inner[:end]
	for _, char := range name {
		if !(char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-' || char == '.') {
			return "", false, false
		}
	}
	section, suffix, dotted := strings.Cut(name, ".")
	if section == "" || dotted && suffix == "" {
		return "", false, false
	}
	rest := strings.TrimSpace(inner[end:])
	if rest == "" {
		return strings.ToLower(section), dotted, true
	}
	if dotted || rest[0] != '"' {
		return "", false, false
	}
	escaped, closing := false, -1
	for index := 1; index < len(rest); index++ {
		if escaped {
			escaped = false
			continue
		}
		if rest[index] == '\\' {
			escaped = true
		} else if rest[index] == '"' {
			closing = index
			break
		}
	}
	if closing < 0 || strings.TrimSpace(rest[closing+1:]) != "" {
		return "", false, false
	}
	if _, ok := codexGitValue(rest[:closing+1]); !ok {
		return "", false, false
	}
	return strings.ToLower(section), true, true
}

func codexGitVariable(key string) bool {
	if key == "" || key[0] < 'a' || key[0] > 'z' {
		return false
	}
	for _, char := range key {
		if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-') {
			return false
		}
	}
	return true
}

// Quoted and unquoted fragments concatenate in Git values. Preserve quoted
// whitespace and the documented escapes; discard only whitespace outside the
// value at its boundaries. No raw spelling is used for path confinement.
func codexGitValue(raw string) (string, bool) {
	var out, pending strings.Builder
	quoted := false
	write := func(char byte) {
		if out.Len() > 0 {
			out.WriteString(pending.String())
		}
		pending.Reset()
		out.WriteByte(char)
	}
	for index := 0; index < len(raw); index++ {
		char := raw[index]
		if char == '"' {
			quoted = !quoted
			continue
		}
		if char == '\\' {
			index++
			if index >= len(raw) {
				return "", false
			}
			switch raw[index] {
			case '\\', '"':
				char = raw[index]
			case 'n':
				char = '\n'
			case 't':
				char = '\t'
			case 'b':
				char = '\b'
			default:
				return "", false
			}
			write(char)
			continue
		}
		if !quoted && (char == ' ' || char == '\t' || char == '\r') {
			pending.WriteByte(char)
			continue
		}
		write(char)
	}
	return out.String(), !quoted
}
