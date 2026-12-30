package clipath

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

func shellKind(shell string) string {
	switch strings.ToLower(filepath.Base(shell)) {
	case "fish":
		return "fish"
	case "bash", "sh":
		return "bash"
	default:
		return "zsh"
	}
}
func profileRelative(kind string) string {
	if kind == "fish" {
		return ".config/fish/config.fish"
	}
	if kind == "bash" {
		return ".bashrc"
	}
	return ".zshrc"
}
func shellQuote(value, kind string) string {
	if kind == "fish" {
		return "'" + strings.ReplaceAll(strings.ReplaceAll(value, "\\", "\\\\"), "'", "\\'") + "'"
	}
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}
func managedBlock(bin, kind, eol string) []byte {
	command := "export PATH=" + shellQuote(bin, kind) + ":\"$PATH\""
	if kind == "fish" {
		command = "set -gx PATH " + shellQuote(bin, kind) + " $PATH"
	}
	return []byte(StartMarker + eol + command + eol + EndMarker)
}

// replaceBlock preserves every byte outside the exact standalone marker lines,
// including CRLF and trailing spaces. Marker fragments are never an ownership
// grant over arbitrary surrounding shell text.
func replaceBlock(raw []byte, bin, kind string) ([]byte, error) {
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return nil, errors.New("shell profile is not bounded UTF-8 text")
	}
	startCount, endCount := bytes.Count(raw, []byte(StartMarker)), bytes.Count(raw, []byte(EndMarker))
	if startCount != endCount || startCount > 1 {
		return nil, errors.New("shell profile contains duplicate or damaged Tenetora PATH markers")
	}
	eol := "\n"
	if bytes.Contains(raw, []byte("\r\n")) {
		eol = "\r\n"
	}
	block := managedBlock(bin, kind, eol)
	if startCount == 0 {
		out := bytes.Clone(raw)
		if len(out) > 0 && !bytes.HasSuffix(out, []byte("\n")) {
			out = append(out, []byte(eol)...)
		}
		out = append(out, block...)
		out = append(out, []byte(eol)...)
		return out, nil
	}
	start, end := bytes.Index(raw, []byte(StartMarker)), bytes.Index(raw, []byte(EndMarker))
	standalone := func(at int, marker string) bool {
		if at > 0 && raw[at-1] != '\n' {
			return false
		}
		tail := at + len(marker)
		return tail == len(raw) || raw[tail] == '\n' || raw[tail] == '\r' && tail+1 < len(raw) && raw[tail+1] == '\n'
	}
	if end < start || !standalone(start, StartMarker) || !standalone(end, EndMarker) {
		return nil, errors.New("shell profile contains a damaged Tenetora PATH marker")
	}
	out := append(bytes.Clone(raw[:start]), block...)
	out = append(out, raw[end+len(EndMarker):]...)
	return out, nil
}
