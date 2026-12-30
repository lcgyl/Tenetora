package dshintegration

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const MaxProfileBytes = 1024 * 1024
const MaxPatchBytes = 512 * 1024
const PatchStart = "# --- tenetora-dsh managed (do not edit) ---"
const PatchEnd = "# --- end tenetora-dsh managed ---"
const PatchFormat = "tenetora-go-dsh-profile-patch-v1"

var ErrProfile = errors.New("DSH profile cannot be projected safely")

// ProfileSelection is configuration evidence only. An already selected
// package must not also receive a side-loaded patch row. Its dependency is a
// locator, never proof that the dependency or profile belongs to Tenetora.
type ProfileSelection struct {
	Dependency     string
	BundleSelected bool
}

func InspectProfile(raw []byte) (ProfileSelection, error) {
	var root map[string]json.RawMessage
	if len(raw) == 0 || strictjson.DecodeBounded(raw, &root, MaxProfileBytes) != nil || root == nil {
		return ProfileSelection{}, ErrProfile
	}
	var result ProfileSelection
	if raw, ok := root["dependencies"]; ok {
		var dependencies map[string]json.RawMessage
		if strictjson.Decode(raw, &dependencies) != nil || dependencies == nil {
			return result, ErrProfile
		}
		if raw, ok := dependencies[PackageName]; ok {
			if json.Unmarshal(raw, &result.Dependency) != nil || !boundedText(result.Dependency) {
				return result, ErrProfile
			}
		}
	}
	for _, key := range []string{"dsh", "profile"} {
		raw, ok := root[key]
		if !ok {
			return result, nil
		}
		var nested map[string]json.RawMessage
		if strictjson.Decode(raw, &nested) != nil || nested == nil {
			return result, ErrProfile
		}
		root = nested
	}
	if raw, ok := root["bundles"]; ok {
		var bundles []json.RawMessage
		if strictjson.Decode(raw, &bundles) != nil || bundles == nil || len(bundles) > 256 {
			return result, ErrProfile
		}
		for _, raw := range bundles {
			var name string
			if json.Unmarshal(raw, &name) == nil && name == PackageName {
				if result.BundleSelected {
					return result, ErrProfile
				}
				result.BundleSelected = true
			}
		}
	}
	return result, nil
}

type patchProjection struct {
	Format string `json:"format"`
	Name   string `json:"name"`
	CLI    string `json:"cli"`
}

func boundedText(value string) bool {
	if strings.TrimSpace(value) == "" || len(value) > 4096 || !utf8.ValidString(value) {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return false
		}
	}
	return true
}

func localSpecifier(value string) bool {
	if !boundedText(value) {
		return false
	}
	if strings.HasPrefix(value, "./") || strings.HasPrefix(value, "../") {
		return !strings.Contains(value, "\\")
	}
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "file" && parsed.User == nil && parsed.Opaque == "" && parsed.RawQuery == "" && parsed.Fragment == "" && (parsed.Host == "" || parsed.Host == "localhost") && strings.HasPrefix(parsed.Path, "/")
}

// PatchProjection binds a local ESM bundle locator and the direct native argv
// executable. It does not resolve or inspect either path.
func PatchProjection(bundleSpecifier, runtimeHome, osName string) ([]byte, error) {
	command, err := nativeCommand(runtimeHome, osName)
	if err != nil || !localSpecifier(bundleSpecifier) {
		return nil, ErrProfile
	}
	return json.Marshal(patchProjection{Format: PatchFormat, Name: bundleSpecifier, CLI: command})
}

func decodePatchProjection(raw []byte) (patchProjection, error) {
	var p patchProjection
	if strictjson.DecodeBounded(raw, &p, 16*1024) != nil || p.Format != PatchFormat || !localSpecifier(p.Name) || !boundedText(p.CLI) {
		return p, ErrProfile
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, raw) {
		return p, ErrProfile
	}
	// Accept the three supported absolute native locator shapes. Projection
	// consumers still compare the exact expected runtime-specific projection.
	if !strings.HasPrefix(p.CLI, "/") && !(len(p.CLI) > 2 && p.CLI[1] == ':' && (p.CLI[2] == '\\' || p.CLI[2] == '/')) && !strings.HasPrefix(p.CLI, `\\`) {
		return p, ErrProfile
	}
	return p, nil
}

type patchParts struct {
	lines                     [][]byte
	start, end, name, command int
	projection                []byte
	foreign                   string
}

func patchForeign(before, after, config []byte) string {
	// Preserve where foreign bytes occur: moving a row from configuration to
	// the surrounding patch must not retain the same foreign fingerprint.
	raw, _ := json.Marshal(struct{ Before, After, Config []byte }{before, after, config})
	return contentSHA(raw)
}

func patchAppendPrefix(raw []byte) []byte {
	if value := strings.TrimSpace(string(raw)); value == "" || value == "[]" {
		return nil
	}
	// A retired managed layer may retain user comments around the neutral
	// empty array. Remove only that standalone array marker before appending
	// a block sequence; keep the comment/whitespace bytes in their positions.
	var comments []byte
	neutral := false
	for _, line := range bytes.SplitAfter(raw, []byte("\n")) {
		text := bytes.TrimSpace(line)
		if len(text) == 0 || bytes.HasPrefix(text, []byte("#")) {
			comments = append(comments, line...)
		} else if bytes.Equal(text, []byte("[]")) && !neutral {
			neutral = true
		} else {
			neutral = false
			break
		}
	}
	if neutral {
		raw = comments
	}
	prefix := bytes.Clone(raw)
	if !bytes.HasSuffix(prefix, []byte("\n")) {
		prefix = append(prefix, '\n')
	}
	return prefix
}

func patchScalar(value string) (string, error) {
	value = strings.TrimSpace(value)
	var result string
	if strings.HasPrefix(value, `"`) {
		if json.Unmarshal([]byte(value), &result) != nil {
			return "", ErrProfile
		}
	} else if strings.HasPrefix(value, "'") {
		if len(value) < 2 || !strings.HasSuffix(value, "'") {
			return "", ErrProfile
		}
		inner := value[1 : len(value)-1]
		if strings.Contains(strings.ReplaceAll(inner, "''", ""), "'") {
			return "", ErrProfile
		}
		result = strings.ReplaceAll(inner, "''", "'")
	} else {
		if strings.ContainsAny(value, "\"'{}[]&*!|>#`") || strings.Contains(value, " #") {
			return "", ErrProfile
		}
		result = value
	}
	if !boundedText(result) {
		return "", ErrProfile
	}
	return result, nil
}

func splitPatch(raw []byte) (patchParts, error) {
	p := patchParts{start: -1, end: -1, name: -1, command: -1}
	if len(raw) > MaxPatchBytes || !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return p, ErrProfile
	}
	p.lines = bytes.SplitAfter(raw, []byte("\n"))
	lineText := func(line []byte) string { return strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r") }
	for i, line := range p.lines {
		text := lineText(line)
		for _, c := range text {
			if unicode.IsControl(c) && c != '\t' || c == '\u2028' || c == '\u2029' {
				return p, ErrProfile
			}
		}
		switch text {
		case PatchStart:
			if p.start >= 0 {
				return p, ErrProfile
			}
			p.start = i
		case PatchEnd:
			if p.end >= 0 {
				return p, ErrProfile
			}
			p.end = i
		}
	}
	if p.start == -1 && p.end == -1 {
		// The producer appends its new block after the existing patch. Bind
		// foreign bytes to that Before position, including a needed newline
		// separator. The writer still binds the exact original full document.
		p.foreign = patchForeign(patchAppendPrefix(raw), nil, nil)
		return p, nil
	}
	if p.start < 0 || p.end <= p.start || p.end-p.start > 128 {
		return p, ErrProfile
	}
	var name, command string
	insert, id, config := false, false, false
	var opaque, before, after []byte
	for i, line := range p.lines {
		text := lineText(line)
		if i < p.start || i > p.end {
			if i < p.start {
				before = append(before, line...)
			} else {
				after = append(after, line...)
			}
			continue
		}
		if i == p.start || i == p.end {
			continue
		}
		switch {
		case text == "- insert:":
			if insert || id || config {
				return p, ErrProfile
			}
			insert = true
		case text == "    - id: tenetora-dsh":
			if !insert || id || config {
				return p, ErrProfile
			}
			id = true
		case strings.HasPrefix(text, "      name:"):
			if !id || config || p.name >= 0 {
				return p, ErrProfile
			}
			var err error
			name, err = patchScalar(strings.TrimPrefix(text, "      name:"))
			if err != nil {
				return p, err
			}
			p.name = i
		case text == "      config:":
			if p.name < 0 || config {
				return p, ErrProfile
			}
			config = true
		case strings.HasPrefix(text, "        cli:"):
			if !config || p.command >= 0 {
				return p, ErrProfile
			}
			var err error
			command, err = patchScalar(strings.TrimPrefix(text, "        cli:"))
			if err != nil {
				return p, err
			}
			p.command = i
		default:
			trimmed := strings.TrimSpace(text)
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") && (!config || !strings.HasPrefix(text, "        ") || strings.HasPrefix(trimmed, "- id:") || strings.HasPrefix(trimmed, "name:") || strings.HasPrefix(trimmed, "cli:") || strings.HasPrefix(trimmed, "<<:")) {
				return p, ErrProfile
			}
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") && strings.HasPrefix(text, "        ") && !strings.HasPrefix(text, "         ") {
				// This is an immediate config key. Reject quoted/ambiguous keys
				// and alternate spellings of the managed cli key before YAML
				// could interpret them as a duplicate override.
				key, _, ok := strings.Cut(trimmed, ":")
				if !ok || strings.TrimSpace(key) == "cli" || strings.TrimSpace(key) == "<<" {
					return p, ErrProfile
				}
				for _, c := range key {
					if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
						return p, ErrProfile
					}
				}
			}
			opaque = append(opaque, line...)
		}
	}
	if !insert || !id || !config || p.name < 0 || p.command < 0 || !localSpecifier(name) {
		return p, ErrProfile
	}
	var err error
	p.projection, err = json.Marshal(patchProjection{Format: PatchFormat, Name: name, CLI: command})
	if err != nil {
		return p, ErrProfile
	}
	if _, err = decodePatchProjection(p.projection); err != nil {
		return p, err
	}
	p.foreign = patchForeign(before, after, opaque)
	return p, nil
}

// SplitPatch authenticates only the producer's exact managed row grammar.
// The returned digest covers all surrounding bytes and unknown config fields.
// A matching projection is configuration evidence, never ownership evidence.
func SplitPatch(raw []byte) (managedJSON []byte, foreignSHA string, err error) {
	p, err := splitPatch(raw)
	if err != nil {
		return p.projection, p.foreign, err
	}
	// Invalid foreign YAML is left to full-document pre/postflight. For a valid
	// document, effective mount identities distinguish a real foreign row from
	// ordinary opaque config text containing the same id string.
	if document, parseErr := validatePatchDocument(raw); parseErr == nil {
		if err := validatePatchIdentities(raw, document, "", ""); err != nil {
			return nil, "", err
		}
	}
	return p.projection, p.foreign, nil
}

// MergePatch requires the caller's receipt-authenticated old projection.
// nil expectedManaged permits only an absent managed row, including on an
// otherwise byte-identical foreign row. Unknown config and surrounding bytes
// remain unchanged; filesystem modes and Before proofs belong to the writer.
func MergePatch(raw, expectedManaged, desiredManaged []byte) ([]byte, string, error) {
	if err := ValidatePatchDocument(raw); err != nil {
		return nil, "", err
	}
	desired, err := decodePatchProjection(desiredManaged)
	if err != nil {
		return nil, "", err
	}
	p, err := splitPatch(raw)
	if err != nil || !bytes.Equal(p.projection, expectedManaged) {
		return nil, "", ErrProfile
	}
	if expectedManaged != nil {
		if _, err := decodePatchProjection(expectedManaged); err != nil {
			return nil, "", err
		}
	}
	quote := func(value string) string { raw, _ := json.Marshal(value); return string(raw) }
	var merged []byte
	if p.start < 0 {
		merged = patchAppendPrefix(raw)
		merged = append(merged, []byte(PatchStart+"\n- insert:\n    - id: tenetora-dsh\n      name: "+quote(desired.Name)+"\n      config:\n        cli: "+quote(desired.CLI)+"\n"+PatchEnd+"\n")...)
	} else {
		for i, line := range p.lines {
			if i == p.name || i == p.command {
				ending := ""
				if bytes.HasSuffix(line, []byte("\r\n")) {
					ending = "\r\n"
				} else if bytes.HasSuffix(line, []byte("\n")) {
					ending = "\n"
				}
				text := "      name: " + quote(desired.Name)
				if i == p.command {
					text = "        cli: " + quote(desired.CLI)
				}
				merged = append(merged, []byte(text+ending)...)
			} else {
				merged = append(merged, line...)
			}
		}
	}
	if err := ValidatePatchDocument(merged); err != nil {
		return nil, "", err
	}
	check, err := splitPatch(merged)
	if err != nil || !bytes.Equal(check.projection, desiredManaged) || check.foreign != p.foreign {
		return nil, "", ErrProfile
	}
	return merged, p.foreign, nil
}
