package dshintegration

import (
	"bytes"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// RetirePatch removes the receipt-matched block, preserving all surrounding
// bytes. Authored values in the selected row require explicit review.
func RetirePatch(raw, expectedManaged []byte, profile, bundle string) ([]byte, error) {
	output, err := retirePatchBody(raw, expectedManaged, profile, bundle)
	if err != nil {
		return nil, err
	}
	if patchCommentOnly(output) {
		return NeutralRetiredPatch(output)
	}
	return output, nil
}

// retirePatchBody is the exact historical v1 projection. Retained issued
// publications bind these bytes even when a later renderer uses SDK-neutral
// arrays. It does not supply ownership or publication authority.
func retirePatchBody(raw, expectedManaged []byte, profile, bundle string) ([]byte, error) {
	if len(expectedManaged) == 0 || ValidatePatchSelection(raw, profile, bundle) != nil {
		return nil, ErrProfile
	}
	parts, err := splitPatch(raw)
	if err != nil || parts.start < 0 || !bytes.Equal(parts.projection, expectedManaged) {
		return nil, ErrProfile
	}
	var output []byte
	for i, line := range parts.lines {
		if i < parts.start || i > parts.end {
			output = append(output, line...)
			continue
		}
		text := strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")
		if i != parts.start && i != parts.end && i != parts.name && i != parts.command {
			switch text {
			case "- insert:", "    - id: tenetora-dsh", "      config:":
			default:
				trimmed := strings.TrimSpace(text)
				if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
					return nil, ErrProfile
				}
				output = append(output, line...)
			}
		}
	}
	if !patchCommentOnly(output) {
		if err := ValidatePatchSelection(output, profile, bundle); err != nil {
			return nil, err
		}
	}
	return output, nil
}

// ValidateRecordedRetirementProjection binds an already issued After to one
// exact supported producer projection of its authenticated Before. Callers
// still recover the original proof; this never replaces its SHA or inode.
func ValidateRecordedRetirementProjection(raw, managed []byte, profile, bundle, afterSHA string) error {
	legacy, err := retirePatchBody(raw, managed, profile, bundle)
	if err != nil {
		return err
	}
	if contentSHA(legacy) == afterSHA {
		return nil
	}
	current, err := RetirePatch(raw, managed, profile, bundle)
	if err != nil || contentSHA(current) != afterSHA {
		return ErrProfile
	}
	return nil
}

// NeutralRetiredPatch supplies the SDK's empty-array value for an already
// detached empty/comment-only layer. It authenticates no filesystem object.
func NeutralRetiredPatch(raw []byte) ([]byte, error) {
	if len(raw) > MaxPatchBytes || !utf8.Valid(raw) || !patchCommentOnly(raw) {
		return nil, ErrProfile
	}
	for _, value := range raw {
		if value < 0x20 && value != '\t' && value != '\r' && value != '\n' || value == 0x7f {
			return nil, ErrProfile
		}
	}
	output := bytes.Clone(raw)
	newline := []byte("\n")
	if bytes.Contains(output, []byte("\r\n")) {
		newline = []byte("\r\n")
	}
	if len(output) > 0 && !bytes.HasSuffix(output, []byte("\n")) {
		output = append(output, newline...)
	}
	output = append(output, '[', ']')
	output = append(output, newline...)
	if len(output) > MaxPatchBytes {
		return nil, ErrProfile
	}
	return output, nil
}

// RetiredPatchClear checks whether a selected bundle can still be mounted by
// a managed block or another row, regardless of its current cli override.
func RetiredPatchClear(raw []byte, profile, bundle string) error {
	if patchCommentOnly(raw) {
		return nil
	}
	if err := ValidatePatchSelection(raw, profile, bundle); err != nil {
		return err
	}
	parts, err := splitPatch(raw)
	if err != nil || parts.projection != nil {
		return ErrProfile
	}
	return nil
}

func patchCommentOnly(raw []byte) bool {
	for _, line := range bytes.Split(raw, []byte("\n")) {
		value := bytes.TrimSpace(line)
		if len(value) > 0 && value[0] != '#' {
			return false
		}
	}
	return true
}

// ReferencesRuntime inspects effective plugin-row locators and the package
// dependency. A detected reference is a preservation obligation only.
func ReferencesRuntime(manifest, patch []byte, profile, home string) (bool, error) {
	matches := func(value string, dependency bool) (bool, error) {
		want := value
		if dependency && strings.HasPrefix(want, "file:") && !strings.HasPrefix(want, "file://") {
			want = strings.TrimPrefix(want, "file:")
			if !filepath.IsAbs(want) && !strings.HasPrefix(want, ".") {
				want = "./" + want
			}
		}
		if runtime.GOOS == "windows" && strings.HasPrefix(want, "file://") {
			u, err := url.Parse(want)
			if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
				(u.Host != "" && u.Host != "localhost") || !strings.HasPrefix(u.Path, "/") {
				return false, ErrProfile
			}
			if path := filepath.FromSlash(strings.TrimPrefix(u.Path, "/")); filepath.IsAbs(path) {
				want = path
			}
		}
		selected, local, err := patchLocalLocator(want, profile)
		if err != nil || !local {
			return false, err
		}
		rel, err := filepath.Rel(home, selected)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)), nil
	}
	if len(manifest) != 0 {
		selection, err := InspectProfile(manifest)
		if err != nil {
			return false, err
		}
		if selected, err := matches(selection.Dependency, true); selected || err != nil {
			return selected, err
		}
	}
	if patchCommentOnly(patch) {
		return false, nil
	}
	document, err := validatePatchDocument(patch)
	if err != nil {
		return false, err
	}
	field := patchFieldResolver()
	rows, err := patchPluginRows(document, field)
	if err != nil {
		return false, err
	}
	for _, row := range rows {
		for _, node := range []*yaml.Node{field(row.node, "name"), field(field(row.node, "config"), "cli")} {
			value := patchNode(node)
			if value != nil && value.Kind == yaml.ScalarNode && value.Tag == "!!str" {
				if selected, err := matches(value.Value, false); selected || err != nil {
					return selected, err
				}
			}
		}
	}
	return false, nil
}
