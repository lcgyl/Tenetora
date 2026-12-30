package dshintegration

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"go.yaml.in/yaml/v3"
)

// validatePatchDocument preserves original bytes and checks the complete YAML
// graph; decoding to yaml.Node itself does not reject duplicate keys or cycles.
func validatePatchDocument(raw []byte) (*yaml.Node, error) {
	if len(raw) > MaxPatchBytes || !utf8.Valid(raw) {
		return nil, ErrProfile
	}
	if strings.TrimSpace(string(raw)) == "" {
		return nil, nil
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var document yaml.Node
	if decoder.Decode(&document) != nil || document.Kind != yaml.DocumentNode || len(document.Content) != 1 || document.Content[0].Kind != yaml.SequenceNode {
		return nil, ErrProfile
	}
	var extra yaml.Node
	if decoder.Decode(&extra) != io.EOF {
		return nil, ErrProfile
	}
	states := map[*yaml.Node]uint8{}
	heights := map[*yaml.Node]int{}
	count := 0
	var visit func(*yaml.Node, int) error
	visit = func(node *yaml.Node, depth int) error {
		if node == nil || depth > 64 || states[node] == 1 {
			return ErrProfile
		}
		if states[node] == 2 {
			return nil
		}
		count++
		if count > 16384 {
			return ErrProfile
		}
		states[node] = 1
		height := 1
		if node.Kind == yaml.AliasNode {
			if err := visit(node.Alias, depth+1); err != nil {
				return err
			}
			if heights[node.Alias]+1 > height {
				height = heights[node.Alias] + 1
			}
		}
		if node.Kind == yaml.MappingNode {
			if len(node.Content)%2 != 0 {
				return ErrProfile
			}
			keys := map[string]bool{}
			for i := 0; i < len(node.Content); i += 2 {
				key := patchNode(node.Content[i])
				if key == nil || key.Kind != yaml.ScalarNode || keys[key.Value] {
					return ErrProfile
				}
				keys[key.Value] = true
				if patchMergeKey(node.Content[i]) {
					value := patchNode(node.Content[i+1])
					if value == nil {
						return ErrProfile
					}
					if value.Kind == yaml.SequenceNode {
						for _, candidate := range value.Content {
							target := patchNode(candidate)
							if target == nil || target.Kind != yaml.MappingNode {
								return ErrProfile
							}
						}
					} else if value.Kind != yaml.MappingNode {
						return ErrProfile
					}
				}
			}
		}
		for _, child := range node.Content {
			if err := visit(child, depth+1); err != nil {
				return err
			}
			if heights[child]+1 > height {
				height = heights[child] + 1
			}
		}
		if height > 64 {
			return ErrProfile
		}
		heights[node] = height
		states[node] = 2
		return nil
	}
	if err := visit(&document, 0); err != nil {
		return nil, err
	}
	for _, row := range document.Content[0].Content {
		row = patchNode(row)
		if row == nil || row.Kind != yaml.MappingNode {
			return nil, ErrProfile
		}
	}
	return &document, nil
}
func patchNode(node *yaml.Node) *yaml.Node {
	for steps := 0; node != nil && node.Kind == yaml.AliasNode; steps++ {
		if steps >= 64 {
			return nil
		}
		node = node.Alias
	}
	return node
}

// YAML explicit fields override merged fields. For a merge sequence, the
// first mapping wins. Memoization is per document/key, never an alias expansion.
func patchMergeKey(node *yaml.Node) bool {
	return node != nil && node.Kind == yaml.ScalarNode && node.Value == "<<" && (node.Tag == "" || node.Tag == "!" || node.ShortTag() == "!!merge")
}

type patchRowLookup func(*yaml.Node, string) *yaml.Node

func patchFieldResolver() patchRowLookup {
	type lookupKey struct {
		node *yaml.Node
		key  string
	}
	memo := map[lookupKey]*yaml.Node{}
	var field patchRowLookup
	field = func(row *yaml.Node, key string) *yaml.Node {
		row = patchNode(row)
		if row == nil || row.Kind != yaml.MappingNode {
			return nil
		}
		index := lookupKey{row, key}
		if value, known := memo[index]; known {
			return value
		}
		memo[index] = nil
		var merges []*yaml.Node
		for i := 0; i < len(row.Content); i += 2 {
			name := patchNode(row.Content[i])
			if name == nil {
				continue
			}
			if patchMergeKey(row.Content[i]) {
				merges = append(merges, row.Content[i+1])
				continue
			}
			if name.Value == key {
				memo[index] = row.Content[i+1]
				return memo[index]
			}
		}
		for _, merge := range merges {
			value := patchNode(merge)
			if value == nil {
				continue
			}
			if value.Kind == yaml.MappingNode {
				if result := field(value, key); result != nil {
					memo[index] = result
					return result
				}
			}
			if value.Kind == yaml.SequenceNode {
				for _, candidate := range value.Content {
					if result := field(candidate, key); result != nil {
						memo[index] = result
						return result
					}
				}
			}
		}
		return nil
	}
	return field
}

type patchPluginRow struct {
	node     *yaml.Node
	inserted bool
}

func patchPluginRows(document *yaml.Node, field patchRowLookup) ([]patchPluginRow, error) {
	if document == nil {
		return nil, nil
	}
	var rows []patchPluginRow
	for _, entry := range document.Content[0].Content {
		row := patchNode(entry)
		if field(row, "id") != nil || field(row, "name") != nil {
			rows = append(rows, patchPluginRow{node: row})
			if len(rows) > 16384 {
				return nil, ErrProfile
			}
		}
		insert := patchNode(field(row, "insert"))
		if insert == nil {
			continue
		}
		switch insert.Kind {
		case yaml.SequenceNode:
			for _, child := range insert.Content {
				rows = append(rows, patchPluginRow{node: patchNode(child), inserted: true})
				if len(rows) > 16384 {
					return nil, ErrProfile
				}
			}
		case yaml.MappingNode:
			rows = append(rows, patchPluginRow{node: insert, inserted: true})
			if len(rows) > 16384 {
				return nil, ErrProfile
			}
		default:
			return nil, ErrProfile
		}
	}
	return rows, nil
}
func validatePatchIdentities(raw []byte, document *yaml.Node, profile, bundle string) error {
	parts, err := splitPatch(raw)
	if err != nil {
		return err
	}
	idLine := -1
	if parts.start >= 0 {
		for i := parts.start + 1; i < parts.end; i++ {
			if strings.TrimSuffix(strings.TrimSuffix(string(parts.lines[i]), "\n"), "\r") == "    - id: tenetora-dsh" {
				idLine = i + 1
			}
		}
	}
	var wanted patchProjection
	if parts.projection != nil {
		wanted, err = decodePatchProjection(parts.projection)
		if err != nil {
			return err
		}
	}
	entry := ""
	if bundle != "" {
		entry, err = patchCanonicalMissing(filepath.Join(bundle, "index.js"), 0)
		if err != nil {
			return err
		}
	}
	owned := 0
	field := patchFieldResolver()
	rows, err := patchPluginRows(document, field)
	if err != nil {
		return err
	}
	for _, carrier := range rows {
		row := carrier.node
		if row == nil || row.Kind != yaml.MappingNode {
			return ErrProfile
		}
		id := field(row, "id")
		resolvedID := patchNode(id)
		if resolvedID == nil || resolvedID.Kind != yaml.ScalarNode || resolvedID.Tag != "!!str" || strings.TrimSpace(resolvedID.Value) == "" {
			return ErrProfile
		}
		isOwned := false
		if resolvedID != nil && resolvedID.Kind == yaml.ScalarNode && resolvedID.Value == "tenetora-dsh" {
			if id.Kind != yaml.ScalarNode || id.Style != 0 || id.Line != idLine || row.Anchor != "" {
				return ErrProfile
			}
			owned++
			if owned > 1 {
				return ErrProfile
			}
			isOwned = true
		}
		nameField := field(row, "name")
		name := patchNode(nameField)
		if nameField == nil {
			continue
		}
		if name == nil || name.Kind != yaml.ScalarNode || name.Tag != "!!str" || strings.TrimSpace(name.Value) == "" {
			return ErrProfile
		}
		if isOwned {
			continue
		}
		if name.Value == PackageName {
			return ErrProfile
		}
		// Inspect only mount identities, not arbitrary nested row.config fields.
		if wanted.Name != "" && filepath.Clean(name.Value) == filepath.Clean(wanted.Name) {
			return ErrProfile
		}
		if bundle != "" {
			locator, local, err := patchLocalLocator(name.Value, profile)
			if err != nil {
				return err
			}
			if local && (locator == bundle || locator == entry) {
				return ErrProfile
			}
		}
	}
	if parts.projection != nil && owned != 1 {
		return ErrProfile
	}
	return nil
}

// ValidatePatchDocument checks syntax and decoded plugin identity collisions.
// It does not execute YAML, rewrite values, authenticate ownership or observe
// the native Cordis Loader. Ordinary foreign aliases/config remain opaque.
func ValidatePatchDocument(raw []byte) error {
	doc, err := validatePatchDocument(raw)
	if err != nil {
		return err
	}
	return validatePatchIdentities(raw, doc, "", "")
}

// ValidatePatchSelection additionally rejects a second mount of the selected
// native bundle, including escaped/local-file/redirected locator spellings.
func ValidatePatchSelection(raw []byte, profile, bundle string) error {
	doc, err := validatePatchDocument(raw)
	if err != nil {
		return err
	}
	canonical, err := patchCanonicalMissing(filepath.Clean(bundle), 0)
	if err != nil {
		return err
	}
	return validatePatchIdentities(raw, doc, profile, canonical)
}
func patchCanonicalMissing(name string, depth int) (string, error) {
	if depth > 64 {
		return "", ErrProfile
	}
	info, err := os.Lstat(name)
	if err == nil && info.Mode()&fs.ModeSymlink != 0 {
		target, err := os.Readlink(name)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(name), target)
		}
		return patchCanonicalMissing(filepath.Clean(target), depth+1)
	}
	if err == nil {
		return filepath.EvalSymlinks(name)
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	parent := filepath.Dir(name)
	if parent == name {
		return "", ErrProfile
	}
	canonical, err := patchCanonicalMissing(parent, depth+1)
	return filepath.Join(canonical, filepath.Base(name)), err
}
func patchLocalLocator(value, profile string) (string, bool, error) {
	if strings.HasPrefix(value, "file://") {
		parsed, err := url.Parse(value)
		if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Host != "" && parsed.Host != "localhost") {
			return "", false, ErrProfile
		}
		value = filepath.FromSlash(parsed.Path)
	} else if !strings.HasPrefix(value, "./") && !strings.HasPrefix(value, "../") && !filepath.IsAbs(value) {
		return "", false, nil
	}
	if !filepath.IsAbs(value) {
		value = filepath.Join(profile, value)
	}
	canonical, err := patchCanonicalMissing(filepath.Clean(value), 0)
	return canonical, true, err
}

// InspectProfileDocuments gives read-only planning the full document check
// even before a native runtime exists. It prepares no directory or controller.
func InspectProfileDocuments(ctx context.Context, profile, userHome string) (ProfileSelection, bool, error) {
	canonical, err := installregistry.NormalizePath(profile, userHome)
	if err != nil {
		return ProfileSelection{}, false, err
	}
	store, err := safeio.Open(canonical)
	if os.IsNotExist(err) {
		return ProfileSelection{}, false, nil
	}
	if err != nil {
		return ProfileSelection{}, false, err
	}
	defer store.Close()
	raw, manifest, err := store.SelectInput(ctx, "package.json", MaxProfileBytes, safeio.InputAuthored)
	if os.IsNotExist(err) {
		return ProfileSelection{}, false, nil
	}
	if err != nil {
		return ProfileSelection{}, false, err
	}
	defer manifest.Close()
	selection, err := InspectProfile(raw)
	if err != nil {
		return selection, true, err
	}
	patch, version, err := store.SelectInput(ctx, "cordis.patch.yml", MaxPatchBytes, safeio.InputAuthored)
	if err != nil && !os.IsNotExist(err) {
		return selection, true, err
	}
	if version != nil {
		defer version.Close()
	}
	if err := ValidatePatchSelection(patch, canonical, filepath.Join(canonical, "tenetora-bundles/tenetora")); err != nil {
		return selection, true, err
	}
	if err := manifest.Check(ctx, store, "package.json"); err != nil {
		return selection, true, err
	}
	if version != nil {
		if err := version.Check(ctx, store, "cordis.patch.yml"); err != nil {
			return selection, true, err
		}
	} else if _, err := store.EntryKind("cordis.patch.yml"); !os.IsNotExist(err) {
		return selection, true, safeio.ErrChanged
	}
	return selection, true, nil
}
