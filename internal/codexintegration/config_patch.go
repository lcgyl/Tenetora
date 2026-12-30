package codexintegration

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2/unstable"
)

// The unstable parser is deliberately contained here. Product APIs expose only
// bytes/maps; a dependency AST node never survives its parser expression.
type configValueSpan struct{ start, end int }
type configInlineSpan struct {
	path    []string
	start   int
	members bool
}
type configTableSpan struct {
	path       []string
	end        int
	arrayTable bool
}
type configLayout struct {
	fields map[string]configValueSpan
	inline []configInlineSpan
	tables []configTableSpan
}

func configNodeKey(node *unstable.Node) []string {
	keys := []string{}
	iterator := node.Key()
	for iterator.Next() {
		keys = append(keys, string(iterator.Node().Data))
	}
	return keys
}
func configPrefix(prefix, path []string) bool {
	return len(prefix) <= len(path) && slices.Equal(prefix, path[:len(prefix)])
}
func configRelevantPath(path []string, paths map[string][]string) bool {
	for _, target := range paths {
		if configPrefix(path, target) {
			return true
		}
	}
	return false
}

func nativeConfigLayout(raw []byte, paths map[string][]string) (configLayout, error) {
	layout := configLayout{fields: map[string]configValueSpan{}, tables: []configTableSpan{{end: len(raw)}}}
	var walk func(*unstable.Node, []string) error
	walk = func(node *unstable.Node, prefix []string) error {
		path := append(append([]string(nil), prefix...), configNodeKey(node)...)
		if !configRelevantPath(path, paths) {
			return nil
		}
		value := node.Value()
		start, end := int(value.Raw.Offset), int(node.Raw.Offset+node.Raw.Length)
		if start < 0 || end < start || end > len(raw) {
			return ErrConfig
		}
		for name, target := range paths {
			if slices.Equal(path, target) {
				if value.Kind != unstable.String && value.Kind != unstable.Bool {
					return ErrConfig
				}
				if _, duplicate := layout.fields[name]; duplicate {
					return ErrConfig
				}
				layout.fields[name] = configValueSpan{start, end}
				return nil
			}
		}
		if value.Kind != unstable.InlineTable {
			return ErrConfig
		}
		container := configInlineSpan{path: path, start: start}
		children := value.Children()
		for children.Next() {
			child := children.Node()
			if child.Kind != unstable.KeyValue {
				continue
			}
			container.members = true
			if err := walk(child, path); err != nil {
				return err
			}
		}
		layout.inline = append(layout.inline, container)
		return nil
	}
	parser := unstable.Parser{}
	parser.Reset(raw)
	scope := []string{}
	current := 0
	for parser.NextExpression() {
		node := parser.Expression()
		switch node.Kind {
		case unstable.Table, unstable.ArrayTable:
			scope = configNodeKey(node)
			first := node.Child()
			if first == nil {
				return layout, ErrConfig
			}
			start := bytes.LastIndexByte(raw[:int(first.Raw.Offset)], '\n') + 1
			layout.tables[current].end = start
			layout.tables = append(layout.tables, configTableSpan{path: append([]string(nil), scope...), end: len(raw), arrayTable: node.Kind == unstable.ArrayTable})
			current = len(layout.tables) - 1
		case unstable.KeyValue:
			if err := walk(node, scope); err != nil {
				return layout, err
			}
		}
	}
	if parser.Error() != nil {
		return layout, ErrConfig
	}
	return layout, nil
}

func configDottedKey(path []string) string {
	parts := make([]string, len(path))
	for i, part := range path {
		raw, _ := json.Marshal(part)
		parts[i] = string(raw)
	}
	return strings.Join(parts, ".")
}
func configSplice(raw []byte, start, end int, replacement []byte) []byte {
	out := make([]byte, 0, len(raw)-(end-start)+len(replacement))
	out = append(out, raw[:start]...)
	out = append(out, replacement...)
	return append(out, raw[end:]...)
}

func patchNativeConfigField(raw []byte, name string, value any) ([]byte, error) {
	layout, err := nativeConfigLayout(raw, nativeConfigPaths)
	if err != nil {
		return nil, err
	}
	scalar, err := json.Marshal(value) // our scalar subset is also valid TOML
	if err != nil {
		return nil, ErrConfig
	}
	if span, found := layout.fields[name]; found {
		return configSplice(raw, span.start, span.end, scalar), nil
	}
	target := nativeConfigPaths[name]
	var inline *configInlineSpan
	for i := range layout.inline {
		candidate := &layout.inline[i]
		if len(candidate.path) < len(target) && configPrefix(candidate.path, target) && (inline == nil || len(candidate.path) > len(inline.path)) {
			inline = candidate
		}
	}
	if inline != nil {
		payload := []byte(" " + configDottedKey(target[len(inline.path):]) + " = " + string(scalar))
		if inline.members {
			payload = append(payload, ',', ' ')
		} else {
			payload = append(payload, ' ')
		}
		return configSplice(raw, inline.start+1, inline.start+1, payload), nil
	}
	table := &layout.tables[0]
	for i := range layout.tables {
		candidate := &layout.tables[i]
		if !candidate.arrayTable && len(candidate.path) < len(target) && configPrefix(candidate.path, target) && len(candidate.path) > len(table.path) {
			table = candidate
		}
	}
	line := configDottedKey(target[len(table.path):]) + " = " + string(scalar) + "\n"
	if table.end > 0 && raw[table.end-1] != '\n' {
		line = "\n" + line
	}
	return configSplice(raw, table.end, table.end, []byte(line)), nil
}

// MergeNativeConfig sets the exact installation projection and preserves all
// foreign bytes, including comments and nested values in our own rows. Common
// quoted/dotted tables and inline parents use their original syntax. It does
// not remove an installed projection or authorize changing an unowned row.
func MergeNativeConfig(raw, desiredManaged []byte) ([]byte, error) {
	beforeManaged, foreign, err := SplitNativeConfig(raw)
	if err != nil {
		return nil, err
	}
	before, err := nativeConfigDesired(beforeManaged)
	if err != nil {
		return nil, err
	}
	desired, err := nativeConfigDesired(desiredManaged)
	if err != nil {
		return nil, err
	}
	for name := range before {
		if _, present := desired[name]; !present {
			return nil, ErrConfig // removal belongs to its separately owned operation
		}
	}
	out := bytes.Clone(raw)
	for _, name := range []string{"source_type", "source", "enabled"} {
		value, present := desired[name]
		if !present || before[name] == value {
			continue
		}
		out, err = patchNativeConfigField(out, name, value)
		if err != nil || len(out) > MaxConfigBytes {
			return nil, ErrConfig
		}
		// Validate each insertion, so a later AST never interprets a malformed
		// intermediate as a different table scope or an unknown user value.
		if _, err := DecodeConfig(out); err != nil {
			return nil, err
		}
	}
	actual, afterForeign, err := SplitNativeConfig(out)
	wanted, encodeErr := json.Marshal(nativeConfigProjection{NativeConfigFormat, desired})
	if err != nil || encodeErr != nil || !bytes.Equal(actual, wanted) || afterForeign != foreign {
		return nil, ErrConfig
	}
	return out, nil
}
