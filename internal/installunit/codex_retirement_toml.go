package installunit

import (
	"bytes"
	"errors"
	"slices"

	"github.com/lcgyl/tenetora/internal/codexintegration"
	"github.com/pelletier/go-toml/v2/unstable"
)

type codexRetirementSpan struct {
	start, end int
}

var codexRetirementRows = [][]string{
	{"marketplaces", codexintegration.MarketplaceID},
	{"plugins", codexintegration.PluginID},
}

func codexRetirementPath(prefix []string, node *unstable.Node) []string {
	key := slices.Clone(prefix)
	for iterator := node.Key(); iterator.Next(); {
		key = append(key, string(iterator.Node().Data))
	}
	return key
}

func codexOwnedRegistrationPath(key []string) bool {
	for _, row := range codexRetirementRows {
		if len(key) >= len(row) && slices.Equal(key[:len(row)], row) {
			return true
		}
	}
	return false
}

func codexRetirementNodeSpan(node *unstable.Node) codexRetirementSpan {
	return codexRetirementSpan{int(node.Raw.Offset), int(node.Raw.Offset + node.Raw.Length)}
}

func codexRetirementInlineSpans(raw []byte, key []string, value *unstable.Node, spans *[]codexRetirementSpan) error {
	if value.Kind != unstable.InlineTable {
		return nil
	}
	var fields []codexRetirementSpan
	var removed []bool
	children := value.Children()
	for children.Next() {
		child := children.Node()
		childKey := codexRetirementPath(key, child)
		selected := codexOwnedRegistrationPath(childKey)
		fields = append(fields, codexRetirementNodeSpan(child))
		removed = append(removed, selected)
		if !selected {
			if err := codexRetirementInlineSpans(raw, childKey, child.Value(), spans); err != nil {
				return err
			}
		}
	}
	for index, remove := range removed {
		if !remove {
			continue
		}
		*spans = append(*spans, fields[index])
		// Delete each separator adjacent to a removed field while retaining
		// comments. A separator between two retained fields stays in place.
		next := index + 1
		if next < len(fields) {
			if err := codexRetirementComma(raw, fields[index].end, fields[next].start, spans); err != nil {
				return err
			}
		}
		if index > 0 && !removed[index-1] && !slices.Contains(removed[index:], false) {
			if err := codexRetirementComma(raw, fields[index-1].end, fields[index].start, spans); err != nil {
				return err
			}
		}
	}
	if len(fields) > 0 && !slices.Contains(removed, false) {
		end := fields[len(fields)-1].end
		if end < 0 || end > len(raw) {
			return ErrConflict
		}
		// TOML permits a trailing comma in a nonempty inline table.
		// Any such separator must also disappear when the table becomes empty.
		comment := false
		for offset, value := range raw[end:] {
			switch value {
			case '#':
				comment = true
			case '\n':
				comment = false
			case ',', '}':
				if !comment {
					if value == ',' {
						*spans = append(*spans, codexRetirementSpan{end + offset, end + offset + 1})
					}
					return nil
				}
			}
		}
		return ErrConflict
	}
	return nil
}

func codexRetirementComma(raw []byte, start, end int, spans *[]codexRetirementSpan) error {
	if start < 0 || start > end || end > len(raw) {
		return ErrConflict
	}
	comment := false
	for index, value := range raw[start:end] {
		switch value {
		case '\n':
			comment = false
		case '#':
			comment = true
		case ',':
			if !comment {
				*spans = append(*spans, codexRetirementSpan{start + index, start + index + 1})
				return nil
			}
		}
	}
	return ErrConflict
}

// removeCodexRegistration changes only the three receipt-matched registration
// leaves and now-empty owned rows. Foreign values and their source bytes stay.
func removeCodexRegistration(raw, expectedManaged []byte) ([]byte, error) {
	managed, foreign, err := codexintegration.SplitNativeConfig(raw)
	if err != nil || !bytes.Equal(managed, expectedManaged) {
		return nil, errors.Join(ErrConflict, err)
	}
	var parser unstable.Parser
	parser.Reset(raw)
	var section []string
	var spans []codexRetirementSpan
	for parser.NextExpression() {
		node := parser.Expression()
		switch node.Kind {
		case unstable.Table, unstable.ArrayTable:
			section = codexRetirementPath(nil, node)
			if codexOwnedRegistrationPath(section) {
				if node.Kind != unstable.Table || len(section) != 2 {
					return nil, ErrConflict
				}
				keys := node.Key()
				keys.Next()
				start := bytes.LastIndexByte(raw[:keys.Node().Raw.Offset], '\n') + 1
				var end int
				for key := keys.Node(); key != nil; key = key.Next() {
					end = int(key.Raw.Offset + key.Raw.Length)
				}
				close := bytes.IndexByte(raw[end:], ']')
				if close < 0 {
					return nil, ErrConflict
				}
				spans = append(spans, codexRetirementSpan{start, end + close + 1})
			}
		case unstable.KeyValue:
			key := codexRetirementPath(section, node)
			if codexOwnedRegistrationPath(key) {
				spans = append(spans, codexRetirementNodeSpan(node))
			} else if err := codexRetirementInlineSpans(raw, key, node.Value(), &spans); err != nil {
				return nil, err
			}
		}
	}
	if parser.Error() != nil || len(spans) == 0 {
		return nil, ErrConflict
	}
	slices.SortFunc(spans, func(a, b codexRetirementSpan) int { return a.start - b.start })
	out := make([]byte, 0, len(raw))
	offset := 0
	for _, span := range spans {
		if span.start < offset || span.end < span.start || span.end > len(raw) {
			return nil, ErrConflict
		}
		out = append(out, raw[offset:span.start]...)
		offset = span.end
	}
	out = append(out, raw[offset:]...)
	after, afterForeign, err := codexintegration.SplitNativeConfig(out)
	empty, _, _ := codexintegration.SplitNativeConfig(nil)
	if err != nil || afterForeign != foreign || !bytes.Equal(after, empty) {
		return nil, errors.Join(ErrConflict, err)
	}
	return out, nil
}
