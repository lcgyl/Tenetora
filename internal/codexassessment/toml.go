package codexassessment

import (
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This is the legacy bounded section scanner, not a general TOML decoder.
// Only the explicitly supported marketplace string and managed section names
// are interpreted. Other configuration and all trust values stay opaque.
type section struct {
	key        []string
	text       string
	array      bool
	start, end int
}

func parseKey(raw string) ([]string, bool) {
	return parseKeyMode(raw, false)
}

func parseKeyMode(raw string, semanticQuotedKeys bool) ([]string, bool) {
	parts := []string{}
	for index := 0; index < len(raw); {
		for index < len(raw) {
			char, size := utf8.DecodeRuneInString(raw[index:])
			if !unicode.IsSpace(char) && !(char >= '\x1c' && char <= '\x1f') {
				break
			}
			index += size
		}
		if index == len(raw) {
			break
		}
		var part strings.Builder
		if raw[index] == '\'' || raw[index] == '"' {
			start := index
			quote := raw[index]
			index++
			closed := false
			for index < len(raw) {
				char := raw[index]
				if quote == '"' && char == '\\' && index+1 < len(raw) {
					if semanticQuotedKeys {
						switch raw[index+1] {
						case 'b', 't', 'n', 'f', 'r', '"', '\\', 'u', 'U':
						default:
							return nil, false
						}
					}
					part.WriteByte(raw[index+1])
					index += 2
					continue
				}
				index++
				if char == quote {
					closed = true
					break
				}
				part.WriteByte(char)
			}
			if !closed {
				return nil, false
			}
			if semanticQuotedKeys && quote == '"' {
				decoded, err := strconv.Unquote(raw[start:index])
				if err != nil {
					return nil, false
				}
				part.Reset()
				part.WriteString(decoded)
			}
		} else {
			start := index
			for index < len(raw) && !strings.ContainsRune(". \t", rune(raw[index])) {
				index++
			}
			part.WriteString(raw[start:index])
		}
		if part.Len() == 0 || part.Len() > 4096 {
			return nil, false
		}
		parts = append(parts, part.String())
		if len(parts) > 64 {
			return nil, false
		}
		for index < len(raw) {
			char, size := utf8.DecodeRuneInString(raw[index:])
			if !unicode.IsSpace(char) && !(char >= '\x1c' && char <= '\x1f') {
				break
			}
			index += size
		}
		if index == len(raw) {
			break
		}
		if raw[index] != '.' {
			return nil, false
		}
		index++
	}
	return parts, len(parts) > 0
}

func tableHeader(line string) (string, bool, bool) {
	line = strings.TrimLeft(line, " \t")
	if !strings.HasPrefix(line, "[") {
		return "", false, false
	}
	array := strings.HasPrefix(line, "[[")
	opening, closing := 1, "]"
	if array {
		opening, closing = 2, "]]"
	}
	var quote byte
	escaped := false
	for index := opening; index < len(line); index++ {
		char := line[index]
		if quote != 0 {
			if quote == '"' && escaped {
				escaped = false
			} else if quote == '"' && char == '\\' {
				escaped = true
			} else if char == quote {
				quote = 0
			}
			continue
		}
		if char == '\'' || char == '"' {
			quote = char
			continue
		}
		if strings.HasPrefix(line[index:], closing) {
			tail := strings.TrimSpace(line[index+len(closing):])
			if tail != "" && !strings.HasPrefix(tail, "#") {
				return "", false, false
			}
			return line[opening:index], array, true
		}
	}
	return "", false, false
}

func advanceMultiline(line, state string) string {
	var quote byte
	escaped := false
	for index := 0; index < len(line); index++ {
		if state != "" {
			end := strings.Index(line[index:], state)
			if end < 0 {
				return state
			}
			candidate := index + end
			if state == `"""` {
				backslashes := 0
				for before := candidate - 1; before >= 0 && line[before] == '\\'; before-- {
					backslashes++
				}
				if backslashes%2 != 0 {
					index = candidate
					continue
				}
			}
			index += end + 2
			state = ""
			continue
		}
		char := line[index]
		if quote != 0 {
			if quote == '"' && escaped {
				escaped = false
			} else if quote == '"' && char == '\\' {
				escaped = true
			} else if char == quote {
				quote = 0
			}
			continue
		}
		if char == '#' {
			return ""
		}
		if strings.HasPrefix(line[index:], `"""`) || strings.HasPrefix(line[index:], "'''") {
			state = line[index : index+3]
			index += 2
			continue
		}
		if char == '\'' || char == '"' {
			quote = char
		}
	}
	return state
}

func parseSections(text string) ([]section, error) {
	headers := []section{}
	offset, state := 0, ""
	for _, raw := range strings.SplitAfter(text, "\n") {
		line := strings.TrimRight(raw, "\r\n")
		key, array, found := tableHeader(line)
		if state == "" && found {
			if parsed, ok := parseKey(key); ok {
				headers = append(headers, section{key: parsed, array: array, start: offset})
				if len(headers) > 2048 {
					return nil, errors.New("section count exceeds assessment bound")
				}
			}
		} else {
			state = advanceMultiline(line, state)
		}
		offset += len(raw)
	}
	sections := []section{}
	for index, header := range headers {
		end := len(text)
		if index+1 < len(headers) {
			end = headers[index+1].start
		}
		header.text = text[header.start:end]
		header.end = end
		sections = append(sections, header)
	}
	return sections, nil
}

var sourceAssignment = lazypattern.New(`^[ \t]*source[ \t]*=[ \t]*("(?:\\.|[^"\\])*"|'[^']*')[ \t]*(?:#.*)?$`)

// Recognize the field before considering the value. Quoted/dotted aliases are
// source fields too, but remain unsupported by the closed legacy value grammar.
// Equals signs in quoted keys or comments cannot manufacture an assignment.
func sourceFieldAssignment(line string) (sourceField, bareField bool) {
	var quote byte
	escaped := false
	for index := 0; index < len(line); index++ {
		char := line[index]
		if quote != 0 {
			if quote == '"' && escaped {
				escaped = false
			} else if quote == '"' && char == '\\' {
				escaped = true
			} else if char == quote {
				quote = 0
			}
			continue
		}
		if char == '\'' || char == '"' {
			quote = char
			continue
		}
		if char == '#' {
			return false, false
		}
		if char == '=' {
			raw := strings.TrimSpace(line[:index])
			key, valid := parseKeyMode(raw, true)
			return valid && len(key) > 0 && key[0] == "source", valid && len(key) == 1 && raw == "source"
		}
	}
	return false, false
}

func marketplaceSource(value section) (string, bool) {
	var source string
	count, state := 0, ""
	supported := true
	for _, line := range strings.Split(value.text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if state == "" {
			if field, bare := sourceFieldAssignment(line); field {
				count++
				match := sourceAssignment.FindStringSubmatch(line)
				if !bare || match == nil {
					supported = false
				} else {
					raw := match[1]
					if strings.HasPrefix(raw, "'") {
						source = raw[1 : len(raw)-1]
					} else if json.Unmarshal([]byte(raw), &source) != nil {
						supported = false
					}
				}
			}
		}
		state = advanceMultiline(line, state)
	}
	return source, supported && count == 1 && source != ""
}
