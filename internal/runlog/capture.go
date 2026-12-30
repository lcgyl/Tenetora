// Package runlog captures bounded process output and publishes only sanitized
// immutable bytes. Neither raw output nor environment values enter receipts.
package runlog

import (
	"bytes"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const MaxStreamBytes = 2 * 1024 * 1024
const MaxRedactionWindow = 4 * 1024 * 1024
const MaxStoredBytes = MaxStreamBytes + 256
const Notice = "\n[Tenetora verification output truncated]\n"
const whitespace = `[\t\n\v\f\r \x{1c}-\x{1f}\x{85}\p{Z}]`
const names = `transfer[_-]?token|access[_-]?token|refresh[_-]?token|cl[iİı]ent[_-]?secret|proxy[_-]?author[iİı]zat[iİı]on|author[iİı]zat[iİı]on|token|password|passwd|secret|credent[iİı]al|ap[iİı][_ -]?key|access[_-]?key`

var sensitiveEnv = lazypattern.New(`(?i)(token|secret|password|passwd|credent[iİı]al|ap[iİı][_-]?key|access[_-]?key)`)
var header = lazypattern.New(`(?i)(?:["'](?:` + names + `)["']|(?:` + names + `))` + whitespace + `*[:=]` + whitespace + `*`)
var authHeader = lazypattern.New(`(?i)["']?(?:proxy[_-]?)?author[iİı]zat[iİı]on["']?` + whitespace + `*[:=]` + whitespace + `*`)
var authScheme = lazypattern.New(`(?i)^(?:basic|bearer)` + whitespace + `+`)
var inline = lazypattern.New(`(?i)(?:gtr1_[A-Za-z0-9_-]{43,}|glpat-[A-Za-z0-9_.-]+|ghp_[A-Za-z0-9]{12,}|g[iİı]thub_pat_[A-Za-z0-9_]{12,}|sk-[A-Za-z0-9_.-]{12,}|xox[baprs]-[A-Za-z0-9-]{12,})`)
var privateKey = lazypattern.New(`(?is)-----BEGIN[^\r\n]*PR[iİı]VATE KEY-----.*?(?:-----END[^\r\n]*PR[iİı]VATE KEY-----|$)`)
var userInfo = lazypattern.New(`(?i)[a-z][a-z0-9+.-]*://([^/@\t\n\v\f\r \x{1c}-\x{1f}\x{85}\p{Z}]+)@`)

type Policy struct {
	retain  int
	envMask *strings.Replacer
}

// NewPolicy freezes the actual child environment. A longest-first, single
// replacement pass marks exact values at unchanged offsets, so recognizable
// token/URL fragments inside an environment secret cannot leave its tail.
func NewPolicy(environment []string) (*Policy, error) {
	values := map[string]bool{}
	longest := 0
	for _, item := range environment {
		name, value, ok := strings.Cut(item, "=")
		if !ok || !sensitiveEnv.MatchString(name) || value == "" {
			continue
		}
		if strings.IndexByte(value, 0) >= 0 {
			return nil, errors.New("sensitive verification environment contains a NUL value")
		}
		value, _ = decodedOutput([]byte(value), len(value))
		values[value] = true
		if len(value) > longest {
			longest = len(value)
		}
	}
	if longest > MaxRedactionWindow-512 {
		return nil, errors.New("sensitive verification environment exceeds the logging budget")
	}
	ordered := []string{}
	for value := range values {
		ordered = append(ordered, value)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if len(ordered[i]) == len(ordered[j]) {
			return ordered[i] < ordered[j]
		}
		return len(ordered[i]) > len(ordered[j])
	})
	replacements := []string{}
	for _, value := range ordered {
		replacements = append(replacements, value, strings.Repeat("\x00", len(value)))
	}
	policy := &Policy{retain: MaxStreamBytes + longest + 512}
	if len(replacements) > 0 {
		policy.envMask = strings.NewReplacer(replacements...)
	}
	return policy, nil
}

type Capture struct {
	mu       sync.Mutex
	raw      bytes.Buffer
	observed int64
	retain   int
	overflow bool
}

func (p *Policy) Capture() *Capture { return &Capture{retain: p.retain} }
func (c *Capture) Write(raw []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	count := len(raw)
	if int64(count) > math.MaxInt64-c.observed {
		c.overflow = true
		c.observed = math.MaxInt64
	} else {
		c.observed += int64(count)
	}
	remaining := c.retain - c.raw.Len()
	if remaining > 0 {
		if len(raw) > remaining {
			raw = raw[:remaining]
		}
		c.raw.Write(raw)
	}
	return count, nil // Always drain pipes, even after retention fills.
}

func pythonSpace(char rune) bool { return unicode.IsSpace(char) || char >= '\x1c' && char <= '\x1f' }
func valueEnd(raw string, start int) int {
	if start >= len(raw) {
		return start
	}
	if raw[start] == '\'' || raw[start] == '"' {
		quote := raw[start]
		end := start + 1
		for end < len(raw) {
			if raw[end] == '\\' && end+1 < len(raw) {
				end += 2
				continue
			}
			if raw[end] == quote {
				return end + 1
			}
			end++
		}
		return len(raw)
	}
	end := start
	for end < len(raw) {
		char, size := utf8.DecodeRuneInString(raw[end:])
		if pythonSpace(char) || strings.ContainsRune(",;&", char) {
			break
		}
		end += size
	}
	return end
}

func matches(pattern *regexp.Regexp, raw string, visit func([]int)) {
	for offset := 0; offset < len(raw); {
		match := pattern.FindStringSubmatchIndex(raw[offset:])
		if match == nil {
			return
		}
		for index := range match {
			if match[index] >= 0 {
				match[index] += offset
			}
		}
		visit(match)
		next := match[1]
		if next <= offset {
			next = offset + 1
		}
		offset = next
	}
}

// decodedOutput records the safe emission boundary in the decoded copy.
// The retained suffix is context only and can never become visible merely
// because earlier redactions made the saved prefix shorter.
func decodedOutput(raw []byte, emitRawBytes int) (string, int) {
	var output strings.Builder
	output.Grow(len(raw))
	emitEnd := 0
	for offset := 0; offset < len(raw); {
		char, size := utf8.DecodeRune(raw[offset:])
		output.WriteRune(char)
		offset += size
		if offset <= emitRawBytes {
			emitEnd = output.Len()
		}
	}
	return output.String(), emitEnd
}

func markValues(pattern *regexp.Regexp, raw string, authorization bool, mark func(int, int)) {
	for offset := 0; offset < len(raw); {
		match := pattern.FindStringIndex(raw[offset:])
		if match == nil {
			return
		}
		start := offset + match[1]
		value := start
		if authorization {
			if scheme := authScheme.FindStringIndex(raw[value:]); scheme != nil {
				value += scheme[1]
			}
		}
		end := valueEnd(raw, value)
		mark(start, end)
		// An assignment-looking token inside this value is already covered;
		// scanning it again would turn bounded output into quadratic work.
		offset = end
		if offset < start {
			offset = start
		}
	}
}

// sanitize finds all sensitive ranges before emitting a bounded prefix. A
// byte mask merges overlaps without allocating one object per short secret.
func (p *Policy) sanitize(content []byte) []byte {
	raw, emitEnd := decodedOutput(content, MaxStreamBytes)
	mask := make([]bool, len(raw))
	mark := func(start, end int) {
		if start < 0 || end > len(mask) || start > end {
			return
		}
		for index := start; index < end; index++ {
			mask[index] = true
		}
	}
	if p.envMask != nil {
		masked := p.envMask.Replace(raw)
		for index := 0; index < len(raw); index++ {
			if raw[index] != 0 && masked[index] == 0 {
				mask[index] = true
			}
		}
	}
	for _, pattern := range []*regexp.Regexp{inline.Compiled(), privateKey.Compiled()} {
		matches(pattern, raw, func(match []int) { mark(match[0], match[1]) })
	}
	markValues(header.Compiled(), raw, false, mark)
	markValues(authHeader.Compiled(), raw, true, mark)
	matches(userInfo.Compiled(), raw, func(match []int) { mark(match[2], match[3]) })
	var output bytes.Buffer
	for index := 0; index < emitEnd && output.Len() < MaxStreamBytes; {
		if mask[index] {
			end := index + 1
			for end < len(raw) && mask[end] {
				end++
			}
			marker := []byte("[REDACTED]")
			if len(marker) > MaxStreamBytes-output.Len() {
				marker = marker[:MaxStreamBytes-output.Len()]
			}
			output.Write(marker)
			index = end
			continue
		}
		_, size := utf8.DecodeRuneInString(raw[index:])
		if index+size > emitEnd || size > MaxStreamBytes-output.Len() {
			break
		}
		output.WriteString(raw[index : index+size])
		index += size
	}
	return output.Bytes()
}

func (p *Policy) Finish(capture *Capture) ([]byte, int64, bool, error) {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if capture.overflow {
		return nil, 0, false, errors.New("verification output count exceeds supported bound")
	}
	data := p.sanitize(capture.raw.Bytes())
	truncated := capture.observed > MaxStreamBytes
	if truncated {
		data = append(data, []byte(Notice)...)
	}
	return data, capture.observed, truncated, nil
}
