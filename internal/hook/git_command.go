package hook

import (
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxGitCommandBytes = 128 * 1024
	MaxGitCommandWords = 1024
	maxGitInspectBytes = 1024 * 1024 // existing outer Hook JSON boundary
)

// GitInvocation is a static, non-executing selection for the precommit guard.
// Directory is the cumulative -C directory, not a proved Git worktree root.
// The wrapper must resolve and fence the actual repository before using it.
type GitInvocation struct {
	Matched                                    bool
	Operation, Directory, Message, MessageFile string
	NoEdit, MessageProvided                    bool
	DirectorySteps                             []string
	ImplicitIndex                              bool
	DenyCode                                   string
}

// GitParseError contains only a fixed machine code, never command/path data.
type GitParseError struct{ Code string }

func (e *GitParseError) Error() string { return e.Code }

// ShellInspection shares the dedicated lexer used by ParseGitInvocation.
// HasRedirection and HasTruncate preserve the legacy raw-text predicates;
// they are independent of Git operator/quote provenance.
type ShellInspection struct {
	Executable                  string
	HasRedirection, HasTruncate bool
	DenyCode                    string
}

// ParseGitInvocation never invokes a shell, Git, another parser or a process.
func ParseGitInvocation(command, cwd string) (GitInvocation, error) {
	lexed := lexGitShell(command)
	if !lexed.writeHint && !lexed.potentialHint {
		return GitInvocation{}, nil
	}
	value := GitInvocation{Matched: true, Operation: lexed.operation, Directory: cwd}
	deny := func(code string) (GitInvocation, error) {
		value.DenyCode = code
		return value, &GitParseError{Code: code}
	}
	if lexed.limited {
		return deny("git-command-limit")
	}
	if lexed.problem != "" {
		return deny("invalid-git-command")
	}
	if lexed.compound {
		return deny("compound-git-write")
	}
	start := 0
	for start < len(lexed.tokens) && lexed.tokens[start].assignment != "" {
		start++
	}
	if start >= len(lexed.tokens) || lexed.tokens[start].text != "git" {
		return deny("indeterminate-git-write")
	}
	for _, token := range lexed.tokens {
		if token.dynamic {
			return deny("indeterminate-git-write")
		}
	}
	for _, token := range lexed.tokens[:start] {
		name := strings.ToUpper(token.assignment)
		if strings.HasPrefix(name, "GIT_") || name == "HOME" || name == "USERPROFILE" || name == "XDG_CONFIG_HOME" || name == "PATH" {
			return deny("unsupported-git-environment")
		}
	}
	if !filepath.IsAbs(cwd) || !utf8.ValidString(cwd) || strings.IndexByte(cwd, 0) >= 0 {
		return deny("invalid-git-cwd")
	}
	var globalProblem string
	index := start + 1
	for index < len(lexed.tokens) {
		word := lexed.tokens[index].text
		if word == "-C" || word == "-c" {
			if index+1 >= len(lexed.tokens) {
				return deny("invalid-git-arguments")
			}
			argument := lexed.tokens[index+1].text
			if word == "-C" {
				value.DirectorySteps = append(value.DirectorySteps, argument)
				value.Directory = gitRawPath(value.Directory, argument)
			} else if !gitSafeConfig(argument) {
				globalProblem = "unsupported-git-config"
			}
			index += 2
			continue
		}
		switch {
		case strings.HasPrefix(word, "-C") || strings.HasPrefix(word, "-c") && !strings.HasPrefix(word, "--"):
			globalProblem = "invalid-git-arguments"
		case word == "--git-dir" || word == "--work-tree" || word == "--namespace" || word == "--config-env" || word == "--exec-path":
			globalProblem = "unsupported-git-locator"
			if index+1 < len(lexed.tokens) {
				index++
			}
		case strings.HasPrefix(word, "--git-dir=") || strings.HasPrefix(word, "--work-tree=") || strings.HasPrefix(word, "--namespace=") || strings.HasPrefix(word, "--config-env=") || strings.HasPrefix(word, "--exec-path=") || word == "--bare":
			globalProblem = "unsupported-git-locator"
		case word == "--no-pager" || word == "-P" || word == "--paginate" || word == "-p" || word == "--no-optional-locks" || word == "--no-advice":
		case strings.HasPrefix(word, "-"):
			globalProblem = "invalid-git-arguments"
		default:
			goto operation
		}
		index++
	}
operation:
	if index >= len(lexed.tokens) || (lexed.tokens[index].text != "commit" && lexed.tokens[index].text != "push") {
		return deny("indeterminate-git-write")
	}
	value.Operation = lexed.tokens[index].text
	if globalProblem != "" {
		return deny(globalProblem)
	}
	if value.Operation == "push" {
		return value, nil
	}
	var parts []string
	messageFile := ""
	noEdit := false
	argumentsProblem := ""
	options := true
	for index++; index < len(lexed.tokens); index++ {
		word := lexed.tokens[index].text
		if !options {
			value.ImplicitIndex = true
			continue
		}
		if word == "--" {
			options = false
			continue
		}
		switch {
		case word == "--message" || word == "--file":
			if index+1 >= len(lexed.tokens) {
				argumentsProblem = "invalid-git-arguments"
				continue
			}
			index++
			if word == "--message" {
				parts = append(parts, lexed.tokens[index].text)
			} else {
				messageFile = lexed.tokens[index].text
				if messageFile == "" || messageFile == "-" {
					argumentsProblem = "invalid-git-arguments"
				}
			}
		case strings.HasPrefix(word, "--message="):
			parts = append(parts, strings.TrimPrefix(word, "--message="))
		case strings.HasPrefix(word, "--file="):
			messageFile = strings.TrimPrefix(word, "--file=")
			if messageFile == "" || messageFile == "-" {
				argumentsProblem = "invalid-git-arguments"
			}
		case word == "--no-edit":
			noEdit = true
		case word == "--all" || word == "--include" || word == "--only" || word == "--interactive" || word == "--patch" || strings.HasPrefix(word, "--pathspec"):
			value.ImplicitIndex = true
		case word == "--amend" || word == "--quiet" || word == "--verbose" || word == "--allow-empty" || word == "--allow-empty-message":
		case strings.HasPrefix(word, "--"):
			argumentsProblem = "invalid-git-arguments"
		case strings.HasPrefix(word, "-") && len(word) > 1:
			for offset := 1; offset < len(word); offset++ {
				flag := word[offset]
				switch flag {
				case 'a', 'i', 'o', 'p':
					value.ImplicitIndex = true
				case 'q', 'v':
				case 'm', 'F':
					argument := word[offset+1:]
					if argument == "" {
						if index+1 >= len(lexed.tokens) {
							argumentsProblem = "invalid-git-arguments"
							offset = len(word)
							continue
						}
						index++
						argument = lexed.tokens[index].text
					}
					if flag == 'm' {
						parts = append(parts, argument)
					} else {
						messageFile = argument
						if argument == "" || argument == "-" {
							argumentsProblem = "invalid-git-arguments"
						}
					}
					offset = len(word)
				default:
					argumentsProblem = "invalid-git-arguments"
				}
			}
		default:
			value.ImplicitIndex = true
		}
	}
	if len(parts) != 0 {
		value.MessageProvided = true
		value.Message = strings.Join(parts, "\n\n")
	} else if messageFile != "" {
		value.MessageFile = gitRawPath(value.Directory, messageFile)
	} else {
		value.NoEdit = noEdit
	}
	if argumentsProblem != "" {
		return deny(argumentsProblem)
	}
	if value.ImplicitIndex {
		return deny("implicit-git-index")
	}
	return value, nil
}

func InspectShellCommand(command string) (ShellInspection, error) {
	raw := command
	if len(raw) > maxGitInspectBytes {
		raw = raw[:maxGitInspectBytes]
	}
	value := ShellInspection{HasRedirection: strings.Contains(raw, ">"), HasTruncate: gitRawTruncate(raw)}
	lexed := lexGitShell(command)
	for _, token := range lexed.tokens {
		if token.operator {
			break
		}
		if token.assignment == "" {
			value.Executable = token.text
			break
		}
	}
	if lexed.limited {
		value.DenyCode = "git-command-limit"
	} else if lexed.problem != "" {
		value.DenyCode = "invalid-git-command"
	}
	if value.DenyCode != "" {
		return value, &GitParseError{Code: value.DenyCode}
	}
	return value, nil
}

func gitRawPath(directory, path string) string {
	if path == "" {
		return directory
	}
	if filepath.IsAbs(path) {
		return path
	}
	// Do not Clean: symlink/.. must retain the same physical meaning as chdir.
	return directory + string(filepath.Separator) + path
}

func gitSafeConfig(value string) bool {
	key, _, _ := strings.Cut(value, "=")
	switch strings.ToLower(key) {
	case "user.name", "user.email", "core.quotepath", "color.ui":
		return true
	}
	return false
}

func gitRawTruncate(command string) bool {
	runes := []rune(command)
	word := func(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r) }
	for index := 0; index+8 <= len(runes); index++ {
		if strings.EqualFold(string(runes[index:index+8]), "truncate") && (index == 0 || !word(runes[index-1])) && (index+8 == len(runes) || !word(runes[index+8])) {
			return true
		}
	}
	return false
}

type gitShellToken struct {
	text, assignment  string
	operator, dynamic bool
}

type gitShellLex struct {
	tokens                                      []gitShellToken
	problem, operation                          string
	limited, compound, writeHint, potentialHint bool
}

// The hint consumes every token within the outer Hook bound even after the
// accepted argv bound, so a later direct Git write cannot become a fake skip.
type gitWriteHint struct {
	start, git, consumed bool
	argument             bool
}

func (h *gitWriteHint) feed(token gitShellToken, result *gitShellLex) {
	if token.operator {
		h.start, h.git, h.consumed, h.argument = true, false, false, false
		return
	}
	if h.consumed {
		return
	}
	if !h.git {
		if !h.start {
			return
		}
		if token.assignment != "" {
			return
		}
		h.start = false
		if token.text == "git" && !token.dynamic {
			h.git = true
		}
		return
	}
	if h.argument {
		if token.dynamic {
			result.potentialHint = true
		}
		h.argument = false
		return
	}
	if token.text == "-C" || token.text == "-c" || token.text == "--git-dir" || token.text == "--work-tree" || token.text == "--namespace" || token.text == "--config-env" || token.text == "--exec-path" {
		h.argument = true
		return
	}
	if token.dynamic {
		result.potentialHint = true
		h.consumed = true
		return
	}
	if token.text == "--help" || token.text == "-h" || token.text == "--version" || token.text == "-v" || token.text == "--html-path" || token.text == "--man-path" || token.text == "--info-path" {
		h.consumed = true
		return
	}
	if strings.HasPrefix(token.text, "-") {
		return
	}
	h.consumed = true
	if token.text == "commit" || token.text == "push" {
		result.writeHint = true
		if result.operation == "" {
			result.operation = token.text
		}
	}
}

func gitVariableStart(next byte) bool {
	return next == '(' || next == '{' || next == '"' || next == '_' || next >= 'a' && next <= 'z' || next >= 'A' && next <= 'Z' || next >= '0' && next <= '9' || strings.ContainsRune("*@#?$!-", rune(next))
}

func lexGitShell(command string) gitShellLex {
	result := gitShellLex{limited: len(command) > MaxGitCommandBytes}
	if len(command) > maxGitInspectBytes {
		command = command[:maxGitInspectBytes]
	}
	if !utf8.ValidString(command) {
		result.problem = "invalid-git-command"
	}
	if nul := strings.IndexByte(command, 0); nul >= 0 {
		result.problem = "invalid-git-command"
		// A NUL is never accepted. Retain the prefix solely as a refusal
		// hint instead of erasing the boundary and authenticating a new word.
		command = command[:nul]
	}
	hint := gitWriteHint{start: true}
	var word strings.Builder
	started, dynamic, plainName := false, false, true
	assignment := ""
	state := byte(0)
	emit := func() {
		if !started {
			return
		}
		token := gitShellToken{text: word.String(), assignment: assignment, dynamic: dynamic}
		if !utf8.ValidString(token.text) || strings.IndexByte(token.text, 0) >= 0 {
			result.problem = "invalid-git-command"
		}
		hint.feed(token, &result)
		if len(result.tokens) < MaxGitCommandWords {
			result.tokens = append(result.tokens, token)
		} else {
			result.limited = true
		}
		word.Reset()
		started, dynamic, plainName, assignment = false, false, true, ""
	}
	for index := 0; index < len(command); index++ {
		char := command[index]
		if state == '\'' {
			if char == '\'' {
				state = 0
			} else {
				word.WriteByte(char)
			}
			continue
		}
		if state == '"' {
			switch char {
			case '"':
				state = 0
			case '\\':
				if index+1 >= len(command) {
					result.problem = "invalid-git-command"
					continue
				}
				index++
				next := command[index]
				if next == '\n' {
					continue
				}
				if next != '$' && next != '"' && next != '\\' && next != 0x60 {
					word.WriteByte('\\')
				}
				word.WriteByte(next)
			case '$', 0x60:
				if char == 0x60 || index+1 < len(command) && (command[index+1] == '(' || command[index+1] == '{') {
					end, ok := gitOpaqueExpansion(command, index, 0)
					word.WriteString(command[index : end+1])
					index, dynamic = end, true
					if !ok {
						result.problem = "invalid-git-command"
					}
				} else {
					if index+1 < len(command) && gitVariableStart(command[index+1]) {
						dynamic = true
					}
					word.WriteByte(char)
				}
			default:
				if char == 0x60 || char == '$' && index+1 < len(command) && gitVariableStart(command[index+1]) {
					dynamic = true
				}
				word.WriteByte(char)
			}
			continue
		}
		switch char {
		case ' ', '\t', '\r':
			emit()
		case ';', '&', '|', '\n', '<', '>':
			emit()
			result.compound = true
			token := gitShellToken{text: string(char), operator: true}
			hint.feed(token, &result)
			if len(result.tokens) < MaxGitCommandWords {
				result.tokens = append(result.tokens, token)
			} else {
				result.limited = true
			}
		case '\'', '"':
			state, started, plainName = char, true, false
		case '\\':
			plainName = false
			if index+1 >= len(command) {
				result.problem = "invalid-git-command"
				continue
			}
			index++
			if command[index] != '\n' {
				word.WriteByte(command[index])
				started = true
			}
		case '$':
			plainName, started = false, true
			if index+1 < len(command) && command[index+1] == '\'' {
				text, end, ok := gitANSIWord(command, index+2)
				word.WriteString(text)
				index = end
				if !ok {
					result.problem = "invalid-git-command"
				}
			} else if index+1 < len(command) && (command[index+1] == '(' || command[index+1] == '{') {
				end, ok := gitOpaqueExpansion(command, index, 0)
				word.WriteString(command[index : end+1])
				index, dynamic = end, true
				if !ok {
					result.problem = "invalid-git-command"
				}
			} else {
				if index+1 < len(command) && gitVariableStart(command[index+1]) {
					dynamic = true
				}
				word.WriteByte(char)
			}
		case 0x60:
			end, ok := gitOpaqueExpansion(command, index, 0)
			word.WriteString(command[index : end+1])
			index, dynamic, started, plainName = end, true, true, false
			if !ok {
				result.problem = "invalid-git-command"
			}
		default:
			if char == '=' && assignment == "" && plainName && gitAssignmentName(word.String()) {
				assignment = word.String()
			}
			if char == 0x60 || char == '*' || char == '?' || char == '[' || char == '{' || char == '}' || char == '~' {
				dynamic = true
			}
			word.WriteByte(char)
			started = true
		}
	}
	if state != 0 {
		result.problem = "invalid-git-command"
	}
	emit()
	return result
}

// Expansion contents are opaque data for classification, never interpreted.
// Bounded delimiter/quote tracking keeps internal spaces/operators out of the
// surrounding argv. Every such expansion is refused for a Git-write candidate.
func gitOpaqueExpansion(command string, start, depth int) (int, bool) {
	if depth >= 64 {
		return len(command) - 1, false
	}
	if command[start] == 0x60 {
		for index := start + 1; index < len(command); index++ {
			if command[index] == '\\' {
				index++
			} else if command[index] == 0x60 {
				return index, true
			}
		}
		return len(command) - 1, false
	}
	open := command[start+1]
	close := byte(')')
	if open == '{' {
		close = '}'
	}
	nesting, quote := 1, byte(0)
	for index := start + 2; index < len(command); index++ {
		char := command[index]
		if quote == '\'' {
			if char == '\'' {
				quote = 0
			}
			continue
		}
		if char == '\\' {
			index++
			continue
		}
		if quote == 0 && char == '$' && index+1 < len(command) && command[index+1] == '\'' {
			end, ok := gitANSIBoundary(command, index+2)
			if !ok {
				return end, false
			}
			index = end
			continue
		}
		if char == '$' && index+1 < len(command) && (command[index+1] == '(' || command[index+1] == '{') || char == 0x60 {
			end, ok := gitOpaqueExpansion(command, index, depth+1)
			if !ok {
				return end, false
			}
			index = end
			continue
		}
		if char == '"' {
			if quote == '"' {
				quote = 0
			} else if quote == 0 {
				quote = '"'
			}
			continue
		}
		if quote != 0 {
			continue
		}
		if char == '\'' {
			quote = '\''
		} else if char == open {
			nesting++
			if nesting+depth > 64 {
				return len(command) - 1, false
			}
		} else if char == close {
			nesting--
			if nesting == 0 {
				return index, true
			}
		}
	}
	return len(command) - 1, false
}

// Inside an opaque substitution only the ANSI-C quote boundary matters.
// Escaped single quotes do not close it; decoding its bytes is not evaluation.
func gitANSIBoundary(command string, start int) (int, bool) {
	for index := start; index < len(command); index++ {
		if command[index] == '\\' {
			index++
		} else if command[index] == '\'' {
			return index, true
		}
	}
	return len(command) - 1, false
}

func gitAssignmentName(value string) bool {
	if value == "" {
		return false
	}
	for index := 0; index < len(value); index++ {
		char := value[index]
		if char != '_' && !(char >= 'a' && char <= 'z') && !(char >= 'A' && char <= 'Z') && !(index > 0 && char >= '0' && char <= '9') {
			return false
		}
	}
	return true
}

func gitANSIWord(command string, start int) (string, int, bool) {
	var value strings.Builder
	valid := true
	for index := start; index < len(command); index++ {
		char := command[index]
		if char == '\'' {
			return value.String(), index, valid
		}
		if char != '\\' {
			value.WriteByte(char)
			continue
		}
		if index+1 >= len(command) {
			return value.String(), len(command) - 1, false
		}
		index++
		escape := command[index]
		switch escape {
		case 'a':
			value.WriteByte('\a')
		case 'b':
			value.WriteByte('\b')
		case 'e', 'E':
			value.WriteByte(27)
		case 'f':
			value.WriteByte('\f')
		case 'n':
			value.WriteByte('\n')
		case 'r':
			value.WriteByte('\r')
		case 't':
			value.WriteByte('\t')
		case 'v':
			value.WriteByte('\v')
		case '\\', '\'', '"', '?':
			value.WriteByte(escape)
		case '\n':
		case 'x', 'u', 'U':
			width := 2
			if escape == 'u' {
				width = 4
			} else if escape == 'U' {
				width = 8
			}
			end := index + 1
			for end < len(command) && end < index+1+width && strings.ContainsRune("0123456789abcdefABCDEF", rune(command[end])) {
				end++
			}
			if end == index+1 {
				valid = false
				continue
			}
			number, err := strconv.ParseUint(command[index+1:end], 16, 32)
			if err == nil && number == 0 {
				boundary, _ := gitANSIBoundary(command, end)
				return value.String(), boundary, false
			}
			if err != nil || escape != 'x' && !utf8.ValidRune(rune(number)) {
				valid = false
			} else if escape == 'x' {
				value.WriteByte(byte(number))
			} else {
				value.WriteRune(rune(number))
			}
			index = end - 1
		default:
			if escape >= '0' && escape <= '7' {
				end := index + 1
				for end < len(command) && end < index+3 && command[end] >= '0' && command[end] <= '7' {
					end++
				}
				number, _ := strconv.ParseUint(command[index:end], 8, 32)
				if byte(number) == 0 {
					boundary, _ := gitANSIBoundary(command, end)
					return value.String(), boundary, false
				}
				if number > 255 {
					valid = false
				} else {
					value.WriteByte(byte(number))
				}
				index = end - 1
			} else {
				valid = false
			}
		}
	}
	return value.String(), len(command) - 1, false
}
