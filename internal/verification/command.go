package verification

import (
	"errors"
	"strings"
	"unicode/utf8"
)

const MaxCommandTextBytes = 128 * 1024
const MaxCommandArgs = 1024

// ParseCommand implements the frozen Python shlex.split POSIX quote/escape
// contract with comments disabled. It tokenizes only: no expansion, shell,
// substitution, environment interpolation, globbing, or operator execution.
// Actual process validation still rejects an empty executable in argv.
func ParseCommand(command string) ([]string, error) {
	if len(command) > MaxCommandTextBytes || !utf8.ValidString(command) || strings.IndexByte(command, 0) >= 0 {
		return nil, errors.New("verification command text is invalid or exceeds its bound")
	}
	values := []string{}
	var word strings.Builder
	state := byte(0)
	started := false
	emit := func() error {
		if !started {
			return nil
		}
		if len(values) >= MaxCommandArgs {
			return errors.New("verification command has too many arguments")
		}
		values = append(values, word.String())
		word.Reset()
		started = false
		return nil
	}
	for index := 0; index < len(command); index++ {
		char := command[index]
		switch state {
		case '\'':
			if char == '\'' {
				state = 0
			} else {
				word.WriteByte(char)
			}
		case '"':
			switch char {
			case '"':
				state = 0
			case '\\':
				if index+1 >= len(command) {
					return nil, errors.New("verification command has an unfinished escape")
				}
				index++
				next := command[index]
				if next != '"' && next != '\\' {
					word.WriteByte('\\')
				}
				word.WriteByte(next)
			default:
				word.WriteByte(char)
			}
		default:
			switch char {
			case ' ', '\t', '\r', '\n':
				if err := emit(); err != nil {
					return nil, err
				}
			case '\'', '"':
				state = char
				started = true
			case '\\':
				if index+1 >= len(command) {
					return nil, errors.New("verification command has an unfinished escape")
				}
				index++
				word.WriteByte(command[index])
				started = true
			default:
				word.WriteByte(char)
				started = true
			}
		}
	}
	if state != 0 {
		return nil, errors.New("verification command has an unclosed quote")
	}
	if err := emit(); err != nil {
		return nil, err
	}
	return values, nil
}
