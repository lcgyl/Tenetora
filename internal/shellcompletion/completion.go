// Package shellcompletion renders shell registrations from the actual native
// command catalogue. Rendering is stdout data, never a shell or install action.
package shellcompletion

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"strings"
)

//go:embed catalog.json
var files embed.FS

type Command struct {
	Name    string   `json:"name"`
	Options []string `json:"options"`
}
type Catalog struct {
	Version  int       `json:"schema_version"`
	Commands []Command `json:"commands"`
}

var commandName = lazypattern.New(`^[a-z][a-z0-9-]*$`)
var optionName = lazypattern.New(`^--?[a-z][a-z0-9-]*$`)

func Read() (Catalog, error) {
	raw, err := files.ReadFile("catalog.json")
	if err != nil {
		return Catalog{}, err
	}
	var value Catalog
	if json.Unmarshal(raw, &value) != nil || value.Version != 1 || len(value.Commands) == 0 {
		return Catalog{}, errors.New("native command catalogue is unavailable")
	}
	seen := map[string]bool{}
	for _, command := range value.Commands {
		if !commandName.MatchString(command.Name) || seen[command.Name] {
			return Catalog{}, errors.New("invalid native command catalogue")
		}
		seen[command.Name] = true
		for _, option := range command.Options {
			if !optionName.MatchString(option) {
				return Catalog{}, errors.New("invalid native completion option")
			}
		}
	}
	return value, nil
}
func Names() ([]string, error) {
	catalog, err := Read()
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, command := range catalog.Commands {
		names = append(names, command.Name)
	}
	return names, nil
}
func Render(shell string) (string, error) {
	catalog, err := Read()
	if err != nil {
		return "", err
	}
	shell = strings.ToLower(strings.TrimSpace(shell))
	names := []string{}
	for _, command := range catalog.Commands {
		names = append(names, command.Name)
	}
	var out strings.Builder
	switch shell {
	case "bash":
		out.WriteString("# Tenetora native bash completion\n_tenetora_complete() {\n  local current command word skip\n  current=\"${COMP_WORDS[COMP_CWORD]}\"\n  command=\"\"; skip=0\n  for word in \"${COMP_WORDS[@]:1}\"; do\n    if [[ $skip == 1 ]]; then skip=0; continue; fi\n    if [[ $word == --lang ]]; then skip=1; continue; fi\n    if [[ $word == --lang=* || $word == -* ]]; then continue; fi\n    command=$word; break\n  done\n  local values\n  case \"$command\" in\n")
		for _, command := range catalog.Commands {
			fmt.Fprintf(&out, "    %s) values='%s' ;;\n", command.Name, strings.Join(command.Options, " "))
		}
		fmt.Fprintf(&out, "    *) values='%s' ;;\n  esac\n  COMPREPLY=( $(compgen -W \"$values\" -- \"$current\") )\n}\ncomplete -o default -F _tenetora_complete tenetora\n", strings.Join(names, " "))
	case "zsh":
		out.WriteString("#compdef tenetora\n_tenetora() {\n  local -a commands options\n")
		fmt.Fprintf(&out, "  commands=(%s)\n  if (( CURRENT == 2 )); then _describe 'command' commands; return; fi\n  case \"$words[2]\" in\n", strings.Join(names, " "))
		for _, command := range catalog.Commands {
			fmt.Fprintf(&out, "    %s) options=(%s) ;;\n", command.Name, strings.Join(command.Options, " "))
		}
		out.WriteString("    *) options=(--help --lang) ;;\n  esac\n  _describe 'option' options\n}\ncompdef _tenetora tenetora\n")
	case "fish":
		out.WriteString("# Tenetora native fish completion\ncomplete -c tenetora -f\ncomplete -c tenetora -l lang -r -a 'en zh'\n")
		fmt.Fprintf(&out, "complete -c tenetora -n '__fish_use_subcommand' -a '%s'\n", strings.Join(names, " "))
		for _, command := range catalog.Commands {
			for _, option := range command.Options {
				kind, name := "l", strings.TrimPrefix(option, "--")
				if !strings.HasPrefix(option, "--") {
					kind, name = "s", strings.TrimPrefix(option, "-")
				}
				fmt.Fprintf(&out, "complete -c tenetora -n '__fish_seen_subcommand_from %s' -%s %s\n", command.Name, kind, name)
			}
		}
	case "powershell":
		out.WriteString("# Tenetora native PowerShell completion\nRegister-ArgumentCompleter -Native -CommandName tenetora -ScriptBlock {\n  param($wordToComplete, $commandAst, $cursorPosition)\n  $command = $null; $skipLanguage = $false\n  foreach ($element in ($commandAst.CommandElements | Select-Object -Skip 1)) {\n    $word = $element.Extent.Text\n    if ($skipLanguage) { $skipLanguage = $false; continue }\n    if ($word -eq '--lang') { $skipLanguage = $true; continue }\n    if ($word.StartsWith('-')) { continue }\n    $command = $word; break\n  }\n  $values = switch ($command) {\n")
		for _, command := range catalog.Commands {
			fmt.Fprintf(&out, "    '%s' { @('%s') }\n", command.Name, strings.Join(command.Options, "','"))
		}
		fmt.Fprintf(&out, "    default { @('%s') }\n  }\n  $values | Where-Object { $_.StartsWith($wordToComplete, [System.StringComparison]::OrdinalIgnoreCase) } | ForEach-Object {\n    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n  }\n}\n", strings.Join(names, "','"))
	default:
		return "", errors.New("unsupported shell; use bash, zsh, fish or powershell")
	}
	return out.String(), nil
}
