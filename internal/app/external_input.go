package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func collectExternal(ctx context.Context, texts, files []string, useStdin bool, label string, stdin io.ReadCloser) ([]inputguard.Input, error) {
	return collectExternalChecked(ctx, texts, files, useStdin, label, stdin, nil)
}

func collectExternalChecked(ctx context.Context, texts, files []string, useStdin bool, label string, stdin io.ReadCloser, beforeFileOpen func(string) error) ([]inputguard.Input, error) {
	values, err := collectExternalDetailed(ctx, texts, files, useStdin, label, stdin, beforeFileOpen, false)
	if err != nil {
		return nil, err
	}
	result := []inputguard.Input{}
	for _, value := range values {
		result = append(result, inputguard.Input{Source: value.Source, Text: value.Text})
	}
	return result, nil
}

func collectExternalDetailed(ctx context.Context, texts, files []string, useStdin bool, label string, stdin io.ReadCloser, beforeFileOpen func(string) error, provenance bool) ([]inputguard.StandaloneInput, error) {
	count := len(texts) + len(files)
	if useStdin {
		count++
	}
	if count == 0 || count > inputguard.MaxInputs {
		return nil, errors.New("external input requires 1 to 32 text/file/stdin inputs")
	}
	inputs := []inputguard.StandaloneInput{}
	total := 0
	add := func(text, source, path string) error {
		if !utf8.ValidString(text) || len(text) > inputguard.MaxInputBytes {
			return errors.New("external input is invalid UTF-8 or exceeds its byte limit")
		}
		total += len(text)
		if total > inputguard.MaxTotalBytes {
			return errors.New("external input exceeds aggregate byte limit")
		}
		inputs = append(inputs, inputguard.StandaloneInput{Source: source, Text: text, Path: path})
		return nil
	}
	for index, text := range texts {
		source := label
		if len(texts) > 1 {
			source = fmt.Sprintf("%s:text-%d", label, index+1)
		}
		if err := add(text, source, ""); err != nil {
			return nil, err
		}
	}
	for index, path := range files {
		if provenance {
			var err error
			path, err = expandPromptLocator(path)
			if err != nil {
				return nil, err
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		content, resolved, err := readExternalSelected(ctx, path, beforeFileOpen)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		source, filePath := fmt.Sprintf("%s:file-%d", label, index+1), ""
		if provenance {
			source, filePath = label, resolved
		}
		if err := add(string(content), source, filePath); err != nil {
			return nil, err
		}
	}
	if useStdin {
		content, err := readOwnedInput(ctx, stdin, inputguard.MaxInputBytes)
		if err != nil {
			return nil, err
		}
		source := label + ":stdin"
		if provenance {
			source = label
		}
		if err := add(string(content), source, ""); err != nil {
			return nil, err
		}
	}
	return inputs, nil
}

// Select and read through one original handle, then validate it before the
// caller can use its bytes. The existing test seam runs before this final
// validation. An explicit initial alias is allowed; a later alias redirect is
// not a new selection. This ordinary authored input does not request private
// state permissions or read an ACL merely to scan a user-selected file.
func readExternalSelected(ctx context.Context, path string, beforeFileOpen func(string) error) (content []byte, resolved string, resultErr error) {
	failure := func() error {
		return errors.New("external input is unavailable, changed, redirected or exceeds its byte limit")
	}
	var err error
	resolved, err = filepath.EvalSymlinks(path)
	if err != nil {
		return nil, "", failure()
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return nil, "", failure()
	}
	store, err := safeio.Open(filepath.Dir(resolved))
	if err != nil {
		return nil, "", failure()
	}
	defer func() {
		if err := store.Close(); err != nil && resultErr == nil {
			content, resultErr = nil, failure()
		}
	}()
	if store.Path() != filepath.Dir(resolved) {
		return nil, "", failure()
	}
	content, selected, err := store.SelectInput(ctx, filepath.Base(resolved), inputguard.MaxInputBytes, safeio.InputAuthored)
	if err != nil || selected == nil {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		return nil, "", failure()
	}
	defer func() {
		if err := selected.Close(); err != nil && resultErr == nil {
			content, resultErr = nil, failure()
		}
	}()
	if beforeFileOpen != nil {
		if err := beforeFileOpen(path); err != nil {
			return nil, "", err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	current, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, "", failure()
	}
	current, err = filepath.Abs(current)
	if err != nil || current != resolved {
		return nil, "", failure()
	}
	if err := selected.Check(ctx, store, filepath.Base(resolved)); err != nil {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		return nil, "", failure()
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	return content, resolved, nil
}

func runExternalInput(ctx context.Context, texts, files []string, useStdin bool, label, lang string, jsonOutput bool, stdin io.ReadCloser, stdout, stderr io.Writer) int {
	inputs, err := collectExternal(ctx, texts, files, useStdin, label, stdin)
	if err != nil {
		return operationError(stdout, stderr, jsonOutput, err)
	}
	result, err := inputguard.Scan(inputs)
	if err != nil {
		return operationError(stdout, stderr, jsonOutput, err)
	}
	if err := ctx.Err(); err != nil {
		return operationError(stdout, stderr, jsonOutput, err)
	}
	if jsonOutput {
		err = json.NewEncoder(stdout).Encode(result)
	} else {
		_, err = fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "External input check", "外部输入检查"), result.Status)
		for _, finding := range result.Findings {
			if err != nil {
				break
			}
			_, err = fmt.Fprintf(stdout, "- %s %s %s:%d\n  %s\n", finding.Severity, finding.Type, finding.Source, finding.Line, finding.Snippet)
		}
	}
	if err != nil || result.Status != "pass" {
		return 1
	}
	return 0
}

func expandPromptLocator(path string) (string, error) {
	if !strings.HasPrefix(path, "~") {
		return path, nil
	}
	separator := strings.IndexAny(path, "/\\")
	name, tail := strings.TrimPrefix(path, "~"), ""
	if separator >= 0 {
		name, tail = path[1:separator], path[separator+1:]
	}
	userHome := ""
	var err error
	if name == "" {
		userHome, err = os.UserHomeDir()
	} else {
		var selected *user.User
		selected, err = user.Lookup(name)
		if err == nil {
			userHome = selected.HomeDir
		}
	}
	if err != nil {
		return "", errors.New("selected input user home could not be resolved")
	}
	return filepath.Join(userHome, tail), nil
}
