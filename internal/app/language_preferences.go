package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/uipreferences"
)

type invocationLanguageKey struct{}
type invocationLanguage struct {
	Home            string
	Persist         bool
	Explicit        bool
	PromptOnInstall bool
}

var installLanguagePromptReader = func(input io.Reader, _ io.Writer) (io.ReadCloser, error) {
	return hooksPromptReader(input)
}

// Reads ordinary preferences without changing environment or creating state.
// Explicit flag/environment selection wins; an absent default remains English.
func selectInvocationLanguage(ctx context.Context, raw string, explicit bool) (context.Context, string, bool) {
	selected := invocationLanguage{Persist: raw != "", Explicit: explicit && strings.TrimSpace(raw) != ""}
	homes, homeErr := installationHomes()
	if homeErr == nil {
		selected.Home = homes.RuntimeHome
	}
	if !explicit && raw == "" && homeErr == nil {
		preference, err := uipreferences.Read(ctx, homes.RuntimeHome)
		if err == nil {
			raw = preference.Language
			selected.PromptOnInstall = preference.Source == "default" && raw == ""
		}
	}
	value, ok := language(raw)
	return context.WithValue(ctx, invocationLanguageKey{}, selected), value, ok
}

func chooseInstallLanguage(ctx context.Context, lang string, stdin io.ReadCloser, stdout, stderr io.Writer, firstInstall func() bool) (context.Context, string, error) {
	selected, ok := ctx.Value(invocationLanguageKey{}).(invocationLanguage)
	if !ok || !selected.PromptOnInstall || (runtime.GOOS != "darwin" && runtime.GOOS != "linux" && runtime.GOOS != "windows") {
		return ctx, lang, nil
	}
	output, outputOK := stdout.(*os.File)
	diagnostics, diagnosticsOK := stderr.(*os.File)
	if !outputOK || !diagnosticsOK || !hooksInteractive(stdin) || !hooksInteractive(output) || !hooksInteractive(diagnostics) || !firstInstall() {
		return ctx, lang, nil
	}
	choice, err := promptInstallLanguage(ctx, stdin, stderr)
	if err != nil {
		return ctx, lang, err
	}
	selected.Explicit = true
	selected.PromptOnInstall = false
	return context.WithValue(ctx, invocationLanguageKey{}, selected), choice, nil
}

func promptInstallLanguage(ctx context.Context, stdin io.Reader, output io.Writer) (choice string, returned error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	input, err := installLanguagePromptReader(stdin, output)
	if err != nil {
		return "", err
	}
	stop := context.AfterFunc(ctx, func() { _ = input.Close() })
	defer func() {
		stop()
		returned = errors.Join(returned, input.Close())
	}()
	if _, err := fmt.Fprintln(output, "Select language / 选择语言\n  1) English\n  2) 中文"); err != nil {
		return "", err
	}
	scanner := bufio.NewScanner(io.LimitReader(input, 4096))
	for {
		if _, err := fmt.Fprintln(output, "Choice / 请选择 [1/2]"); err != nil {
			return "", err
		}
		if !scanner.Scan() {
			break
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		value := strings.TrimSpace(scanner.Text())
		switch value {
		case "1":
			return "en", nil
		case "2":
			return "zh", nil
		}
		if lang, valid := language(value); valid && value != "" {
			return lang, nil
		}
		if _, err := fmt.Fprintln(output, "Enter 1 or 2. / 请输入 1 或 2。"); err != nil {
			return "", err
		}
	}
	if err := errors.Join(ctx.Err(), scanner.Err()); err != nil {
		return "", err
	}
	return "", io.EOF
}

// Native query handlers preserve the existing flag/environment preference
// contract. A stored hint does not trigger a rewrite during a query.
func persistQueryLanguage(ctx context.Context, lang string) (uipreferences.Mutation, error) {
	selected, ok := ctx.Value(invocationLanguageKey{}).(invocationLanguage)
	if !ok || !selected.Persist {
		return uipreferences.Mutation{Status: "not-requested"}, nil
	}
	if selected.Home == "" {
		return uipreferences.Mutation{Status: "unavailable"}, errors.New("language preference home is unavailable")
	}
	return uipreferences.Set(ctx, selected.Home, lang)
}

func persistInstalledLanguage(ctx context.Context, homes installregistry.Homes, lang string, stderr io.Writer) {
	selected, ok := ctx.Value(invocationLanguageKey{}).(invocationLanguage)
	if !ok || !selected.Explicit {
		return
	}
	err := installmachine.WithStandaloneLease(ctx, homes, nil, func() error {
		source, err := installownership.Inspect(ctx, installownership.Options{Home: homes.RuntimeHome})
		if err != nil {
			return err
		}
		defer source.Close()
		if err := installunit.VerifyMachineExecutingSource(ctx, source); err != nil {
			return err
		}
		_, err = uipreferences.Set(ctx, source.Home, lang)
		return err
	})
	if err != nil {
		fmt.Fprintln(stderr, localized(lang, "Installation completed. Language preference persistence could not be confirmed.", "安装已完成。语言偏好保存状态无法确认。"))
	}
}
