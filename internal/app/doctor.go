package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/lcgyl/tenetora/internal/clipath"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/installmachine"
)

func runDoctor(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags, err := parseEnvironmentFlags("doctor", args, stderr)
	if err != nil {
		return environmentQueryFailure(stdout, stderr, flags.json, err)
	}
	if flags.help {
		if _, err := fmt.Fprintln(stdout, "tenetora doctor [-p <project>] [-t auto|all|tools] [-s global|project|both] [-j|--json] [--fix]"); err != nil {
			return 1
		}
		return 0
	}
	options, err := environmentOptions(flags)
	if err != nil {
		return environmentQueryFailure(stdout, stderr, flags.json, err)
	}
	if !prepareEnvironmentQueryLanguage(ctx, lang, stderr) {
		return 1
	}
	report, err := environmentstatus.Collect(ctx, options)
	if err != nil {
		return environmentQueryFailure(stdout, stderr, flags.json, err)
	}
	flags.verbose = true
	if flags.fix {
		result, err := configureUserPath(ctx, options.Homes, options.Environment["SHELL"], false)
		if err != nil {
			return doctorFixFailure(stdout, stderr, flags.json, lang, result, err)
		}
		if flags.json {
			payload := struct {
				environmentstatus.Report
				SafeFix clipath.Result `json:"safe_fix"`
			}{Report: report, SafeFix: result}
			if json.NewEncoder(stdout).Encode(payload) != nil {
				return 1
			}
			return 0
		}
		if _, err := fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Safe fix", "安全修复"), result.Status); err != nil {
			return 1
		}
	}
	return writeEnvironmentReport(report, flags, lang, stdout)
}

func doctorFixFailure(stdout, stderr io.Writer, jsonOutput bool, lang string, result clipath.Result, err error) int {
	if !result.Published && !result.RecoveryRequired && !errors.Is(err, installmachine.ErrRecovery) {
		return environmentQueryFailure(stdout, stderr, jsonOutput, err)
	}
	// A machine lease can fail its final ownership check after the PATH write.
	// Retain the publication facts and make the unresolved state visible.
	result.Format = clipath.Format
	result.Status = "RECOVERY_REQUIRED"
	result.RecoveryRequired = true
	result.Home, result.Profile, result.Command = "", "", ""
	if jsonOutput {
		payload := map[string]any{
			"schema":   environmentstatus.Schema,
			"status":   "error",
			"error":    inputguard.RedactOutput(err.Error()),
			"safe_fix": result,
		}
		if json.NewEncoder(stdout).Encode(payload) != nil {
			return 1
		}
		return 2
	}
	if _, writeErr := fmt.Fprintf(stderr, "%s: %s\n", localized(lang, "Safe fix", "安全修复"), result.Status); writeErr != nil {
		return 1
	}
	return environmentQueryFailure(stdout, stderr, false, err)
}
