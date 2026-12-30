package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/supportdiagnostics"
)

func diagnosticFailure(out, errout io.Writer, jsonOutput bool, code int, errorCode string, publication *supportdiagnostics.WriteResult, err error) int {
	message := supportdiagnostics.SanitizeText(err.Error())
	if jsonOutput {
		if json.NewEncoder(out).Encode(map[string]any{"format": supportdiagnostics.Format, "schema_version": 1, "bundle_type": "tenetora-diagnostics", "status": "blocked", "error_code": errorCode, "error": message, "redaction": "strict", "output": publication}) != nil {
			return 1
		}
	} else {
		if publication != nil {
			fmt.Fprintf(errout, "Diagnostics output: %s; committed=%t; recovery=%s; recovery-required=%t; previous-restored=%t; backup-retained=%t\n", publication.Status, publication.OperationCommitted, publication.RecoveryStatus, publication.RecoveryRequired, publication.RecoveredPrevious, publication.BackupRetained)
			for _, path := range publication.RecoveryPaths {
				fmt.Fprintln(errout, "- "+path)
			}
		}
		fmt.Fprintln(errout, message)
	}
	return code
}
func runDiagnostics(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags, err := parseEnvironmentFlags("diagnostics", args, stderr)
	if err != nil {
		return diagnosticFailure(stdout, stderr, flags.json, 2, "invalid-arguments", nil, err)
	}
	if flags.help {
		if _, err := fmt.Fprintln(stdout, "tenetora diagnostics [-p <project>] [-t auto|all|tools] [-s global|project|both] [--json] [--output <zip-file>] [--force]\nOnly strictly redacted metadata is exported. / 仅导出严格脱敏的元数据。"); err != nil {
			return 1
		}
		return 0
	}
	options, err := environmentOptions(flags)
	if err != nil {
		return diagnosticFailure(stdout, stderr, flags.json, 2, "invalid-project", nil, err)
	}
	if !prepareEnvironmentQueryLanguage(ctx, lang, stderr) {
		return 1
	}
	if _, _, err := environmentstatus.ParseTools(flags.tools, options.Root, options.Homes, options.Environment); err != nil {
		return diagnosticFailure(stdout, stderr, flags.json, 2, "invalid-tools", nil, err)
	}
	report, err := environmentstatus.Collect(ctx, options)
	if err != nil {
		return diagnosticFailure(stdout, stderr, flags.json, 1, "inventory-unavailable", nil, err)
	}
	payload := supportdiagnostics.Build(report)
	var publication *supportdiagnostics.WriteResult
	if flags.output != "" {
		result, err := supportdiagnostics.Write(ctx, payload, supportdiagnostics.WriteOptions{Path: flags.output, UserHome: options.Homes.UserHome, Force: flags.force})
		publication = &result
		if err != nil {
			return diagnosticFailure(stdout, stderr, flags.json, 1, "output-failed", publication, err)
		}
	}
	if flags.json {
		value := struct {
			supportdiagnostics.Payload
			Output *supportdiagnostics.WriteResult `json:"output,omitempty"`
		}{payload, publication}
		if json.NewEncoder(stdout).Encode(value) != nil {
			return 1
		}
	} else {
		heading := localized(lang, "Diagnostics metadata available", "诊断元数据已就绪")
		if publication != nil {
			heading = localized(lang, "Diagnostics ZIP written", "诊断ZIP已写入")
		}
		if _, err := fmt.Fprintf(stdout, "%s: %s\n", heading, payload.Status); err != nil {
			return 1
		}
		if publication != nil && publication.BackupRetained {
			if _, err := fmt.Fprintln(stdout, localized(lang, "Previous selected output retained in bounded private recovery storage:", "已在有界私有恢复区保留上一个输出版本：")); err != nil {
				return 1
			}
			for _, path := range publication.RecoveryPaths {
				if _, err := fmt.Fprintln(stdout, "- "+path); err != nil {
					return 1
				}
			}
		}

	}
	return 0
}
