package app

import (
	"fmt"
	"io"
	"strings"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/inputguard"
)

// Keep committed migration and recovery feedback in every lifecycle text path,
// including a later initialization or refresh failure.
func printInitProjectOutcome(stdout, stderr io.Writer, project governance.InitProjectResult, lang string) error {
	if _, err := fmt.Fprintf(stdout, "%s: %s (%d %s)\n", inputguard.RedactOutput(project.Scope), project.Status, len(project.Files), localized(lang, "planned files", "计划文件")); err != nil {
		return err
	}
	if migration := project.Migration; migration != nil && migration.Applied {
		message := localized(lang, "Governance migration committed", "治理迁移已提交")
		if migration.Backup != "" {
			message += localized(lang, "; original backup: ", "；原始备份：") + inputguard.RedactOutput(migration.Backup)
		}
		if _, err := fmt.Fprintln(stdout, message); err != nil {
			return err
		}
	}
	if maintenance := project.ArtifactMaintenance; maintenance != nil && maintenance.Status == "partial" {
		_, err := fmt.Fprintln(stderr, localized(lang, "Initialization committed; change artifact maintenance requires attention: ", "初始化已提交；变更产物维护仍需处理：")+inputguard.RedactOutput(strings.Join(maintenance.Warnings, "; ")))
		return err
	}
	return nil
}
