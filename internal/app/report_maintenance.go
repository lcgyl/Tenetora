package app

import (
	"context"
	"time"

	"github.com/lcgyl/tenetora/internal/control"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// Housekeeping follows a successful primary mutation. Its outcome is exposed
// separately: callers must not retry an already committed semantic result
// merely because a protected report still needs attention.
func automaticReports(ctx context.Context, store *safeio.Store, actor control.Identity, output map[string]any) {
	output["operation_committed"] = true
	maintenance, err := control.MaintainReports(ctx, store, actor, 0, control.ReportOptions{Apply: true}, time.Now().UTC())
	if err != nil {
		output["report_maintenance"] = map[string]any{"status": "partial", "reason": err.Error()}
		output["maintenance_warning"] = "Primary operation committed; report maintenance requires attention. / 主操作已提交，报告维护仍需处理。"
		return
	}
	output["report_maintenance"] = maintenance
	if maintenance.Status == "partial" {
		output["maintenance_warning"] = "Primary operation committed; modified or pending report resources were preserved. / 主操作已提交，已保留修改或待恢复的报告资源。"
	}
	if value, ok := output["dispatch"].(control.Dispatch); ok {
		snapshot, err := control.DelegationStatus(ctx, store, actor, false)
		if err != nil {
			return
		}
		for _, current := range snapshot.Dispatches {
			if current.ID == value.ID {
				output["mutation_revision"] = output["revision"]
				output["dispatch"] = current
				output["revision"] = snapshot.Revision
				return
			}
		}
	}
	if _, ok := output["state"]; ok {
		view, err := control.Read(ctx, store, actor, time.Now().UTC())
		if err != nil || view.IdentityMatch != "exact" || view.Loop == nil {
			return
		}
		review := view.Review
		output["mutation_status"] = output["status"]
		output["mutation_revision"] = output["state"].(map[string]any)["revision"]
		output["status"] = view.Status
		output["stop_required"] = view.StopRequired
		output["state"] = map[string]any{"root_fingerprint": store.Fingerprint(), "revision": view.Revision, "loop": view.Loop, "review_cycle": review}
	}
}
