package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/findingack"
	"github.com/lcgyl/tenetora/internal/inputguard"
)

func applyStatusAcknowledgement(ctx context.Context, options environmentstatus.Options, report environmentstatus.Report, flags environmentFlags) (environmentstatus.Report, findingack.Mutation, error) {
	id := flags.acknowledge
	if id == "" {
		id = flags.unacknowledge
	}
	var selected *environmentstatus.Finding
	for _, finding := range report.Findings {
		if finding.FindingID == id {
			copy := finding
			selected = &copy
			break
		}
	}
	if selected == nil {
		return report, findingack.Mutation{}, errors.New("no matching current finding id; refresh status and use its exact finding_id")
	}
	owner := flags.owner
	if owner == "" {
		owner = options.Environment["TENETORA_OWNER_ID"]
	}
	request := findingack.Request{Finding: *selected, OwnerID: owner, Reason: flags.reason, ExpiresDays: flags.expires, Now: options.Now}
	request.BeforeCommit = func(ctx context.Context) (findingack.Finding, error) {
		current, err := environmentstatus.Collect(ctx, options)
		if err != nil {
			return findingack.Finding{}, err
		}
		for _, finding := range current.Findings {
			if finding.FindingID == id {
				return finding, nil
			}
		}
		return findingack.Finding{}, errors.New("finding evidence changed before acknowledgement; reload current status")
	}
	var publication findingack.Mutation
	var err error
	if flags.acknowledge != "" {
		publication, err = findingack.Acknowledge(ctx, options.Root, request)
	} else {
		publication, err = findingack.Unacknowledge(ctx, options.Root, request)
	}
	if err != nil {
		return report, publication, err
	}
	updated, err := environmentstatus.Collect(ctx, options)
	if err != nil {
		return report, publication, err
	}
	updated.AcknowledgementAction = &environmentstatus.AcknowledgementAction{Action: publication.Action, Status: publication.Status, FindingID: publication.FindingID, ExpiresAt: publication.ExpiresAt, OperationCommitted: publication.OperationCommitted}
	return updated, publication, nil
}
func acknowledgementQueryFailure(out, errout io.Writer, jsonOutput bool, publication findingack.Mutation, err error) int {
	if jsonOutput {
		if json.NewEncoder(out).Encode(map[string]any{"schema": environmentstatus.Schema, "status": "error", "error": inputguard.RedactOutput(err.Error()), "acknowledgement_action": publication}) != nil {
			return 1
		}
	} else {
		fmt.Fprintf(errout, "Finding acknowledgement: %s; committed=%t; prepared-intent=%t\n", publication.Status, publication.OperationCommitted, publication.PreparedIntentRetained)
		fmt.Fprintln(errout, inputguard.RedactOutput(err.Error()))
	}
	return 2
}
