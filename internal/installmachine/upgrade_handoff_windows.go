package installmachine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const windowsHandoffOwnerFormat = "tenetora-machine-windows-handoff-owner-v1"

type windowsHandoffJournalRef struct {
	Operation  string                   `json:"operation"`
	Prefix     string                   `json:"prefix"`
	Descriptor safeio.PublicationProof  `json:"descriptor"`
	Before     safeio.PublicationProof  `json:"before"`
	Stream     safeio.ControlJournalRef `json:"stream"`
}
type windowsMachineHandoffRef struct {
	Format      string                   `json:"format"`
	Home        string                   `json:"home"`
	ParentID    string                   `json:"parent_id"`
	Generation  string                   `json:"generation"`
	Application windowsHandoffJournalRef `json:"application"`
	Reservation windowsHandoffJournalRef `json:"reservation"`
}
type windowsHandoffIssued struct {
	Format      string                           `json:"format"`
	Application string                           `json:"application"`
	Reservation string                           `json:"reservation"`
	Manifest    string                           `json:"manifest"`
	Publication safeio.WindowsHandoffPublication `json:"publication"`
}

type windowsHandoffChildGrant struct {
	Format      string                           `json:"format"`
	Publication safeio.WindowsHandoffPublication `json:"publication"`
	Child       safeio.WindowsHandoffProcess     `json:"child"`
}
type windowsHandoffWaitSettlement struct {
	Grant   windowsHandoffChildGrant `json:"grant"`
	SpentNS int64                    `json:"spent_ns"`
}

func windowsOriginalJournalRef(j *machineJournal) (windowsHandoffJournalRef, error) {
	if j == nil || j.streamRef == nil || j.descriptor.Format == "" || j.proof.Format == "" {
		return windowsHandoffJournalRef{}, ErrRecovery
	}
	return windowsHandoffJournalRef{j.id, j.prefix, j.descriptor, j.proof, *j.streamRef}, nil
}

func withUpgradeHandoffOwner(ctx context.Context, j *machineJournal, reservation *upgradeReservation, request Request, grant upgradeActivationGrant) (context.Context, error) {
	if reservation.identity.Fresh {
		return ctx, nil
	}
	home, raw, err := windowsUpgradeOwnerReference(ctx, j, reservation, request)
	if err != nil {
		return ctx, err
	}
	authority := safeio.WindowsHandoffAuthority{Reference: raw, Verify: func(checkCtx context.Context, owner json.RawMessage, proof safeio.WindowsHandoffPublication, purpose safeio.WindowsHandoffCheckPurpose) error {
		return VerifyWindowsHandoffOwner(checkCtx, home, owner, proof, purpose)
	}}
	authority.Issue = func(issueCtx context.Context, proof safeio.WindowsHandoffPublication) error {
		if err := j.check(issueCtx); err != nil {
			return err
		}
		if err := request.upgrade.source.Check(issueCtx); err != nil {
			return err
		}
		if err := checkUpgradeProjection(issueCtx, reservation, request, grant); err != nil {
			return err
		}
		if proof.WorkerSHA256 != reservation.identity.TargetBinary || proof.Home != digest([]byte(home)) || proof.OwnerSHA256 != digest(raw) {
			return ErrRecovery
		}
		issue := windowsHandoffIssued{windowsHandoffOwnerFormat, j.id, reservation.selected.journal.id, grant.Manifest, proof}
		if err := j.append(issueCtx, "windows-handoff-issued", issue); err != nil {
			return err
		}
		return j.check(issueCtx)
	}
	authority.Claim = func(claimCtx context.Context, proof safeio.WindowsHandoffPublication, child safeio.WindowsHandoffProcess) error {
		if child.PID == 0 || child.Created == 0 {
			return ErrRecovery
		}
		if err := j.check(claimCtx); err != nil {
			return err
		}
		if err := request.upgrade.source.Check(claimCtx); err != nil {
			return err
		}
		if err := checkUpgradeProjection(claimCtx, reservation, request, grant); err != nil {
			return err
		}
		if err := VerifyWindowsHandoffOwner(claimCtx, home, raw, proof, safeio.WindowsHandoffClaimCheck); err != nil {
			return err
		}
		return j.append(claimCtx, "windows-handoff-child-granted", windowsHandoffChildGrant{windowsHandoffOwnerFormat, proof, child})
	}
	authority.Settle = func(settleCtx context.Context, owner json.RawMessage, proof safeio.WindowsHandoffPublication, spent int64) error {
		return SettleWindowsHandoffWait(settleCtx, home, owner, proof, spent)
	}
	ctx, err = safeio.WithWindowsHandoffAuthority(ctx, authority)
	if err != nil {
		return ctx, err
	}
	return safeio.WithWindowsStoreTransactionAuthority(ctx, machineNativeTransactionAuthority(home, raw, j, func(checkCtx context.Context) error {
		return errors.Join(j.check(checkCtx), request.upgrade.source.Check(checkCtx), checkUpgradeProjection(checkCtx, reservation, request, grant))
	}))
}

type windowsMachineOwnerSelection struct {
	reference                windowsMachineHandoffRef
	observation              *installcoord.ControlObservation
	runtimeStore             *safeio.Store
	state                    *safeio.MetadataVersion
	application, reservation *restartJournal
	identity                 UpgradeIdentity
	grant                    upgradeActivationGrant
}

func (s *windowsMachineOwnerSelection) close() error {
	var result error
	if s.reservation != nil {
		result = errors.Join(result, s.reservation.close())
	}
	if s.application != nil {
		result = errors.Join(result, s.application.close())
	}
	if s.state != nil {
		result = errors.Join(result, s.state.Close())
	}
	if s.runtimeStore != nil {
		result = errors.Join(result, s.runtimeStore.Close())
	}
	if s.observation != nil {
		result = errors.Join(result, s.observation.Close())
	}
	return result
}
func (s *windowsMachineOwnerSelection) check(ctx context.Context) error {
	return errors.Join(s.observation.Check(ctx), s.state.CheckDirectory(ctx, s.runtimeStore, "state/go-v1/release-store"), s.application.journal.check(ctx), s.reservation.journal.check(ctx))
}

// Shared original-owner selection. The caller chooses whether settled history
// is admissible; native transactions always require the current active owner.
func selectWindowsMachineOwner(ctx context.Context, home string, raw json.RawMessage, homeSHA, rootID, stateID, workerSHA string, active bool) (out *windowsMachineOwnerSelection, returned error) {
	s := &windowsMachineOwnerSelection{}
	defer func() {
		if out == nil {
			returned = errors.Join(returned, s.close())
		}
	}()
	var reference windowsMachineHandoffRef
	if err := strictjson.DecodeBounded(raw, &reference, 32768); err != nil {
		return nil, err
	}
	canonical, err := installregistry.NormalizePath(home, "")
	if err != nil || reference.Format != windowsHandoffOwnerFormat || reference.Home != canonical || homeSHA != digest([]byte(canonical)) {
		return nil, errors.Join(ErrRecovery, err)
	}
	observation, err := installcoord.ObserveExistingControl(ctx, canonical)
	if err != nil {
		return nil, err
	}
	s.observation = observation
	if reference.ParentID != observation.ParentID() || reference.Application.Prefix != observation.Prefix() || reference.Reservation.Prefix != "upgrade-"+observation.Prefix() {
		return nil, ErrRecovery
	}
	if rootID != observation.TargetID() {
		return nil, ErrRecovery
	}
	runtimeStore, err := safeio.OpenInput(canonical)
	if err != nil {
		return nil, err
	}
	s.runtimeStore = runtimeStore
	state, err := runtimeStore.SelectMetadata(ctx, "state/go-v1/release-store", safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	s.state = state
	stateFacts, err := state.Facts()
	if err != nil || stateFacts.Kind != "directory" || stateFacts.NativeID != stateID {
		return nil, errors.Join(ErrRecovery, err)
	}
	application, err := readOriginalHandoffJournal(ctx, observation, reference.Application, active)
	if err != nil {
		return nil, err
	}
	s.application = application
	reservation, err := readOriginalHandoffJournal(ctx, observation, reference.Reservation, active)
	if err != nil {
		return nil, err
	}
	s.reservation = reservation
	if application.intent.Request.Homes.RuntimeHome != canonical || reservation.intent.Request.Homes.RuntimeHome != canonical {
		return nil, ErrRecovery
	}
	grant, err := activationGrant(application.events)
	if err != nil || grant == nil || grant.Reservation != reservation.journal.id {
		return nil, errors.Join(ErrRecovery, err)
	}
	if len(reservation.journal.snapshots) != 1 || reservation.journal.snapshots[0].Key != "upgrade-source" || reservation.journal.snapshots[0].Kind != "upgrade" || len(application.journal.snapshots) == 0 || application.journal.snapshots[0].Key != "runtime-source" || application.journal.snapshots[0].Kind != "source" {
		return nil, ErrRecovery
	}
	var identity UpgradeIdentity
	if err := readHandoffOwnerSnapshot(ctx, reservation, 0, &identity); err != nil {
		return nil, err
	}
	var workerIssue upgradeIssue
	historicalGeneration := false
	nativeIssued := false
	for _, event := range reservation.events {
		if event.Phase == "upgrade-worker-issued" {
			if err := strictjson.Decode(event.Facts, &workerIssue); err != nil {
				return nil, err
			}
			if workerIssue.Generation == reference.Generation && workerIssue.TokenSHA != "" {
				historicalGeneration = true
			}
		}
		if event.Phase == "upgrade-windows-native-issued" {
			var manifest string
			if strictjson.Decode(event.Facts, &manifest) != nil || manifest != identity.TargetManifest {
				return nil, ErrRecovery
			}
			nativeIssued = true
		}
	}
	if !nativeIssued || !historicalGeneration || active && (workerIssue.Generation == "" || workerIssue.TokenSHA == "" || workerIssue.Generation != reference.Generation) {
		return nil, ErrRecovery
	}
	var before installownership.Report
	if err := readHandoffOwnerSnapshot(ctx, application, 0, &before); err != nil {
		return nil, err
	}
	if identity.Fresh || identity.TargetManifest != grant.Manifest || workerSHA != identity.TargetBinary || !before.RuntimeResourcesVerified || !before.SnapshotAvailable || before.Identity == nil || before.Home != canonical || before.HomeFingerprint != homeSHA || before.Identity.ManifestSHA256 != identity.BeforeManifest || before.Identity.SourceSHA256 != identity.BeforeSourceSHA || before.Identity.Version != identity.BeforeVersion || before.SnapshotSHA256 != identity.BeforeSnapshot {
		return nil, ErrRecovery
	}

	s.reference = reference
	s.identity = identity
	s.grant = *grant
	// Prerequisite proposals cannot stand in for their original public events.
	for _, owner := range []*restartJournal{application, reservation} {
		for _, event := range owner.events {
			if event.Phase != "upgrade-activation-issued" && event.Phase != "upgrade-worker-issued" && event.Phase != "upgrade-windows-native-issued" {
				continue
			}
			name := owner.journal.recordPath(fmt.Sprintf("event-%08d.json", event.Sequence))
			p, ok := owner.publications[name]
			if !ok {
				return nil, ErrRecovery
			}
			if err := observation.Store().CheckPublication(ctx, p); err != nil {
				return nil, err
			}
		}
	}
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// This observer never takes the coordinator lease, resumes a control slot or
// writes progress. The parent still owns that lease during child startup.
func VerifyWindowsHandoffOwner(ctx context.Context, home string, raw json.RawMessage, proof safeio.WindowsHandoffPublication, purpose safeio.WindowsHandoffCheckPurpose) (returned error) {
	if purpose != safeio.WindowsHandoffIssueCheck && purpose != safeio.WindowsHandoffEnterCheck && purpose != safeio.WindowsHandoffRetireCheck && purpose != safeio.WindowsHandoffClaimCheck {
		return ErrRecovery
	}

	if proof.OwnerSHA256 != digest(raw) {
		return ErrRecovery
	}
	owner, err := selectWindowsMachineOwner(ctx, home, raw, proof.Home, proof.RootID, proof.StateID, proof.WorkerSHA256, purpose != safeio.WindowsHandoffRetireCheck)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, owner.close()) }()
	observation, application, reservation, grant := owner.observation, owner.application, owner.reservation, &owner.grant
	matched := 0
	for _, event := range application.events {
		if event.Phase != "windows-handoff-issued" {
			continue
		}
		var issued windowsHandoffIssued
		if err := strictjson.Decode(event.Facts, &issued); err != nil {
			return err
		}
		if issued.Format != windowsHandoffOwnerFormat || issued.Application != application.journal.id || issued.Reservation != reservation.journal.id || issued.Manifest != grant.Manifest {
			return ErrRecovery
		}
		if issued.Publication.File.ID != proof.File.ID {
			continue
		}
		if issued.Publication != proof {
			return ErrRecovery
		}
		// Issued-only anchors do not prove the owner completed publication.
		name := application.journal.recordPath(fmt.Sprintf("event-%08d.json", event.Sequence))
		publication, exists := application.publications[name]
		if !exists {
			return ErrRecovery
		}
		if err := observation.Store().CheckPublication(ctx, publication); err != nil {
			return err
		}
		matched++
	}
	if matched != 1 {
		return ErrRecovery
	}
	// The complete event stream may retain an issued-only original anchor
	// after an interrupted publication. Such bytes describe the proposal;
	// they cannot grant or settle an allowance until its original public
	// event is confirmed. Authenticate the history used by accounting as
	// well as the current transfer before permitting a successor.
	for _, event := range application.events {
		if event.Phase != "windows-handoff-child-granted" && event.Phase != "windows-handoff-wait-settled" {
			continue
		}
		name := application.journal.recordPath(fmt.Sprintf("event-%08d.json", event.Sequence))
		publication, exists := application.publications[name]
		if !exists {
			return ErrRecovery
		}
		if err := observation.Store().CheckPublication(ctx, publication); err != nil {
			return err
		}
	}
	if err := checkWindowsHandoffBudgetLedger(application.events, proof, purpose); err != nil {
		return err
	}
	if purpose != safeio.WindowsHandoffIssueCheck {
		grants := 0
		self, err := safeio.CurrentWindowsHandoffProcess()
		if err != nil {
			return err
		}
		for _, event := range application.events {
			if event.Phase != "windows-handoff-child-granted" {
				continue
			}
			var grant windowsHandoffChildGrant
			if err := strictjson.Decode(event.Facts, &grant); err != nil {
				return err
			}
			if grant.Publication.Budget.Transfer != proof.Budget.Transfer {
				continue
			}
			if grant.Format != windowsHandoffOwnerFormat || grant.Publication != proof || grant.Child.PID == 0 || grant.Child.Created == 0 {
				return ErrRecovery
			}
			if purpose == safeio.WindowsHandoffEnterCheck && grant.Child != self {
				return ErrRecovery
			}
			if purpose == safeio.WindowsHandoffRetireCheck && grant.Child != self {
				alive, err := safeio.WindowsHandoffProcessAlive(grant.Child)
				if err != nil || alive {
					return errors.Join(ErrRecovery, err)
				}
			}
			p, ok := application.publications[application.journal.recordPath(fmt.Sprintf("event-%08d.json", event.Sequence))]
			if !ok {
				return ErrRecovery
			}
			if err := observation.Store().CheckPublication(ctx, p); err != nil {
				return err
			}
			grants++
		}
		if purpose == safeio.WindowsHandoffEnterCheck && grants != 1 || purpose == safeio.WindowsHandoffClaimCheck && grants != 0 || grants > 1 {
			return ErrRecovery
		}
	}
	return owner.check(ctx)
}

func validHandoffBudget(t safeio.WindowsOccupationTransfer) bool {
	validID := func(s string) bool {
		if len(s) != 32 {
			return false
		}
		for _, r := range s {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
				return false
			}
		}
		return true
	}
	return validID(t.Invocation) && validID(t.Transfer) && t.LimitNS > 0 && t.LimitNS <= 60000000000 && t.SpentNS >= 0 && t.SpentNS < t.LimitNS
}

// Each signed transfer has one actual holder. A later transfer of the same
// invocation can only follow its confirmed settlement and cannot lower spent.
// This authenticates the complete immutable event sequence, not ledger totals
// supplied by a caller or an earlier valid prefix.
func checkWindowsHandoffBudgetLedger(events []machineEvent, proof safeio.WindowsHandoffPublication, purpose safeio.WindowsHandoffCheckPurpose) error {
	return checkWindowsHandoffBudgetLedgerForFormat(events, proof, purpose, windowsHandoffOwnerFormat)
}
func checkWindowsHandoffBudgetLedgerForFormat(events []machineEvent, proof safeio.WindowsHandoffPublication, purpose safeio.WindowsHandoffCheckPurpose, format string) error {
	if proof.Budget == (safeio.WindowsOccupationTransfer{}) && purpose == safeio.WindowsHandoffRetireCheck {
		return nil
	}
	if !validHandoffBudget(proof.Budget) {
		return ErrRecovery
	}
	grants := map[string]windowsHandoffChildGrant{}
	settled := map[string]windowsHandoffWaitSettlement{}
	latest := map[string]string{}
	for _, event := range events {
		switch event.Phase {
		case "windows-handoff-child-granted":
			var grant windowsHandoffChildGrant
			if err := strictjson.Decode(event.Facts, &grant); err != nil {
				return err
			}
			b := grant.Publication.Budget
			if grant.Format != format || grant.Child.PID == 0 || grant.Child.Created == 0 || !validHandoffBudget(b) {
				return ErrRecovery
			}
			if _, exists := grants[b.Transfer]; exists {
				return ErrRecovery
			}
			if oldID := latest[b.Invocation]; oldID != "" {
				old := grants[oldID]
				end, ok := settled[oldID]
				if !ok || end.Grant != old || b.LimitNS != old.Publication.Budget.LimitNS || b.SpentNS < end.SpentNS {
					return ErrRecovery
				}
			}
			grants[b.Transfer] = grant
			latest[b.Invocation] = b.Transfer
		case "windows-handoff-wait-settled":
			var end windowsHandoffWaitSettlement
			if err := strictjson.Decode(event.Facts, &end); err != nil {
				return err
			}
			b := end.Grant.Publication.Budget
			old, ok := grants[b.Transfer]
			if !ok || old != end.Grant || end.SpentNS < b.SpentNS || end.SpentNS > b.LimitNS {
				return ErrRecovery
			}
			if _, duplicate := settled[b.Transfer]; duplicate {
				return ErrRecovery
			}
			settled[b.Transfer] = end
		}
	}
	b := proof.Budget
	if current, exists := grants[b.Transfer]; exists {
		if purpose == safeio.WindowsHandoffClaimCheck {
			return ErrRecovery
		}
		if current.Publication != proof {
			return ErrRecovery
		}
		if purpose != safeio.WindowsHandoffRetireCheck && latest[b.Invocation] != b.Transfer {
			return ErrRecovery
		}
		return nil
	}
	if purpose == safeio.WindowsHandoffEnterCheck {
		return ErrRecovery
	}
	if priorID := latest[b.Invocation]; priorID != "" {
		prior := grants[priorID]
		end, ok := settled[priorID]
		if !ok || end.Grant != prior || b.LimitNS != prior.Publication.Budget.LimitNS || b.SpentNS < end.SpentNS {
			return ErrRecovery
		}
	}
	return nil
}

// Only called after the authenticated inherited parent has exited. This takes
// the real coordinator exclusion and selects the current history head again;
// a historical reader alone never supplies an appender.
func SettleWindowsHandoffWait(ctx context.Context, home string, raw json.RawMessage, proof safeio.WindowsHandoffPublication, spent int64) (returned error) {
	alive, err := safeio.WindowsHandoffProcessAlive(safeio.WindowsHandoffProcess{PID: proof.ParentPID, Created: proof.ParentCreated})
	if err != nil || alive {
		return errors.Join(ErrRecovery, err)
	}
	if spent < proof.Budget.SpentNS || spent > proof.Budget.LimitNS {
		return ErrRecovery
	}
	if err := VerifyWindowsHandoffOwner(ctx, home, raw, proof, safeio.WindowsHandoffEnterCheck); err != nil {
		return err
	}
	var ref windowsMachineHandoffRef
	if err := strictjson.DecodeBounded(raw, &ref, 32768); err != nil {
		return err
	}
	target, err := installcoord.Capture(ctx, home)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, target.Close()) }()
	lease, err := installcoord.OpenExisting(ctx, target, nil)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, lease.Close()) }()
	if err := requireNoRuntimePending(ctx, lease); err != nil {
		return err
	}
	reservation, err := readUpgradeReservation(ctx, lease)
	if err != nil || reservation == nil {
		return errors.Join(ErrRecovery, err)
	}
	defer func() { returned = errors.Join(returned, reservation.close()) }()
	application, err := selectRestartJournal(ctx, lease.ControlStore(), lease.ControlPrefix(), lease.CheckControlPath)
	if err != nil || application == nil {
		return errors.Join(ErrRecovery, err)
	}
	defer func() { returned = errors.Join(returned, application.close()) }()
	appRef, err := windowsOriginalJournalRef(application.journal)
	if err != nil {
		return err
	}
	reservedRef, err := windowsOriginalJournalRef(reservation.selected.journal)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(appRef, ref.Application) || !reflect.DeepEqual(reservedRef, ref.Reservation) || application.terminalProposal != nil {
		return ErrRecovery
	}
	pending, err := lease.ControlStore().PendingFixedPublication(ctx, application.journal.slotName)
	if err != nil || pending {
		return errors.Join(ErrRecovery, err)
	}
	for _, p := range application.publications {
		if err := lease.ControlStore().CheckPublication(ctx, p); err != nil {
			return err
		}
	}
	if err := VerifyWindowsHandoffOwner(ctx, home, raw, proof, safeio.WindowsHandoffEnterCheck); err != nil {
		return err
	}
	grant, err := activationGrant(application.events)
	if err != nil || grant == nil {
		return errors.Join(ErrRecovery, err)
	}
	options := reservedWindowsOptions(application.intent.Request)
	if err := grant.checkHookSnapshots(options, application); err != nil {
		return err
	}
	if err := checkUpgradeProjection(ctx, reservation, Request{Options: options}, *grant); err != nil {
		return err
	}
	self, err := safeio.CurrentWindowsHandoffProcess()
	if err != nil {
		return err
	}
	settlement := windowsHandoffWaitSettlement{windowsHandoffChildGrant{windowsHandoffOwnerFormat, proof, self}, spent}
	count := 0
	for _, event := range application.events {
		if event.Phase == "windows-handoff-wait-settled" {
			var old windowsHandoffWaitSettlement
			if err := strictjson.Decode(event.Facts, &old); err != nil {
				return err
			}
			if old.Grant.Publication.Budget.Transfer == proof.Budget.Transfer {
				if old != settlement {
					return ErrRecovery
				}
				count++
			}
		}
	}
	if count > 1 {
		return ErrRecovery
	}
	if count == 1 {
		return errors.Join(lease.Check(ctx), application.journal.check(ctx))
	}
	if err := application.journal.append(ctx, "windows-handoff-wait-settled", settlement); err != nil {
		return err
	}
	return errors.Join(lease.Check(ctx), application.journal.check(ctx))
}

func readOriginalHandoffJournal(ctx context.Context, o *installcoord.ControlObservation, ref windowsHandoffJournalRef, active bool) (selected *restartJournal, returned error) {
	return readOriginalTypedHandoffJournal(ctx, o, ref, active, journalIntentDomain{})
}

func readOriginalTypedHandoffJournal(ctx context.Context, o *installcoord.ControlObservation, ref windowsHandoffJournalRef, active bool, domain journalIntentDomain) (selected *restartJournal, returned error) {
	if ref.Operation == "" || ref.Descriptor.Path != ref.Prefix+ref.Operation+".descriptor.json" || ref.Descriptor.ParentID != o.ParentID() || ref.Before.ParentID != o.ParentID() || ref.Stream.HeaderProof.ParentID != o.ParentID() {
		return nil, ErrRecovery
	}
	if err := o.Store().CheckPublication(ctx, ref.Descriptor); err != nil {
		return nil, err
	}
	reader, err := loadJournalDescriptor(ctx, o.Store(), ref.Prefix, ref.Descriptor.Path, nil, domain)
	if err != nil {
		return nil, err
	}
	defer func() {
		if selected == nil {
			returned = errors.Join(returned, reader.close())
		}
	}()
	j := reader.journal
	if j.id != ref.Operation || j.descriptor != ref.Descriptor || j.proof != ref.Before || j.streamRef == nil || !reflect.DeepEqual(*j.streamRef, ref.Stream) || len(j.transitions) == 0 || active && (j.activation.Format == "" || reader.terminalProposal != nil || len(j.transitions) != 1) {
		return nil, ErrRecovery
	}
	if active {
		if err := o.Store().CheckPublication(ctx, j.transitions[0].After); err != nil {
			return nil, err
		}
	}
	return reader, nil
}

func readHandoffOwnerSnapshot(ctx context.Context, j *restartJournal, index int, out any) (returned error) {
	ref := j.journal.snapshots[index]
	raw, input, err := j.journal.store.SelectPublicationInput(ctx, ref.Proof, ref.Path, MaxUpgradeResultBytes)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	if err := strictjson.DecodeBounded(raw, out, MaxUpgradeResultBytes); err != nil {
		return err
	}
	return input.Check(ctx, j.journal.store, ref.Path)
}

func windowsUpgradeOwnerReference(ctx context.Context, j *machineJournal, reservation *upgradeReservation, request Request) (string, json.RawMessage, error) {
	application, err := windowsOriginalJournalRef(j)
	if err != nil {
		return "", nil, err
	}
	reserved, err := windowsOriginalJournalRef(reservation.selected.journal)
	if err != nil {
		return "", nil, err
	}
	parent, err := j.store.SelectMetadata(ctx, ".", safeio.MetadataOwnedDirectory)
	if err != nil {
		return "", nil, err
	}
	facts, err := parent.Facts()
	err = errors.Join(err, parent.Close())
	if err != nil {
		return "", nil, err
	}
	home, err := installregistry.NormalizePath(request.Options.Homes.RuntimeHome, "")
	if err != nil {
		return "", nil, err
	}
	generation := request.upgrade.authorization.Generation
	if generation == "" {
		if request.upgrade.nativeCompletion == nil {
			return "", nil, ErrRecovery
		}
		for _, event := range reservation.selected.events {
			if event.Phase == "upgrade-worker-issued" {
				var issue upgradeIssue
				if err := strictjson.Decode(event.Facts, &issue); err != nil {
					return "", nil, err
				}
				generation = issue.Generation
			}
		}
	}
	if generation == "" {
		return "", nil, ErrRecovery
	}
	reference := windowsMachineHandoffRef{Format: windowsHandoffOwnerFormat, Home: home, ParentID: facts.NativeID, Generation: generation, Application: application, Reservation: reserved}
	raw, err := json.Marshal(reference)
	if err != nil {
		return "", nil, err
	}
	return home, raw, nil
}

func WindowsMachineOwnerFormatForDispatch() string { return windowsHandoffOwnerFormat }
