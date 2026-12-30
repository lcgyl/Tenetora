//go:build windows

package maintenance

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const uninstallOwnerFormat = "tenetora-windows-uninstall-owner-v1"

type uninstallHandoffRequest struct {
	Homes             installregistry.Homes `json:"homes"`
	Project           string                `json:"project"`
	Purge             bool                  `json:"purge"`
	IncludeHost       bool                  `json:"include_host_integrations"`
	EnvironmentSHA256 string                `json:"environment_sha256"`
}
type uninstallOwnerHeader struct {
	Format       string                         `json:"format"`
	Request      uninstallHandoffRequest        `json:"request"`
	Directory    string                         `json:"directory"`
	Source       safeio.WindowsImageSourceFacts `json:"source"`
	Parent       safeio.WindowsUninstallProcess `json:"parent"`
	Uninstall    safeio.PublicationProof        `json:"uninstall"`
	Purge        *safeio.PublicationProof       `json:"purge,omitempty"`
	Prefix       UninstallResult                `json:"prefix"`
	Predecessors []uninstallOwnerPredecessor    `json:"predecessors,omitempty"`
}
type uninstallOwnerEvent struct {
	Kind        string                              `json:"kind"`
	Publication *safeio.WindowsUninstallPublication `json:"publication,omitempty"`
	Child       *safeio.WindowsUninstallProcess     `json:"child,omitempty"`
	Wait        *safeio.WindowsUninstallWait        `json:"wait,omitempty"`
	Control     *safeio.PublicationProof            `json:"control,omitempty"`
	Result      *UninstallResult                    `json:"result,omitempty"`
	Failure     string                              `json:"failure,omitempty"`
	Artifact    *uninstallArtifactCleanup           `json:"artifact,omitempty"`
	Recovery    *uninstallRecoveredTerminal         `json:"recovery,omitempty"`
	Predecessor *UninstallHandoffRef                `json:"predecessor,omitempty"`
}

type uninstallRecoveredTerminal struct {
	Scope   string                         `json:"scope"`
	Process safeio.WindowsHandoffProcess   `json:"process"`
	Source  safeio.WindowsImageSourceFacts `json:"source"`
}

type uninstallWorkerCleanupKey struct{}
type uninstallWorkerCleanupCapability struct {
	reference UninstallHandoffRef
	process   safeio.WindowsHandoffProcess
}

type uninstallArtifactCleanup struct {
	Original safeio.WindowsRetirementFile  `json:"original"`
	After    *safeio.WindowsRetirementFile `json:"after,omitempty"`
	Absent   bool                          `json:"absent"`
}
type uninstallOwner struct {
	rawSHA256 string
	parent    *safeio.Store
	stream    *safeio.ControlJournal
	ref       UninstallHandoffRef
	header    uninstallOwnerHeader
	events    []uninstallOwnerEvent
}

func uninstallEnvironment(environment map[string]string) string {
	canonical := map[string]string{}
	for key, value := range environment {
		if key != "" {
			canonical[strings.ToUpper(key)] = value
		}
	}
	raw, _ := json.Marshal(canonical)
	return cleanupDigest(raw)
}
func currentUninstallEnvironment() map[string]string {
	values := map[string]string{}
	for _, entry := range os.Environ() {
		if key, value, ok := strings.Cut(entry, "="); ok {
			values[key] = value
		}
	}
	return values
}
func (o *uninstallOwner) close() error {
	if o == nil {
		return nil
	}
	return o.stream.Close()
}
func (o *uninstallOwner) append(ctx context.Context, event uninstallOwnerEvent) error {
	raw, err := json.Marshal(event)
	if err != nil {
		return err
	}
	out, err := o.stream.Append(ctx, raw)
	if err != nil || !out.Appended || !out.Durable {
		return errors.Join(safeio.ErrChanged, err)
	}
	o.events = append(o.events, event)
	return nil
}

func openUninstallOwner(ctx context.Context, parent *safeio.Store, raw json.RawMessage) (owner *uninstallOwner, returned error) {
	var ref UninstallHandoffRef
	if err := strictjson.DecodeBounded(raw, &ref, 32768); err != nil {
		return nil, err
	}
	if ref.Format != uninstallOwnerFormat || ref.Stream.HeaderProof.Root != parent.Fingerprint() || !cleanupHex(ref.Home) || ref.Directory == "" {
		return nil, safeio.ErrChanged
	}
	j, err := parent.OpenControlJournal(ctx, ref.Stream)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			returned = errors.Join(returned, j.Close())
		}
	}()
	read, err := j.Read(ctx)
	if err != nil {
		return nil, err
	}
	var header uninstallOwnerHeader
	if err := strictjson.DecodeBounded(read.Header, &header, strictjson.MaxBytes); err != nil {
		return nil, err
	}
	if header.Format != uninstallOwnerFormat || header.Directory != ref.Directory || cleanupDigest([]byte(header.Request.Homes.RuntimeHome)) != ref.Home || !strings.EqualFold(filepath.Dir(header.Request.Homes.RuntimeHome), parent.Path()) || header.Uninstall.Root != parent.Fingerprint() || header.Uninstall.Path != runtimeUninstallControl(header.Request.Homes.RuntimeHome) || header.Uninstall.Mode != 0600 || header.Source.ID == "" || !cleanupHex(header.Source.SHA256) || header.Parent.PID == 0 || header.Parent.Created == 0 {
		return nil, safeio.ErrChanged
	}
	if header.Request.Purge != (header.Purge != nil) {
		return nil, safeio.ErrChanged
	}
	if header.Purge != nil && (header.Purge.Root != parent.Fingerprint() || header.Purge.Path != runtimePurgeControl(header.Request.Homes.RuntimeHome)) {
		return nil, safeio.ErrChanged
	}
	owner = &uninstallOwner{parent: parent, stream: j, ref: ref, header: header, rawSHA256: cleanupDigest(raw)}
	if err := validateUninstallPredecessorShape(parent, ref, header); err != nil {
		return nil, err
	}
	for _, entry := range read.Entries {
		var event uninstallOwnerEvent
		if err := strictjson.DecodeBounded(entry.Payload, &event, strictjson.MaxBytes); err != nil {
			return nil, err
		}
		owner.events = append(owner.events, event)
	}
	keep = true
	return owner, nil
}

func (o *uninstallOwner) verify(ctx context.Context, p safeio.WindowsUninstallPublication, enter bool) error {
	if p.OwnerSHA256 != o.rawSHA256 || p.Home != o.ref.Home || p.ParentRoot != o.parent.Fingerprint() || p.Source != o.header.Source || p.Parent != o.header.Parent || p.Worker.SHA256 != o.header.Source.SHA256 {
		return safeio.ErrChanged
	}
	if err := validateUninstallPredecessorShape(o.parent, o.ref, o.header); err != nil {
		return err
	}
	for _, previous := range o.header.Predecessors {
		if previous.Unstarted {
			continue
		}
		for _, file := range []safeio.WindowsRetirementFile{previous.Publication.Packet, previous.Publication.Worker} {
			if strings.EqualFold(file.Path, p.Packet.Path) || strings.EqualFold(file.Path, p.Worker.Path) || file.ID == p.Packet.ID || file.ID == p.Worker.ID {
				return safeio.ErrChanged
			}
		}
	}
	issues, grants, settled, terminal, recovered := 0, 0, 0, 0, 0
	terminalSuccess := false
	latestControl := o.header.Uninstall
	var recoveryControl *safeio.PublicationProof
	artifacts := map[string]bool{}
	cleanupComplete := false
	predecessorArtifacts := map[string]bool{}
	var child safeio.WindowsUninstallProcess
	for _, event := range o.events {
		switch event.Kind {
		case "record-issued":
			if event.Control == nil || event.Control.Root != o.parent.Fingerprint() || (event.Control.Path != o.header.Uninstall.Path && (!o.header.Request.Purge || event.Control.Path != o.header.Purge.Path) && event.Control.Path != runtimePurgeControl(o.header.Request.Homes.RuntimeHome)+".progress") {
				return safeio.ErrChanged
			}
			if event.Control.Path == o.header.Uninstall.Path {
				latestControl = *event.Control
			}
		case "handoff-issued":
			if event.Publication == nil || !reflect.DeepEqual(*event.Publication, p) {
				return safeio.ErrChanged
			}
			issues++
		case "child-granted":
			if event.Publication == nil || event.Child == nil || !reflect.DeepEqual(*event.Publication, p) || event.Child.PID == 0 || event.Child.Created == 0 {
				return safeio.ErrChanged
			}
			grants++
			child = *event.Child
		case "wait-settled":
			if event.Publication == nil || event.Wait == nil || !reflect.DeepEqual(*event.Publication, p) {
				return safeio.ErrChanged
			}
			var budget struct {
				LimitNS int64 `json:"limit_ns"`
				SpentNS int64 `json:"spent_ns"`
			}
			if err := json.Unmarshal(p.Budget, &budget); err != nil || event.Wait.SpentNS < budget.SpentNS || event.Wait.SpentNS > budget.LimitNS || event.Wait.Completed && (!event.Wait.ParentExited || event.Wait.Failure != "") {
				return safeio.ErrChanged
			}
			settled++
		case "terminal":
			if recovered != 0 || event.Publication == nil || !reflect.DeepEqual(*event.Publication, p) || event.Result == nil {
				return safeio.ErrChanged
			}
			terminalSuccess = event.Failure == "" && !event.Result.RecoveryRequired && (event.Result.Status == "applied" || event.Result.Status == "already-absent")
			terminal++
		case "recovery-terminal":
			if issues != 1 || grants != 1 || recovered != 0 || terminalSuccess || event.Publication == nil || !reflect.DeepEqual(*event.Publication, p) ||
				event.Control == nil || *event.Control != latestControl || event.Recovery == nil || event.Recovery.Scope != "runtime-retirement" ||
				event.Recovery.Process.PID == 0 || event.Recovery.Process.Created == 0 ||
				event.Recovery.Process == (safeio.WindowsHandoffProcess{PID: child.PID, Created: child.Created}) ||
				event.Recovery.Process == (safeio.WindowsHandoffProcess{PID: o.header.Parent.PID, Created: o.header.Parent.Created}) ||
				event.Recovery.Source.ID == "" || event.Recovery.Source.ID == p.Worker.ID || event.Recovery.Source.SHA256 != o.header.Source.SHA256 ||
				event.Recovery.Source.Size <= 0 || event.Recovery.Source.Size != o.header.Source.Size || event.Result == nil || event.Failure != "" || event.Result.RecoveryRequired ||
				(event.Result.Status != "applied" && event.Result.Status != "already-absent") || event.Result.HelperCleanup != "pending" {
				return safeio.ErrChanged
			}
			recoveryControl = event.Control
			recovered++
			terminalSuccess = true
		case "artifact-retired":
			if !terminalSuccess || cleanupComplete || event.Artifact == nil || !event.Artifact.Absent || (!reflect.DeepEqual(event.Artifact.Original, p.Worker) && !reflect.DeepEqual(event.Artifact.Original, p.Packet)) || artifacts[event.Artifact.Original.Path] {
				return safeio.ErrChanged
			}
			if after := event.Artifact.After; after != nil {
				expected := event.Artifact.Original
				if expected.Links != 1 || after.Links != 0 || after.Change <= 0 {
					return safeio.ErrChanged
				}
				expected.Change = after.Change
				expected.Links = 0
				expected.NativeStep++
				if !reflect.DeepEqual(expected, *after) {
					return safeio.ErrChanged
				}
			}
			artifacts[event.Artifact.Original.Path] = true
		case "predecessor-artifact-retired":
			if !terminalSuccess || cleanupComplete || event.Predecessor == nil || event.Artifact == nil || !event.Artifact.Absent {
				return safeio.ErrChanged
			}
			matched := false
			for _, predecessor := range o.header.Predecessors {
				if !reflect.DeepEqual(predecessor.Reference, *event.Predecessor) {
					continue
				}
				if predecessor.Unstarted {
					continue
				}
				for _, original := range []safeio.WindowsRetirementFile{predecessor.Publication.Packet, predecessor.Publication.Worker} {
					if reflect.DeepEqual(event.Artifact.Original, original) {
						matched = true
					}
				}
			}
			key := predecessorArtifactKey(*event.Predecessor, event.Artifact.Original.Path)
			if !matched || predecessorArtifacts[key] {
				return safeio.ErrChanged
			}
			if after := event.Artifact.After; after != nil {
				expected := event.Artifact.Original
				if expected.Links != 1 || after.Links != 0 || after.Change <= 0 {
					return safeio.ErrChanged
				}
				expected.Change, expected.Links = after.Change, 0
				expected.NativeStep++
				if !reflect.DeepEqual(expected, *after) {
					return safeio.ErrChanged
				}
			}
			predecessorArtifacts[key] = true
		case "artifact-cleanup-complete":
			if !terminalSuccess || cleanupComplete || uninstallPredecessorCreationUnknown(o.header.Predecessors) || len(artifacts) != 2 || len(predecessorArtifacts) != uninstallPredecessorArtifactCount(o.header.Predecessors) || event.Artifact != nil || event.Failure != "" {
				return safeio.ErrChanged
			}
			cleanupComplete = true
		default:
			return safeio.ErrChanged
		}
	}
	if issues != 1 || grants > 1 || settled > 1 || terminal > 1 || recovered > 1 || recoveryControl != nil && *recoveryControl != latestControl {
		return safeio.ErrChanged
	}
	if enter {
		self, err := safeio.CurrentWindowsHandoffProcess()
		if err != nil || grants != 1 || self.PID != child.PID || self.Created != child.Created || terminal != 0 || recovered != 0 {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	return o.stream.Check(ctx)
}

type uninstallSender struct {
	source       *safeio.WindowsImageSource
	options      UninstallOptions
	publications map[string]safeio.PublicationProof
	owner        *uninstallOwner
}

func (s *uninstallSender) publication(ctx context.Context, store *safeio.Store, name string, p safeio.PublicationProof) error {
	parent := filepath.Dir(s.options.Homes.RuntimeHome)
	if !strings.EqualFold(store.Path(), parent) {
		return nil
	}
	if name != runtimeUninstallControl(s.options.Homes.RuntimeHome) && name != runtimePurgeControl(s.options.Homes.RuntimeHome) && name != runtimePurgeControl(s.options.Homes.RuntimeHome)+".progress" {
		return nil
	}
	s.publications[name] = p
	if s.owner != nil {
		if err := s.owner.append(ctx, uninstallOwnerEvent{Kind: "record-issued", Control: &p}); err != nil {
			return safeio.RetainIssuedPublication(p, err)
		}
	}
	return nil
}

func WithWindowsUninstallHandoff(ctx context.Context, opts UninstallOptions) (context.Context, func() error, error) {
	if opts.Project != "" {
		project, err := installregistry.CanonicalProjectPath(opts.Project, opts.Homes)
		if err != nil {
			return ctx, nil, err
		}
		opts.Project = project
	}
	recovery, closeRecovery, err := windowsUninstallRecoveryContext(ctx, opts)
	if err != nil {
		return ctx, nil, err
	}
	if _, ok := recovery.Value(uninstallHandoffKey{}).(uninstallHandoffHooks); ok {
		return recovery, closeRecovery, nil
	}
	if _, ok := recovery.Value(uninstallRecoveryTerminalKey{}).(*uninstallRecoveryCapability); ok {
		return recovery, closeRecovery, nil
	}
	if takeover, ok := recovery.Value(uninstallTakeoverKey{}).(*uninstallTakeoverCapability); ok {
		sender := &uninstallSender{source: takeover.image, options: opts, publications: map[string]safeio.PublicationProof{}}
		return context.WithValue(recovery, uninstallHandoffKey{}, sender.hooks(takeover)), closeRecovery, nil
	}
	if err := closeRecovery(); err != nil {
		return ctx, nil, err
	}
	ctx = recovery
	// Route by the actual mapped image. Junction spelling is not an identity
	// check; before-retire still requires the original selected file ID/SHA.
	source, err := safeio.AcquireWindowsImageSource(ctx, 64*1024*1024)
	if err != nil {
		return ctx, nil, fmt.Errorf("retain original uninstall image: %w", err)
	}
	sender := &uninstallSender{source: source, options: opts, publications: map[string]safeio.PublicationProof{}}
	return context.WithValue(ctx, uninstallHandoffKey{}, sender.hooks(nil)), source.Close, nil
}

func (sender *uninstallSender) hooks(takeover *uninstallTakeoverCapability) uninstallHandoffHooks {
	hooks := uninstallHandoffHooks{publication: sender.publication, beforeRetire: sender.before}
	hooks.beforeControlWrite = func(ctx context.Context, store *safeio.Store, name string, input *safeio.InputVersion) error {
		if proof, ok := sender.publications[name]; ok && proof.Root == store.Fingerprint() {
			return checkUninstallControlInput(ctx, store, proof, input)
		}
		if takeover != nil && name == takeover.control.Path && store.Fingerprint() == takeover.owner.parent.Fingerprint() {
			return checkUninstallControlInput(ctx, store, takeover.control, input)
		}
		return nil
	}
	return hooks
}

func (o *uninstallOwner) verifyRecovery(ctx context.Context) error {
	var issued *safeio.WindowsUninstallPublication
	count := 0
	for _, event := range o.events {
		if event.Kind == "handoff-issued" {
			if event.Publication == nil {
				return safeio.ErrChanged
			}
			issued = event.Publication
			count++
		}
	}
	if count > 1 {
		return safeio.ErrChanged
	}
	if issued != nil {
		return o.verify(ctx, *issued, false)
	}
	for _, event := range o.events {
		if event.Kind != "record-issued" || event.Control == nil || event.Control.Root != o.parent.Fingerprint() || (event.Control.Path != o.header.Uninstall.Path && (!o.header.Request.Purge || event.Control.Path != o.header.Purge.Path) && event.Control.Path != runtimePurgeControl(o.header.Request.Homes.RuntimeHome)+".progress") {
			return safeio.ErrChanged
		}
	}
	return o.stream.Check(ctx)
}

func (s *uninstallSender) before(ctx context.Context, store *safeio.Store, journal uninstallJournal, record *runtimeUninstall, opts UninstallOptions, result *UninstallResult) (returned error) {
	_, source, err := s.source.Snapshot(ctx)
	if err != nil {
		return err
	}
	matched := false
	for _, item := range record.Items {
		if item.NativeID == source.ID && item.Digest == source.SHA256 {
			matched = true
		}
	}
	if takeover, ok := ctx.Value(uninstallTakeoverKey{}).(*uninstallTakeoverCapability); ok && takeover != nil && takeover.unstarted {
		matched = true
	}
	if !matched {
		return nil
	}
	takeover, takingOver := ctx.Value(uninstallTakeoverKey{}).(*uninstallTakeoverCapability)
	if record.Worker != nil {
		if !takingOver || takeover == nil {
			return errors.New("original uninstall continuation is pending; preserve its recorded source")
		}
		if err := takeover.check(ctx, store, *record); err != nil {
			return err
		}
	} else {
		if takingOver {
			return safeio.ErrChanged
		}
		for _, item := range record.Items {
			if item.Captured || item.Disposed {
				return errors.New("existing uninstall progress has no original process continuation")
			}
		}
	}
	p, ok := s.publications[journal.name]
	if !ok && takingOver {
		p, ok = takeover.control, true
	}
	if !ok || journal.name != runtimeUninstallControl(s.options.Homes.RuntimeHome) || !strings.EqualFold(journal.storage.Path(), filepath.Dir(store.Path())) {
		return errors.New("original uninstall publication issuer is unavailable")
	}
	raw, selected, err := journal.storage.SelectPublicationInput(ctx, p, p.Path, strictjson.MaxBytes)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, selected.Close()) }()
	var initial runtimeUninstall
	if err := strictjson.Decode(raw, &initial); err != nil {
		return err
	}
	if err := initial.validate(store); err != nil || initial.Directory != journal.directory || (!takingOver && initial.Worker != nil) || (takingOver && !uninstallRecordOwnerIs(initial, takeover.owner.ref)) {
		return errors.Join(safeio.ErrChanged, err)
	}
	*record = initial
	var purge *safeio.PublicationProof
	if s.options.Purge {
		proof, ok := s.publications[runtimePurgeControl(store.Path())]
		if !ok && takingOver {
			proof, err = takeover.owner.latestControl(runtimePurgeControl(store.Path()))
			if err != nil && takeover.owner.header.Purge != nil {
				proof, err = *takeover.owner.header.Purge, nil
			}
			if err != nil {
				return err
			}
			ok = true
		}
		if !ok {
			return errors.New("original purge publication issuer is unavailable")
		}
		if err := journal.storage.CheckPublication(ctx, proof); err != nil {
			return err
		}
		purge = &proof
	}
	parentProcess, err := safeio.CurrentWindowsHandoffProcess()
	if err != nil {
		return err
	}
	header := uninstallOwnerHeader{Format: uninstallOwnerFormat, Request: uninstallHandoffRequest{Homes: s.options.Homes, Project: s.options.Project, Purge: s.options.Purge, IncludeHost: s.options.IncludeHostIntegrations, EnvironmentSHA256: uninstallEnvironment(s.options.Environment)}, Directory: journal.directory, Source: source, Parent: safeio.WindowsUninstallProcess{PID: parentProcess.PID, Created: parentProcess.Created}, Uninstall: p, Purge: purge, Prefix: *result}
	if takingOver {
		header.Predecessors, err = takeover.predecessors(ctx)
		if err != nil {
			return err
		}
	}
	header.Prefix.Purge = s.options.Purge
	data, err := json.Marshal(header)
	if err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	name := ".tenetora-uninstall-owner-" + record.Home[:16] + "-" + hex.EncodeToString(nonce[:]) + ".jsonl"
	j, stream, err := journal.storage.CreateControlJournal(ctx, name, data, 64*1024*1024)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, j.Close()) }()
	ref := UninstallHandoffRef{Format: uninstallOwnerFormat, Home: record.Home, Directory: journal.directory, Stream: stream}
	owner := &uninstallOwner{parent: journal.storage, stream: j, ref: ref, header: header}
	s.owner = owner
	defer func() { s.owner = nil }()
	if takingOver {
		record.Successor = &ref
	} else {
		record.Worker = &ref
	}
	if err := journal.write(ctx, store, *record); err != nil {
		return err
	}
	refRaw, err := json.Marshal(ref)
	if err != nil {
		return err
	}
	owner.rawSHA256 = cleanupDigest(refRaw)
	authority := safeio.WindowsUninstallAuthority{Reference: refRaw,
		Issue: func(ctx context.Context, p safeio.WindowsUninstallPublication) error {
			return owner.append(ctx, uninstallOwnerEvent{Kind: "handoff-issued", Publication: &p})
		},
		Verify: func(ctx context.Context, raw json.RawMessage, p safeio.WindowsUninstallPublication, enter bool) (returned error) {
			o, err := openUninstallOwner(ctx, journal.storage, raw)
			if err != nil {
				return err
			}
			defer func() { returned = errors.Join(returned, o.close()) }()
			return o.verify(ctx, p, enter)
		},
		Claim: func(ctx context.Context, p safeio.WindowsUninstallPublication, child safeio.WindowsUninstallProcess) error {
			return owner.append(ctx, uninstallOwnerEvent{Kind: "child-granted", Publication: &p, Child: &child})
		},
		Settle: func(context.Context, json.RawMessage, safeio.WindowsUninstallPublication, safeio.WindowsUninstallWait) error {
			return safeio.ErrChanged
		},
	}
	started, err := journal.storage.StartWindowsUninstallHandoff(ctx, store.Path(), s.source, authority)
	result.Handoff = &UninstallHandoffResult{Owner: ref, Process: started}
	result.RecoveryPath = filepath.Join(journal.storage.Path(), name)
	if err != nil {
		return err
	}
	if !started.Started || !started.Ready {
		return safeio.ErrChanged
	}
	return ErrUninstallHandoff
}

func (o *uninstallOwner) latestControl(name string) (safeio.PublicationProof, error) {
	var latest safeio.PublicationProof
	for _, event := range o.events {
		if event.Kind == "record-issued" && event.Control != nil && event.Control.Path == name {
			latest = *event.Control
		}
	}
	if latest.FileID == "" {
		return latest, safeio.ErrChanged
	}
	return latest, nil
}

func RunWindowsUninstallHandoff(ctx context.Context, parentPath, packetName, packetSHA, handles string) (result UninstallResult, returned error) {
	parent, err := safeio.OpenInput(parentPath)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	var verifiedRef json.RawMessage
	authority := safeio.WindowsUninstallAuthority{
		Verify: func(ctx context.Context, raw json.RawMessage, p safeio.WindowsUninstallPublication, enter bool) (returned error) {
			o, err := openUninstallOwner(ctx, parent, raw)
			if err != nil {
				return err
			}
			defer func() { returned = errors.Join(returned, o.close()) }()
			if err := o.verify(ctx, p, enter); err != nil {
				return err
			}
			verifiedRef = bytes.Clone(raw)
			return nil
		},
		Settle: func(ctx context.Context, raw json.RawMessage, p safeio.WindowsUninstallPublication, wait safeio.WindowsUninstallWait) (returned error) {
			if !bytes.Equal(verifiedRef, raw) {
				return safeio.ErrChanged
			}
			o, err := openUninstallOwner(ctx, parent, raw)
			if err != nil {
				return err
			}
			defer func() { returned = errors.Join(returned, o.close()) }()
			if err := o.verify(ctx, p, true); err != nil {
				return err
			}
			return o.append(ctx, uninstallOwnerEvent{Kind: "wait-settled", Publication: &p, Wait: &wait})
		},
	}
	raw, p, wait, err := safeio.EnterWindowsUninstallHandoff(ctx, parentPath, packetName, packetSHA, handles, authority)
	if err != nil {
		return result, err
	}
	owner, err := openUninstallOwner(ctx, parent, raw)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, owner.close()) }()
	if !wait.Completed || !wait.ParentExited {
		return result, safeio.ErrChanged
	}
	currentProof, err := owner.latestControl(owner.header.Uninstall.Path)
	if err != nil {
		return result, err
	}
	if err := parent.CheckPublication(ctx, currentProof); err != nil {
		return result, err
	}
	if owner.header.Purge != nil {
		if err := parent.CheckPublication(ctx, *owner.header.Purge); err != nil {
			return result, err
		}
	}
	environment := currentUninstallEnvironment()
	if uninstallEnvironment(environment) != owner.header.Request.EnvironmentSHA256 {
		return result, errors.New("original uninstall environment differs")
	}
	request := owner.header.Request
	options := UninstallOptions{Homes: request.Homes, Project: request.Project, Purge: request.Purge, IncludeHostIntegrations: request.IncludeHost, Environment: environment}
	hooks := uninstallHandoffHooks{
		beforeControlWrite: func(ctx context.Context, store *safeio.Store, name string, input *safeio.InputVersion) error {
			if store.Fingerprint() != parent.Fingerprint() {
				return nil
			}
			proof, err := owner.latestControl(name)
			if err != nil {
				if owner.header.Purge != nil && name == owner.header.Purge.Path {
					proof = *owner.header.Purge
				} else if name == runtimePurgeControl(owner.header.Request.Homes.RuntimeHome)+".progress" && input == nil {
					return nil
				} else {
					return err
				}
			}
			return checkUninstallControlInput(ctx, store, proof, input)
		},
		publication: func(ctx context.Context, storage *safeio.Store, name string, proof safeio.PublicationProof) error {
			if storage.Fingerprint() != parent.Fingerprint() {
				return nil
			}
			if name != owner.header.Uninstall.Path && (!request.Purge || name != owner.header.Purge.Path) && name != runtimePurgeControl(request.Homes.RuntimeHome)+".progress" {
				return nil
			}
			if err := owner.append(ctx, uninstallOwnerEvent{Kind: "record-issued", Control: &proof}); err != nil {
				return safeio.RetainIssuedPublication(proof, err)
			}
			return nil
		},
		beforeRetire: func(ctx context.Context, store *safeio.Store, journal uninstallJournal, record *runtimeUninstall, _ UninstallOptions, _ *UninstallResult) error {
			if record.Directory != owner.header.Directory || record.Home != owner.ref.Home {
				return safeio.ErrChanged
			}
			if record.Successor != nil || record.Worker != nil && !reflect.DeepEqual(*record.Worker, owner.ref) {
				if err := adoptUninstallOwner(ctx, store, journal, record, owner); err != nil {
					return err
				}
			}
			if record.Worker == nil || !reflect.DeepEqual(*record.Worker, owner.ref) {
				return safeio.ErrChanged
			}
			proof, err := owner.latestControl(journal.name)
			if err != nil {
				return err
			}
			if journal.storage.Fingerprint() != parent.Fingerprint() {
				return safeio.ErrChanged
			}
			if err := journal.storage.CheckPublication(ctx, proof); err != nil {
				return err
			}
			if owner.header.Purge != nil {
				if err := parent.CheckPublication(ctx, *owner.header.Purge); err != nil {
					return err
				}
			}
			completed := false
			for _, event := range owner.events {
				if event.Kind == "wait-settled" && event.Wait != nil {
					completed = event.Wait.Completed && event.Wait.ParentExited && event.Wait.Failure == ""
				}
			}
			if !completed {
				return safeio.ErrChanged
			}
			return owner.verify(ctx, p, true)
		},
	}
	ctx = context.WithValue(ctx, uninstallHandoffKey{}, hooks)
	ctx = context.WithValue(ctx, uninstallCleanupKey{}, owner.ref)
	self, err := safeio.CurrentWindowsHandoffProcess()
	if err != nil {
		return result, err
	}
	if err := owner.verify(ctx, p, true); err != nil {
		return result, err
	}
	ctx = context.WithValue(ctx, uninstallWorkerCleanupKey{}, &uninstallWorkerCleanupCapability{reference: owner.ref, process: self})
	result, err = ApplyUninstall(ctx, options)
	status := result.Status
	result.UninstallPlan = owner.header.Prefix.UninstallPlan
	result.Status = status
	result.Purge = request.Purge
	result.Profiles = append(owner.header.Prefix.Profiles, result.Profiles...)
	result.RetiredHooks = append(owner.header.Prefix.RetiredHooks, result.RetiredHooks...)
	result.RestoredHooks = append(owner.header.Prefix.RestoredHooks, result.RestoredHooks...)
	result.DetachedTools = append(owner.header.Prefix.DetachedTools, result.DetachedTools...)
	event := uninstallOwnerEvent{Kind: "terminal", Publication: &p, Result: &result}
	if err != nil {
		event.Failure = err.Error()
	}
	return result, errors.Join(err, owner.append(context.WithoutCancel(ctx), event))
}

func checkUninstallControlInput(ctx context.Context, store *safeio.Store, proof safeio.PublicationProof, input *safeio.InputVersion) error {
	if input == nil {
		return safeio.ErrChanged
	}
	facts, err := input.Facts()
	if err != nil || facts.NativeID != proof.FileID || facts.SHA256 != proof.SHA {
		return errors.Join(safeio.ErrChanged, err)
	}
	return errors.Join(input.Check(ctx, store, proof.Path), store.CheckPublication(ctx, proof))
}
