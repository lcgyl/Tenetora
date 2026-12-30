//go:build windows

package safeio

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const windowsUninstallHandoffFormat = "tenetora-windows-uninstall-handoff-v1"
const windowsUninstallPacketLimit = 1024 * 1024

type windowsUninstallPacket struct {
	Format     string                    `json:"format"`
	Home       string                    `json:"home"`
	ParentRoot string                    `json:"parent_root"`
	Parent     WindowsUninstallProcess   `json:"parent"`
	Source     WindowsImageSourceFacts   `json:"source"`
	Worker     WindowsRetirementFile     `json:"worker"`
	Owner      json.RawMessage           `json:"owner"`
	Budget     WindowsOccupationTransfer `json:"budget"`
}

func cloneWindowsUninstallPublication(p WindowsUninstallPublication) WindowsUninstallPublication {
	p.Worker.Parents = append([]WindowsRetirementParent(nil), p.Worker.Parents...)
	p.Packet.Parents = append([]WindowsRetirementParent(nil), p.Packet.Parents...)
	p.Budget = bytes.Clone(p.Budget)
	return p
}

func (s *Store) uninstallFilePublication(ctx context.Context, f *windowsStoreFile, parents []WindowsRetirementParent) (p WindowsRetirementFile, returned error) {
	if f == nil || !f.finalized {
		return p, ErrChanged
	}
	if err := f.check(ctx); err != nil {
		return p, err
	}
	p = WindowsRetirementFile{Path: f.name, Parents: append([]WindowsRetirementParent(nil), parents...)}
	p, err := windowsRetirementFileState(f.file, p)
	if err != nil {
		return p, err
	}
	p.OriginalChange, p.OriginalLinks = p.Change, p.Links
	if p.Links != 1 || p.SHA256 != contentDigest(f.raw) {
		return p, ErrChanged
	}
	return p, s.checkWindowsRetirementParents(ctx, p.Path, parents)
}

func windowsUninstallPublication(request windowsUninstallPacket, packet WindowsRetirementFile) WindowsUninstallPublication {
	budget, _ := json.Marshal(request.Budget)
	return WindowsUninstallPublication{Format: request.Format, Home: request.Home, ParentRoot: request.ParentRoot, Parent: request.Parent, Source: request.Source, Worker: request.Worker, Packet: packet, OwnerSHA256: contentDigest(request.Owner), Budget: budget}
}

// The copied image and its packet are independently created outside the home.
// Their actual creation/file/barrier facts are issued before any process starts.
func (s *Store) StartWindowsUninstallHandoff(ctx context.Context, home string, source *WindowsImageSource, authority WindowsUninstallAuthority) (out WindowsUninstallStart, returned error) {
	if s == nil || source == nil || authority.Issue == nil || authority.Verify == nil || authority.Claim == nil || authority.Settle == nil || len(authority.Reference) == 0 || len(authority.Reference) > windowsUninstallPacketLimit {
		return out, ErrChanged
	}
	ownerRef := bytes.Clone(authority.Reference)
	var ownerShape map[string]json.RawMessage
	if err := strictjson.DecodeBounded(ownerRef, &ownerShape, windowsUninstallPacketLimit); err != nil || len(ownerShape) == 0 {
		return out, errors.Join(ErrChanged, err)
	}
	absolute, err := filepath.Abs(home)
	if err != nil || !strings.EqualFold(filepath.Dir(absolute), s.Path()) {
		return out, errors.Join(ErrChanged, err)
	}
	raw, sourceFacts, err := source.Snapshot(ctx)
	if err != nil || len(raw) > 64*1024*1024 {
		return out, errors.Join(ErrChanged, err)
	}
	parentProcess, err := windowsStoreOwner()
	if err != nil {
		return out, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return out, err
	}
	stem := ".tenetora-uninstall-worker-" + hex.EncodeToString(nonce[:])
	parents, err := s.windowsRetirementParents(ctx, stem+".exe")
	if err != nil {
		return out, err
	}
	metadata, err := s.SelectMetadata(ctx, ".", MetadataOwnedDirectory)
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, metadata.Close()) }()
	ctx = WithWindowsOccupationBudget(ctx)
	budget, err := windowsOccupationFromContext(ctx)
	if err != nil {
		return out, err
	}
	ticket, reservation, err := budget.reserve()
	if err != nil {
		return out, err
	}
	attempted := false
	defer func() {
		if !attempted {
			returned = errors.Join(returned, reservation.cancel())
		}
	}()
	budgetRaw, _ := json.Marshal(ticket)
	out.Publication = WindowsUninstallPublication{Format: windowsUninstallHandoffFormat, Home: contentDigest([]byte(absolute)), ParentRoot: s.Fingerprint(), Parent: WindowsUninstallProcess{parentProcess.pid, parentProcess.created}, Source: sourceFacts, OwnerSHA256: contentDigest(ownerRef), Budget: budgetRaw, Worker: WindowsRetirementFile{Path: stem + ".exe", SHA256: contentDigest(raw), Parents: append([]WindowsRetirementParent(nil), parents...)}, Packet: WindowsRetirementFile{Path: stem + ".json", Parents: append([]WindowsRetirementParent(nil), parents...)}}
	var workerCreation, packetCreation windowsStoreCreationFacts
	defer func() {
		out.WorkerCreated = workerCreation.hasCreated()
		out.PacketCreated = packetCreation.hasCreated()
		out.MaybeCreated = workerCreation.hasUncertain() || packetCreation.hasUncertain()
		for _, p := range workerCreation.Created {
			if out.Publication.Worker.ID == "" {
				out.Publication.Worker.ID = p.ID
			}
		}
		for _, p := range packetCreation.Created {
			if out.Publication.Packet.ID == "" {
				out.Publication.Packet.ID = p.ID
			}
		}
	}()
	worker, err := windowsStoreCreateTracked(ctx, s.root, stem+".exe", stem+".exe", raw, &workerCreation, nil)
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, worker.close()) }()
	if err := windowsStoreFinalSeal(ctx, worker); err != nil {
		return out, err
	}
	workerProof, err := s.uninstallFilePublication(ctx, worker, parents)
	if err != nil {
		return out, err
	}
	out.Publication.Worker = workerProof
	request := windowsUninstallPacket{Format: windowsUninstallHandoffFormat, Home: contentDigest([]byte(absolute)), ParentRoot: s.Fingerprint(), Parent: WindowsUninstallProcess{parentProcess.pid, parentProcess.created}, Source: sourceFacts, Worker: workerProof, Owner: ownerRef, Budget: ticket}
	packetRaw, err := json.Marshal(request)
	if err != nil || len(packetRaw) > windowsUninstallPacketLimit {
		return out, errors.Join(ErrChanged, err)
	}
	out.Publication.Packet.SHA256 = contentDigest(packetRaw)
	packet, err := windowsStoreCreateTracked(ctx, s.root, stem+".json", stem+".json", packetRaw, &packetCreation, nil)
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, packet.close()) }()
	if err := windowsStoreFinalSeal(ctx, packet); err != nil {
		return out, err
	}
	packetProof, err := s.uninstallFilePublication(ctx, packet, parents)
	if err != nil {
		return out, err
	}
	out.Publication.Packet = packetProof
	if err := windowsSyncDirectory(s.root); err != nil {
		return out, err
	}
	publication := windowsUninstallPublication(request, packetProof)
	out.Publication = cloneWindowsUninstallPublication(publication)
	if err := authority.Issue(ctx, cloneWindowsUninstallPublication(publication)); err != nil {
		return out, err
	}
	out.Issued = true
	check := func() error {
		if err := authority.Verify(ctx, bytes.Clone(ownerRef), cloneWindowsUninstallPublication(publication), false); err != nil {
			return err
		}
		if err := source.Check(ctx); err != nil {
			return err
		}
		if err := metadata.CheckDirectory(ctx, s, "."); err != nil {
			return err
		}
		w, e := s.uninstallFilePublication(ctx, worker, parents)
		if e != nil || !reflect.DeepEqual(w, workerProof) {
			return errors.Join(ErrChanged, e)
		}
		p, e := s.uninstallFilePublication(ctx, packet, parents)
		if e != nil || !reflect.DeepEqual(p, packetProof) {
			return errors.Join(ErrChanged, e)
		}
		return nil
	}
	if err := check(); err != nil {
		return out, err
	}
	parent, err := syscall.OpenProcess(0x00100000|0x1000, true, parentProcess.pid)
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, syscall.CloseHandle(parent)) }()
	actual, err := windowsStoreProcessIdentity(parent)
	if err != nil || actual != parentProcess {
		return out, errors.Join(ErrChanged, err)
	}
	ready, err := windowsStoreReadyEvent()
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, syscall.CloseHandle(ready)) }()
	proceed, err := windowsStoreReadyEvent()
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, syscall.CloseHandle(proceed)) }()
	packetHandle := syscall.Handle(packet.file.Fd())
	if err := syscall.SetHandleInformation(packetHandle, syscall.HANDLE_FLAG_INHERIT, syscall.HANDLE_FLAG_INHERIT); err != nil {
		return out, err
	}
	executable := filepath.Join(s.Path(), workerProof.Path)
	handles := []syscall.Handle{parent, ready, packetHandle, proceed}
	values := make([]string, len(handles))
	for i, h := range handles {
		values[i] = strconv.FormatUint(uint64(h), 10)
	}
	argv := []string{executable, "__native-uninstall-worker", s.Path(), packetProof.Path, packetProof.SHA256, strings.Join(values, ":")}
	if err := check(); err != nil {
		return out, err
	}
	if err := reservation.startAttempted(); err != nil {
		return out, err
	}
	attempted = true
	child, err := startWindowsHandoffProcess(executable, argv, &os.ProcAttr{Dir: s.Path(), Env: os.Environ(), Sys: &syscall.SysProcAttr{HideWindow: true, AdditionalInheritedHandles: handles}})
	if child != nil {
		out.Started = true
		defer func() { returned = errors.Join(returned, child.Release()) }()
	}
	if err != nil {
		return out, err
	}
	identity, err := windowsHandoffCreatedProcess(child)
	if err != nil {
		return out, err
	}
	out.Child = WindowsUninstallProcess{identity.PID, identity.Created}
	if err := authority.Claim(ctx, cloneWindowsUninstallPublication(publication), out.Child); err != nil {
		return out, err
	}
	set, err := windowsProc("kernel32.dll", "SetEvent")
	if err != nil {
		return out, err
	}
	if ok, _, e := set.Call(uintptr(proceed)); ok == 0 {
		return out, windowsBOOLFailure(e)
	}
	status, err := syscall.WaitForSingleObject(ready, 10000)
	if err != nil || status != syscall.WAIT_OBJECT_0 {
		return out, errors.Join(err, errors.New("uninstall child did not acknowledge before parent exit"))
	}
	out.Ready = true
	return out, check()
}

// Entry validates the original inherited packet, actual child image and grant
// while the original parent is still live. No removal authority escapes until
// that exact inherited process has ended and its wait budget is settled.
func EnterWindowsUninstallHandoff(ctx context.Context, parentPath, packetName, packetSHA, handleText string, authority WindowsUninstallAuthority) (owner json.RawMessage, publication WindowsUninstallPublication, wait WindowsUninstallWait, returned error) {
	if authority.Verify == nil || authority.Settle == nil || ValidateComponent(packetName) != nil || !strings.HasPrefix(packetName, ".tenetora-uninstall-worker-") || !strings.HasSuffix(packetName, ".json") || !windowsStoreDigest.MatchString(packetSHA) {
		return nil, publication, wait, ErrChanged
	}
	parts := strings.Split(handleText, ":")
	if len(parts) != 4 {
		return nil, publication, wait, ErrChanged
	}
	handles := make([]syscall.Handle, 4)
	seen := map[uint64]bool{}
	for i, text := range parts {
		n, e := strconv.ParseUint(text, 10, 64)
		if e != nil || n == 0 || syscall.Handle(n) == syscall.InvalidHandle || uint64(uintptr(n)) != n || seen[n] {
			return nil, publication, wait, ErrChanged
		}
		seen[n] = true
		handles[i] = syscall.Handle(n)
	}
	s, err := OpenInput(parentPath)
	if err != nil {
		return nil, publication, wait, err
	}
	defer func() { returned = errors.Join(returned, s.Close()) }()
	packet, err := windowsStoreRead(ctx, s.root, packetName, windowsUninstallPacketLimit)
	if err != nil {
		return nil, publication, wait, err
	}
	defer func() { returned = errors.Join(returned, packet.close()) }()
	if contentDigest(packet.raw) != packetSHA {
		return nil, publication, wait, ErrChanged
	}
	var request windowsUninstallPacket
	if err := strictjson.DecodeBounded(packet.raw, &request, windowsUninstallPacketLimit); err != nil {
		return nil, publication, wait, err
	}
	if request.Format != windowsUninstallHandoffFormat || request.ParentRoot != s.Fingerprint() || len(request.Owner) == 0 || len(request.Owner) > windowsUninstallPacketLimit || request.Worker.Path != strings.TrimSuffix(packetName, ".json")+".exe" {
		return nil, publication, wait, ErrChanged
	}
	inherited, err := windowsRetainInheritedHandoff(ctx, handles[2], packet)
	if err != nil {
		return nil, publication, wait, err
	}
	defer func() { returned = errors.Join(returned, inherited.Close()) }()
	borrowed, err := duplicateWindowsUninstallHandles(handles)
	if err != nil {
		return nil, publication, wait, err
	}
	defer func() {
		for _, h := range borrowed {
			if h != 0 {
				returned = errors.Join(returned, syscall.CloseHandle(h))
			}
		}
	}()
	actual, err := windowsStoreProcessIdentity(borrowed[0])
	if err != nil || actual.pid != request.Parent.PID || actual.created != request.Parent.Created {
		return nil, publication, wait, errors.Join(ErrChanged, err)
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return nil, publication, wait, err
	}
	for _, event := range []syscall.Handle{borrowed[1], borrowed[3]} {
		if err := windowsValidatePrivateObject(event, 6, user, 0x001f0003); err != nil {
			return nil, publication, wait, err
		}
	}
	worker, err := windowsStoreRead(ctx, s.root, request.Worker.Path, 64*1024*1024)
	if err != nil {
		return nil, publication, wait, err
	}
	defer func() { returned = errors.Join(returned, worker.close()) }()
	module, err := windowsMainImage()
	if err != nil {
		return nil, publication, wait, err
	}
	if err := windowsCheckMainImageFile(ctx, module, worker.file); err != nil {
		return nil, publication, wait, err
	}
	parents, err := s.windowsRetirementParents(ctx, packetName)
	if err != nil {
		return nil, publication, wait, err
	}
	if err := windowsStoreFinalSeal(ctx, worker); err != nil {
		return nil, publication, wait, err
	}
	workerProof, err := s.uninstallFilePublication(ctx, worker, parents)
	if err != nil || !reflect.DeepEqual(workerProof, request.Worker) {
		return nil, publication, wait, errors.Join(ErrChanged, err)
	}
	if err := windowsStoreFinalSeal(ctx, packet); err != nil {
		return nil, publication, wait, err
	}
	packetProof, err := s.uninstallFilePublication(ctx, packet, parents)
	if err != nil {
		return nil, publication, wait, err
	}
	publication = windowsUninstallPublication(request, packetProof)
	status, err := syscall.WaitForSingleObject(borrowed[0], 0)
	if err != nil || status != syscall.WAIT_TIMEOUT {
		return nil, publication, wait, errors.Join(ErrChanged, err)
	}

	if err := windowsWaitHandoffGrant(ctx, borrowed[0], borrowed[3]); err != nil {
		return nil, publication, wait, err
	}
	if err := authority.Verify(ctx, bytes.Clone(request.Owner), cloneWindowsUninstallPublication(publication), true); err != nil {
		return nil, publication, wait, err
	}
	defer func() {
		for _, h := range handles {
			returned = errors.Join(returned, syscall.CloseHandle(h))
		}
	}()
	ctx, allowance, err := windowsOccupationContinuation(ctx, request.Budget)
	if err != nil {
		return nil, publication, wait, err
	}
	set, err := windowsProc("kernel32.dll", "SetEvent")
	if err != nil {
		return nil, publication, wait, err
	}
	if ok, _, e := set.Call(uintptr(borrowed[1])); ok == 0 {
		return nil, publication, wait, windowsBOOLFailure(e)
	}
	waitErr := allowance.wait(ctx, func(interval time.Duration) (bool, error) {
		status, e := syscall.WaitForSingleObject(borrowed[0], uint32(interval/time.Millisecond))
		if e != nil {
			return false, e
		}
		if status != syscall.WAIT_OBJECT_0 && status != syscall.WAIT_TIMEOUT {
			return false, ErrChanged
		}
		wait.ParentExited = status == syscall.WAIT_OBJECT_0
		return wait.ParentExited, nil
	})
	wait.SpentNS = int64(allowance.spent)
	wait.Completed = waitErr == nil && wait.ParentExited
	if waitErr != nil {
		wait.Failure = waitErr.Error()
	}
	settleCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	settleErr := authority.Settle(settleCtx, bytes.Clone(request.Owner), cloneWindowsUninstallPublication(publication), wait)
	cancel()
	if err := errors.Join(waitErr, settleErr); err != nil {
		return nil, publication, wait, err
	}
	w, err := s.uninstallFilePublication(ctx, worker, parents)
	if err != nil || !reflect.DeepEqual(w, request.Worker) {
		return nil, publication, wait, errors.Join(ErrChanged, err)
	}
	p, err := s.uninstallFilePublication(ctx, packet, parents)
	if err != nil || !reflect.DeepEqual(p, packetProof) {
		return nil, publication, wait, errors.Join(ErrChanged, err)
	}
	if err := s.checkWindowsRetirementParents(ctx, packetName, parents); err != nil {
		return nil, publication, wait, err
	}
	return bytes.Clone(request.Owner), cloneWindowsUninstallPublication(publication), wait, nil
}

func duplicateWindowsUninstallHandles(original []syscall.Handle) (selected []syscall.Handle, returned error) {
	if len(original) != 4 {
		return nil, ErrChanged
	}
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		return nil, err
	}
	duplicates := make([]syscall.Handle, 4)
	defer func() {
		if selected == nil {
			for _, h := range duplicates {
				if h != 0 {
					returned = errors.Join(returned, syscall.CloseHandle(h))
				}
			}
		}
	}()
	for _, index := range []int{0, 1, 3} {
		if err := syscall.DuplicateHandle(process, original[index], process, &duplicates[index], 0, false, syscall.DUPLICATE_SAME_ACCESS); err != nil {
			return nil, err
		}
	}
	return duplicates, nil
}
