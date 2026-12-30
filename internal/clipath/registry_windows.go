//go:build windows

package clipath

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

// Registry transactions provide the value compare/write boundary. A named
// mutex between our own CLIs cannot protect a user's concurrent registry edit.
// If TxR is unavailable, this backend refuses rather than falling back to an
// unchecked read-then-SetEnvironmentVariable overwrite.
var advapi = syscall.NewLazyDLL("advapi32.dll")
var ktm = syscall.NewLazyDLL("ktmw32.dll")
var registryOpenTransacted = advapi.NewProc("RegOpenKeyTransactedW")
var registryCreateTransacted = advapi.NewProc("RegCreateKeyTransactedW")
var registryQuery = advapi.NewProc("RegQueryValueExW")
var registrySet = advapi.NewProc("RegSetValueExW")
var registryDelete = advapi.NewProc("RegDeleteValueW")
var registryClose = advapi.NewProc("RegCloseKey")
var registryFlush = advapi.NewProc("RegFlushKey")
var transactionCreate = ktm.NewProc("CreateTransaction")
var transactionCommit = ktm.NewProc("CommitTransaction")
var transactionRollback = ktm.NewProc("RollbackTransaction")

const registryNamespace = `Environment`
const registryValueName = "Path"
const regSZ = 1
const regExpandSZ = 2

type registryValue struct {
	Exists bool   `json:"exists"`
	Type   uint32 `json:"type"`
	Raw    []byte `json:"raw"`
}

func (v registryValue) equal(w registryValue) bool {
	return v.Exists == w.Exists && v.Type == w.Type && bytes.Equal(v.Raw, w.Raw)
}
func (v registryValue) text() (string, error) {
	if !v.Exists {
		return "", nil
	}
	if v.Type != regSZ && v.Type != regExpandSZ || len(v.Raw) < 2 || len(v.Raw)%2 != 0 || len(v.Raw) > maxProfileBytes {
		return "", ErrConflict
	}
	u := make([]uint16, len(v.Raw)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(v.Raw[i*2:])
	}
	if u[len(u)-1] != 0 {
		return "", ErrConflict
	}
	u = u[:len(u)-1]
	for i, c := range u {
		if c == 0 {
			return "", ErrConflict
		}
		if c >= 0xd800 && c <= 0xdbff {
			if i+1 >= len(u) || u[i+1] < 0xdc00 || u[i+1] > 0xdfff {
				return "", ErrConflict
			}
		}
		if c >= 0xdc00 && c <= 0xdfff && (i == 0 || u[i-1] < 0xd800 || u[i-1] > 0xdbff) {
			return "", ErrConflict
		}
	}
	return string(utf16.Decode(u)), nil
}
func registryText(s string, kind uint32) (registryValue, error) {
	if strings.IndexByte(s, 0) >= 0 {
		return registryValue{}, ErrConflict
	}
	u := append(utf16.Encode([]rune(s)), 0)
	raw := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(raw[i*2:], c)
	}
	if len(raw) > maxProfileBytes {
		return registryValue{}, ErrConflict
	}
	return registryValue{true, kind, raw}, nil
}
func regError(code uintptr) error {
	if code == 0 {
		return nil
	}
	return syscall.Errno(code)
}

type registryTransaction struct {
	handle    syscall.Handle
	key       syscall.Handle
	namespace string
	finished  bool
}

// Observe and release before durable filesystem work. The mutation opens a
// separate short transaction and compares this exact value before writing;
// this snapshot alone never grants an unchecked registry update.
func readRegistryValue(ctx context.Context, namespace string) (value registryValue, returned error) {
	t, err := openRegistryTransaction(ctx, namespace)
	if err != nil {
		return value, err
	}
	defer func() { returned = errors.Join(returned, t.close()) }()
	return t.read()
}

func openRegistryTransaction(ctx context.Context, namespace string) (*registryTransaction, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, p := range []*syscall.LazyProc{transactionCreate, transactionCommit, transactionRollback, registryOpenTransacted, registryCreateTransacted, registryQuery, registrySet, registryDelete, registryClose, registryFlush} {
		if err := p.Find(); err != nil {
			return nil, errors.Join(ErrUnsupported, err)
		}
	}
	timeout := uint32(5000)
	if deadline, ok := ctx.Deadline(); ok {
		left := time.Until(deadline)
		if left <= 0 {
			return nil, ctx.Err()
		}
		if left < 5*time.Second {
			timeout = uint32(left/time.Millisecond) + 1
		}
	}
	h, _, e := transactionCreate.Call(0, 0, 0, 0, 0, uintptr(timeout), 0)
	if h == 0 || h == ^uintptr(0) {
		return nil, e
	}
	t := &registryTransaction{handle: syscall.Handle(h), namespace: namespace}
	sub, err := syscall.UTF16PtrFromString(namespace)
	if err != nil {
		t.close()
		return nil, err
	}
	code, _, _ := registryOpenTransacted.Call(0x80000001, uintptr(unsafe.Pointer(sub)), 0, 0x0001|0x0002, uintptr(unsafe.Pointer(&t.key)), uintptr(t.handle), 0)
	if code != 0 && code != 2 {
		t.close()
		return nil, regError(code)
	}
	return t, nil
}
func (t *registryTransaction) read() (registryValue, error) {
	if t.key == 0 {
		return registryValue{}, nil
	}
	name, _ := syscall.UTF16PtrFromString(registryValueName)
	var kind uint32
	size := uint32(maxProfileBytes)
	raw := make([]byte, size)
	code, _, _ := registryQuery.Call(uintptr(t.key), uintptr(unsafe.Pointer(name)), 0, uintptr(unsafe.Pointer(&kind)), uintptr(unsafe.Pointer(&raw[0])), uintptr(unsafe.Pointer(&size)))
	if code == 2 {
		return registryValue{}, nil
	}
	if code != 0 {
		return registryValue{}, regError(code)
	}
	if size > maxProfileBytes {
		return registryValue{}, ErrConflict
	}
	v := registryValue{true, kind, bytes.Clone(raw[:size])}
	if _, err := v.text(); err != nil {
		return registryValue{}, err
	}
	return v, nil
}
func (t *registryTransaction) ensureKey() error {
	if t.key != 0 {
		return nil
	}
	sub, _ := syscall.UTF16PtrFromString(t.namespace)
	var disposition uint32
	code, _, _ := registryCreateTransacted.Call(0x80000001, uintptr(unsafe.Pointer(sub)), 0, 0, 0, 0x0001|0x0002, 0, uintptr(unsafe.Pointer(&t.key)), uintptr(unsafe.Pointer(&disposition)), uintptr(t.handle), 0)
	return regError(code)
}
func (t *registryTransaction) write(value registryValue) error {
	if !value.Exists {
		if t.key == 0 {
			return nil
		}
		name, _ := syscall.UTF16PtrFromString(registryValueName)
		code, _, _ := registryDelete.Call(uintptr(t.key), uintptr(unsafe.Pointer(name)))
		if code == 2 {
			return nil
		}
		return regError(code)
	}
	if _, err := value.text(); err != nil {
		return err
	}
	if err := t.ensureKey(); err != nil {
		return err
	}
	name, _ := syscall.UTF16PtrFromString(registryValueName)
	code, _, _ := registrySet.Call(uintptr(t.key), uintptr(unsafe.Pointer(name)), 0, uintptr(value.Type), uintptr(unsafe.Pointer(&value.Raw[0])), uintptr(len(value.Raw)))
	return regError(code)
}
func (t *registryTransaction) commit(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ok, _, e := transactionCommit.Call(uintptr(t.handle))
	if ok == 0 {
		return e
	}
	t.finished = true
	return nil
}
func (t *registryTransaction) flush() error {
	if t.key == 0 {
		return nil
	}
	code, _, _ := registryFlush.Call(uintptr(t.key))
	return regError(code)
}
func (t *registryTransaction) close() (err error) {
	if t == nil {
		return nil
	}
	if !t.finished {
		ok, _, e := transactionRollback.Call(uintptr(t.handle))
		if ok == 0 {
			err = e
		}
		t.finished = true
	}
	if t.key != 0 {
		code, _, _ := registryClose.Call(uintptr(t.key))
		err = errors.Join(err, regError(code))
		t.key = 0
	}
	if t.handle != 0 {
		err = errors.Join(err, syscall.CloseHandle(t.handle))
		t.handle = 0
	}
	return err
}

// A best-effort notification does not update this process or its parent PATH.
func broadcastRegistryEnvironment(ctx context.Context) string {
	if ctx.Err() != nil {
		return "not-sent"
	}
	send := syscall.NewLazyDLL("user32.dll").NewProc("SendMessageTimeoutW")
	if send.Find() != nil {
		return "unavailable"
	}
	name, _ := syscall.UTF16PtrFromString("Environment")
	var result uintptr
	ok, _, _ := send.Call(0xffff, 0x001a, 0, uintptr(unsafe.Pointer(name)), 0x0002, 1000, uintptr(unsafe.Pointer(&result)))
	if ok == 0 {
		return "unconfirmed"
	}
	return "sent"
}
