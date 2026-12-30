package safeio

import (
	"errors"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// MS-FSA 2.1.5.7 + product note80: NTFS implements persistent directory
// structure flush; other filesystems may return success without any action.
// A remote server's filesystem-name assertion does not identify our driver.
type windowsNamespaceDurabilityUnavailable struct {
	reason string
	cause  error
}

func (e *windowsNamespaceDurabilityUnavailable) Error() string {
	if e.cause != nil {
		return "namespace-durability-unavailable: " + e.reason + ": " + e.cause.Error()
	}
	return "namespace-durability-unavailable: " + e.reason
}
func (e *windowsNamespaceDurabilityUnavailable) Unwrap() error { return e.cause }

func windowsBarrierUnavailable(reason string, cause error) error {
	var existing *windowsNamespaceDurabilityUnavailable
	if errors.As(cause, &existing) {
		return cause
	}
	return &windowsNamespaceDurabilityUnavailable{reason: reason, cause: cause}
}

type windowsNamespaceDevice struct {
	filesystem      string
	deviceType      uint32
	characteristics uint32
	filesystemFlags uint32
}

func windowsNamespaceDeviceSupported(device windowsNamespaceDevice) bool {
	return strings.EqualFold(device.filesystem, "NTFS") && device.deviceType == 7 && device.characteristics&0x10 == 0 // FILE_DEVICE_DISK, !FILE_REMOTE_DEVICE.
}

func windowsQueryNamespaceDevice(file *os.File) (windowsNamespaceDevice, error) {
	var result windowsNamespaceDevice
	getVolume, err := windowsProc("kernel32.dll", "GetVolumeInformationByHandleW")
	if err != nil {
		return result, err
	}
	name := make([]uint16, 64)
	var serial, maxComponent, flags uint32
	ok, _, callErr := getVolume.Call(file.Fd(), 0, 0, uintptr(unsafe.Pointer(&serial)), uintptr(unsafe.Pointer(&maxComponent)), uintptr(unsafe.Pointer(&flags)), uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)))
	runtime.KeepAlive(file)
	if ok == 0 {
		return result, windowsBOOLFailure(callErr)
	}
	result.filesystem = syscall.UTF16ToString(name)
	result.filesystemFlags = flags
	query, err := windowsProc("ntdll.dll", "NtQueryVolumeInformationFile")
	if err != nil {
		return result, err
	}
	var device struct{ DeviceType, Characteristics uint32 }
	var ios windowsIOStatus
	status, _, _ := query.Call(file.Fd(), uintptr(unsafe.Pointer(&ios)), uintptr(unsafe.Pointer(&device)), unsafe.Sizeof(device), 4) // FileFsDeviceInformation.
	runtime.KeepAlive(file)
	if status != 0 || ios.Status != 0 || ios.Information != unsafe.Sizeof(device) {
		if int32(uint32(status)) < 0 {
			return result, windowsNTError(status)
		}
		if int32(uint32(ios.Status)) < 0 {
			return result, windowsNTError(ios.Status)
		}
		return result, errors.New("filesystem device observation did not complete synchronously")
	}
	result.deviceType, result.characteristics = device.DeviceType, device.Characteristics
	return result, nil
}

// Normal flags0 writes data+metadata and synchronizes the underlying cache.
// DATA_SYNC_ONLY is explicitly invalid for directory handles and is not used.
func windowsFlushNamespace(file *os.File) error {
	flush, err := windowsProc("ntdll.dll", "NtFlushBuffersFileEx")
	if err != nil {
		return err
	}
	var ios windowsIOStatus
	status, _, _ := flush.Call(file.Fd(), 0, 0, 0, uintptr(unsafe.Pointer(&ios)))
	runtime.KeepAlive(file)
	if status == 0 && ios.Status == 0 {
		return nil
	}
	if int32(uint32(status)) < 0 {
		return windowsNTError(status)
	}
	if int32(uint32(ios.Status)) < 0 {
		return windowsNTError(ios.Status)
	}
	return errors.New("directory normal flush did not complete synchronously")
}
