//go:build windows

package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/text/width"
)

const windowsPromptLimit = 4096

var (
	promptKernel32         = syscall.NewLazyDLL("kernel32.dll")
	promptCreateEvent      = promptKernel32.NewProc("CreateEventW")
	promptSetEvent         = promptKernel32.NewProc("SetEvent")
	promptWaitForObjects   = promptKernel32.NewProc("WaitForMultipleObjects")
	promptReadConsoleInput = promptKernel32.NewProc("ReadConsoleInputExW")
)

// INPUT_RECORD contains an event marker and a union of console event payloads.
// KEY_EVENT_RECORD is the largest union member and defines this layout.
type windowsPromptRecord struct {
	eventType uint16
	_         uint16
	keyDown   int32
	repeat    uint16
	virtual   uint16
	scan      uint16
	character uint16
	control   uint32
}

type windowsPromptInput struct {
	input, stop syscall.Handle
	output      io.Writer
	read        sync.Mutex
	closed      atomic.Bool
	once        sync.Once
	closeError  error
	pending     string
}

func init() {
	installLanguagePromptReader = newWindowsInstallPromptReader
}

func newWindowsInstallPromptReader(original io.Reader, output io.Writer) (io.ReadCloser, error) {
	const enableEchoInput = 0x0004
	file, ok := original.(*os.File)
	if !ok {
		return nil, errors.New("interactive language prompt requires a Windows console input handle")
	}
	// The nonblocking console query is a dynamically exported Win32 API.
	// Resolve it before emitting the prompt so a missing API cannot strand a read.
	if err := promptReadConsoleInput.Find(); err != nil {
		if _, err := fmt.Fprintln(output, "This Windows console lacks ReadConsoleInputExW. Run install with --lang en or --lang zh. / 当前 Windows 控制台缺少 ReadConsoleInputExW，请使用 --lang en 或 --lang zh。"); err != nil {
			return nil, err
		}
		return nil, errors.New("Windows console does not support cancellable input")
	}
	connection, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		return nil, err
	}
	var input syscall.Handle
	var mode uint32
	var selectErr error
	err = connection.Control(func(fd uintptr) {
		if selectErr = syscall.GetConsoleMode(syscall.Handle(fd), &mode); selectErr != nil {
			return
		}
		selectErr = syscall.DuplicateHandle(process, syscall.Handle(fd), process, &input, 0, false, syscall.DUPLICATE_SAME_ACCESS)
	})
	if err != nil || selectErr != nil {
		if input != 0 {
			_ = syscall.CloseHandle(input)
		}
		return nil, errors.Join(err, selectErr)
	}
	stop, _, err := promptCreateEvent.Call(0, 1, 0, 0)
	if stop == 0 {
		return nil, errors.Join(err, syscall.CloseHandle(input))
	}
	if mode&enableEchoInput == 0 {
		output = io.Discard
	}
	return &windowsPromptInput{input: input, stop: syscall.Handle(stop), output: output}, nil
}

func (input *windowsPromptInput) Close() error {
	input.once.Do(func() {
		input.closed.Store(true)
		res, _, signalErr := promptSetEvent.Call(uintptr(input.stop))
		if res != 0 {
			signalErr = nil
		}
		input.read.Lock()
		defer input.read.Unlock()
		input.closeError = errors.Join(signalErr, syscall.CloseHandle(input.stop), syscall.CloseHandle(input.input))
	})
	return input.closeError
}

func (input *windowsPromptInput) nextRecord() (windowsPromptRecord, error) {
	const consoleReadNoWait = 0x0002
	handles := [2]syscall.Handle{input.stop, input.input}
	for !input.closed.Load() {
		// Prioritize cancellation when both handles are signaled. The timeout
		// bounds cleanup even if Windows fails to signal the owned event.
		ready, _, err := promptWaitForObjects.Call(uintptr(len(handles)), uintptr(unsafe.Pointer(&handles[0])), 0, 250)
		switch uint32(ready) {
		case syscall.WAIT_OBJECT_0:
			return windowsPromptRecord{}, os.ErrClosed
		case syscall.WAIT_TIMEOUT:
			continue
		case syscall.WAIT_OBJECT_0 + 1:
			if input.closed.Load() {
				return windowsPromptRecord{}, os.ErrClosed
			}
			var record windowsPromptRecord
			var count uint32
			// The shared console buffer may be drained after the wait. Keep the
			// actual read nonblocking even when another attached process wins.
			ok, _, err := promptReadConsoleInput.Call(uintptr(input.input), uintptr(unsafe.Pointer(&record)), 1,
				uintptr(unsafe.Pointer(&count)), consoleReadNoWait)
			if ok == 0 {
				return windowsPromptRecord{}, err
			}
			if count == 1 {
				return record, nil
			}
		case syscall.WAIT_FAILED:
			return windowsPromptRecord{}, err
		default:
			return windowsPromptRecord{}, errors.New("unexpected Windows console wait result")
		}
	}
	return windowsPromptRecord{}, os.ErrClosed
}

func (input *windowsPromptInput) Read(raw []byte) (int, error) {
	input.read.Lock()
	defer input.read.Unlock()
	if len(raw) == 0 {
		return 0, nil
	}
	if input.closed.Load() {
		return 0, os.ErrClosed
	}
	if input.pending == "" {
		line, err := input.readLine()
		if err != nil {
			return 0, err
		}
		input.pending = line
	}
	n := copy(raw, input.pending)
	input.pending = input.pending[n:]
	return n, nil
}

func (input *windowsPromptInput) readLine() (string, error) {
	const keyEvent = 0x0001
	var line []rune
	size := 0
	var highSurrogate rune
	for {
		record, err := input.nextRecord()
		if err != nil {
			return "", err
		}
		if record.eventType != keyEvent || record.keyDown == 0 || record.character == 0 {
			continue
		}
		for range record.repeat {
			character := rune(record.character)
			if 0xd800 <= character && character <= 0xdbff {
				highSurrogate = character
				continue
			}
			if 0xdc00 <= character && character <= 0xdfff {
				character = utf16.DecodeRune(highSurrogate, character)
			}
			highSurrogate = 0
			switch character {
			case 3:
				return "", context.Canceled
			case 26:
				if len(line) == 0 {
					return "", io.EOF
				}
			case '\r', '\n':
				_, err := fmt.Fprintln(input.output)
				return string(line) + "\n", err
			case '\b':
				if len(line) > 0 {
					last := line[len(line)-1]
					line = line[:len(line)-1]
					size -= utf8.RuneLen(last)
					cells := 1
					switch width.LookupRune(last).Kind() {
					case width.EastAsianWide, width.EastAsianFullwidth:
						cells = 2
					}
					if _, err := io.WriteString(input.output, strings.Repeat("\b \b", cells)); err != nil {
						return "", err
					}
				}
			default:
				if !unicode.IsPrint(character) {
					continue
				}
				size += utf8.RuneLen(character)
				if size >= windowsPromptLimit {
					return "", errors.New("language selection exceeds the console input limit")
				}
				line = append(line, character)
				if _, err := fmt.Fprint(input.output, string(character)); err != nil {
					return "", err
				}
			}
		}
	}
}
