package installmachine

import (
	"errors"
	"sync"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

// processCapture bounds private raw output. Redaction happens after capture so
// credentials split over independent writes never bypass a chunk-local filter.
// A truncated payload is never parsed as a successful partial JSON object.
type processCapture struct {
	mu        sync.Mutex
	data      []byte
	limit     int
	truncated bool
}

func newProcessCapture(limit int) *processCapture {
	if limit <= 0 || limit > strictjson.MaxBytes {
		limit = strictjson.MaxBytes
	}
	return &processCapture{limit: limit}
}

func (c *processCapture) Write(data []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	remaining := c.limit - len(c.data)
	if len(data) > remaining {
		c.data = append(c.data, data[:remaining]...)
		c.truncated = true
	} else {
		c.data = append(c.data, data...)
	}
	// Drain the owned child's pipe after the cap to avoid deadlocking its exit.
	return len(data), nil
}

func (c *processCapture) redacted() (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.truncated {
		return "machine child output truncated; raw content withheld", true
	}
	return inputguard.RedactOutput(string(c.data)), c.truncated
}

func (c *processCapture) decode(destination any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.truncated {
		return errors.New("machine child output exceeded the bounded protocol budget")
	}
	return strictjson.Decode(c.data, destination)
}

// decodeProcessUnit combines an ordinary contained child's observed lifetime
// with its bounded strict payload. It never authenticates a source transition
// or a durable commit from stdout alone. The current same-source chain calls
// producers directly; this boundary is exercised by internal fault tests.
func decodeProcessUnit(process verification.ProcessResult, processErr error, capture *processCapture) (installunit.Result, error) {
	var result installunit.Result
	if processErr != nil || !process.Passed || process.ExitCode != 0 || process.TimedOut || process.Cancelled || process.StartupError || !process.ProcessTreeClean {
		return result, errors.Join(errors.New("machine child execution did not confirm a clean successful lifetime"), processErr)
	}
	if err := capture.decode(&result); err != nil {
		return result, err
	}
	if result.Format != installunit.Format || !confirmedMachineUnit(result) {
		return result, errors.New("machine child payload did not confirm the requested unit")
	}
	return result, nil
}
