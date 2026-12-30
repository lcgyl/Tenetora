package environmentstatus

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sync"
	"time"

	"github.com/lcgyl/tenetora/internal/acceptancetrace"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// One temporary query owns this state. Only actual RunProcess observations can
// close an active writer; a status string or complete JSON response cannot.
type sdkQueryProcesses struct {
	mu              sync.Mutex
	active          int
	uncertain       bool
	lease           *safeio.PrivateTemp
	producer        *safeio.SceneProducer
	failure         error
	declaredOutputs []string
}

func (s *sdkQueryProcesses) begin() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lease != nil {
		if s.active != 0 || s.failure != nil || s.uncertain {
			return errors.Join(safeio.ErrChanged, s.failure)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		producer, err := s.lease.BeginProducer(ctx)
		if err != nil {
			if acceptancetrace.PayloadEnabled() {
				acceptancetrace.Record("sdk-query-begin-failed", map[string]any{"cause": err.Error(), "root": s.lease.Path()})
				s.lease.TraceSDKScene(context.Background(), "sdk-begin-failed", true)
			}
			s.failure = err
			return err
		}
		s.producer = producer
	}
	s.active++
	return nil
}
func (s *sdkQueryProcesses) end(clean bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.producer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		s.lease.TraceSDKScene(ctx, "sdk-exited-before-output-accept", clean)
		if clean {
			s.failure = errors.Join(s.failure, s.lease.CheckSDKWorkspace(ctx))
			if s.failure == nil {
				s.failure = errors.Join(s.failure, s.acceptDeclaredOutputs(ctx))
			}
		}
		s.failure = errors.Join(s.failure, s.producer.Finish(ctx, clean))
		s.lease.TraceSDKScene(ctx, "sdk-output-accept-finished", clean)
		acceptancetrace.Record("sdk-query-output-result", map[string]any{"root": s.lease.Path(), "process_tree_clean": clean,
			"failure": fmt.Sprint(s.failure), "declared_outputs": s.declaredOutputs})
		cancel()
		s.producer = nil
	}
	if s.active > 0 {
		s.active--
	} else {
		s.uncertain = true
	}
	s.uncertain = s.uncertain || !clean
}

func (s *sdkQueryProcesses) acceptDeclaredOutputs(ctx context.Context) error {
	if s == nil || s.lease == nil {
		return nil
	}
	for _, name := range s.declaredOutputs {
		raw, err := s.lease.Store().ReadFile(name, 1024*1024)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := s.lease.AcceptPreparedOutputDuringProducer(ctx, s.lease.SandboxRelative(name), raw); err != nil {
			return err
		}
	}
	return nil
}
func (s *sdkQueryProcesses) closed() bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active == 0 && !s.uncertain && s.failure == nil
}

// QueryRecoveryRequired is an observed private-scene cleanup/writer barrier,
// distinct from ordinary unavailable SDK metadata. Writers must not treat it
// as the original configured-native/no-runtime fallback.
const QueryRecoveryRequired = "query-recovery-required"

type sdkQueryCleanupFailure struct {
	cause error
	scene string
}

func (e *sdkQueryCleanupFailure) Error() string {
	return "SDK private query scene requires retention: " + e.cause.Error()
}
func (e *sdkQueryCleanupFailure) Unwrap() error { return e.cause }
func sdkQueryRecovery(err error) bool {
	var failure *sdkQueryCleanupFailure
	return errors.As(err, &failure) || safeio.RetainedPrivateTempScene(err) != ""
}
