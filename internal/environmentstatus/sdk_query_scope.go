package environmentstatus

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/lcgyl/tenetora/internal/safeio"
)

type sdkQueryScopeKey struct{}
type sdkQueryScope struct {
	mu    sync.Mutex
	first *SDKQueryRecoveryError
}

// SDKQueryRecoveryError is an observed retained query scene, not an owned
// install-unit recovery journal. It contains diagnostics, never cleanup power.
type SDKQueryRecoveryError struct {
	scene string
	cause error
}

func (e *SDKQueryRecoveryError) Error() string {
	if e.scene == "" {
		return fmt.Sprintf("SDK query recovery remains required: %v", e.cause)
	}
	return fmt.Sprintf("SDK query scene retained at %s; recovery remains required: %v", e.scene, e.cause)
}
func (e *SDKQueryRecoveryError) Unwrap() error         { return e.cause }
func (e *SDKQueryRecoveryError) RetainedScene() string { return e.scene }

// BeginSDKQueryCommand gives every public invocation its own failure lifetime,
// even when an embedding caller reuses the same base context.
func BeginSDKQueryCommand(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, sdkQueryScopeKey{}, &sdkQueryScope{})
}

// EnsureSDKQueryScope is for independently called Go entrypoints. It keeps an
// existing invocation scope through planning, assessment and forward writes.
func EnsureSDKQueryScope(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Value(sdkQueryScopeKey{}).(*sdkQueryScope); ok {
		return ctx
	}
	return BeginSDKQueryCommand(ctx)
}

func SDKQueryRecovery(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	scope, _ := ctx.Value(sdkQueryScopeKey{}).(*sdkQueryScope)
	if scope == nil {
		return nil
	}
	scope.mu.Lock()
	defer scope.mu.Unlock()
	if scope.first == nil {
		return nil
	}
	return scope.first
}

func IsSDKQueryRecoveryRequired(err error) bool {
	var observed *SDKQueryRecoveryError
	return errors.As(err, &observed) || sdkQueryRecovery(err)
}

func RetainedSDKQueryScene(err error) string {
	var observed *SDKQueryRecoveryError
	if errors.As(err, &observed) {
		return observed.scene
	}
	return ""
}

func rememberSDKQueryFailure(ctx context.Context, scene string, err error) {
	if ctx == nil || err == nil || !sdkQueryRecovery(err) {
		return
	}
	if scene == "" {
		var failure *sdkQueryCleanupFailure
		if errors.As(err, &failure) {
			scene = failure.scene
		}
		if scene == "" {
			scene = safeio.RetainedPrivateTempScene(err)
		}
	}
	scope, _ := ctx.Value(sdkQueryScopeKey{}).(*sdkQueryScope)
	if scope == nil {
		return
	}
	scope.mu.Lock()
	defer scope.mu.Unlock()
	if scope.first == nil {
		scope.first = &SDKQueryRecoveryError{scene: scene, cause: err}
	}
}
