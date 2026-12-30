// Command tenetora is the native Go entrypoint. It never invokes Python.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/lcgyl/tenetora/internal/acceptancetrace"
	"github.com/lcgyl/tenetora/internal/app"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := app.RunContext(app.NativeCLIContext(ctx), os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	acceptancetrace.Finish(250 * time.Millisecond)
	os.Exit(code)
}
