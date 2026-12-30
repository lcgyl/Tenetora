//go:build !darwin

package app

import "github.com/lcgyl/tenetora/internal/runtimeobservation"

func hookObservationSource(_, platform string) func() (runtimeobservation.Source, error) {
	return func() (runtimeobservation.Source, error) { return executingObservationSource(platform) }
}
