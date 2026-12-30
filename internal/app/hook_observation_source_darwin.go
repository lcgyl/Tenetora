package app

import (
	"errors"
	"os"
	"syscall"

	"github.com/lcgyl/tenetora/internal/runtimeobservation"
)

// SessionStart can compute the read-only digest while history is being
// committed. Keep the original file open through the late path check.
func hookObservationSource(mode, platform string) func() (runtimeobservation.Source, error) {
	if mode != "session-start" {
		return func() (runtimeobservation.Source, error) { return executingObservationSource(platform) }
	}
	type observation struct {
		source runtimeobservation.Source
		path   string
		file   *os.File
		info   os.FileInfo
		err    error
	}
	ready := make(chan observation, 1)
	go func() {
		path, file, err := openObservationExecutable()
		var result observation
		if err != nil {
			result.err = err
		} else {
			result.path, result.file = path, file
			result.source, result.info, result.err = fingerprintObservationExecutable(platform, path, file, sameDarwinObservationExecutable)
		}
		ready <- result
	}()
	return func() (runtimeobservation.Source, error) {
		result := <-ready
		if result.file != nil {
			defer result.file.Close()
		}
		if result.err != nil {
			return runtimeobservation.Source{}, result.err
		}
		path, err := observationExecutablePath()
		if err != nil || path != result.path {
			return runtimeobservation.Source{}, errors.New("executing observation binary changed")
		}
		if err := confirmDarwinObservationExecutable(path, result.file, result.info); err != nil {
			return runtimeobservation.Source{}, err
		}
		return result.source, nil
	}
}

func sameDarwinObservationExecutable(before, after os.FileInfo) bool {
	oldStat, oldOK := before.Sys().(*syscall.Stat_t)
	newStat, newOK := after.Sys().(*syscall.Stat_t)
	return oldOK && newOK && oldStat.Ctimespec == newStat.Ctimespec && before.Mode() == after.Mode() &&
		sameObservationExecutable(before, after)
}

func confirmDarwinObservationExecutable(path string, file *os.File, version os.FileInfo) error {
	held, err := file.Stat()
	named, namedErr := os.Stat(path)
	if err != nil || namedErr != nil || !sameDarwinObservationExecutable(version, held) || !sameDarwinObservationExecutable(version, named) {
		return errors.New("executing observation binary changed")
	}
	return nil
}
