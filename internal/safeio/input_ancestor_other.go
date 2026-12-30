//go:build !darwin

package safeio

func checkInputDirectoryEdges([]inputDirectoryWitness) (bool, error) { return false, nil }
