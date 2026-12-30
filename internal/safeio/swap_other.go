//go:build !darwin

package safeio

import "os"

func supportsFixedExchange(*os.File) bool           { return false }
func swapFixedNames(*os.File, string, string) error { return ErrChanged }
