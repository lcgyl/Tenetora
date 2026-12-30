package safeio

import (
	"errors"
	"os"
)

// A current name is compared to the original retained object. Opening it here
// is a namespace check, never a replacement source of expected identity.
func checkMetadataName(parent *os.Root, name string, expected *retainedObject, purpose MetadataPurpose) error {
	current, err := openMetadataObject(parent, name, expected.info.IsDir(), purpose)
	if err != nil {
		return errors.Join(ErrChanged, err)
	}
	defer current.Close()
	id, err := publicationHandleID(current)
	if err != nil || id != expected.id {
		return errors.Join(ErrChanged, err)
	}
	return nil
}
