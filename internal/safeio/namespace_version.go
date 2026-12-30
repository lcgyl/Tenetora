package safeio

import (
	"context"
	"os"
)

// Protocol namespace operations bind an independently recorded version to the
// still-open original. The platform operation never selects a replacement name
// and silently treats it as that original.
func linkFileVersion(ctx context.Context, source, destination *os.Root, oldname, newname string, expected fixedVersion) error {
	input, err := selectMatchingFileVersion(ctx, source, oldname, 64*1024*1024, expected)
	if err != nil {
		return err
	}
	defer input.close()
	return namespaceFileVersion(ctx, source, destination, oldname, newname, input, true)
}

func namespaceFileVersion(ctx context.Context, source, destination *os.Root, oldname, newname string, input *fixedInput, link bool) error {
	if err := input.check(ctx, source, oldname, 64*1024*1024); err != nil {
		return err
	}
	return platformProfiledNamespaceHeld(source, destination, oldname, newname, input.retainedInput.file, input.version.ID, input.version.NativeProfile, link)
}

func moveDirectoryVersion(ctx context.Context, source, destination *os.Root, oldname, newname string, original *os.Root) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if err := checkCreatedDirectory(source, oldname, original); err != nil {
		return err
	}
	file, err := original.Open(".")
	if err != nil {
		return err
	}
	defer file.Close()
	id, err := publicationHandleID(file)
	if err != nil {
		return err
	}
	return platformNamespaceHeld(source, destination, oldname, newname, file, id, false)
}
