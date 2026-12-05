//go:build unix

// Command aweb-release-pair archives a staged release pair and installs one
// (package releasepair):
//
//	aweb-release-pair archive STAGE ARCHIVE
//	aweb-release-pair install ARCHIVE DEST BUNDLE_SHA256
//
// archive creates ARCHIVE exclusively. install extracts into DEST, which must
// not exist, and keeps it only when its framework/ digests to BUNDLE_SHA256.
package main

import (
	"fmt"
	"os"

	"github.com/awebai/aw/aweb/internal/releasepair"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "aweb-release-pair: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch {
	case len(args) == 3 && args[0] == "archive":
		out, err := os.OpenFile(args[2], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		if err := releasepair.Archive(out, args[1]); err != nil {
			out.Close()
			_ = os.Remove(args[2])
			return err
		}
		return out.Close()
	case len(args) == 4 && args[0] == "install":
		archive, err := os.Open(args[1])
		if err != nil {
			return err
		}
		defer archive.Close()
		return releasepair.InstallVerified(archive, args[2], args[3])
	}
	return fmt.Errorf("usage: aweb-release-pair archive STAGE ARCHIVE | install ARCHIVE DEST BUNDLE_SHA256")
}
