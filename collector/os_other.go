//go:build !windows

package main

// os_other.go: stand-ins so the portable code and its tests build on systems
// other than Windows. The collector itself only runs on Windows.

import (
	"io/fs"
	"os"
)

func openForRead(path string) (*os.File, error) { return os.Open(path) }

func entryIsReparse(e fs.DirEntry) bool { return e.Type()&fs.ModeSymlink != 0 }

func redirectPath(path string) string { return path }

func refusedAsMalware(err error) bool { return false }
