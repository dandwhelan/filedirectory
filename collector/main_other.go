//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, toolName+" "+toolVersion+" is Windows-only: it collects from a running Windows machine. Build it with GOOS=windows.")
	os.Exit(1)
}
