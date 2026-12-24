//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestThisMachine runs the check on the machine the tests run on, reading only,
// and prints how many entries have each rank. It is for measuring false alarms,
// so it only runs when asked: TRAWL_THIS_MACHINE is a folder with the script's
// Live files, or "none".
func TestThisMachine(t *testing.T) {
	dir := os.Getenv("TRAWL_THIS_MACHINE")
	if dir == "" {
		t.Skip("TRAWL_THIS_MACHINE is not set")
	}
	live := map[string][]byte{}
	for name := range checkReads {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			live[name] = b
		}
	}
	start := time.Now()
	a := checkMachine(live, start)
	if a.Err != "" {
		t.Fatal(a.Err)
	}
	t.Logf("%s: %d first, %d look, %d entries", time.Since(start), a.First, a.Look, a.Entries)
	t.Log("\n" + strings.Join(a.Screen, "\n"))
	if out := os.Getenv("TRAWL_THIS_MACHINE_CSV"); out != "" {
		if err := os.WriteFile(out, a.Table, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCheckInACopy: a copy that fails is an error for the caller, not its end.
// Here the copy is the test program, which does not know the flag.
func TestCheckInACopy(t *testing.T) {
	if a, err := askCheck(map[string][]byte{}, time.Minute); err == nil {
		t.Errorf("no error from a copy that could not do it: %+v", a)
	}
}

// TestAnswerCheck: what is not an answer is refused before anything is read.
func TestAnswerCheck(t *testing.T) {
	var out strings.Builder
	if answerCheck(strings.NewReader("not json"), &out) == 0 || out.Len() > 0 {
		t.Errorf("answered %q", out.String())
	}
}
