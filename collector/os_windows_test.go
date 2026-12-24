//go:build windows

package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMalwareRefusalIsRespected: when Windows says a security product refused
// a file, the raw volume is not tried.
func TestMalwareRefusalIsRespected(t *testing.T) {
	files := map[string]string{`Windows\Prefetch\A.pf`: "pf"}
	for _, code := range []syscall.Errno{225, 226, syscall.ERROR_ACCESS_DENIED} {
		man := NewManifest("H", time.Now(), true)
		src := &fallbackSource{
			primary:   &fakeSource{files: files, refuse: code, method: methodCopy},
			secondary: &fakeSource{files: files, method: methodRaw},
		}
		c := &Collector{Src: src, Arch: NewArchive(io.Discard, man, time.Now()), Drive: "C"}
		if err := c.Run([]Target{
			{Label: "one", Items: []Item{{Pattern: `Windows\Prefetch\A.pf`}}},
			{Label: "folder", Items: []Item{{Pattern: `Windows\Prefetch\*.pf`}}},
		}); err != nil {
			t.Fatal(err)
		}
		if code == syscall.ERROR_ACCESS_DENIED {
			if len(man.Files) != 1 || len(man.Errors) != 0 {
				t.Errorf("access denied should be read raw: %+v %+v", man.Files, man.Errors)
			}
			continue
		}
		if len(man.Files) != 0 || len(man.Errors) != 2 {
			t.Errorf("error %d: files %+v, errors %+v", code, man.Files, man.Errors)
		}
		for _, e := range man.Errors {
			if !strings.Contains(e.Message, "security product refused") {
				t.Errorf("error %d: the refusal should be recorded: %+v", code, e)
			}
		}
	}
}

// TestWriteHeld: while the file is held it can be read, but not changed,
// removed or moved, and nor can its folder.
func TestWriteHeld(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "work")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "x.ps1")
	f, err := writeHeld(path, []byte("content"))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, []byte("content")) {
		t.Errorf("reading while held: %q, %v", b, err)
	}
	if err := os.WriteFile(path, []byte("evil"), 0o600); err == nil {
		t.Error("writing while held: expected an error")
	}
	if err := os.Remove(path); err == nil {
		t.Error("removing while held: expected an error")
	}
	if err := os.Rename(path, path+".old"); err == nil {
		t.Error("renaming while held: expected an error")
	}
	if err := os.Rename(dir, dir+"2"); err == nil {
		t.Error("renaming the folder while held: expected an error")
	}
	if _, err := writeHeld(path, []byte("again")); err == nil {
		t.Error("a file that is already there: expected an error")
	}
	f.Close()
	if err := os.RemoveAll(dir); err != nil {
		t.Errorf("removing after closing: %v", err)
	}
}

// TestHeldScriptRuns: PowerShell can still run a script that is held this way.
// The script here only prints a word.
func TestHeldScriptRuns(t *testing.T) {
	ps := powershellPath()
	if ps == "" {
		t.Skip("no Windows PowerShell here")
	}
	path := filepath.Join(t.TempDir(), "hello.ps1")
	f, err := writeHeld(path, []byte("'made-up'\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path)
	cmd.Dir = filepath.Dir(ps)
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "made-up" {
		t.Errorf("got %q, %v", out, err)
	}
}

// TestJournalWording runs the real journal step with and without a journal.
func TestJournalWording(t *testing.T) {
	ti := buildImage(false)
	v, ix := openTestVolume(t, ti)
	run := func(ix *Index) *Manifest {
		man := NewManifest("H", time.Now(), true)
		if err := collectJournal(NewArchive(io.Discard, man, time.Now()), v, ix, "C", map[string]*Looked{}); err != nil {
			t.Fatal(err)
		}
		return man
	}
	if man := run(ix); len(man.Files) != 1 || len(man.Errors) != 0 {
		t.Errorf("with a journal: %+v", man.Errors)
	}
	if man := run(&Index{Incomplete: true}); len(man.Errors) != 1 || !strings.Contains(man.Errors[0].Message, "not found in the index") {
		t.Errorf("incomplete index: %+v", man.Errors)
	}
}
