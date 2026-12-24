package main

// manifest.go: the output zip and collection.json. Everything is streamed:
// a file is hashed while it is written into the zip and never held in memory.

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	toolName    = "trawl-collect"
	toolVersion = "0.2.0"

	// How a file was read, as written in collection.json. Collect-Trawl.ps1
	// uses the same words, plus "esentutl-vss" and "reg-save".
	methodCopy      = "copy"      // opened and read through Windows in the normal way
	methodRaw       = "raw-ntfs"  // read from the raw volume by parsing NTFS
	methodGenerated = "generated" // written by the collector (live data)
)

// Manifest is collection.json. Collect-Trawl.ps1 writes the same shape.
type Manifest struct {
	Tool       string                 `json:"tool"`
	Version    string                 `json:"version"`
	Host       string                 `json:"host"`
	StartedUTC string                 `json:"startedUtc"`
	EndedUTC   string                 `json:"endedUtc"`
	Elevated   bool                   `json:"elevated"`
	Parameters map[string]interface{} `json:"parameters"`
	Notes      []string               `json:"notes"`
	Files      []FileEntry            `json:"files"`
	Errors     []ErrorEntry           `json:"errors"`

	// NotCollected is what was seen and deliberately left where it is.
	NotCollected []NotCollected `json:"notCollected"`

	// Looked says what came of looking for each item of targets.json.
	Looked []Looked `json:"looked"`
}

// NotCollected is one file that was left out on purpose, or one folder with
// many files left out for the same reason. Only where it is, and at most its
// size and age, is recorded: nothing from inside it.
type NotCollected struct {
	Source string `json:"source"`
	Reason string `json:"reason"`
}

// FileEntry describes one file in the collection.
type FileEntry struct {
	Path                string `json:"path"`   // name inside the collection, forward slashes
	Source              string `json:"source"` // where it came from on the machine
	Size                int64  `json:"size"`
	SHA256              string `json:"sha256"`
	Method              string `json:"method"`
	ModifiedUTC         string `json:"modifiedUtc,omitempty"`
	SkippedLeadingBytes int64  `json:"skippedLeadingBytes,omitempty"`
	Note                string `json:"note,omitempty"`
}

// ErrorEntry is one thing that could not be collected, or went wrong.
type ErrorEntry struct {
	Step    string `json:"step"`
	Target  string `json:"target,omitempty"`
	Message string `json:"message"`
}

// NewManifest returns a manifest with empty (not null) lists.
func NewManifest(host string, start time.Time, elevated bool) *Manifest {
	return &Manifest{
		Tool:       toolName,
		Version:    toolVersion,
		Host:       host,
		StartedUTC: start.UTC().Format(time.RFC3339),
		Elevated:   elevated,
		Parameters: map[string]interface{}{},
		Notes:      []string{},
		Files:      []FileEntry{},
		Errors:     []ErrorEntry{},

		NotCollected: []NotCollected{},
		Looked:       []Looked{},
	}
}

// AddError records something that could not be collected.
func (m *Manifest) AddError(step, target, message string) {
	m.Errors = append(m.Errors, ErrorEntry{Step: step, Target: target, Message: message})
}

// cleanZipName checks a name before it goes into the zip. Names are built
// from directory listings, and for raw reads from the MFT itself, so a name
// that could climb out of the folder a zip is unpacked into is refused.
func cleanZipName(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, "\\:\x00") || strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("unsafe name for a zip entry: %q", name)
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("unsafe name for a zip entry: %q", name)
		}
	}
	return name, nil
}

// Archive is the output zip together with its manifest.
type Archive struct {
	zw    *zip.Writer
	Man   *Manifest
	names map[string]bool // lower-cased names already written
	start time.Time
	Bytes int64 // bytes of evidence written (before compression)
}

// NewArchive starts a zip on w. archive/zip switches to zip64 by itself when
// an entry or the archive passes 4 GiB.
func NewArchive(w io.Writer, man *Manifest, start time.Time) *Archive {
	return &Archive{zw: zip.NewWriter(w), Man: man, names: map[string]bool{}, start: start}
}

// Has reports whether an entry of this name (ignoring case) was already added.
func (a *Archive) Has(name string) bool { return a.names[strings.ToLower(name)] }

// errOutput marks an error writing the zip itself. Nothing can be collected
// after one of these, unlike an error reading a single source file.
var errOutput = errors.New("writing the output zip failed")

// AddFile streams r into the zip as name, hashing it on the way, and records
// it in the manifest. It returns the index of the manifest entry.
//
// An error while reading r does not stop the collection: what was read stays
// in the zip, and the entry and the error list both say it is incomplete.
// An error writing the zip is returned wrapped in errOutput.
func (a *Archive) AddFile(name, source, method, note string, mod time.Time, skipped int64, r io.Reader) (int, error) {
	name, err := cleanZipName(name)
	if err != nil {
		return -1, err
	}
	if a.Has(name) {
		return -1, fmt.Errorf("%s is already in the collection", name)
	}
	hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
	// The zip format cannot hold dates outside 1980 to 2107. The stand-in is
	// for the zip header only: the manifest keeps the real time, because an odd
	// one can be a sign that somebody changed it.
	hdr.Modified = mod.UTC()
	if mod.IsZero() || hdr.Modified.Year() < 1980 || hdr.Modified.Year() > 2107 {
		hdr.Modified = a.start.UTC()
	}
	w, err := a.zw.CreateHeader(hdr)
	if err != nil {
		return -1, fmt.Errorf("%w: %v", errOutput, err)
	}
	a.names[strings.ToLower(name)] = true

	h := sha256.New()
	buf := make([]byte, 256*1024)
	var total int64
	var readErr error
	idle := 0
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			idle = 0
			if _, werr := w.Write(buf[:n]); werr != nil {
				return -1, fmt.Errorf("%w: %v", errOutput, werr)
			}
			h.Write(buf[:n])
			total += int64(n)
		} else if rerr == nil {
			// A reader that keeps returning nothing would hang the collection.
			if idle++; idle > 100 {
				rerr = io.ErrNoProgress
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			readErr = rerr
			break
		}
	}
	a.Bytes += total
	entry := FileEntry{
		Path:                name,
		Source:              source,
		Size:                total,
		SHA256:              hex.EncodeToString(h.Sum(nil)),
		Method:              method,
		SkippedLeadingBytes: skipped,
		Note:                note,
	}
	if !mod.IsZero() { // zero means unknown, and is left out
		entry.ModifiedUTC = mod.UTC().Format(time.RFC3339Nano)
	}
	if readErr != nil {
		msg := fmt.Sprintf("INCOMPLETE: reading stopped after %d bytes: %v", total, readErr)
		if entry.Note != "" {
			entry.Note += "; "
		}
		entry.Note += msg
		a.Man.AddError("read", source, msg)
	}
	a.Man.Files = append(a.Man.Files, entry)
	return len(a.Man.Files) - 1, nil
}

// Close writes collection.json as the last entry and finishes the zip.
func (a *Archive) Close(end time.Time) error {
	a.Man.EndedUTC = end.UTC().Format(time.RFC3339)
	js, err := json.MarshalIndent(a.Man, "", "  ")
	if err != nil {
		return err
	}
	hdr := &zip.FileHeader{Name: "collection.json", Method: zip.Deflate, Modified: end.UTC()}
	w, err := a.zw.CreateHeader(hdr)
	if err != nil {
		return fmt.Errorf("%w: %v", errOutput, err)
	}
	if _, err := w.Write(js); err != nil {
		return fmt.Errorf("%w: %v", errOutput, err)
	}
	if err := a.zw.Close(); err != nil {
		return fmt.Errorf("%w: %v", errOutput, err)
	}
	return nil
}
