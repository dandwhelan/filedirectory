package main

// collect.go: which files are collected, and the plumbing that finds them and
// streams them into the zip. Files come from a Source. There are two: the
// operating system (ordinary opens) and the raw NTFS reader. On Windows the
// two are chained so a file Windows refuses to open is read from the volume.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	maxFileBytes     = 64 << 30 // no single collected file may be larger than this
	maxFilesPerRun   = 500000   // stop a pattern that matches an absurd number of files
	maxDirsPerTarget = 100000   // stop a "**" walk through a damaged or looping tree
)

// DirEntry is one name in a directory.
type DirEntry struct {
	Name  string
	IsDir bool // a real directory that may be walked into
	Link  bool // a symlink, junction or other reparse-point directory: never followed
}

// FileData is an opened file ready to be streamed.
type FileData struct {
	R       io.Reader
	Size    int64
	ModTime time.Time
	Method  string // methodCopy or methodRaw
	Note    string
	closer  func() error
}

// Close releases the file.
func (f *FileData) Close() {
	if f.closer != nil {
		f.closer()
	}
}

// Source is somewhere files can be listed and read from. Paths are relative
// to the root of the drive and use backslashes.
type Source interface {
	ReadDir(rel string) ([]DirEntry, error)
	Open(rel string) (*FileData, error)
}

// ---------------------------------------------------------------------------
// osSource: ordinary reads through the operating system
// ---------------------------------------------------------------------------

type osSource struct {
	root string // for example `C:\`
}

func (s *osSource) full(rel string) string {
	return filepath.Join(s.root, filepath.FromSlash(strings.ReplaceAll(rel, `\`, "/")))
}

func (s *osSource) ReadDir(rel string) ([]DirEntry, error) {
	ents, err := os.ReadDir(redirectPath(s.full(rel)))
	if err != nil {
		return nil, err
	}
	out := make([]DirEntry, 0, len(ents))
	for _, e := range ents {
		mode := e.Type()
		reparse := entryIsReparse(e)
		link := mode&(fs.ModeSymlink|fs.ModeIrregular) != 0 || (reparse && e.IsDir())
		out = append(out, DirEntry{Name: e.Name(), IsDir: e.IsDir() && !link, Link: link})
	}
	return out, nil
}

func (s *osSource) Open(rel string) (*FileData, error) {
	f, err := openForRead(s.full(rel))
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if st.IsDir() {
		f.Close()
		return nil, &fs.PathError{Op: "open", Path: rel, Err: errors.New("is a directory")}
	}
	return &FileData{R: f, Size: st.Size(), ModTime: st.ModTime(), Method: methodCopy, closer: f.Close}, nil
}

// ---------------------------------------------------------------------------
// rawSource: reads from the NTFS volume itself
// ---------------------------------------------------------------------------

// errReparse: a reparse point's clusters are a stub (a link, a cloud
// placeholder, a deduplicated or system-compressed file). Its real content is
// somewhere else, and what is here can read as nothing but zeros.
var errReparse = errors.New("file is a reparse point; a raw read would not give its real content, so it was not collected")

type rawSource struct {
	vol *Volume
	ix  *Index
}

// missing says so when "not there" may only mean "in a part of the $MFT that
// could not be read".
func (s *rawSource) missing(err error) error {
	if s.ix.Incomplete && errors.Is(err, fs.ErrNotExist) {
		return errors.New("not found in the index of names, which is incomplete because part of the $MFT could not be read")
	}
	return err
}

func (s *rawSource) ReadDir(rel string) ([]DirEntry, error) {
	rec, _, _, flags, err := s.ix.lookup(rel)
	if err != nil {
		return nil, s.missing(err)
	}
	if flags&linkDir == 0 {
		return nil, &fs.PathError{Op: "readdir", Path: rel, Err: errors.New("not a directory")}
	}
	seen := map[string]bool{}
	var out []DirEntry
	for _, l := range s.ix.children(rec) {
		name := s.ix.name(l)
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		isDir := l.flags&linkDir != 0
		reparse := l.flags&linkReparse != 0
		out = append(out, DirEntry{Name: name, IsDir: isDir && !reparse, Link: isDir && reparse})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *rawSource) Open(rel string) (*FileData, error) {
	rec, parent, name, flags, err := s.ix.lookup(rel)
	if err != nil {
		return nil, s.missing(err)
	}
	if flags&linkDir != 0 {
		return nil, &fs.PathError{Op: "open", Path: rel, Err: errors.New("is a directory")}
	}
	if flags&linkReparse != 0 {
		return nil, errReparse
	}
	f, err := s.vol.LoadFile(rec)
	if err != nil {
		return nil, err
	}
	// The index was built a moment ago from a live volume. Make sure the
	// record still is the file that was asked for.
	if f.IsDir() || !f.HasName(parent, name) {
		return nil, fmt.Errorf("MFT record %d no longer holds %s (it changed during the collection)", rec, rel)
	}
	// The flag checked above is a copy that NTFS does not keep up to date. The
	// attribute itself is what counts.
	if f.IsReparse() {
		return nil, errReparse
	}
	st, err := s.vol.OpenAttr(f, attrData, "")
	if err != nil {
		return nil, err
	}
	return &FileData{
		R:       io.NewSectionReader(st, 0, st.Size()),
		Size:    st.Size(),
		ModTime: f.Modified(),
		Method:  methodRaw,
	}, nil
}

// ---------------------------------------------------------------------------
// fallbackSource: try the first, and if it refuses, the second
// ---------------------------------------------------------------------------

// blockedNote is added to the error when Windows says a security product
// refused the file. That refusal is respected: there is no raw read.
const blockedNote = "a security product refused this, so it was not read from the raw volume either"

type fallbackSource struct {
	primary, secondary Source
}

func (s *fallbackSource) ReadDir(rel string) ([]DirEntry, error) {
	ents, err := s.primary.ReadDir(rel)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return ents, err
	}
	if refusedAsMalware(err) {
		return nil, fmt.Errorf("%s; %s", shortError(err), blockedNote)
	}
	ents2, err2 := s.secondary.ReadDir(rel)
	if err2 != nil {
		return nil, fmt.Errorf("%v; raw read also failed: %v", err, err2)
	}
	return ents2, nil
}

func (s *fallbackSource) Open(rel string) (*FileData, error) {
	fd, err := s.primary.Open(rel)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return fd, err
	}
	if refusedAsMalware(err) {
		return nil, fmt.Errorf("%s; %s", shortError(err), blockedNote)
	}
	fd2, err2 := s.secondary.Open(rel)
	if err2 != nil {
		return nil, fmt.Errorf("%v; raw read also failed: %v", err, err2)
	}
	fd2.Note = "normal open was refused (" + shortError(err) + "), read from the raw volume"
	return fd2, nil
}

// shortError drops the path from a PathError: the manifest already has it.
func shortError(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// ---------------------------------------------------------------------------
// What is collected
// ---------------------------------------------------------------------------

// Item is one path pattern, relative to the drive root, with backslashes.
// "*" matches any run of characters inside one name. A last part of "**"
// means every file below that folder.
type Item struct {
	Pattern  string
	Optional bool // not being there is normal and is not reported
}

// Target is one line of the collection: a group of patterns.
type Target struct {
	Label string
	Items []Item
	Evtx  bool // -max-evtx-mb applies
}

// hive is a registry hive and its two transaction logs. A hive copied from a
// running system can be "dirty": the newest changes are only in the logs.
func hive(path string, optional bool) []Item {
	return []Item{
		{Pattern: path, Optional: optional},
		{Pattern: path + ".LOG1", Optional: true},
		{Pattern: path + ".LOG2", Optional: true},
	}
}

// Targets is the file set. Collect-Trawl.ps1 collects the same paths.
func Targets(secrets bool) []Target {
	sys := append(hive(`Windows\System32\config\SYSTEM`, false), hive(`Windows\System32\config\SOFTWARE`, false)...)
	if secrets {
		sys = append(sys, hive(`Windows\System32\config\SAM`, false)...)
		sys = append(sys, hive(`Windows\System32\config\SECURITY`, false)...)
	}
	user := append(hive(`Users\*\NTUSER.DAT`, true), hive(`Users\*\AppData\Local\Microsoft\Windows\UsrClass.dat`, true)...)
	return []Target{
		{Label: "Prefetch", Items: []Item{{Pattern: `Windows\Prefetch\*.pf`}}},
		// Only the small $I records (original path, size, deletion time).
		// The $R files are the deleted content itself and are never taken.
		{Label: "Recycle Bin $I records", Items: []Item{{Pattern: `$Recycle.Bin\*\$I*`}}},
		{Label: "Event logs", Items: []Item{{Pattern: `Windows\System32\winevt\Logs\*.evtx`}}, Evtx: true},
		{Label: "Scheduled task files", Items: []Item{{Pattern: `Windows\System32\Tasks\**`}}},
		{Label: "SRUM database", Items: []Item{{Pattern: `Windows\System32\sru\SRUDB.dat`}}},
		{Label: "Amcache", Items: hive(`Windows\AppCompat\Programs\Amcache.hve`, false)},
		{Label: "System registry hives", Items: sys},
		{Label: "User registry hives", Items: user},
		{Label: "Recent items and jump lists", Items: []Item{{Pattern: `Users\*\AppData\Roaming\Microsoft\Windows\Recent\**`, Optional: true}}},
		{Label: "PowerShell history", Items: []Item{{Pattern: `Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`, Optional: true}}},
	}
}

// wildMatch matches name against a pattern in which "*" stands for any run of
// characters. Case is ignored, as NTFS does.
func wildMatch(pattern, name string) bool {
	p := strings.ToLower(pattern)
	n := strings.ToLower(name)
	parts := strings.Split(p, "*")
	if len(parts) == 1 {
		return p == n
	}
	if !strings.HasPrefix(n, parts[0]) {
		return false
	}
	n = n[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(n, mid)
		if i < 0 {
			return false
		}
		n = n[i+len(mid):]
	}
	return len(n) >= len(last) && strings.HasSuffix(n, last)
}

// normaliseDrive accepts "C", "c:" or `C:\` and returns "C".
func normaliseDrive(s string) (string, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimRight(s, `\/`)
	s = strings.TrimSuffix(s, ":")
	if len(s) != 1 {
		return "", fmt.Errorf("%q is not a drive letter", s)
	}
	c := s[0]
	if c >= 'a' && c <= 'z' {
		c -= 'a' - 'A'
	}
	if c < 'A' || c > 'Z' {
		return "", fmt.Errorf("%q is not a drive letter", s)
	}
	return string(c), nil
}

// humanBytes formats a byte count for a progress line.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// Collector copies a file set from a Source into an Archive.
type Collector struct {
	Src     Source
	Arch    *Archive
	Drive   string // drive letter: the top folder in the zip
	MaxEvtx int64  // bytes; 0 means no limit
	Logf    func(format string, args ...interface{})

	Files int   // files collected so far
	Bytes int64 // their total size
	dirs  int   // folders walked for the current target
	tried map[string]bool
}

func (c *Collector) logf(format string, args ...interface{}) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

// Run collects every target. The only error it returns is a failure to write
// the output; anything else goes into the manifest and the run carries on.
func (c *Collector) Run(targets []Target) error {
	for _, t := range targets {
		files, bytes, errs := c.Files, c.Bytes, len(c.Arch.Man.Errors)
		c.dirs = 0
		for _, it := range t.Items {
			segs := splitPath(it.Pattern)
			err := c.expand("", segs, it.Optional, func(rel string) error {
				return c.collectOne(rel, it.Optional, t.Evtx)
			})
			if err != nil {
				return err
			}
		}
		line := fmt.Sprintf("%-28s %d files, %s", t.Label+":", c.Files-files, humanBytes(c.Bytes-bytes))
		if n := len(c.Arch.Man.Errors) - errs; n > 0 {
			line += fmt.Sprintf(", %d not collected (see collection.json)", n)
		}
		c.logf("%s", line)
	}
	return nil
}

func joinRel(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + `\` + name
}

// listError records a folder that could not be listed.
func (c *Collector) listError(rel string, err error, optional bool) {
	if errors.Is(err, fs.ErrNotExist) {
		if !optional {
			c.Arch.Man.AddError("list", c.Drive+`:\`+rel, "folder not found")
		}
		return
	}
	c.Arch.Man.AddError("list", c.Drive+`:\`+rel, shortError(err))
}

// expand walks a pattern one path part at a time and calls emit for every
// file it names. Parts without a wildcard are not listed, only stepped into,
// so a folder that may be traversed but not listed still works.
func (c *Collector) expand(prefix string, segs []string, optional bool, emit func(rel string) error) error {
	if len(segs) == 0 {
		return emit(prefix)
	}
	seg := segs[0]
	switch {
	case seg == "**":
		return c.walk(prefix, optional, 0, emit)
	case strings.Contains(seg, "*"):
		ents, err := c.Src.ReadDir(prefix)
		if err != nil {
			c.listError(prefix, err, optional)
			return nil
		}
		for _, e := range ents {
			if e.Link || !wildMatch(seg, e.Name) {
				continue
			}
			if len(segs) == 1 {
				if !e.IsDir {
					if err := emit(joinRel(prefix, e.Name)); err != nil {
						return err
					}
				}
				continue
			}
			if e.IsDir {
				if err := c.expand(joinRel(prefix, e.Name), segs[1:], optional, emit); err != nil {
					return err
				}
			}
		}
		return nil
	default:
		return c.expand(joinRel(prefix, seg), segs[1:], optional, emit)
	}
}

// walk emits every file below a folder. Links are never followed, and the
// depth is capped, so a loop in the directory tree cannot trap it.
func (c *Collector) walk(dir string, optional bool, depth int, emit func(rel string) error) error {
	if c.dirs++; c.dirs > maxDirsPerTarget {
		if c.dirs == maxDirsPerTarget+1 {
			c.Arch.Man.AddError("list", c.Drive+`:\`+dir, "too many folders; the rest were not followed")
		}
		return nil
	}
	ents, err := c.Src.ReadDir(dir)
	if err != nil {
		c.listError(dir, err, optional && depth == 0)
		return nil
	}
	for _, e := range ents {
		switch {
		case e.Link:
			continue
		case e.IsDir:
			if depth+1 >= maxWalkDepth {
				c.Arch.Man.AddError("list", c.Drive+`:\`+joinRel(dir, e.Name), "folder nesting is too deep; not followed")
				continue
			}
			if err := c.walk(joinRel(dir, e.Name), optional, depth+1, emit); err != nil {
				return err
			}
		default:
			if err := emit(joinRel(dir, e.Name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// collectOne streams one file into the archive.
func (c *Collector) collectOne(rel string, optional, evtx bool) error {
	name := c.Drive + "/" + strings.ReplaceAll(rel, `\`, "/")
	source := c.Drive + `:\` + rel
	man := c.Arch.Man
	// One attempt per file, however many patterns name it.
	key := strings.ToLower(name)
	if c.tried[key] || c.Arch.Has(name) {
		return nil
	}
	if c.tried == nil {
		c.tried = map[string]bool{}
	}
	c.tried[key] = true
	if c.Files >= maxFilesPerRun {
		man.AddError("skip", source, "too many files; not collected")
		return nil
	}
	fd, err := c.Src.Open(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if !optional {
				man.AddError("open", source, "not found")
			}
			return nil
		}
		man.AddError("open", source, shortError(err))
		return nil
	}
	defer fd.Close()
	if evtx && c.MaxEvtx > 0 && fd.Size > c.MaxEvtx {
		man.AddError("skip", source, fmt.Sprintf("event log is %d bytes, over the -max-evtx-mb limit; not collected", fd.Size))
		return nil
	}
	if fd.Size > maxFileBytes {
		man.AddError("skip", source, fmt.Sprintf("file is %d bytes, larger than this tool will collect", fd.Size))
		return nil
	}
	idx, err := c.Arch.AddFile(name, source, fd.Method, fd.Note, fd.ModTime, 0, fd.R)
	if err != nil {
		if errors.Is(err, errOutput) {
			return err
		}
		man.AddError("add", source, err.Error())
		return nil
	}
	c.Files++
	c.Bytes += man.Files[idx].Size
	return nil
}
