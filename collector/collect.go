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
// Patterns
// ---------------------------------------------------------------------------

// Item is one path pattern, relative to the drive root, with backslashes.
// "*" matches any run of characters inside one name. A last part of "**"
// means every file below that folder.
type Item struct {
	Pattern  string
	Optional bool // not being there is normal and is not reported
}

// Target is one line of the collection: a group of patterns. The ones the
// program uses are made from targets.json, in catalogue.go.
type Target struct {
	ID    string // the item in targets.json
	Label string
	Items []Item
	rule
}

// neverTaken are files that hold saved sign-ins, passwords or private keys and
// nothing else worth having. No pattern names them; this is a second lock.
var neverTaken = map[string]bool{
	"login data": true, "login data for account": true, "cookies": true, "web data": true, "account web data": true,
	"local state": true, "key3.db": true, "key4.db": true, "logins.json": true, "logins-backup.json": true,
	"cookies.sqlite": true, "signons.sqlite": true, "formhistory.sqlite": true,
	"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true, "cert.pem": true,
}

// programEndings are the kinds of file that are named, not copied, in a
// start-up folder: a copy of a harmful one helps nobody, and antivirus on the
// investigator's machine would remove it, or the whole zip.
var programEndings = map[string]bool{
	".exe": true, ".dll": true, ".scr": true, ".com": true, ".pif": true, ".cpl": true, ".sys": true, ".ocx": true,
	".msi": true, ".msp": true, ".zip": true, ".7z": true, ".rar": true, ".iso": true, ".jar": true,
}

// baseName is the last part of a relative path.
func baseName(rel string) string { return rel[strings.LastIndexByte(rel, '\\')+1:] }

// folderOf is a relative path without its last part.
func folderOf(rel string) string {
	if i := strings.LastIndexByte(rel, '\\'); i >= 0 {
		return rel[:i]
	}
	return ""
}

// ending is the lower-case extension of a file name, with its dot.
func ending(name string) string {
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		return strings.ToLower(name[i:])
	}
	return ""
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
	Drive   string  // drive letter: the top folder in the zip
	Options Options // what was asked for
	Logf    func(format string, args ...interface{})

	// Seen counts what came of each catalogue item, by its id.
	Seen map[string]*Looked

	// System says Drive is the one Windows is running from. Then a path in a
	// web server's settings means what it says, and Other opens the drives it
	// can name: nil for a letter that is not a disk in this machine.
	System bool
	Other  func(letter string) Source
	// Transcripts is the folder PowerShell transcripts go to by policy.
	Transcripts string

	Files int   // files collected so far
	Bytes int64 // their total size
	dirs  int   // folders walked for the current target
	now   *Looked
	tried map[string]bool
	told  map[string]bool // folders already reported as not listable
	lists map[string]listing
}

// listing is what a folder held, kept because several patterns go through the
// same folders of a user's profile.
type listing struct {
	ents []DirEntry
	err  error
}

const maxKeptListings = 60000

// list lists a folder, once when it is in a user's profile.
func (c *Collector) list(rel string) ([]DirEntry, error) {
	low := strings.ToLower(rel)
	if !strings.Contains(low, `\appdata\`) {
		return c.Src.ReadDir(rel)
	}
	key := c.Drive + low
	if l, ok := c.lists[key]; ok {
		return l.ents, l.err
	}
	ents, err := c.Src.ReadDir(rel)
	if c.lists == nil {
		c.lists = map[string]listing{}
	}
	if len(c.lists) < maxKeptListings {
		c.lists[key] = listing{ents, err}
	}
	return ents, err
}

// look starts counting for an item.
func (c *Collector) look(id string) *Looked {
	if c.Seen == nil {
		c.Seen = map[string]*Looked{}
	}
	l := c.Seen[id]
	if l == nil {
		l = &Looked{ID: id}
		c.Seen[id] = l
	}
	c.now = l
	return l
}

// leave records a file that is there and is left where it is on purpose.
func (c *Collector) leave(rel, reason string) {
	c.Arch.Man.NotCollected = append(c.Arch.Man.NotCollected, NotCollected{Source: c.Drive + `:\` + rel, Reason: reason})
}

func (c *Collector) logf(format string, args ...interface{}) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

// Run collects every target. The only error it returns is a failure to write
// the output; anything else goes into the manifest and the run carries on.
func (c *Collector) Run(targets []Target) error {
	chosen := map[string][]Target{} // the ones whose files are chosen by age and size, together
	for i := range targets {
		t := &targets[i]
		if t.way != "" {
			chosen[t.way] = append(chosen[t.way], *t)
			continue
		}
		files, bytes, errs := c.Files, c.Bytes, len(c.Arch.Man.Errors)
		c.dirs = 0
		c.look(t.ID)
		for _, it := range t.Items {
			optional := it.Optional
			err := c.expand("", splitPath(it.Pattern), optional, func(rel string) error { return c.collectOne(rel, optional, t) })
			if err != nil {
				return err
			}
		}
		if t.ID == "transcripts" && c.Transcripts != "" {
			if err := c.collectTranscripts(t); err != nil {
				return err
			}
		}
		c.report(t.Label, c.Files-files, c.Bytes-bytes, len(c.Arch.Man.Errors)-errs)
	}
	if err := c.collectWebLogs(chosen[wayWeb]); err != nil {
		return err
	}
	return c.collectStrange(chosen[wayStrange])
}

// report prints a line for an item that something came of. The ones there was
// nothing for are in the summary at the end.
func (c *Collector) report(label string, files int, bytes int64, errs int) {
	if files == 0 && errs == 0 {
		return
	}
	line := fmt.Sprintf("%-44s %s, %s", label+":", plural(files, "file"), humanBytes(bytes))
	if errs > 0 {
		line += fmt.Sprintf(", %s (see collection.json)", plural(errs, "problem"))
	}
	c.logf("%s", line)
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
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
	if c.now != nil {
		c.now.Unreadable++
	}
	// Several patterns can lead through the same folder: say it once.
	if key := c.Drive + strings.ToLower(rel); !c.told[key] {
		if c.told == nil {
			c.told = map[string]bool{}
		}
		c.told[key] = true
		c.Arch.Man.AddError("list", c.Drive+`:\`+rel, shortError(err))
	}
}

// Present returns the files that match, without opening any of them. A folder
// that cannot be listed goes into the manifest, because then nothing is known.
func (c *Collector) Present(items []Item) []string {
	var found []string
	for _, it := range items {
		segs := splitPath(it.Pattern)
		last := segs[len(segs)-1]
		c.expand("", segs, true, func(rel string) error {
			if strings.Contains(last, "*") || c.exists(rel, last) {
				found = append(found, rel)
			}
			return nil
		})
	}
	return found
}

// exists reports whether the folder of rel lists a file of that name.
func (c *Collector) exists(rel, name string) bool {
	dir := strings.TrimSuffix(rel[:len(rel)-len(name)], `\`)
	ents, err := c.list(dir)
	if err != nil {
		c.listError(dir, err, true)
		return false
	}
	for _, e := range ents {
		if !e.IsDir && !e.Link && strings.EqualFold(e.Name, name) {
			return true
		}
	}
	return false
}

// NoteLeftOut records which files are on the machine that can hold something
// private and were not asked for: the paths only, so that the investigator can
// go back for them.
func (c *Collector) NoteLeftOut(items []CatalogueItem) {
	kinds := []struct{ sw, label, what string }{
		{switchSettings, "Settings", "tool settings, which can hold saved passwords or tokens"},
		{switchScreens, "Pieces of screens", "small pictures of the screens of machines this one connected to"},
	}
	for _, k := range kinds {
		var found []string
		for _, it := range items {
			if it.Switch != k.sw {
				continue
			}
			l := c.look(it.ID)
			for _, rel := range c.Present(it.target().Items) {
				key := c.Drive + "/" + strings.ToLower(rel)
				if c.tried[key] {
					continue
				}
				c.mark(key)
				l.Found++
				found = append(found, rel)
			}
		}
		if len(found) == 0 {
			continue
		}
		c.logf("%-44s %d found and NOT collected: %s. Use %s to take them:", k.label+":", len(found), k.what, k.sw)
		for _, rel := range found {
			c.leave(rel, k.what+"; use "+k.sw+" to collect")
			c.logf("  %s", c.Drive+`:\`+rel)
		}
		c.Arch.Man.Notes = append(c.Arch.Man.Notes, fmt.Sprintf("%s on this machine and NOT collected: %s. notCollected lists them. Use %s to collect them.", plural(len(found), "file"), k.what, k.sw))
	}
}

// mark notes that a file has been dealt with, so that no other pattern takes it again.
func (c *Collector) mark(key string) {
	if c.tried == nil {
		c.tried = map[string]bool{}
	}
	c.tried[key] = true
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
		ents, err := c.list(prefix)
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
func (c *Collector) collectOne(rel string, optional bool, t *Target) error {
	name := c.Drive + "/" + strings.ReplaceAll(rel, `\`, "/")
	source := c.Drive + `:\` + rel
	man := c.Arch.Man
	// One attempt per file, however many patterns name it.
	key := c.Drive + "/" + strings.ToLower(rel)
	if c.tried[key] || c.Arch.Has(name) {
		return nil
	}
	c.mark(key)
	seen := c.now
	if seen == nil {
		seen = c.look(t.ID)
	}
	base := baseName(rel)
	if neverTaken[strings.ToLower(base)] {
		seen.Found++
		c.leave(rel, "holds saved sign-ins, passwords or a private key; never collected")
		return nil
	}
	if t.noPrograms && programEndings[ending(base)] {
		seen.Found++
		c.leave(rel, "a program or an archive in a folder whose files run by themselves; it is named here and was not copied")
		return nil
	}
	if c.Files >= maxFilesPerRun {
		seen.Found++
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
		seen.Found++
		man.AddError("open", source, shortError(err))
		return nil
	}
	defer fd.Close()
	seen.Found++
	if t.evtx && c.Options.MaxEvtx > 0 && fd.Size > c.Options.MaxEvtx {
		man.AddError("skip", source, fmt.Sprintf("event log is %d bytes, over the -max-evtx-mb limit; not collected", fd.Size))
		return nil
	}
	if fd.Size > maxFileBytes {
		man.AddError("skip", source, fmt.Sprintf("file is %d bytes, larger than this tool will collect", fd.Size))
		return nil
	}
	if limit := t.limit(); limit > 0 && fd.Size > limit {
		c.leave(rel, fmt.Sprintf("%s, over the %s this tool takes of one file of this kind", humanBytes(fd.Size), humanBytes(limit)))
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
	seen.Copied++
	seen.Bytes += man.Files[idx].Size
	return nil
}

// limit is the largest single file of this kind that is taken; 0 is no limit.
func (r rule) limit() int64 {
	switch {
	case r.whole || r.way != "":
		return 0
	case r.noPrograms:
		return maxScriptBytes
	}
	return maxLogBytes
}
