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

// optional makes items for paths that most machines do not have.
func optional(patterns ...string) []Item {
	items := make([]Item, len(patterns))
	for i, p := range patterns {
		items[i] = Item{Pattern: p, Optional: true}
	}
	return items
}

// toolSettings are the settings of copying and remote access tools. They say
// where files could be sent and which machines were reached, but they can also
// hold saved passwords and tokens, so they are only taken when asked for.
func toolSettings() []Item {
	return optional(
		`Users\*\AppData\Roaming\rclone\rclone.conf`,
		`Users\*\.config\rclone\rclone.conf`,
		`Users\*\AppData\Roaming\WinSCP.ini`,
		`Users\*\AppData\Roaming\FileZilla\sitemanager.xml`,
		`Users\*\AppData\Roaming\FileZilla\recentservers.xml`,
		`Users\*\Documents\*.rdp`,
		`Users\*\Desktop\*.rdp`,
	)
}

// Targets is the file set. Collect-Trawl.ps1 collects the same paths.
func Targets(secrets, settings bool) []Target {
	sys := append(hive(`Windows\System32\config\SYSTEM`, false), hive(`Windows\System32\config\SOFTWARE`, false)...)
	if secrets {
		sys = append(sys, hive(`Windows\System32\config\SAM`, false)...)
		sys = append(sys, hive(`Windows\System32\config\SECURITY`, false)...)
	}
	user := append(hive(`Users\*\NTUSER.DAT`, true), hive(`Users\*\AppData\Local\Microsoft\Windows\UsrClass.dat`, true)...)
	targets := []Target{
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
		// The history file only. Cookies, saved passwords and the cache are in
		// other files of the same folder and are never taken.
		{Label: "Browser history", Items: optional(
			`Users\*\AppData\Local\Google\Chrome\User Data\*\History`,
			`Users\*\AppData\Local\Microsoft\Edge\User Data\*\History`,
			`Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite`,
		)},
		{Label: "User Access Logging", Items: optional(`Windows\System32\LogFiles\Sum\*.mdb`)}, // Windows Server only
		{Label: "Remote tool logs", Items: optional(
			`ProgramData\AnyDesk\ad_svc.trace`,
			`ProgramData\AnyDesk\connection_trace.txt`,
			`Users\*\AppData\Roaming\AnyDesk\ad.trace`,
			`Users\*\AppData\Roaming\AnyDesk\connection_trace.txt`,
			`Program Files\TeamViewer\Connections_incoming.txt`,
			`Program Files (x86)\TeamViewer\Connections_incoming.txt`,
			`Users\*\AppData\Roaming\TeamViewer\Connections.txt`,
		)},
		{Label: "Device log and hosts file", Items: optional(
			`Windows\INF\setupapi.dev.log`,
			`Windows\INF\setupapi.dev.*.log`,
			`Windows\System32\drivers\etc\hosts`,
		)},
		// Named one by one: a private key in the same folder must never match.
		{Label: "SSH known hosts and keys", Items: optional(
			`Users\*\.ssh\known_hosts`,
			`Users\*\.ssh\authorized_keys`,
			`ProgramData\ssh\administrators_authorized_keys`,
		)},
	}
	if settings {
		targets = append(targets, Target{Label: "Tool settings", Items: toolSettings()})
	}
	return targets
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
	told  map[string]bool // folders already reported as not listable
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
	// Several patterns can lead through the same folder: say it once.
	if key := strings.ToLower(rel); !c.told[key] {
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
	ents, err := c.Src.ReadDir(dir)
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

// NoteToolSettings records which tool settings are on the machine when they
// were not asked for: the paths only, so the investigator can go back for them.
func (c *Collector) NoteToolSettings() {
	found := c.Present(toolSettings())
	if len(found) == 0 {
		return
	}
	man := c.Arch.Man
	c.logf("%-28s %d found and NOT collected; they can hold saved passwords. Use -tool-settings to take them:", "Tool settings:", len(found))
	for _, rel := range found {
		path := c.Drive + `:\` + rel
		man.NotCollected = append(man.NotCollected, NotCollected{Source: path, Reason: "tool settings, which can hold saved passwords or tokens; use -tool-settings to collect"})
		c.logf("  %s", path)
	}
	man.Notes = append(man.Notes, fmt.Sprintf("%d tool settings files are on this machine and were NOT collected, because they can hold saved passwords or tokens. notCollected lists them. Use -tool-settings to collect them.", len(found)))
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
