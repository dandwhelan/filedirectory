//go:build windows

package main

// trawl-collect: a read-only triage collector for Trawl.
//
// It writes one zip: the raw $MFT and change journal of a drive, a fixed set
// of forensic artefacts (Prefetch, Recycle Bin records, event logs, registry
// hives ...), live system state from the embedded PowerShell script, and a
// collection.json that lists and hashes everything. It uploads nothing and
// writes only to the output folder. README.md lists the side effects that
// running any program on a live machine has.

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

//go:embed Collect-Trawl.ps1
var collectScript []byte

const (
	liveTimeout     = 30 * time.Minute
	maxJournalBytes = 64 << 30
)

func main() { os.Exit(run()) }

func logf(format string, args ...interface{}) { fmt.Printf(format+"\n", args...) }

func run() int {
	outDir := flag.String("out", ".", "folder to write the collection zip into")
	driveFlag := flag.String("drive", "C", "letter of the NTFS drive to collect from")
	secrets := flag.Bool("secrets", false, "also collect the SAM and SECURITY hives (they hold password hashes)")
	settings := flag.Bool("tool-settings", false, "also collect the settings of rclone, WinSCP and FileZilla, and saved Remote Desktop files (they can hold saved passwords or tokens)")
	live := flag.Bool("live", true, "also collect live data (processes, connections ...) by running the built-in PowerShell script")
	maxEvtxMB := flag.Int64("max-evtx-mb", 0, "skip any single event log larger than this many MB (0 = no limit)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "%s %s - read-only evidence collector for Trawl.\nRun it from an administrator prompt.\n\n", toolName, toolVersion)
		flag.PrintDefaults()
	}
	flag.Parse()
	if *showVersion {
		fmt.Println(toolName, toolVersion)
		return 0
	}
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument %q\n", flag.Arg(0))
		flag.Usage()
		return 2
	}
	drive, err := normaliseDrive(*driveFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, "-drive:", err)
		return 2
	}
	if *maxEvtxMB < 0 || *maxEvtxMB > 1<<40 {
		fmt.Fprintln(os.Stderr, "-max-evtx-mb: not a sensible size")
		return 2
	}

	start := time.Now().UTC()
	host := hostName()
	elevated := isElevated()
	logf("%s %s: host %s, drive %s:, started %s", toolName, toolVersion, host, drive, start.Format(time.RFC3339))
	if !elevated {
		logf("Not elevated. Run this from an administrator prompt to collect $MFT, $J and locked files.")
	}
	if isWow64() {
		logf("This is the 32-bit build on 64-bit Windows. It works, but the 64-bit build is the one to use.")
	}

	absOut, err := filepath.Abs(*outDir)
	if err == nil {
		err = os.MkdirAll(absOut, 0o755)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Cannot use the output folder:", err)
		return 1
	}
	zipPath := filepath.Join(absOut, fmt.Sprintf("%s_%sZ.zip", host, start.Format("20060102-150405")))
	zf, err := os.OpenFile(zipPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Cannot create the output zip:", err)
		return 1
	}

	man := NewManifest(host, start, elevated)
	man.Parameters = map[string]interface{}{
		"out": absOut, "drive": drive, "secrets": *secrets, "toolSettings": *settings, "live": *live, "maxEvtxMb": *maxEvtxMB,
	}
	man.Notes = append(man.Notes,
		"Not collected as files: documents, Recycle Bin $R contents, memory.",
		"Raw reads show what is on disk; changes Windows still holds in memory are not in them. Registry hives come with their .LOG1/.LOG2 files for that reason.")
	if !*secrets {
		man.Notes = append(man.Notes, "SAM and SECURITY were not collected (they hold password hashes; use -secrets to include them).")
	}
	arch := NewArchive(zf, man, start)

	err = collect(arch, absOut, drive, *secrets, *settings, *live, *maxEvtxMB<<20)
	if err == nil {
		err = arch.Close(time.Now())
	}
	if cerr := zf.Close(); err == nil && cerr != nil {
		err = cerr
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "The collection could not be written: %v\nThe file %s is incomplete.\n", err, zipPath)
		return 1
	}

	logf("")
	logf("Wrote %s", zipPath)
	logf("%d files, %s of evidence, %d problems noted in collection.json", len(man.Files), humanBytes(arch.Bytes), len(man.Errors))
	if !elevated {
		logf("Run this from an administrator prompt to collect $MFT, $J and locked files.")
	}
	logf("The zip holds sensitive data. Handle it as evidence.")
	if len(man.Files) == 0 {
		logf("Nothing could be collected.")
		return 2
	}
	return 0
}

// hostName is the machine name, made safe for a file name.
func hostName() string {
	name := os.Getenv("COMPUTERNAME")
	if name == "" {
		name, _ = os.Hostname()
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "HOST"
	}
	return b.String()
}

// collect runs every step. It returns an error only when the output itself
// cannot be written; everything else is noted in the manifest.
func collect(arch *Archive, outDir, drive string, secrets, settings, live bool, maxEvtx int64) error {
	man := arch.Man
	var src Source = &osSource{root: drive + `:\`}

	// Step 1: the raw volume. Needs administrator rights.
	volPath := `\\.\` + drive + `:`
	var vol *Volume
	vr, err := openVolume(drive)
	if err != nil {
		logf("Raw volume %s: could not be opened (%s). $MFT and $J not collected.", volPath, shortError(err))
		man.AddError("open-volume", volPath, shortError(err)+" (raw volume reads need an administrator prompt)")
	} else {
		defer vr.Close()
		// Until the boot sector says otherwise, read in 4096-byte blocks:
		// that is a whole number of sectors on every disk.
		ar := &alignedReaderAt{r: vr, align: 4096}
		vol, err = OpenVolume(ar)
		if err != nil {
			logf("Raw volume %s: not readable as NTFS (%v). $MFT and $J not collected.", volPath, err)
			man.AddError("open-volume", volPath, err.Error())
			vol = nil
		} else {
			if vol.MirrorUsed != "" {
				logf("MFT record 0 could not be used (%s); its copy in $MFTMirr was used.", vol.MirrorUsed)
				man.AddError("open-volume", drive+`:\$MFT`, "record 0 could not be used ("+vol.MirrorUsed+"), so $MFT was located through its copy in $MFTMirr")
			}
			ar.align = int64(vol.Boot.BytesPerSector)
		}
	}

	if vol != nil {
		ix := NewIndex()
		// Step 2: $MFT, streamed as it is on disk. The same pass builds the
		// index of names used to find other files on the raw volume.
		var mod time.Time
		if f, err := vol.LoadFile(0); err == nil {
			mod = f.Modified()
		}
		mr := vol.MFTReader(ix)
		idx, err := arch.AddFile(drive+"/$MFT", drive+`:\$MFT`, methodRaw, "", mod, 0, mr)
		ix.Finish()
		if err != nil || man.Files[idx].Size < vol.MFTSize() {
			ix.Incomplete = true
		}
		if err != nil {
			if errors.Is(err, errOutput) {
				return err
			}
			man.AddError("mft", drive+`:\$MFT`, err.Error())
		} else {
			e := &man.Files[idx]
			stats := fmt.Sprintf("%d FILE records, %d in use", ix.Records, ix.InUse)
			if ix.Torn > 0 {
				stats += fmt.Sprintf(", %d did not pass their update-sequence check (being written while read)", ix.Torn)
			}
			if mr.Bad > 0 {
				msg := fmt.Sprintf("%d records could not be read from the disk and are zeros in this copy", mr.Bad)
				stats += ", " + msg
				man.AddError("mft", drive+`:\$MFT`, msg)
			}
			if ix.BadNames > 0 {
				stats += fmt.Sprintf(", %d names that Windows could not have made were not used to look up files", ix.BadNames)
			}
			if e.Note != "" {
				stats += "; " + e.Note
			}
			man.Notes = append(man.Notes, drive+"/$MFT holds the contents of very small files (up to roughly 700 bytes), which NTFS keeps inside their $MFT record. That includes documents, Recycle Bin $R files and some deleted files. It is left as it was read.")
			e.Note = stats
			logf("%-28s %s, %d records in use", "$MFT:", humanBytes(e.Size), ix.InUse)
		}
		if ix.Full {
			man.AddError("mft", drive+`:\$MFT`, "the volume has more names than the path index holds; some raw reads by path may fail")
		}

		// Step 3: the change journal.
		if err := collectJournal(arch, vol, ix, drive); err != nil {
			return err
		}
		src = &fallbackSource{primary: src, secondary: &rawSource{vol: vol, ix: ix}}
	}

	// Step 4: the file set.
	c := &Collector{Src: src, Arch: arch, Drive: drive, MaxEvtx: maxEvtx, Logf: logf}
	if err := c.Run(Targets(secrets, settings)); err != nil {
		return err
	}
	if !settings {
		c.NoteToolSettings()
	}

	// Step 5: live data.
	if live {
		if err := collectLive(arch, outDir, drive); err != nil {
			return err
		}
	} else {
		logf("%-28s skipped (-live=false)", "Live data:")
	}
	return nil
}

// collectJournal writes $Extend\$UsnJrnl:$J. The journal is a sparse file:
// Windows keeps a window of recent records at the end and frees everything
// before it, so the stream starts with a hole that can be many gigabytes of
// nothing. Only the part after the hole is written.
func collectJournal(arch *Archive, vol *Volume, ix *Index, drive string) error {
	man := arch.Man
	source := drive + `:\$Extend\$UsnJrnl:$J`
	fail := func(msg string) error {
		logf("%-28s not collected (%s)", "Change journal $J:", msg)
		man.AddError("journal", source, msg)
		return nil
	}
	rec, isDir, err := ix.Lookup(`$Extend\$UsnJrnl`)
	if err != nil || isDir {
		return fail(ix.noJournal())
	}
	f, err := vol.LoadFile(rec)
	if err != nil {
		return fail(err.Error())
	}
	st, err := vol.OpenAttr(f, attrData, "$J")
	if err != nil {
		return fail(err.Error())
	}
	skip := st.LeadingSparseBytes()
	length := st.Size() - skip
	if length > maxJournalBytes {
		return fail(fmt.Sprintf("the journal holds %d bytes, larger than this tool will collect", length))
	}
	note := fmt.Sprintf("the first %d bytes of the stream are sparse (no data on disk) and were left out; the journal's full size is %d bytes", skip, st.Size())
	idx, err := arch.AddFile(drive+"/$Extend/$J", source, methodRaw, note, f.Modified(), skip, io.NewSectionReader(st, skip, length))
	if err != nil {
		if errors.Is(err, errOutput) {
			return err
		}
		return fail(err.Error())
	}
	logf("%-28s %s (%s of leading sparse space left out)", "Change journal $J:", humanBytes(man.Files[idx].Size), humanBytes(skip))
	return nil
}

// powershellPath finds Windows PowerShell by its fixed system path rather
// than by searching PATH.
func powershellPath() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	p := redirectPath(filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"))
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p
	}
	return ""
}

// scriptManifest is the part of the script's own collection.json used here.
type scriptManifest struct {
	Files  []FileEntry  `json:"files"`
	Errors []ErrorEntry `json:"errors"`
}

// collectLive runs the embedded Collect-Trawl.ps1 for live data and adds what
// it wrote to the zip. Its working folder is made inside the output folder,
// not in the machine's own temp folder, and removed afterwards.
func collectLive(arch *Archive, outDir, drive string) error {
	man := arch.Man
	const label = "Live data:"
	fail := func(target, msg string) error {
		logf("%-28s not collected (%s)", label, msg)
		man.AddError("live", target, msg)
		return nil
	}
	ps := powershellPath()
	if ps == "" {
		return fail("powershell.exe", "Windows PowerShell was not found")
	}
	tmp, err := os.MkdirTemp(outDir, "trawl-live-")
	if err != nil {
		return fail(outDir, "could not make a working folder: "+err.Error())
	}
	defer func() {
		if err := os.RemoveAll(tmp); err != nil {
			logf("The working folder %s could not be removed: %v. It can hold live data; delete it yourself.", tmp, err)
			man.AddError("live", tmp, "the working folder could not be removed and can hold live data: "+err.Error())
		}
	}()
	// The script is held open until PowerShell has finished, so that nobody who
	// can write to the output folder can swap it before it runs elevated.
	script := filepath.Join(tmp, "Collect-Trawl.ps1")
	held, err := writeHeld(script, collectScript)
	if err != nil {
		return fail(script, "could not write the script and hold it unchanged, so it was not run: "+err.Error())
	}
	defer held.Close() // runs before the folder is removed
	liveOut := filepath.Join(tmp, "out")

	logf("%-28s running Collect-Trawl.ps1 (this can take a few minutes)", label)
	ctx, cancel := context.WithTimeout(context.Background(), liveTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", script, "-LiveOnly", "-NoZip", "-Out", liveOut, "-Drive", drive)
	// Not the working folder: others may be able to put files there, and
	// Windows looks for some DLLs in the current folder.
	cmd.Dir = filepath.Dir(ps)
	// After the time limit, do not wait for a program the script started that
	// still holds the output open.
	cmd.WaitDelay = 10 * time.Second
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	runErr := cmd.Run()

	// Whatever happened, take the files it did manage to write.
	var liveDir, base string
	if ents, err := os.ReadDir(liveOut); err == nil {
		for _, e := range ents {
			if !e.IsDir() {
				continue
			}
			d := filepath.Join(liveOut, e.Name(), "Live")
			if st, err := os.Stat(d); err == nil && st.IsDir() {
				liveDir, base = d, filepath.Join(liveOut, e.Name())
				break
			}
		}
	}
	if liveDir == "" {
		msg := "PowerShell did not produce any live data (it may be blocked by policy)"
		if runErr != nil {
			msg += ": " + runErr.Error()
		}
		if tail := lastLines(output.String(), 3); tail != "" {
			msg += ": " + tail
		}
		return fail(ps, msg)
	}
	if runErr != nil {
		man.AddError("live", ps, "the script ended early: "+runErr.Error())
	}

	// The script's own manifest says where each file came from and what failed.
	sources := map[string]string{}
	if js, err := os.ReadFile(filepath.Join(base, "collection.json")); err == nil {
		var sm scriptManifest
		if err := json.Unmarshal(bytes.TrimPrefix(js, []byte("\xEF\xBB\xBF")), &sm); err == nil {
			for _, f := range sm.Files {
				sources[strings.ToLower(f.Path)] = f.Source
			}
			for _, e := range sm.Errors {
				man.AddError("live: "+e.Step, e.Target, e.Message)
			}
		} else {
			man.AddError("live", "collection.json", "the script's manifest could not be read: "+err.Error())
		}
	}

	ents, err := os.ReadDir(liveDir)
	if err != nil {
		return fail(liveDir, err.Error())
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	count := 0
	var size int64
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		name := "Live/" + e.Name()
		f, err := os.Open(filepath.Join(liveDir, e.Name()))
		if err != nil {
			man.AddError("live", name, err.Error())
			continue
		}
		source := sources[strings.ToLower(name)]
		if source == "" {
			source = "Collect-Trawl.ps1"
		}
		var mod time.Time
		if st, err := f.Stat(); err == nil {
			mod = st.ModTime()
		}
		idx, err := arch.AddFile(name, source, methodGenerated, "", mod, 0, f)
		f.Close()
		if err != nil {
			if errors.Is(err, errOutput) {
				return err
			}
			man.AddError("live", name, err.Error())
			continue
		}
		count++
		size += man.Files[idx].Size
	}
	logf("%-28s %d files, %s", label, count, humanBytes(size))
	return nil
}

// lastLines returns the last n non-empty lines of s on one line.
func lastLines(s string, n int) string {
	var keep []string
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r", ""), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			keep = append(keep, line)
		}
	}
	if len(keep) > n {
		keep = keep[len(keep)-n:]
	}
	out := strings.Join(keep, " | ")
	if len(out) > 600 {
		out = out[len(out)-600:]
	}
	return out
}
