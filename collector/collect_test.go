package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestWildMatch(t *testing.T) {
	yes := [][2]string{
		{"*.pf", "CMD.EXE-4A81B364.pf"}, {"*.PF", "a.pf"}, {"$I*", "$IABC123.docx"}, {"$i*", "$I"},
		{"*", "anything"}, {"*.evtx", "Security.evtx"}, {"a*b*c", "aXbYc"}, {"a*b*c", "abc"}, {"NTUSER.DAT", "ntuser.dat"},
	}
	no := [][2]string{
		{"*.pf", "a.pfx"}, {"*.pf", "pf"}, {"$I*", "$RABC123.docx"}, {"*.evtx", "Security.evt"},
		{"a*b*c", "acb"}, {"a*a", "a"}, {"NTUSER.DAT", "NTUSER.DAT.LOG1"}, {"*.pf", ""},
	}
	for _, c := range yes {
		if !wildMatch(c[0], c[1]) {
			t.Errorf("%q should match %q", c[0], c[1])
		}
	}
	for _, c := range no {
		if wildMatch(c[0], c[1]) {
			t.Errorf("%q should not match %q", c[0], c[1])
		}
	}
}

func TestNormaliseDrive(t *testing.T) {
	for in, want := range map[string]string{"C": "C", "c": "C", "d:": "D", `E:\`: "E", " f:/ ": "F"} {
		if got, err := normaliseDrive(in); err != nil || got != want {
			t.Errorf("normaliseDrive(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "CD", "1", `\\server\share`, "C:\\Windows", ":"} {
		if _, err := normaliseDrive(in); err == nil {
			t.Errorf("normaliseDrive(%q): expected an error", in)
		}
	}
}

func TestCleanZipName(t *testing.T) {
	for _, ok := range []string{"C/$MFT", "C/$Extend/$J", "Live/processes.csv", "C/Users/a b/NTUSER.DAT"} {
		if _, err := cleanZipName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "/etc/passwd", "C/../../x", "C/./x", "C//x", `C\x`, "C/x/", "..", "a\x00b"} {
		if _, err := cleanZipName(bad); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
}

func TestTargets(t *testing.T) {
	has := func(ts []Target, pattern string) bool {
		for _, t := range ts {
			for _, it := range t.Items {
				if it.Pattern == pattern {
					return true
				}
			}
		}
		return false
	}
	plain, secret, settings := Targets(false, false), Targets(true, false), Targets(false, true)
	for _, p := range []string{
		`Windows\Prefetch\*.pf`, `$Recycle.Bin\*\$I*`, `Windows\System32\winevt\Logs\*.evtx`, `Windows\System32\Tasks\**`,
		`Windows\System32\sru\SRUDB.dat`, `Windows\AppCompat\Programs\Amcache.hve`, `Windows\System32\config\SYSTEM`,
		`Windows\System32\config\SOFTWARE.LOG1`, `Users\*\NTUSER.DAT`, `Users\*\NTUSER.DAT.LOG2`,
		`Users\*\AppData\Local\Microsoft\Windows\UsrClass.dat`, `Users\*\AppData\Roaming\Microsoft\Windows\Recent\**`,
		`Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`,
	} {
		if !has(plain, p) {
			t.Errorf("the file set is missing %s", p)
		}
	}
	// The hives that hold password hashes are only taken when asked for.
	for _, p := range []string{`Windows\System32\config\SAM`, `Windows\System32\config\SECURITY`, `Windows\System32\config\SAM.LOG1`} {
		if has(plain, p) {
			t.Errorf("%s must not be collected without -secrets", p)
		}
		if !has(secret, p) {
			t.Errorf("%s must be collected with -secrets", p)
		}
	}
	// Settings that can hold saved passwords, likewise.
	for _, it := range toolSettings() {
		if has(plain, it.Pattern) || has(secret, it.Pattern) {
			t.Errorf("%s must not be collected without -tool-settings", it.Pattern)
		}
		if !has(settings, it.Pattern) || !it.Optional {
			t.Errorf("%s must be collected with -tool-settings, and be optional", it.Pattern)
		}
	}
	// Nothing may name the Recycle Bin's $R files, which are the deleted content.
	for _, tg := range secret {
		for _, it := range tg.Items {
			if strings.Contains(it.Pattern, "$R") && !strings.Contains(it.Pattern, "$Recycle.Bin\\*\\$I*") {
				t.Errorf("pattern %s reaches Recycle Bin contents", it.Pattern)
			}
		}
	}
}

// TestSiteKnowsWhatIsCollected: the site decides what a file is from its path.
// These are the patterns of docs/worker.js for the kinds "browser", "tools" and
// "ual"; if they change there, change them here.
func TestSiteKnowsWhatIsCollected(t *testing.T) {
	kinds := []struct {
		kind string
		re   *regexp.Regexp
	}{
		{"ual", regexp.MustCompile(`(?:^|\\)logfiles\\sum\\[^\\]+\.mdb$`)},
		{"browser", regexp.MustCompile(`(?:^|\\)(?:(?:user data|opera software)\\[^\\]+\\history|places\.sqlite)$`)},
		{"tools", regexp.MustCompile(`(?:^|\\)(?:connection_trace\.txt|ad(?:_svc)?\.trace|connections_incoming\.txt|\.?rclone\.conf|setupapi\.dev(?:\.[0-9_]+)?\.log|known_hosts|(?:administrators_)?authorized_keys|recentservers\.xml|sitemanager\.xml|winscp\.ini|[^\\]+\.rdp)$|(?:^|\\)teamviewer[^\\]*\\connections\.txt$|(?:^|\\)drivers\\etc\\hosts$`)},
	}
	want := map[string]string{
		"Browser history": "browser", "User Access Logging": "ual", "Remote tool logs": "tools",
		"Device log and hosts file": "tools", "SSH known hosts and keys": "tools", "Tool settings": "tools",
	}
	seen := 0
	for _, tg := range Targets(false, true) {
		kind, isNew := want[tg.Label]
		if !isNew {
			continue
		}
		seen++
		for _, it := range tg.Items {
			// What the path looks like in the zip, the way the site reads it.
			name := strings.ReplaceAll(it.Pattern, "setupapi.dev.*", "setupapi.dev.20240102_030405")
			path := `c\` + strings.ToLower(strings.ReplaceAll(name, "*", "made-up"))
			got := ""
			for _, k := range kinds {
				if k.re.MatchString(path) {
					got = k.kind
					break
				}
			}
			if got != kind {
				t.Errorf("%s: the site takes it for %q, want %q", path, got, kind)
			}
			if !it.Optional {
				t.Errorf("%s must be optional", it.Pattern)
			}
		}
	}
	if seen != len(want) {
		t.Errorf("checked %d targets, want %d", seen, len(want))
	}
}

// TestToolSettings: left out and named by default, taken when asked for.
func TestToolSettings(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"Users/alice/AppData/Roaming/rclone/rclone.conf":          "MADE-UP TOKEN",
		"Users/alice/.config/rclone/rclone.conf":                  "MADE-UP TOKEN",
		"Users/alice/AppData/Roaming/WinSCP.ini":                  "MADE-UP TOKEN",
		"Users/alice/AppData/Roaming/FileZilla/sitemanager.xml":   "MADE-UP TOKEN",
		"Users/alice/AppData/Roaming/FileZilla/recentservers.xml": "MADE-UP TOKEN",
		"Users/alice/Documents/Default.rdp":                       "MADE-UP TOKEN",
		"Users/bob/Desktop/server one.rdp":                        "MADE-UP TOKEN",
	}
	makeTree(t, root, files)
	makeTree(t, root, map[string]string{"Users/alice/Documents/letter.docx": "x", "Users/alice/Documents/sub/deeper.rdp": "x"})
	for _, on := range []bool{false, true} {
		man := NewManifest("H", time.Now(), false)
		var out bytes.Buffer
		var screen strings.Builder
		arch := NewArchive(&out, man, time.Now())
		c := &Collector{Src: &osSource{root: root}, Arch: arch, Drive: "C",
			Logf: func(format string, args ...interface{}) { fmt.Fprintf(&screen, format+"\n", args...) }}
		if on {
			if err := c.Run([]Target{{Label: "Tool settings", Items: toolSettings()}}); err != nil {
				t.Fatal(err)
			}
		} else {
			c.NoteToolSettings()
		}
		if err := arch.Close(time.Now()); err != nil {
			t.Fatal(err)
		}
		got, _ := readZip(t, out.Bytes())
		js := string(got["collection.json"])
		if on {
			if len(man.Files) != len(files) || len(man.NotCollected) != 0 {
				t.Errorf("asked for: %d files, %d left out", len(man.Files), len(man.NotCollected))
			}
			continue
		}
		if len(man.Files) != 0 || len(man.NotCollected) != len(files) || len(man.Errors) != 0 || len(man.Notes) != 1 {
			t.Errorf("not asked for: files %+v, left out %+v, errors %+v, notes %v", man.Files, man.NotCollected, man.Errors, man.Notes)
		}
		for rel := range files {
			path := `C:\` + strings.ReplaceAll(rel, "/", `\`)
			if !strings.Contains(js, strings.ReplaceAll(path, `\`, `\\`)) || !strings.Contains(screen.String(), path) {
				t.Errorf("%s should be named in the manifest and on screen", path)
			}
		}
		if strings.Contains(js+screen.String(), "MADE-UP TOKEN") {
			t.Error("the contents of a file that was left out must not appear anywhere")
		}
	}
	// A folder that cannot be listed: nothing is known, and that is said once.
	man := NewManifest("H", time.Now(), false)
	c := &Collector{Src: &fakeSource{refuse: errors.New("Access is denied.")}, Arch: NewArchive(io.Discard, man, time.Now()), Drive: "C"}
	c.NoteToolSettings()
	if len(man.Errors) != 1 || len(man.NotCollected) != 0 {
		t.Errorf("unreadable: %+v %+v", man.Errors, man.NotCollected)
	}
}

// makeTree writes a small made-up drive under dir.
func makeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func readZip(t *testing.T, data []byte) (map[string][]byte, map[string]time.Time) {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	mod := map[string]time.Time{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		out[f.Name] = b
		mod[f.Name] = f.Modified
	}
	return out, mod
}

// TestCollectFileSet runs the real file set over a made-up drive on disk.
func TestCollectFileSet(t *testing.T) {
	root := t.TempDir()
	const recent = "Users/alice/AppData/Roaming/Microsoft/Windows/Recent/"
	take := map[string]string{
		"Windows/Prefetch/CMD.EXE-4A81B364.pf":                                                        "prefetch one",
		"Windows/Prefetch/POWERSHELL.EXE-022A1004.pf":                                                 "prefetch two",
		"$Recycle.Bin/S-1-5-21-1-2-3-1001/$IAB12CD.docx":                                              "record of a deleted file",
		"$Recycle.Bin/S-1-5-21-1-2-3-1002/$IZZ99ZZ.txt":                                               "another record",
		"Windows/System32/winevt/Logs/Security.evtx":                                                  "security log",
		"Windows/System32/winevt/Logs/Big.evtx":                                                       strings.Repeat("x", 3000),
		"Windows/System32/Tasks/Updater":                                                              "<Task/>",
		"Windows/System32/Tasks/Microsoft/Windows/Defrag/Scan":                                        "<Task/>",
		"Windows/System32/sru/SRUDB.dat":                                                              "srum",
		"Windows/AppCompat/Programs/Amcache.hve":                                                      "amcache",
		"Windows/AppCompat/Programs/Amcache.hve.LOG1":                                                 "amcache log",
		"Windows/System32/config/SYSTEM":                                                              "system hive",
		"Windows/System32/config/SYSTEM.LOG1":                                                         "system log 1",
		"Windows/System32/config/SYSTEM.LOG2":                                                         "system log 2",
		"Windows/System32/config/SOFTWARE":                                                            "software hive",
		"Users/alice/NTUSER.DAT":                                                                      "alice hive",
		"Users/alice/NTUSER.DAT.LOG1":                                                                 "alice log",
		"Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat":                                    "alice classes",
		recent + "report.docx.lnk":                                                                    "lnk",
		recent + "AutomaticDestinations/abc.automaticDestinations-ms":                                 "jump list",
		"Users/alice/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt": "whoami",
		"Users/alice/AppData/Local/Google/Chrome/User Data/Default/History":                           "chrome",
		"Users/alice/AppData/Local/Google/Chrome/User Data/Profile 1/History":                         "chrome, second profile",
		"Users/alice/AppData/Local/Microsoft/Edge/User Data/Default/History":                          "edge",
		"Users/alice/AppData/Roaming/Mozilla/Firefox/Profiles/ab12cd34.default-release/places.sqlite": "firefox",
		"Windows/System32/LogFiles/Sum/Current.mdb":                                                   "ual",
		"Windows/System32/LogFiles/Sum/{11111111-2222-3333-4444-555555555555}.mdb":                    "ual, a year",
		"ProgramData/AnyDesk/ad_svc.trace":                                                            "anydesk service",
		"ProgramData/AnyDesk/connection_trace.txt":                                                    "anydesk connections",
		"Users/alice/AppData/Roaming/AnyDesk/ad.trace":                                                "anydesk user",
		"Users/alice/AppData/Roaming/AnyDesk/connection_trace.txt":                                    "anydesk user connections",
		"Program Files/TeamViewer/Connections_incoming.txt":                                           "teamviewer in",
		"Program Files (x86)/TeamViewer/Connections_incoming.txt":                                     "teamviewer in, 32-bit",
		"Users/alice/AppData/Roaming/TeamViewer/Connections.txt":                                      "teamviewer out",
		"Windows/INF/setupapi.dev.log":                                                                "devices",
		"Windows/INF/setupapi.dev.20240102_030405.log":                                                "older devices",
		"Windows/System32/drivers/etc/hosts":                                                          "hosts",
		"Users/alice/.ssh/known_hosts":                                                                "known",
		"Users/alice/.ssh/authorized_keys":                                                            "public keys",
		"ProgramData/ssh/administrators_authorized_keys":                                              "admin public keys",
		"Users/bob/NTUSER.DAT":                                                                        "bob hive",
	}
	leave := map[string]string{
		"$Recycle.Bin/S-1-5-21-1-2-3-1001/$RAB12CD.docx":                                               "THE DELETED DOCUMENT ITSELF",
		"$Recycle.Bin/S-1-5-21-1-2-3-1001/desktop.ini":                                                 "ini",
		"Windows/Prefetch/Layout.ini":                                                                  "not a .pf",
		"Windows/Prefetch/trace.pfx":                                                                   "not a .pf either",
		"Windows/System32/config/SAM":                                                                  "password hashes",
		"Windows/System32/config/SECURITY":                                                             "secrets",
		"Windows/System32/config/DEFAULT":                                                              "not in the set",
		"Users/alice/Documents/payroll.xlsx":                                                           "a document",
		"Users/alice/AppData/Roaming/Microsoft/notes.txt":                                              "not in the set",
		"Users/alice/AppData/Local/Google/Chrome/User Data/Local State":                                "a key",
		"Users/alice/AppData/Local/Google/Chrome/User Data/Default/Login Data":                         "saved passwords",
		"Users/alice/AppData/Local/Google/Chrome/User Data/Default/Network/Cookies":                    "cookies",
		"Users/alice/AppData/Local/Google/Chrome/User Data/Default/Cache/History":                      "too deep to be the history",
		"Users/alice/AppData/Roaming/Mozilla/Firefox/Profiles/ab12cd34.default-release/cookies.sqlite": "cookies",
		"Users/alice/AppData/Roaming/Mozilla/Firefox/Profiles/ab12cd34.default-release/logins.json":    "saved passwords",
		"Users/alice/.ssh/id_ed25519":                                                                  "A PRIVATE KEY",
		"Users/alice/.ssh/work_key":                                                                    "A PRIVATE KEY",
		"Users/alice/.ssh/config":                                                                      "not in the set",
		"ProgramData/ssh/ssh_host_ed25519_key":                                                         "A PRIVATE KEY",
		"Windows/INF/setupapi.setup.log":                                                               "not the device log",
		"Users/Public/readme.txt":                                                                      "no hive here, and that is fine",
	}
	makeTree(t, root, take)
	makeTree(t, root, leave)
	stamp := time.Date(2025, 6, 7, 8, 9, 10, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(root, "Windows", "Prefetch", "CMD.EXE-4A81B364.pf"), stamp, stamp); err != nil {
		t.Fatal(err)
	}
	// A link inside a walked folder must not be followed out of it. Making
	// one can need rights the test run does not have; then this part is skipped.
	linked := os.Symlink(filepath.Join(root, "Users", "alice", "Documents"), filepath.Join(root, filepath.FromSlash(recent), "LinkToDocuments")) == nil

	start := time.Now()
	man := NewManifest("TESTHOST", start, false)
	var zipped bytes.Buffer
	arch := NewArchive(&zipped, man, start)
	var lines []string
	c := &Collector{Src: &osSource{root: root}, Arch: arch, Drive: "C", MaxEvtx: 1000,
		Logf: func(format string, args ...interface{}) { lines = append(lines, format) }}
	targets := Targets(false, false)
	if err := c.Run(targets); err != nil {
		t.Fatal(err)
	}
	if err := arch.Close(time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(lines) != len(targets) {
		t.Errorf("%d progress lines for %d targets", len(lines), len(targets))
	}

	got, mods := readZip(t, zipped.Bytes())
	for rel, content := range take {
		name := "C/" + rel
		if rel == "Windows/System32/winevt/Logs/Big.evtx" {
			if _, ok := got[name]; ok {
				t.Errorf("%s is over the event log size limit and should have been skipped", name)
			}
			continue
		}
		if string(got[name]) != content {
			t.Errorf("%s: missing from the zip or wrong content", name)
		}
		delete(got, name)
	}
	delete(got, "collection.json")
	if len(got) != 0 {
		var extra []string
		for name := range got {
			extra = append(extra, name)
		}
		sort.Strings(extra)
		t.Errorf("the zip holds files that are not in the set (linked=%v): %v", linked, extra)
	}
	if m := mods["C/Windows/Prefetch/CMD.EXE-4A81B364.pf"]; !m.Equal(stamp) {
		t.Errorf("modified time in the zip is %v, want %v", m, stamp)
	}

	for _, f := range man.Files {
		if f.Method != methodCopy || len(f.SHA256) != 64 || !strings.HasPrefix(f.Path, "C/") || !strings.HasPrefix(f.Source, `C:\`) || strings.Contains(f.Path, `\`) {
			t.Errorf("manifest entry: %+v", f)
		}
	}
	// Reported: the skipped event log, and nothing about files that are
	// simply not there for one user (bob has no UsrClass.dat, Public no hive).
	if len(man.Errors) != 1 || man.Errors[0].Step != "skip" || !strings.Contains(man.Errors[0].Target, "Big.evtx") {
		t.Errorf("manifest errors: %+v", man.Errors)
	}
	js, err := json.Marshal(man)
	if err != nil || !json.Valid(js) {
		t.Errorf("manifest does not marshal: %v", err)
	}
}

// TestRequiredFilesAreReportedMissing: on an empty drive every fixed
// artefact is reported, and nothing per-user is.
func TestRequiredFilesAreReportedMissing(t *testing.T) {
	root := t.TempDir()
	man := NewManifest("H", time.Now(), false)
	c := &Collector{Src: &osSource{root: root}, Arch: NewArchive(io.Discard, man, time.Now()), Drive: "D"}
	if err := c.Run(Targets(true, true)); err != nil {
		t.Fatal(err)
	}
	if c.Files != 0 {
		t.Errorf("collected %d files from an empty folder", c.Files)
	}
	var targets []string
	for _, e := range man.Errors {
		targets = append(targets, e.Target)
	}
	sort.Strings(targets)
	want := []string{
		`D:\$Recycle.Bin`, `D:\Windows\AppCompat\Programs\Amcache.hve`, `D:\Windows\Prefetch`,
		`D:\Windows\System32\Tasks`, `D:\Windows\System32\config\SAM`, `D:\Windows\System32\config\SECURITY`,
		`D:\Windows\System32\config\SOFTWARE`, `D:\Windows\System32\config\SYSTEM`,
		`D:\Windows\System32\sru\SRUDB.dat`, `D:\Windows\System32\winevt\Logs`,
	}
	if strings.Join(targets, "|") != strings.Join(want, "|") {
		t.Errorf("reported missing:\n %v\nwant:\n %v", targets, want)
	}
}

// fakeSource is a Source made of a map, with a switch that makes every
// operation fail the way a locked or protected file does.
type fakeSource struct {
	files  map[string]string
	refuse error
	method string
}

func (f *fakeSource) ReadDir(rel string) ([]DirEntry, error) {
	if f.refuse != nil {
		return nil, &fs.PathError{Op: "open", Path: rel, Err: f.refuse}
	}
	seen := map[string]bool{}
	var out []DirEntry
	prefix := ""
	if rel != "" {
		prefix = strings.ToLower(rel) + `\`
	}
	found := rel == ""
	for name := range f.files {
		if !strings.HasPrefix(strings.ToLower(name), prefix) {
			continue
		}
		found = true
		rest := name[len(prefix):]
		part := strings.SplitN(rest, `\`, 2)
		if seen[part[0]] {
			continue
		}
		seen[part[0]] = true
		out = append(out, DirEntry{Name: part[0], IsDir: len(part) == 2})
	}
	if !found {
		return nil, &fs.PathError{Op: "open", Path: rel, Err: fs.ErrNotExist}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (f *fakeSource) Open(rel string) (*FileData, error) {
	for name, content := range f.files {
		if strings.EqualFold(name, rel) {
			if f.refuse != nil {
				return nil, &fs.PathError{Op: "open", Path: rel, Err: f.refuse}
			}
			return &FileData{R: strings.NewReader(content), Size: int64(len(content)), Method: f.method}, nil
		}
	}
	return nil, &fs.PathError{Op: "open", Path: rel, Err: fs.ErrNotExist}
}

// TestFallbackToRawRead: a file the system refuses to open comes from the
// second source and the manifest says so; a file that is not there does not
// trouble the second source at all.
func TestFallbackToRawRead(t *testing.T) {
	files := map[string]string{
		`Windows\System32\config\SYSTEM`:   "system hive",
		`Windows\System32\config\SOFTWARE`: "software hive",
		`Windows\Prefetch\A.pf`:            "pf",

		`Users\alice\AppData\Local\Google\Chrome\User Data\Default\History`: "history",
		`Windows\System32\LogFiles\Sum\Current.mdb`:                         "ual",
	}
	locked := errors.New("The process cannot access the file because it is being used by another process.")
	primary := &fakeSource{files: files, refuse: locked, method: methodCopy}
	secondary := &fakeSource{files: files, method: methodRaw}
	man := NewManifest("H", time.Now(), true)
	c := &Collector{Src: &fallbackSource{primary: primary, secondary: secondary}, Arch: NewArchive(io.Discard, man, time.Now()), Drive: "C"}
	err := c.Run([]Target{
		{Label: "hives", Items: hive(`Windows\System32\config\SYSTEM`, false)},
		{Label: "prefetch", Items: []Item{{Pattern: `Windows\Prefetch\*.pf`}}},
		{Label: "history", Items: []Item{{Pattern: `Users\*\AppData\Local\Google\Chrome\User Data\*\History`, Optional: true}}},
		{Label: "ual", Items: []Item{{Pattern: `Windows\System32\LogFiles\Sum\*.mdb`, Optional: true}}},
		{Label: "not there", Items: []Item{{Pattern: `Windows\System32\sru\SRUDB.dat`}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(man.Files) != 4 {
		t.Fatalf("collected %d files, want 4: %+v", len(man.Files), man.Files)
	}
	for _, f := range man.Files {
		if f.Method != methodRaw || !strings.Contains(f.Note, "normal open was refused") || !strings.Contains(f.Note, "used by another process") {
			t.Errorf("entry should say it was read raw and why: %+v", f)
		}
	}
	if len(man.Errors) != 1 || man.Errors[0].Message != "not found" {
		t.Errorf("errors: %+v", man.Errors)
	}

	// Both refuse: one error that carries both reasons.
	secondary.refuse = ErrCompressed
	man2 := NewManifest("H", time.Now(), true)
	c2 := &Collector{Src: &fallbackSource{primary: primary, secondary: secondary}, Arch: NewArchive(io.Discard, man2, time.Now()), Drive: "C"}
	c2.Run([]Target{{Label: "hive", Items: []Item{{Pattern: `Windows\System32\config\SYSTEM`}}}})
	if len(man2.Files) != 0 || len(man2.Errors) != 1 || !strings.Contains(man2.Errors[0].Message, "used by another process") || !strings.Contains(man2.Errors[0].Message, "NTFS-compressed") {
		t.Errorf("files %+v, errors %+v", man2.Files, man2.Errors)
	}
}

// failingReader gives some bytes and then an error, like a disk read failing
// half way through a file.
type failingReader struct{ left int }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.left == 0 {
		return 0, errors.New("the device is not ready")
	}
	n := len(p)
	if n > f.left {
		n = f.left
	}
	for i := 0; i < n; i++ {
		p[i] = 'A'
	}
	f.left -= n
	return n, nil
}

type failingWriter struct{}

func (failingWriter) Write(p []byte) (int, error) { return 0, errors.New("disk full") }

func TestArchiveErrors(t *testing.T) {
	start := time.Now()
	man := NewManifest("H", start, false)
	var zipped bytes.Buffer
	arch := NewArchive(&zipped, man, start)

	// A source that fails part way: the entry stays, marked incomplete.
	idx, err := arch.AddFile("C/half.bin", `C:\half.bin`, methodCopy, "", time.Time{}, 0, &failingReader{left: 1000})
	if err != nil || idx != 0 {
		t.Fatalf("AddFile: %d, %v", idx, err)
	}
	if e := man.Files[0]; e.Size != 1000 || !strings.Contains(e.Note, "INCOMPLETE") {
		t.Errorf("entry: %+v", e)
	}
	if len(man.Errors) != 1 || man.Errors[0].Step != "read" {
		t.Errorf("errors: %+v", man.Errors)
	}
	// The same name twice, in any case, and unsafe names.
	if _, err := arch.AddFile("c/HALF.bin", "x", methodCopy, "", time.Time{}, 0, strings.NewReader("x")); err == nil {
		t.Error("duplicate name: expected an error")
	}
	if _, err := arch.AddFile("../escape", "x", methodCopy, "", time.Time{}, 0, strings.NewReader("x")); err == nil {
		t.Error("unsafe name: expected an error")
	}
	// A reader that never returns anything must not hang the collection.
	if _, err := arch.AddFile("C/stuck", "x", methodCopy, "", time.Time{}, 0, stuckReader{}); err != nil {
		t.Errorf("stuck reader: %v", err)
	}
	if err := arch.Close(time.Now()); err != nil {
		t.Fatal(err)
	}
	got, _ := readZip(t, zipped.Bytes())
	if len(got["C/half.bin"]) != 1000 || !json.Valid(got["collection.json"]) {
		t.Error("zip after a failed read is not as expected")
	}

	// Empty lists are written as [] rather than null, so readers can rely on them.
	empty := NewManifest("H", start, false)
	var z2 bytes.Buffer
	a2 := NewArchive(&z2, empty, start)
	a2.Close(start)
	got2, _ := readZip(t, z2.Bytes())
	if js := string(got2["collection.json"]); !strings.Contains(js, `"files": []`) || !strings.Contains(js, `"errors": []`) || !strings.Contains(js, `"notes": []`) {
		t.Errorf("empty manifest: %s", js)
	}

	// A failure writing the output is a different kind of error: it stops the run.
	bad := NewArchive(failingWriter{}, NewManifest("H", start, false), start)
	_, err = bad.AddFile("C/big", "x", methodCopy, "", time.Time{}, 0, bytes.NewReader(make([]byte, 1<<20)))
	if err == nil {
		err = bad.Close(start)
	}
	if !errors.Is(err, errOutput) {
		t.Errorf("output failure: got %v, want errOutput", err)
	}
}

type stuckReader struct{}

func (stuckReader) Read(p []byte) (int, error) { return 0, nil }
