package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// runOn collects the whole file set from a made-up drive.
func runOn(t *testing.T, root string, o Options, change func(c *Collector)) (*Manifest, *Collector) {
	t.Helper()
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	man := NewManifest("H", start, false)
	c := &Collector{Src: &osSource{root: root}, Arch: NewArchive(io.Discard, man, start), Drive: "C", Options: o}
	if change != nil {
		change(c)
	}
	if err := c.Run(Targets(o)); err != nil {
		t.Fatal(err)
	}
	c.NoteLeftOut(notAskedFor(o))
	fillLooked(man, o, c.Seen)
	return man, c
}

// age sets when a made-up file was last written.
func age(t *testing.T, root, rel, day string) {
	t.Helper()
	when, err := time.Parse("2006-01-02", day)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(root, filepath.FromSlash(rel)), when, when); err != nil {
		t.Fatal(err)
	}
}

// under lists the collected files whose path starts with this.
func under(man *Manifest, prefix string) []string {
	var out []string
	for _, f := range man.Files {
		if strings.HasPrefix(f.Path, prefix) {
			out = append(out, strings.TrimPrefix(f.Path, prefix))
		}
	}
	sort.Strings(out)
	return out
}

func leftOut(man *Manifest, path string) string {
	for _, n := range man.NotCollected {
		if strings.EqualFold(n.Source, path) {
			return n.Reason
		}
	}
	return ""
}

func TestIISLogFolders(t *testing.T) {
	got, err := iisLogFolders(`<?xml version="1.0" encoding="UTF-8"?>
<configuration><system.applicationHost>
 <log><centralW3CLogFile enabled="true" directory="%SystemDrive%\inetpub\logs\LogFiles" /></log>
 <sites>
  <site name="shop" id="2"><application path="/"><virtualDirectory path="/" physicalPath="D:\shop" /></application>
   <logFile directory="D:\weblogs" /></site>
  <site name="quiet" id="3"><logFile enabled="false" /></site>
  <siteDefaults><logFile logFormat="W3C" directory="%SystemDrive%\inetpub\logs\LogFiles" />
   <traceFailedRequestsLogging directory="%SystemDrive%\inetpub\logs\FailedReqLogFiles" /></siteDefaults>
 </sites></system.applicationHost></configuration>`)
	if want := []string{`%SystemDrive%\inetpub\logs\LogFiles`, `D:\weblogs`}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, %v", got, err)
	}
	if _, err := iisLogFolders("<configuration><sites"); err == nil {
		t.Error("half a file should be an error")
	}
}

// confMap stands in for the settings files on a drive.
func confMap(files map[string]string) confReader {
	return func(pattern string) []confFile {
		var names []string
		for name := range files {
			if wildMatch(pattern, name) {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		var out []confFile
		for _, n := range names {
			out = append(out, confFile{n, files[n]})
		}
		return out
	}
}

func TestApacheLogs(t *testing.T) {
	got := apacheLogs(`C:\Apache24\conf\httpd.conf`, confMap(map[string]string{
		`C:\Apache24\conf\httpd.conf`: `
# ErrorLog "logs/commented-out.log"
Define SRVROOT "c:/Apache24"
Define LOGS d:/weblogs
ServerRoot "${SRVROOT}"
ErrorLog "logs/error.log"
  CustomLog "${LOGS}/access.log" common
CustomLog "|bin/rotatelogs.exe -l -n 5 logs/day.%Y-%m-%d.log 86400" combined
ErrorLog syslog:local1
Include conf/extra/*.conf
Include conf/httpd.conf
`,
		`C:\Apache24\conf\extra\vhosts.conf`: "<VirtualHost *:80>\r\n    ErrorLog \"/sites/one/../logs/one error.log\"\r\n</VirtualHost>\r\n",
	}))
	want := map[string]bool{`c:\Apache24\logs\error.log`: true, `d:\weblogs\access.log`: true, `c:\Apache24\logs\day.%Y-%m-%d.log`: true, `c:\sites\logs\one error.log`: true}
	seen := map[string]bool{}
	for _, g := range got {
		if seen[g] = true; !want[g] {
			t.Errorf("unexpected log %q", g)
		}
	}
	if len(seen) != len(want) {
		t.Errorf("got %q", got)
	}
}

func TestNginxLogs(t *testing.T) {
	got := nginxLogs(`C:\nginx-1.27\conf\nginx.conf`, confMap(map[string]string{
		`C:\nginx-1.27\conf\nginx.conf`: `
#error_log  logs/commented.log;
error_log logs/error.log warn;
http { access_log off; log_format main '$remote_addr; "$request"';
  server { access_log "logs/$host.access.log" main; }   include sites/*.conf; }`,
		`C:\nginx-1.27\conf\sites\a.conf`: "server { access_log E:/logs/a.log; error_log syslog:server=10.0.0.1; }",
	}))
	if want := []string{`C:\nginx-1.27\logs\error.log`, `C:\nginx-1.27\logs\$host.access.log`, `E:\logs\a.log`}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestLogPattern(t *testing.T) {
	for in, want := range map[string]string{
		`C:\l\access.log`: `C:\l\access*`, `C:\l\access_log`: `C:\l\access_log*`, `C:\l\a.%Y-%m-%d.log`: `C:\l\a.*-*-*.log*`,
		`C:\l\$host.access.log`: `C:\l\*.access.log*`, `C:\l\%Y`: `C:\l\*log*`,
	} {
		if got := logPattern(in); got != want {
			t.Errorf("logPattern(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPlace(t *testing.T) {
	c := &Collector{Drive: "C", System: true, Other: func(l string) Source {
		if l == "D" {
			return &fakeSource{}
		}
		return nil
	}}
	for in, want := range map[string]string{
		`%SystemDrive%\inetpub\logs`: `C|inetpub\logs`, `d:/logs/./x/../y`: `D|logs\y`, `%windir%\x`: `C|Windows\x`,
		`E:\logs`: "not a disk", `\\server\logs`: "another machine", `//server/logs`: "another machine", `%APPLOGS%\x`: "worked out", `logs\x`: "worked out",
	} {
		drive, rel, err := c.place(in)
		got := drive + "|" + rel
		if err != nil {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("place(%q): %v, want %q", in, err, want)
			}
		} else if got != want {
			t.Errorf("place(%q) = %q, want %q", in, got, want)
		}
	}
	// A drive from another machine: its own C: is the drive being examined.
	c = &Collector{Drive: "F"}
	if drive, rel, err := c.place(`C:\logs`); err != nil || drive != "F" || rel != "logs" {
		t.Errorf("examined drive: %q %q %v", drive, rel, err)
	}
	if _, _, err := c.place(`D:\logs`); err == nil {
		t.Error("another drive of the other machine cannot be looked at")
	}
}

// TestWebLogs: the usual folders, the folders the settings name (on another
// drive too), and what is left out for its age or for the total.
func TestWebLogs(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	files := map[string]string{
		"Windows/System32/inetsrv/config/applicationHost.config": `<configuration><system.applicationHost><sites>
			<siteDefaults><logFile directory="%SystemDrive%\inetpub\logs\LogFiles" /></siteDefaults>
			<site name="a" id="2"><logFile directory="D:\weblogs" /></site>
			<site name="b" id="3"><logFile directory="\\filer\logs" /></site>
		</sites></system.applicationHost><connectionStrings note="MADE-UP PASSWORD" /></configuration>`,
		"inetpub/logs/LogFiles/W3SVC1/u_ex260531.log":    strings.Repeat("n", 400),
		"inetpub/logs/LogFiles/W3SVC1/u_ex260530.log":    strings.Repeat("m", 300),
		"Windows/System32/LogFiles/HTTPERR/httperr1.log": "err",
		"xampp/apache/conf/httpd.conf":                   "ServerRoot \"C:/xampp/apache\"\nCustomLog \"C:/sites/shop-access.log\" combined\n",
		"xampp/apache/logs/access.log":                   "xampp",
		"xampp/apache/logs/httpd.pid":                    "123",
		"sites/shop-access.log":                          "named in httpd.conf",
		"sites/shop-access.log.1":                        "the one before it",
		"sites/orders.txt":                               "not a log",
		"nginx-1.27/logs/access.log":                     "nginx",
		"Program Files/Apache Software Foundation/Tomcat 10.1/logs/localhost_access_log.2026-05-30.txt": "tomcat",
		"Program Files/Microsoft/Exchange Server/V15/Logging/HttpProxy/Owa/HttpProxy_1.LOG":             "exchange",
	}
	for i := 1; i <= 9; i++ {
		files[fmt.Sprintf("inetpub/logs/LogFiles/W3SVC1/u_ex26010%d.log", i)] = "old"
	}
	makeTree(t, root, files)
	makeTree(t, other, map[string]string{"weblogs/W3SVC2/u_ex260531.log": "on another drive"})
	for rel := range files {
		day := "2026-05-31"
		if strings.Contains(rel, "u_ex26010") {
			day = "2026-01-05"
		} else if strings.Contains(rel, "u_ex260530") {
			day = "2026-05-30"
		}
		age(t, root, rel, day)
	}
	age(t, other, "weblogs/W3SVC2/u_ex260531.log", "2026-05-31")
	otherDrives := func(c *Collector) {
		c.System = true
		c.Other = func(l string) Source {
			if l == "D" {
				return &osSource{root: other}
			}
			return nil
		}
	}

	o := defaultOptions()
	man, _ := runOn(t, root, o, otherDrives)
	if got := under(man, "D/"); !reflect.DeepEqual(got, []string{"weblogs/W3SVC2/u_ex260531.log"}) {
		t.Errorf("from the other drive: %q", got)
	}
	if got := under(man, "C/inetpub/"); len(got) != 2 {
		t.Errorf("IIS logs: %q", got)
	}
	if got := under(man, "C/sites/"); !reflect.DeepEqual(got, []string{"shop-access.log", "shop-access.log.1"}) {
		t.Errorf("named in httpd.conf: %q", got)
	}
	for id, w := range map[string]Looked{
		"iis-logs": {Found: 12, Copied: 3, Bytes: 716, Unreadable: 1}, "http-errors": {Found: 1, Copied: 1, Bytes: 3}, "apache-logs": {Found: 3, Copied: 3, Bytes: 41},
		"nginx-logs": {Found: 1, Copied: 1, Bytes: 5}, "tomcat-logs": {Found: 1, Copied: 1, Bytes: 6}, "exchange-logs": {Found: 1, Copied: 1, Bytes: 8},
		"web-settings": {Found: 2, Skipped: "needs -tool-settings"},
	} {
		w.ID = id
		if l := lookedAt(man, id); l != w {
			t.Errorf("looked: %+v, want %+v", l, w)
		}
	}
	if r := leftOut(man, `C:\inetpub\logs\LogFiles\W3SVC1\`); !strings.Contains(r, "9 files") || !strings.Contains(r, "60 days") || !strings.Contains(r, "-web-days") {
		t.Errorf("old logs: %q", r)
	}
	if r := leftOut(man, `\\filer\logs`); !strings.Contains(r, "another machine") || !strings.Contains(r, "applicationHost.config") {
		t.Errorf("logs on another machine: %q", r)
	}
	if leftOut(man, `C:\Windows\System32\inetsrv\config\applicationHost.config`) == "" || len(man.Errors) != 7 {
		t.Errorf("settings should be named and only what every Windows has reported missing: %+v", man.Errors)
	}

	// No age limit, and room for the newest only.
	o.WebAge, o.WebMax = 0, 600
	man, _ = runOn(t, root, o, otherDrives)
	if got := under(man, "C/inetpub/logs/LogFiles/W3SVC1/"); len(got) != 10 || got[len(got)-1] != "u_ex260531.log" {
		t.Errorf("newest first until the limit, then what still fits: %q", got)
	}
	if r := leftOut(man, `C:\inetpub\logs\LogFiles\W3SVC1\u_ex260530.log`); !strings.Contains(r, "-web-max-mb") {
		t.Errorf("over the total: %q", r)
	}
}

func TestStrangePlaces(t *testing.T) {
	root := t.TempDir()
	const sid = "S-1-5-21-1-2-3-1001"
	take := map[string]string{
		"notes.txt": "top of the drive", "ProgramData/run.ps1": "# made up", "Users/Public/a/b/list.csv": "x", "PerfLogs/out.log": "x",
		"Windows/Temp/x.bat": "rem", "Windows/Debug/a.log": "x", "Windows/System32/spool/drivers/color/s.vbs": "' x", "$Recycle.Bin/x.txt": "x",
		"$Recycle.Bin/" + sid + "/odd.py": "x", "Intel/a.json": "{}", "Temp/a.xml": "<a/>", "Users/alice/AppData/Local/Temp/get.js": "// x",
	}
	named := []string{"Users/Public/passwords.txt", "id_rsa", "ProgramData/safe.kdbx", "Users/alice/AppData/Local/Temp/get-credentials.ps1"}
	leave := []string{
		"photo.jpg", "ProgramData/Vendor/run.ps1", "ProgramData/setup.exe", "PerfLogs/Admin/deep.txt", "Windows/Temp/__PSScriptPolicyTest_abc.ps1",
		"$Recycle.Bin/" + sid + "/$RABC123.txt", "$Recycle.Bin/" + sid + "/desktop.ini", "$Recycle.Bin/" + sid + "/$RDEF456/inside.txt",
		"Users/alice/AppData/Local/Temp/install.log", "Users/alice/AppData/Local/Temp/password list.txt", "Users/alice/AppData/Local/Temp/sub/get.js",
		"Users/Public/HOST_20260101-000000Z/Live/system.csv",
	}
	makeTree(t, root, take)
	for _, rel := range append(append([]string{}, named...), leave...) {
		makeTree(t, root, map[string]string{rel: "MADE-UP"})
	}
	makeTree(t, root, map[string]string{"Temp/huge.txt": strings.Repeat("x", maxStrangeBytes+1)})

	man, _ := runOn(t, root, defaultOptions(), nil)
	var want []string
	for rel := range take {
		want = append(want, rel)
	}
	sort.Strings(want)
	if got := under(man, "C/"); !reflect.DeepEqual(got, want) {
		t.Errorf("collected\n %q\nwant\n %q", got, want)
	}
	for _, rel := range named {
		if r := leftOut(man, `C:\`+strings.ReplaceAll(rel, "/", `\`)); !strings.Contains(r, "not opened") {
			t.Errorf("%s should be named and left: %q", rel, r)
		}
	}
	if r := leftOut(man, `C:\Temp\huge.txt`); !strings.Contains(r, "1.0 MiB") {
		t.Errorf("too large: %q", r)
	}
	if len(man.NotCollected) != len(named)+1 {
		t.Errorf("left out: %+v", man.NotCollected)
	}
	if l := lookedAt(man, "strange-files"); l.Found != len(take)-1+4 || l.Copied != len(take)-1 {
		t.Errorf("looked: %+v", l)
	}

	o := defaultOptions()
	o.Strange = false
	man, _ = runOn(t, root, o, nil)
	if len(man.Files) != 0 || lookedAt(man, "strange-files").Skipped != "-strange=false" {
		t.Errorf("switched off: %d files, %+v", len(man.Files), lookedAt(man, "strange-files"))
	}
}

// TestChosenTotal: scripts are taken before text, and the total holds.
func TestChosenTotal(t *testing.T) {
	src := &fakeSource{files: map[string]string{`a.txt`: strings.Repeat("a", 60), `b.ps1`: strings.Repeat("b", 60), `c.txt`: "c"}}
	man := NewManifest("H", time.Now(), false)
	c := &Collector{Src: src, Arch: NewArchive(io.Discard, man, time.Now()), Drive: "C"}
	tg := &Target{ID: "strange-files", rule: rule{way: wayStrange}}
	var list []candidate
	c.gather(&list, tg, "*", nil)
	if err := c.take(list, limits{total: 100, spent: "over"}); err != nil {
		t.Fatal(err)
	}
	if got := under(man, "C/"); !reflect.DeepEqual(got, []string{"b.ps1", "c.txt"}) || leftOut(man, `C:\a.txt`) == "" {
		t.Errorf("got %q, left %+v", got, man.NotCollected)
	}
}

// TestTranscriptFolder: the folder policy names is looked in, wherever it is.
func TestTranscriptFolder(t *testing.T) {
	root := t.TempDir()
	makeTree(t, root, map[string]string{"Admin/Logs/20260101/PowerShell_transcript.H.a.txt": "x", "Admin/Logs/other.txt": "x"})
	man, _ := runOn(t, root, defaultOptions(), func(c *Collector) { c.Transcripts = `C:\Admin\Logs` })
	if got := under(man, "C/"); len(got) != 1 || !strings.HasSuffix(got[0], ".a.txt") {
		t.Errorf("got %q", got)
	}
	man, _ = runOn(t, root, defaultOptions(), func(c *Collector) { c.Transcripts = `\\server\share` })
	if leftOut(man, `\\server\share`) == "" || lookedAt(man, "transcripts").Unreadable != 1 {
		t.Errorf("a folder on another machine: %+v", man.NotCollected)
	}
}

// TestNeverTaken: even a pattern that names them does not take these.
func TestNeverTaken(t *testing.T) {
	src := &fakeSource{files: map[string]string{`x\Login Data`: "s", `x\Cookies`: "s", `x\key4.db`: "s", `x\id_ed25519`: "s", `x\History`: "h"}}
	man := NewManifest("H", time.Now(), false)
	c := &Collector{Src: src, Arch: NewArchive(io.Discard, man, time.Now()), Drive: "C"}
	if err := c.Run([]Target{{ID: "a", Items: []Item{{Pattern: `x\*`}}}}); err != nil {
		t.Fatal(err)
	}
	if len(man.Files) != 1 || len(man.NotCollected) != 4 || len(man.Errors) != 0 {
		t.Errorf("files %+v, left out %+v", man.Files, man.NotCollected)
	}
}

// TestUnreadableIsNotNone: a folder that could not be looked in must not read
// as "there were none".
func TestUnreadableIsNotNone(t *testing.T) {
	man := NewManifest("H", time.Now(), false)
	c := &Collector{Src: &fakeSource{refuse: errors.New("Access is denied.")}, Arch: NewArchive(io.Discard, man, time.Now()), Drive: "C"}
	o := defaultOptions()
	c.Options = o
	if err := c.Run(Targets(o)); err != nil {
		t.Fatal(err)
	}
	fillLooked(man, o, c.Seen)
	for _, id := range []string{"prefetch", "user-access", "iis-logs", "strange-files", "recycle-bin", "live-processes"} {
		if l := lookedAt(man, id); l.Unreadable == 0 {
			t.Errorf("%+v should say that it could not be looked in", l)
		}
	}
}
