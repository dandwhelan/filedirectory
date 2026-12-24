package main

// gather.go: finds what is set to run on the running machine. Every question to
// Windows goes through a probe, so the tests can put a made-up machine behind it.
// Everything is read; nothing is opened for writing.

import (
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// regKey is one registry key as it was read.
type regKey struct {
	Names []string          // its values, in the registry's order
	Text  map[string]string // by lower-case name; several strings are joined with "; "
	Data  map[string][]byte // the same values as stored
	Keys  []string
	Mod   time.Time
}

func (k *regKey) text(name string) string {
	if k == nil {
		return ""
	}
	return k.Text[strings.ToLower(name)]
}

// listed is a name in a folder.
type listed struct {
	Name    string
	Dir     bool
	Created time.Time
}

type runningProc struct {
	PID        string
	Name, Path string
}

// facts is what is known about a file.
type facts struct {
	Exists  string // yes, no or "" for not known
	Signed  string // yes, no or unknown
	Signer  string
	Created time.Time
}

type taskText struct {
	Name string // \Folder\Name
	XML  []byte
	Mod  time.Time
}

// probe answers questions about the running machine.
type probe struct {
	reg     func(path string) (*regKey, error) // HKLM\... or HKU\...
	list    func(dir string) ([]listed, error)
	read    func(path string) ([]byte, error)
	facts   func(path string) facts // reads the file to check its signature
	exists  func(path string) bool
	account func(sid string) string
	running func() (map[string]bool, error) // services that are running, by lower-case name
	procs   func() []runningProc
	tasks   func() ([]taskText, []string, error) // the tasks, and what could not be read
	live    func(name string) []byte             // a file the script wrote under Live\, or nil
	getenv  func(name string) string
	joined  bool // in a domain, where settings from a policy are ordinary
	admin   bool
	now     time.Time
}

// gatherer collects entries and notes what it could not see.
type gatherer struct {
	*probe
	r       *persistRules
	list    []*Entry
	checked Checked
	away    map[string]bool
	users   []userHive
	appPath map[string]string
	step    string
	since   time.Time // when this machine was set up
}

// userHive is a person whose registry is loaded.
type userHive struct{ sid, name, folder string }

const (
	keyCurrentVersion = `SOFTWARE\Microsoft\Windows\CurrentVersion`
	keyNT             = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	keyControl        = `HKLM\SYSTEM\CurrentControlSet\Control`
	keyServices       = `HKLM\SYSTEM\CurrentControlSet\Services`
)

func (g *gatherer) add(e *Entry) *Entry {
	g.list = append(g.list, e)
	return e
}

func (g *gatherer) unseen(what string) {
	if !g.away[what] {
		g.away[what] = true
		g.checked.Away = append(g.checked.Away, what)
	}
}

// key reads a registry key. One that is not there is nil; one that may not be
// read is noted.
func (g *gatherer) key(path string) *regKey {
	k, err := g.reg(path)
	if err != nil {
		if !notThere(err) {
			g.unseen(g.step)
		}
		return nil
	}
	return k
}

// gatherAll runs every step. A step that goes wrong is noted and the next runs.
func gatherAll(p *probe, r *persistRules) (list []*Entry, c Checked, since time.Time) {
	g := &gatherer{probe: p, r: r, away: map[string]bool{}, appPath: map[string]string{}}
	g.step = "people's settings"
	if k := g.key(`HKLM\` + keyNT + `\ProfileList`); k != nil {
		for _, sid := range k.Keys {
			if !strings.HasPrefix(sid, "S-1-5-21-") && !strings.HasPrefix(sid, "S-1-12-1-") {
				continue
			}
			folder := g.expand(g.key(`HKLM\`+keyNT+`\ProfileList\`+sid).text("ProfileImagePath"), "")
			if k, err := g.reg(`HKU\` + sid); err != nil || k == nil {
				g.unseen("the registry of people who are not signed in")
				g.users = append(g.users, userHive{"", "", folder})
				continue
			}
			g.users = append(g.users, userHive{sid, g.account(sid), folder})
		}
	}
	g.since = g.installed()
	for _, s := range []struct {
		name string
		do   func()
	}{
		{"services and drivers", g.services},
		{"scheduled tasks", g.scheduled},
		{"start-up entries", g.runKeys},
		{"startup folders", g.startupFolders},
		{"sign-in programs", g.winlogon},
		{"replaced programs", g.debuggers},
		{"add-ons to Windows", g.addOns},
		{"people's own components", g.components},
		{"WMI subscriptions", g.wmi},
		{"background downloads", g.bits},
		{"policy scripts", g.policyScripts},
		{"PowerShell profiles", g.profiles},
		{"browser add-ons set by policy", g.extensions},
		{"security settings", g.settings},
		{"administrators", g.admins},
		{"remote access programs", g.remote},
	} {
		g.step = s.name
		before := len(g.list)
		func() {
			defer func() {
				if recover() != nil {
					g.unseen(s.name)
				}
			}()
			s.do()
		}()
		g.checked.Looked = append(g.checked.Looked, fmt.Sprintf("%s (%d)", s.name, len(g.list)-before))
	}
	g.fill()
	return g.list, g.checked, g.since
}

// fill finds out about the file behind each entry: whether it is there, who
// signed it and, where Windows keeps no time for the entry, when it was made.
func (g *gatherer) fill() {
	want := map[string]*facts{}
	var paths []string
	for _, e := range g.list {
		if s := g.r.subject(e); g.r.place(s) != "" && e.Exists == "" && want[strings.ToLower(s)] == nil {
			want[strings.ToLower(s)] = &facts{}
			paths = append(paths, s)
		}
	}
	var wg sync.WaitGroup
	next := make(chan string)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range next {
				*want[strings.ToLower(p)] = g.facts(p) // each path is only given out once
			}
		}()
	}
	for _, p := range paths {
		next <- p
	}
	close(next)
	wg.Wait()

	running := map[string]bool{}
	for _, p := range g.procs() {
		if p.Path != "" {
			running[strings.ToLower(p.Path)] = true
		}
	}
	for _, e := range g.list {
		f := want[strings.ToLower(g.r.subject(e))]
		if f == nil {
			continue
		}
		e.Exists, e.Signed, e.Signer = f.Exists, f.Signed, f.Signer
		if (e.SetUp.IsZero() || e.Kind == "run") && !f.Created.IsZero() {
			e.SetUp = f.Created
		}
		if e.Running == "" && e.Kind != "service" && e.Kind != "driver" && e.Program != "" && !has(g.r.Hosts, bare(e.Program)) {
			e.Running = "no"
			if running[strings.ToLower(e.Program)] {
				e.Running = "yes"
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

var (
	programEnd = regexp.MustCompile(`(?i)^(.*?\.(?:exe|com|bat|cmd|scr|sys|dll|cpl|msc|ps1|vbs))(?:[\s,]|$)`)
	envName    = regexp.MustCompile(`%([^%\s]+)%`)
)

// splitProgram divides a command into the program and what it is given.
func splitProgram(cmd string) (program, args string) {
	cmd = strings.TrimSpace(cmd)
	if strings.HasPrefix(cmd, `"`) {
		if i := strings.IndexByte(cmd[1:], '"'); i >= 0 {
			return cmd[1 : i+1], cmd[i+2:]
		}
		return cmd[1:], ""
	}
	if m := programEnd.FindStringSubmatch(cmd); m != nil {
		return m[1], cmd[len(m[1]):]
	}
	if i := strings.IndexAny(cmd, " \t"); i > 0 {
		return cmd[:i], cmd[i:]
	}
	return cmd, ""
}

// expand puts in the values of %VARIABLES%. folder is the profile of the person
// the command belongs to, whose folders are not the ones of whoever runs this.
func (g *gatherer) expand(s, folder string) string {
	return envName.ReplaceAllStringFunc(s, func(m string) string {
		name := strings.ToLower(m[1 : len(m)-1])
		if folder != "" {
			switch name {
			case "userprofile":
				return folder
			case "appdata":
				return folder + `\AppData\Roaming`
			case "localappdata":
				return folder + `\AppData\Local`
			case "temp", "tmp":
				return folder + `\AppData\Local\Temp`
			}
		}
		if v := g.getenv(name); v != "" {
			return v
		}
		return m
	})
}

// full turns a program name as Windows stores it into a full path, looking
// where Windows would when there is no folder in it.
func (g *gatherer) full(name string) string {
	root := g.getenv("systemroot")
	name = strings.Trim(strings.ReplaceAll(strings.TrimSpace(name), "/", `\`), `"`)
	low := strings.ToLower(name)
	switch {
	case name == "":
		return ""
	case strings.HasPrefix(low, `\??\`), strings.HasPrefix(low, `\\?\`):
		return name[4:]
	case strings.HasPrefix(low, `\systemroot\`):
		return root + name[len(`\systemroot`):]
	case strings.HasPrefix(low, `system32\`), strings.HasPrefix(low, `syswow64\`):
		return root + `\` + name
	case strings.HasPrefix(low, `\\`), len(name) > 2 && name[1] == ':':
	case strings.Contains(name, `\`):
		return ""
	default:
		names := []string{name}
		if ending(name) == "" {
			names = []string{name + ".exe", name}
		}
		for _, n := range names {
			for _, dir := range []string{`\System32\`, `\`, `\System32\WindowsPowerShell\v1.0\`, `\System32\wbem\`} {
				if g.exists(root + dir + n) {
					return root + dir + n
				}
			}
			key := strings.ToLower(n)
			if _, ok := g.appPath[key]; !ok {
				k, _ := g.reg(`HKLM\` + keyCurrentVersion + `\App Paths\` + n)
				g.appPath[key] = strings.Trim(k.text(""), `"`)
			}
			if p := g.appPath[key]; p != "" {
				return p
			}
		}
		return ""
	}
	if ending(baseName(name)) == "" && !g.exists(name) && g.exists(name+".exe") {
		name += ".exe"
	}
	return name
}

// aim works out which file a command starts and, when that is a script host,
// which file it is told to run.
func (g *gatherer) aim(e *Entry, folder string) {
	cmd := g.expand(e.Runs, folder)
	program, args := splitProgram(cmd)
	e.Program = g.full(program)
	if e.Program == "" {
		e.Program = strings.Trim(program, `"`)
	}
	if !has(g.r.Hosts, bare(e.Program)) {
		return
	}
	for _, m := range g.r.rx["target"].FindAllStringSubmatch(args, -1) {
		if !has(g.r.Hosts, bare(m[1])) {
			e.Target = m[1]
			return
		}
	}
}

// ---------------------------------------------------------------------------
// The steps
// ---------------------------------------------------------------------------

// webQuery is what follows a ? in an address, which can be a key to what is there.
var webQuery = regexp.MustCompile(`\?[^\s;]*`)

func (g *gatherer) services() {
	state, err := g.running()
	if err != nil {
		g.unseen("which services are running")
	}
	top := g.key(keyServices)
	if top == nil {
		return
	}
	for _, name := range top.Keys {
		k := g.key(keyServices + `\` + name)
		kind := number(k, "Type")
		if k == nil || kind < 0 || kind&0x3f == 4 || kind&0x80 != 0 { // 4 is settings of an adapter; 0x80 is one person's copy of a service
			continue
		}
		e := &Entry{Kind: "service", Name: name, Runs: k.text("ImagePath"), Where: keyServices + `\` + name, Account: k.text("ObjectName"), SetUp: k.Mod, Off: number(k, "Start") == 4, Running: "no"}
		if kind&0x0b != 0 {
			e.Kind = "driver"
			if e.Runs == "" {
				e.Runs = `\SystemRoot\System32\drivers\` + name + `.sys`
			}
		}
		if e.Runs == "" {
			continue
		}
		if err != nil {
			e.Running = ""
		} else if state[strings.ToLower(name)] {
			e.Running = "yes"
		}
		g.aim(e, "")
		if bare(e.Program) == "svchost" && g.r.place(e.Program) == "windows" {
			dll := k.text("ServiceDll")
			if dll == "" {
				p, _ := g.reg(keyServices + `\` + name + `\Parameters`) // some may only be read by Windows itself
				dll = p.text("ServiceDll")
			}
			if dll = g.full(g.expand(dll, "")); dll != "" {
				e.Program = dll
				e.Runs += "   which loads " + dll
			}
		}
		g.add(e)
	}
}

func number(k *regKey, name string) int64 {
	if k == nil {
		return -1
	}
	b, ok := k.Data[strings.ToLower(name)]
	if !ok || len(b) < 4 {
		return -1
	}
	return int64(uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24)
}

type taskXML struct {
	Author     string `xml:"RegistrationInfo>Author"`
	Date       string `xml:"RegistrationInfo>Date"`
	Principals []struct {
		UserID  string `xml:"UserId"`
		GroupID string `xml:"GroupId"`
	} `xml:"Principals>Principal"`
	Enabled string `xml:"Settings>Enabled"`
	Hidden  string `xml:"Settings>Hidden"`
	Exec    []struct {
		Command   string `xml:"Command"`
		Arguments string `xml:"Arguments"`
	} `xml:"Actions>Exec"`
	Com []struct {
		ClassID string `xml:"ClassId"`
	} `xml:"Actions>ComHandler"`
}

// decodeText turns a file that can be UTF-16 or UTF-8 into text.
func decodeText(b []byte) string {
	if len(b) >= 2 && (b[0] == 0xff && b[1] == 0xfe || b[0] == 0xfe && b[1] == 0xff) {
		big := b[0] == 0xfe
		u := make([]uint16, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			if big {
				u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
			} else {
				u = append(u, uint16(b[i+1])<<8|uint16(b[i]))
			}
		}
		return string(utf16.Decode(u))
	}
	b = bytes.TrimPrefix(b, []byte("\xEF\xBB\xBF"))
	if utf8.Valid(b) {
		return string(b)
	}
	out := make([]rune, len(b)) // an old code page: keep the letters that are the same in all of them
	for i, c := range b {
		out[i] = rune(c)
		if c >= 0x80 {
			out[i] = '?'
		}
	}
	return string(out)
}

func parseTask(b []byte) (*taskXML, error) {
	var t taskXML
	dec := xml.NewDecoder(strings.NewReader(decodeText(b)))
	dec.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil } // it is already UTF-8
	if err := dec.Decode(&t); err != nil {
		return nil, err
	}
	return &t, nil
}

var taskNote = regexp.MustCompile(`(?m)^<!-- (\\.*?) -->\s*$`)

// splitTasks divides what "schtasks /query /xml ONE" prints into tasks.
func splitTasks(b []byte) []taskText {
	s := decodeText(b)
	var out []taskText
	marks := taskNote.FindAllStringSubmatchIndex(s, -1)
	for i, m := range marks {
		end := len(s)
		if i+1 < len(marks) {
			end = marks[i+1][0]
		}
		out = append(out, taskText{Name: s[m[2]:m[3]], XML: []byte(s[m[1]:end])})
	}
	return out
}

// taskDate reads the date a task says it was made on. One without a time zone
// is in this machine's time.
func taskDate(s string) time.Time {
	for _, form := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05"} {
		if t, err := time.ParseInLocation(form, strings.TrimSpace(s), time.Local); err == nil && t.Year() > 1980 {
			return t
		}
	}
	return time.Time{}
}

func (g *gatherer) scheduled() {
	tasks, away, err := g.tasks()
	for _, a := range away {
		g.unseen(a)
	}
	if err != nil {
		g.unseen("scheduled tasks (" + shortError(err) + ")")
	}
	for _, t := range tasks {
		x, err := parseTask(t.XML)
		if err != nil {
			g.unseen("some scheduled tasks that are not written as they should be")
			continue
		}
		base := Entry{Kind: "task", Name: t.Name, Where: g.getenv("systemroot") + `\System32\Tasks` + t.Name, SetUp: t.Mod,
			Off: strings.EqualFold(strings.TrimSpace(x.Enabled), "false"), Hidden: strings.EqualFold(strings.TrimSpace(x.Hidden), "true")}
		if base.SetUp.IsZero() {
			base.SetUp = taskDate(x.Date)
		}
		folder := ""
		for _, p := range x.Principals {
			who := strings.TrimSpace(p.UserID)
			if who == "" {
				who = strings.TrimSpace(p.GroupID)
			}
			for _, u := range g.users {
				if u.sid != "" && u.sid == who {
					folder = u.folder
				}
			}
			if strings.HasPrefix(who, "S-1-") {
				if n := g.account(who); n != "" {
					who = n
				}
			}
			base.Account = who
			break
		}
		for _, a := range x.Exec {
			e := base
			command := strings.TrimSpace(a.Command)
			if strings.Contains(command, " ") && !strings.HasPrefix(command, `"`) {
				command = `"` + command + `"`
			}
			e.Runs = strings.TrimSpace(command + " " + strings.TrimSpace(a.Arguments))
			g.aim(&e, folder)
			g.add(&e)
		}
		for _, c := range x.Com {
			e := base
			id := strings.TrimSpace(c.ClassID)
			e.Runs = "the component " + id
			if k, _ := g.reg(`HKLM\SOFTWARE\Classes\CLSID\` + id + `\InprocServer32`); k != nil {
				e.Program = g.full(g.expand(k.text(""), ""))
				if e.Program != "" {
					e.Runs += ", which is " + e.Program
				}
			}
			g.add(&e)
		}
	}

	// A task whose permissions were taken out of the registry still runs, but
	// no tool of Windows lists it.
	const tree = `HKLM\` + keyNT + `\Schedule\TaskCache\Tree`
	n := 0
	var walk func(path, name string)
	walk = func(path, name string) {
		k, err := g.reg(path)
		if err != nil || k == nil || n > 20000 {
			if err != nil && !notThere(err) {
				g.unseen("tasks hidden from the list")
			}
			return
		}
		n++
		if k.text("Id") != "" && len(k.Data["sd"]) == 0 {
			g.add(&Entry{Kind: "task", Name: name, Runs: "", Where: path, SetUp: k.Mod, Signs: []string{"unlisted"}})
		}
		for _, sub := range k.Keys {
			walk(path+`\`+sub, name+`\`+sub)
		}
	}
	walk(tree, "")
}

// turnedOff reads whether Task Manager was used to turn a start-up item off.
func turnedOff(k *regKey, name string) bool {
	if k == nil {
		return false
	}
	b := k.Data[strings.ToLower(name)]
	return len(b) > 0 && b[0]&1 == 1
}

func (g *gatherer) runKeys() {
	type place struct{ base, node, account, folder string }
	places := []place{{`HKLM\`, "", "", ""}, {`HKLM\`, `WOW6432Node\`, "", ""}}
	for _, u := range g.users {
		if u.sid != "" {
			places = append(places, place{`HKU\` + u.sid + `\`, "", u.name, u.folder}, place{`HKU\` + u.sid + `\`, `WOW6432Node\`, u.name, u.folder})
		}
	}
	for _, p := range places {
		base := p.base + `SOFTWARE\` + p.node + `Microsoft\Windows\CurrentVersion\`
		approved := "Run"
		if p.node != "" {
			approved = "Run32"
		}
		off := g.key(p.base + keyCurrentVersion + `\Explorer\StartupApproved\` + approved)
		for _, sub := range []string{"Run", "RunOnce", `Policies\Explorer\Run`} {
			k := g.key(base + sub)
			if k == nil {
				continue
			}
			for _, name := range k.Names {
				e := &Entry{Kind: "run", Name: name, Runs: k.text(name), Where: base + sub, Account: p.account, SetUp: k.Mod, Off: sub == "Run" && turnedOff(off, name)}
				if strings.TrimSpace(e.Runs) == "" {
					continue
				}
				g.aim(e, p.folder)
				g.add(e)
			}
		}
	}
}

func (g *gatherer) startupFolders() {
	const under = `\Microsoft\Windows\Start Menu\Programs\Startup`
	type place struct{ dir, account, folder, approved string }
	places := []place{{g.getenv("programdata") + under, "", "", `HKLM\`}}
	for _, u := range g.users {
		if u.folder != "" {
			p := place{u.folder + `\AppData\Roaming` + under, u.name, u.folder, ""}
			if u.sid != "" {
				p.approved = `HKU\` + u.sid + `\`
			}
			places = append(places, p)
		}
	}
	for _, p := range places {
		items, err := g.probe.list(p.dir)
		if err != nil {
			if !notThere(err) {
				g.unseen("startup folders of other people")
			}
			continue
		}
		var off *regKey
		if p.approved != "" {
			off = g.key(p.approved + keyCurrentVersion + `\Explorer\StartupApproved\StartupFolder`)
		}
		for _, f := range items {
			if f.Dir || strings.EqualFold(f.Name, "desktop.ini") {
				continue
			}
			path := p.dir + `\` + f.Name
			e := &Entry{Kind: "startup", Name: f.Name, Runs: path, Where: path, Account: p.account, SetUp: f.Created, Program: path, Off: turnedOff(off, f.Name)}
			if ending(f.Name) == ".lnk" {
				if b, err := g.read(path); err == nil {
					if target, args := readShortcut(b); target != "" {
						e.Runs = strings.TrimSpace(`"` + target + `" ` + args)
						g.aim(e, p.folder)
					}
				}
			} else if g.r.isScript(f.Name) {
				e.Program, e.Target = `wscript.exe`, path // Windows starts its own host for it
			}
			g.add(e)
		}
	}
}

func (g *gatherer) winlogon() {
	path := `HKLM\` + keyNT + `\Winlogon`
	k := g.key(path)
	usual := map[string]string{"Shell": "explorer.exe", "Userinit": g.getenv("systemroot") + `\system32\userinit.exe,`}
	check := func(path string, k *regKey, account, folder string, names ...string) {
		for _, name := range names {
			v := strings.TrimSpace(k.text(name))
			if v == "" {
				continue
			}
			for _, part := range strings.Split(v, ",") {
				if part = strings.TrimSpace(part); part == "" {
					continue
				}
				e := &Entry{Kind: "winlogon", Name: name, Runs: part, Where: path, Value: name, Usual: usual[name], Account: account, SetUp: k.Mod}
				g.aim(e, folder)
				own := bare(strings.TrimSuffix(usual[name], ","))
				if own == "" || bare(e.Program) != own || g.r.place(e.Program) != "windows" {
					e.sign("shell")
				}
				if e.Usual == "" {
					e.Usual = "nothing"
				}
				g.add(e)
			}
		}
	}
	check(path, k, "", "", "Shell", "Userinit", "Taskman", "AppSetup")
	for _, u := range g.users {
		if u.sid == "" {
			continue
		}
		path := `HKU\` + u.sid + `\` + keyNT + `\Winlogon`
		check(path, g.key(path), u.name, u.folder, "Shell")
		env := `HKU\` + u.sid + `\Environment`
		if k := g.key(env); k.text("UserInitMprLogonScript") != "" {
			e := &Entry{Kind: "logonscript", Name: "UserInitMprLogonScript", Runs: k.text("UserInitMprLogonScript"), Where: env, Account: u.name, SetUp: k.Mod, Signs: []string{"logonscript"}}
			g.aim(e, u.folder)
			g.add(e)
		}
	}
}

func (g *gatherer) debuggers() {
	for _, node := range []string{"", `WOW6432Node\`} {
		base := `HKLM\SOFTWARE\` + node + `Microsoft\Windows NT\CurrentVersion\`
		if top := g.key(base + "Image File Execution Options"); top != nil {
			for _, name := range top.Keys {
				path := base + `Image File Execution Options\` + name
				k, err := g.reg(path)
				if err != nil && !notThere(err) {
					g.unseen("whether " + name + " is replaced by another program")
				}
				if strings.TrimSpace(k.text("Debugger")) == "" {
					continue
				}
				e := &Entry{Kind: "debugger", Name: name, Runs: k.text("Debugger"), Where: path, Value: "Debugger", SetUp: k.Mod, Signs: []string{"debugger"}}
				if has(g.r.Accessibility, name) {
					e.sign("access")
				}
				g.aim(e, "")
				g.add(e)
			}
		}
		if top := g.key(base + "SilentProcessExit"); top != nil {
			for _, name := range top.Keys {
				path := base + `SilentProcessExit\` + name
				k := g.key(path)
				if k.text("MonitorProcess") == "" {
					continue
				}
				e := &Entry{Kind: "debugger", Name: name, Runs: k.text("MonitorProcess"), Where: path, Value: "MonitorProcess", SetUp: k.Mod, Signs: []string{"exit"}}
				g.aim(e, "")
				g.add(e)
			}
		}
	}
	// The accessibility programs themselves can be swapped for a command prompt.
	dir := g.getenv("systemroot") + `\System32\`
	shells := map[string][]byte{}
	for _, name := range []string{"cmd.exe", `WindowsPowerShell\v1.0\powershell.exe`} {
		if b, err := g.read(dir + name); err == nil {
			shells[baseName(name)] = b
		}
	}
	for _, name := range g.r.Accessibility {
		b, err := g.read(dir + name)
		if err != nil {
			continue
		}
		e := &Entry{Kind: "swapped", Name: name, Runs: dir + name, Where: dir + name, Program: dir + name}
		for shell, same := range shells {
			if bytes.Equal(b, same) {
				e.sign("access")
				e.Extra = "The file is a copy of " + shell + "."
			}
		}
		g.add(e)
	}
}

// addOns are files that parts of Windows load: into every program, into the
// part that checks passwords, for printing, the network and the clock.
func (g *gatherer) addOns() {
	system := g.getenv("systemroot") + `\System32\`
	file := func(kind, name, value, where string, k *regKey, signs ...string) *Entry {
		v := strings.Trim(strings.TrimSpace(g.expand(value, "")), `"`)
		if v == "" {
			return nil
		}
		e := &Entry{Kind: kind, Name: name, Runs: value, Where: where, SetUp: k.Mod, Signs: signs}
		if ending(baseName(v)) == "" {
			v += ".dll"
		}
		if e.Program = g.full(v); e.Program == "" && !strings.Contains(v, `\`) {
			e.Program = system + v
		}
		return g.add(e)
	}
	for _, node := range []string{"", `WOW6432Node\`} {
		path := `HKLM\SOFTWARE\` + node + `Microsoft\Windows NT\CurrentVersion\Windows`
		k := g.key(path)
		for _, dll := range strings.FieldsFunc(k.text("AppInit_DLLs"), func(c rune) bool { return c == ',' || c == ' ' }) {
			if e := file("appinit", baseName(dll), dll, path, k, "everyprogram"); e != nil {
				e.Value, e.Off = "AppInit_DLLs", number(k, "LoadAppInit_DLLs") != 1
			}
		}
		path = `HKLM\SOFTWARE\` + node + `Microsoft\Active Setup\Installed Components`
		if top := g.key(path); top != nil {
			for _, id := range top.Keys {
				k := g.key(path + `\` + id)
				if k.text("StubPath") == "" {
					continue
				}
				name := k.text("")
				if name == "" {
					name = id
				}
				e := &Entry{Kind: "activesetup", Name: name, Runs: k.text("StubPath"), Where: path + `\` + id, SetUp: k.Mod, Off: number(k, "IsInstalled") == 0}
				g.aim(e, "")
				g.add(e)
			}
		}
	}
	path := keyControl + `\Session Manager\AppCertDlls`
	if k := g.key(path); k != nil {
		for _, name := range k.Names {
			if e := file("appinit", name, k.text(name), path, k, "everyprogram"); e != nil {
				e.Value = name
			}
		}
	}
	for _, s := range []struct{ path, value string }{
		{keyControl + `\Lsa`, "Security Packages"}, {keyControl + `\Lsa\OSConfig`, "Security Packages"}, {keyControl + `\Lsa`, "Authentication Packages"},
		{keyControl + `\Lsa`, "Notification Packages"}, {keyControl + `\SecurityProviders`, "SecurityProviders"},
	} {
		k := g.key(s.path)
		for _, name := range strings.FieldsFunc(k.text(s.value), func(c rune) bool { return c == ';' || c == ',' || c == '"' }) {
			if name = strings.TrimSpace(name); name == "" {
				continue
			}
			if e := file("package", name, name, s.path, k); e != nil {
				e.Value = s.value
				if !has(g.r.Known["packages"], strings.TrimSuffix(strings.ToLower(name), ".dll")) {
					e.sign("package")
				}
			}
		}
	}
	for _, s := range []struct{ kind, path, value string }{{"monitor", keyControl + `\Print\Monitors`, "Driver"}, {"timeprovider", keyServices + `\W32Time\TimeProviders`, "DllName"}} {
		if top := g.key(s.path); top != nil {
			for _, name := range top.Keys {
				k := g.key(s.path + `\` + name)
				if e := file(s.kind, name, k.text(s.value), s.path+`\`+name, k); e != nil {
					e.Off = s.kind == "timeprovider" && number(k, "Enabled") == 0
				}
			}
		}
	}
	path = `HKLM\SOFTWARE\Microsoft\NetSh`
	if k := g.key(path); k != nil {
		for _, name := range k.Names {
			file("helper", name, k.text(name), path, k)
		}
	}
}

// components are COM servers that one person has: Windows takes them before the
// machine's own, so one can be put in place of a part of Windows.
func (g *gatherer) components() {
	for _, u := range g.users {
		if u.sid == "" {
			continue
		}
		for _, node := range []string{"", `WOW6432Node\`} {
			base := `HKU\` + u.sid + `_Classes\` + node + `CLSID`
			top := g.key(base)
			if top == nil {
				continue
			}
			for _, id := range top.Keys {
				for _, server := range []string{"InprocServer32", "LocalServer32"} {
					path := base + `\` + id + `\` + server
					k, _ := g.reg(path)
					v := k.text("")
					if v == "" {
						continue
					}
					e := &Entry{Kind: "com", Name: id, Runs: v, Where: path, Account: u.name, SetUp: k.Mod}
					if ending(baseName(strings.Trim(v, `"`))) == ".dll" {
						e.Program = g.full(g.expand(v, u.folder))
					} else {
						g.aim(e, u.folder)
					}
					if own, _ := g.reg(`HKLM\SOFTWARE\Classes\` + node + `CLSID\` + id + `\` + server); own != nil {
						if real := g.full(g.expand(own.text(""), "")); g.r.place(real) == "windows" && !strings.EqualFold(real, e.Program) && g.r.place(e.Program) != "windows" {
							e.sign("replaces")
						}
					}
					g.add(e)
				}
			}
		}
	}
}

// table reads one of the CSV files the script wrote. ok is false when there is none.
func (g *gatherer) table(name string) (rows []map[string]string, ok bool) {
	b := g.live(name)
	if b == nil {
		return nil, false
	}
	cr := csv.NewReader(bytes.NewReader(b))
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	all, _ := cr.ReadAll()
	if len(all) == 0 {
		return nil, false
	}
	for _, line := range all[1:] {
		row := map[string]string{}
		for i, v := range line {
			if i < len(all[0]) {
				row[all[0][i]] = v
			}
		}
		rows = append(rows, row)
	}
	return rows, true
}

func (g *gatherer) wmi() {
	rows, ok := g.table("wmi_subscriptions.csv")
	if !ok {
		g.unseen("WMI subscriptions")
	}
	for _, r := range rows {
		e := &Entry{Kind: "wmi", Name: r["Consumer"], Runs: r["Runs"], Where: strings.TrimSpace(r["Namespace"] + " " + r["Class"])}
		if e.Runs == "" {
			e.Runs = r["Class"]
		}
		if r["Filter"] == "" {
			e.Off = true // nothing sets it off
		} else {
			e.Where += ", set off by " + r["Filter"] + ": " + r["Query"]
		}
		if (r["Class"] == "CommandLineEventConsumer" || r["Class"] == "ActiveScriptEventConsumer") && !has(g.r.Known["wmi"], e.Name) {
			e.sign("wmi")
			if r["Class"] == "CommandLineEventConsumer" {
				g.aim(e, "")
			}
		}
		g.add(e)
	}
}

func (g *gatherer) bits() {
	rows, ok := g.table("bits_jobs.csv")
	if !ok {
		g.unseen("background downloads")
	}
	for _, r := range rows {
		e := &Entry{Kind: "bits", Name: r["DisplayName"], Runs: r["NotifyCommand"], Where: "from " + webQuery.ReplaceAllString(r["RemoteName"], "?(hidden)") + " to " + r["LocalName"], Account: r["Owner"], Value: r["JobId"], SetUp: taskDate(r["Created"])}
		if e.Runs != "" {
			e.sign("bits")
			g.aim(e, "")
		}
		g.add(e)
	}
}

func (g *gatherer) policyScripts() {
	type place struct{ base, account, folder, side string }
	places := []place{{`HKLM\`, "", "", "Machine"}}
	for _, u := range g.users {
		if u.sid != "" {
			places = append(places, place{`HKU\` + u.sid + `\`, u.name, u.folder, "User"})
		}
	}
	for _, p := range places {
		for _, when := range []string{"Startup", "Shutdown", "Logon", "Logoff"} {
			top := p.base + keyCurrentVersion + `\Group Policy\Scripts\` + when
			for _, gpo := range sub(g.key(top)) {
				for _, n := range sub(g.key(top + `\` + gpo)) {
					path := top + `\` + gpo + `\` + n
					k := g.key(path)
					script := k.text("Script")
					if script == "" {
						continue
					}
					e := &Entry{Kind: "policyscript", Name: when + ": " + baseName(script), Runs: strings.TrimSpace(script + " " + k.text("Parameters")), Where: path, Account: p.account, SetUp: k.Mod}
					if !strings.Contains(script, `\`) {
						e.Program = g.getenv("systemroot") + `\System32\GroupPolicy\` + p.side + `\Scripts\` + when + `\` + script
					} else {
						g.aim(e, p.folder)
					}
					g.add(e)
				}
			}
		}
	}
}

func sub(k *regKey) []string {
	if k == nil {
		return nil
	}
	return k.Keys
}

func (g *gatherer) profiles() {
	root, programs := g.getenv("systemroot"), g.getenv("programfiles")
	look := func(dir, account string, everybody bool) {
		for _, name := range []string{"profile.ps1", "Microsoft.PowerShell_profile.ps1"} {
			path := dir + `\` + name
			b, err := g.read(path)
			if err != nil {
				if !notThere(err) {
					g.unseen("PowerShell profiles of other people")
				}
				continue
			}
			e := &Entry{Kind: "profile", Name: name, Runs: path, Where: path, Account: account, Program: path}
			if everybody {
				e.sign("profile")
			}
			text := decodeText(b)
			if g.r.rx["profile"].MatchString(text) {
				e.sign("fetchesinside")
			}
			if g.r.rx["encoded"].MatchString(text) {
				e.sign("encoded")
			}
			g.add(e)
		}
	}
	for _, dir := range []string{root + `\System32\WindowsPowerShell\v1.0`, root + `\SysWOW64\WindowsPowerShell\v1.0`, programs + `\PowerShell\7`} {
		look(dir, "", true)
	}
	for _, u := range g.users {
		if u.folder == "" {
			continue
		}
		for _, docs := range []string{`\Documents`, `\OneDrive\Documents`} {
			look(u.folder+docs+`\WindowsPowerShell`, u.name, false)
			look(u.folder+docs+`\PowerShell`, u.name, false)
		}
	}
}

func (g *gatherer) extensions() {
	bases := map[string]string{`HKLM\`: ""}
	order := []string{`HKLM\`}
	for _, u := range g.users {
		if u.sid != "" {
			bases[`HKU\`+u.sid+`\`] = u.name
			order = append(order, `HKU\`+u.sid+`\`)
		}
	}
	for _, base := range order {
		for _, vendor := range []string{`Google\Chrome`, `Microsoft\Edge`, `BraveSoftware\Brave`, `Chromium`, `Vivaldi`, `Opera Software\Opera`} {
			path := base + `SOFTWARE\Policies\` + vendor + `\ExtensionInstallForcelist`
			k := g.key(path)
			if k == nil {
				continue
			}
			for _, n := range k.Names {
				parts := strings.SplitN(k.text(n), ";", 2)
				e := &Entry{Kind: "extension", Name: parts[0], Value: n, Runs: k.text(n), Where: path, Account: bases[base], SetUp: k.Mod}
				if !g.joined {
					e.sign("forced")
				}
				if len(parts) > 1 {
					fromStore := false
					for _, p := range g.r.Known["stores"] {
						fromStore = fromStore || regexp.MustCompile("(?i)"+p).MatchString(parts[1])
					}
					if !fromStore {
						e.sign("forced")
						e.sign("forcedaway")
					}
				}
				g.add(e)
			}
		}
	}
}

func (g *gatherer) settings() {
	// Defender, from what the script asked it.
	if rows, ok := g.table("defender_status.csv"); ok && len(rows) == 1 {
		s := rows[0]
		e := &Entry{Kind: "defender", Name: "Real-time protection", Runs: "on", Where: "Windows Security"}
		if s["RealTimeProtectionEnabled"] == "False" {
			e.Runs = "off"
			mode := strings.ToLower(s["AMRunningMode"])
			if mode == "" || mode == "normal" {
				e.sign("defenderoff")
			} else {
				e.Extra = "Defender says it is in this mode: " + s["AMRunningMode"] + ". That is normal when another antivirus is installed."
			}
		}
		g.add(e)
	} else {
		g.unseen("whether Microsoft Defender is on")
	}
	if k := g.key(`HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`); number(k, "DisableAntiSpyware") == 1 {
		g.add(&Entry{Kind: "defender", Name: "Turned off by a policy", Runs: "off", Where: `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`, SetUp: k.Mod, Signs: []string{"defenderoff"}})
	}
	if rows, ok := g.table("defender_exclusions.csv"); ok {
		var out []string
		odd := false
		for _, r := range rows {
			v := r["Value"]
			if r["Type"] != "Exclusion" || v == "" {
				continue
			}
			if strings.HasPrefix(v, "N/A") {
				g.unseen("what Defender was told not to look at")
				continue
			}
			out = append(out, v)
			p := strings.TrimRight(g.expand(v, ""), `\*`)
			odd = odd || len(p) <= 3 || g.r.place(p+`\x`) == "odd" || has(g.r.Hosts, bare(p)) || strings.EqualFold(p, "exe") || g.r.place(p) == "odd" && ending(baseName(p)) != ""
		}
		if len(out) > 0 {
			sort.Strings(out)
			e := &Entry{Kind: "defender", Name: "Exclusions", Runs: strings.Join(out, "; "), Where: "Windows Security", Signs: []string{"excluded"}}
			if odd {
				e.sign("excludedodd")
			}
			g.add(e)
		}
	} else {
		g.unseen("what Defender was told not to look at")
	}

	const ts = `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`
	const policy = `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`
	server, tcp, pol := g.key(ts), g.key(ts+`\WinStations\RDP-Tcp`), g.key(policy)
	pick := func(name string, from *regKey) int64 {
		if v := number(pol, name); v >= 0 {
			return v
		}
		return number(from, name)
	}
	if pick("fDenyTSConnections", server) == 0 {
		e := &Entry{Kind: "rdp", Name: "Remote Desktop", Runs: "on, and asks who somebody is first", Where: ts + `\WinStations\RDP-Tcp`}
		if tcp != nil {
			e.SetUp = tcp.Mod
		}
		if pick("UserAuthentication", tcp) == 0 {
			e.Runs = "on, without Network Level Authentication"
			e.sign("rdp")
		}
		g.add(e)
	}
	const wdigest = keyControl + `\SecurityProviders\WDigest`
	if k := g.key(wdigest); number(k, "UseLogonCredential") == 1 {
		g.add(&Entry{Kind: "wdigest", Name: "UseLogonCredential", Runs: "1", Where: wdigest, SetUp: k.Mod, Signs: []string{"wdigest"}})
	}
	if k, _ := g.reg(keyServices + `\sshd`); k != nil {
		path := g.getenv("programdata") + `\ssh\administrators_authorized_keys`
		b, err := g.read(path)
		if err != nil && !notThere(err) {
			g.unseen("the SSH keys of administrators")
		}
		n := 0
		for _, line := range strings.Split(decodeText(b), "\n") {
			if line = strings.TrimSpace(line); line != "" && line[0] != '#' {
				n++
			}
		}
		if n > 0 {
			// How many, never the keys: a key can be used to follow a person.
			e := &Entry{Kind: "sshkeys", Name: "administrators_authorized_keys", Runs: plural(n, "key"), Where: path, Signs: []string{"sshkeys"}}
			if items, err := g.probe.list(folderOf(path)); err == nil {
				for _, f := range items {
					if strings.EqualFold(f.Name, baseName(path)) {
						e.SetUp = f.Created
					}
				}
			}
			g.add(e)
		}
	}
}

func (g *gatherer) admins() {
	members, ok1 := g.table("local_group_members.csv")
	users, ok2 := g.table("local_users.csv")
	if !ok1 || !ok2 {
		g.unseen("local administrators")
		return
	}
	admin := map[string]bool{}
	for _, m := range members {
		if m["GroupSID"] == "S-1-5-32-544" {
			admin[m["MemberSID"]] = true
		}
	}
	hidden := g.key(`HKLM\` + keyNT + `\Winlogon\SpecialAccounts\UserList`)
	installed := g.since
	for _, u := range users {
		if !admin[u["SID"]] {
			continue
		}
		e := &Entry{Kind: "account", Name: u["Name"], Runs: "", Where: "local group of administrators", Account: u["Name"], Off: u["Disabled"] == "True"}
		if number(hidden, u["Name"]) == 0 || strings.HasSuffix(u["Name"], "$") {
			e.sign("hiddenadmin")
		}
		// Windows does not say when an account was made. Its password is set
		// then, and its folder is made at the first sign-in.
		set, folder := taskDate(u["PasswordLastSet"]), g.key(`HKLM\`+keyNT+`\ProfileList\`+u["SID"]).text("ProfileImagePath")
		var made time.Time
		if folder != "" {
			made = g.folderMade(g.expand(folder, ""))
		}
		isNew := func(t time.Time) bool {
			return !t.IsZero() && g.now.Sub(t) < time.Duration(g.r.RecentDays)*24*time.Hour && t.Sub(installed) > 48*time.Hour
		}
		if e.SetUp = made; made.IsZero() {
			e.SetUp = set
		}
		if isNew(set) && (folder == "" || isNew(made)) {
			e.sign("newadmin")
		}
		g.add(e)
	}
}

func (g *gatherer) folderMade(path string) time.Time {
	items, err := g.probe.list(folderOf(path))
	if err == nil {
		for _, f := range items {
			if strings.EqualFold(f.Name, baseName(path)) {
				return f.Created
			}
		}
	}
	return time.Time{}
}

// installed is when this Windows was put on the machine or last upgraded, or
// when the first person's folder was made if that is later: a Windows that was
// copied from an image keeps the image's date.
func (g *gatherer) installed() time.Time {
	var t, first time.Time
	k, _ := g.reg(`HKLM\` + keyNT)
	if n := number(k, "InstallDate"); n > 0 {
		t = time.Unix(n, 0).UTC()
	}
	for _, u := range g.users {
		if made := g.folderMade(u.folder); !made.IsZero() && (first.IsZero() || made.Before(first)) {
			first = made
		}
	}
	if first.After(t) {
		return first
	}
	return t
}

// remote looks for programs that let somebody in from elsewhere: running,
// installed, or among what was found to start by itself.
func (g *gatherer) remote() {
	type app struct {
		name, key string
		place     string
		set       time.Time
	}
	var apps []app
	bases := []string{`HKLM\SOFTWARE\`, `HKLM\SOFTWARE\WOW6432Node\`}
	for _, u := range g.users {
		if u.sid != "" {
			bases = append(bases, `HKU\`+u.sid+`\SOFTWARE\`)
		}
	}
	for _, base := range bases {
		top := base + `Microsoft\Windows\CurrentVersion\Uninstall`
		for _, id := range sub(g.key(top)) {
			k := g.key(top + `\` + id)
			if name := k.text("DisplayName"); name != "" {
				a := app{name: name, key: top + `\` + id, place: strings.Trim(k.text("InstallLocation"), `"`), set: k.Mod}
				if t, err := time.ParseInLocation("20060102", k.text("InstallDate"), time.Local); err == nil {
					a.set = t
				}
				apps = append(apps, a)
			}
		}
	}
	connected := map[string]string{}
	rows, _ := g.table("tcp_connections.csv")
	for _, r := range rows {
		if a := r["RemoteAddress"]; r["State"] == "Established" && a != "127.0.0.1" && a != "::1" && a != "" {
			connected[r["OwningProcess"]] = a
		}
	}
	procs := g.procs()
	own := g.list // the entries found so far
	for _, t := range g.r.Tools {
		matches := func(path string) bool {
			for _, p := range t.Exe {
				if path != "" && wildMatch(p, bare(path)) {
					return true
				}
			}
			return false
		}
		e := &Entry{Kind: "remote", Name: t.Name, Running: "no", Signs: []string{t.Kind}}
		found := false
		var set time.Time
		earliest := func(when time.Time) {
			if !when.IsZero() && (set.IsZero() || when.Before(set)) {
				set = when
			}
		}
		for _, x := range own {
			if !matches(x.Program) && !matches(x.Target) {
				continue
			}
			x.part = t.Name
			// A service that is only there to be started by hand is not a way in
			// yet, and some come with Windows.
			manual := x.Kind == "service" && x.Running != "yes" && len(t.App) == 0 && number(g.key(x.Where), "Start") != 2
			if x.Off || manual {
				continue
			}
			found = true
			if e.Program == "" {
				e.Program, e.Where, e.Account = g.r.subject(x), x.Where, x.Account
			}
			earliest(x.SetUp)
		}
		to := ""
		for _, p := range procs {
			if matches(p.Name) {
				found, e.Running = true, "yes"
				if p.Path != "" {
					e.Program = p.Path
				}
				if connected[p.PID] != "" {
					to = connected[p.PID]
				}
			}
		}
		for _, a := range apps {
			for _, p := range t.App {
				if wildMatch(p, a.name) {
					found = true
					if e.Where == "" {
						e.Where = a.key
					}
					if e.Program == "" {
						e.Runs = a.place
					}
					earliest(a.set)
				}
			}
		}
		if !found {
			continue
		}
		if e.Program != "" {
			e.Runs = e.Program
		}
		if e.Where == "" {
			e.Where = e.Program
		}
		e.SetUp = set
		if to != "" {
			e.Extra = strings.ReplaceAll(g.r.Words["connected"], "{to}", to)
		} else if e.Running == "yes" {
			e.Extra = g.r.Words["running"]
		}
		g.add(e)
	}
}

// check runs the whole check against a machine.
func check(p *probe) (*persistRules, []*Entry, Checked, error) {
	r, err := readPersistRules(persistJSON)
	if err != nil {
		return nil, nil, Checked{}, err
	}
	list, c, since := gatherAll(p, r)
	r.judgeAll(list, p.now, since)
	return r, list, c, nil
}

// ---------------------------------------------------------------------------
// Shortcuts
// ---------------------------------------------------------------------------

// readShortcut takes the program and its arguments out of a .lnk file. It
// returns nothing for one that is damaged or points at something else.
func readShortcut(b []byte) (target, args string) {
	u16 := func(o int) int {
		if o < 0 || o+2 > len(b) {
			return 0
		}
		return int(b[o]) | int(b[o+1])<<8
	}
	u32 := func(o int) int { return u16(o) | u16(o+2)<<16 }
	if len(b) < 0x4c || u32(0) != 0x4c {
		return "", ""
	}
	flags, o := u32(0x14), 0x4c
	if flags&1 != 0 { // the list of folders, as the shell sees them
		o += 2 + u16(o)
	}
	if flags&2 != 0 { // where the file is
		size, start := u32(o), o
		if size < 0x1c || size > len(b)-start {
			return "", ""
		}
		if u32(start+8)&1 != 0 {
			if u32(start+4) >= 0x24 {
				target = wideText(b, start+u32(start+0x1c)) + wideText(b, start+u32(start+0x20))
			} else {
				target = narrowText(b, start+u32(start+0x10)) + narrowText(b, start+u32(start+0x18))
			}
		}
		o += size
	}
	for bit := 4; bit <= 0x40; bit <<= 1 { // name, relative path, folder, arguments, icon
		if flags&bit == 0 {
			continue
		}
		n := u16(o)
		o += 2
		size := n
		if flags&0x80 != 0 {
			size = n * 2
		}
		if o+size > len(b) {
			break
		}
		if bit == 0x20 {
			if flags&0x80 != 0 {
				args = decodeText(append([]byte{0xff, 0xfe}, b[o:o+size]...))
			} else {
				args = decodeText(b[o : o+size])
			}
		}
		o += size
	}
	for o+8 <= len(b) && u32(o) >= 8 && u32(o) <= len(b)-o { // a path with %VARIABLES% wins, as it does for Windows
		if uint32(u32(o+4)) == 0xA0000001 && u32(o) >= 0x314 && (target == "" || flags&0x200 != 0) {
			if t := wideText(b, o+8+260); t != "" {
				target = t
			}
		}
		o += u32(o)
	}
	return target, args
}

func wideText(b []byte, o int) string {
	var u []uint16
	for ; o >= 0 && o+1 < len(b) && (b[o] != 0 || b[o+1] != 0) && len(u) < 4096; o += 2 {
		u = append(u, uint16(b[o])|uint16(b[o+1])<<8)
	}
	return string(utf16.Decode(u))
}

func narrowText(b []byte, o int) string {
	if o < 0 || o >= len(b) {
		return ""
	}
	if i := bytes.IndexByte(b[o:], 0); i >= 0 {
		return decodeText(b[o : o+i])
	}
	return ""
}

var errNoAccess = errors.New("needs administrator rights")
