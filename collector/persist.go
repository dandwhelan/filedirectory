package main

// persist.go: what is still set to run on this machine, and which of it stands
// out. This file judges: it is given entries (a service, a task, a start-up
// item ...) with what is known about each, and says which to look at first.
// gather.go finds the entries and persist_windows.go asks Windows about them.
//
// Nothing here changes anything. How to turn an entry off is given as text.
//
// The signs, their points, the words shown and the lists of names are in
// persist.json, which Collect-Trawl.ps1 has a copy of, so both tools judge
// alike and say the same. testdata/persist-cases.json is run by the tests of both.

import (
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

//go:embed persist.json
var persistJSON []byte

// sign is one reason an entry stands out: its points, whether it can put an
// entry at the top, and what is said about it.
type sign struct {
	points int
	strong bool
	say    string
}

func (s *sign) UnmarshalJSON(b []byte) error {
	return json.Unmarshal(b, &[]interface{}{&s.points, &s.strong, &s.say})
}

// tool is a program for reaching a machine from elsewhere.
type tool struct {
	Name string   `json:"name"`
	Kind string   `json:"kind"` // the sign it gets: remote, tunnel or commands
	Exe  []string `json:"exe"`  // file names without .exe
	App  []string `json:"app"`  // names in the list of installed programs
}

type persistRules struct {
	RecentDays    int                  `json:"recentDays"`
	Show          int                  `json:"show"`
	Words         map[string]string    `json:"words"`
	Signs         map[string]sign      `json:"signs"`
	Kinds         map[string][3]string `json:"kinds"` // the name shown, how to turn it off, and where to do that by hand
	Folders       map[string][]string  `json:"folders"`
	Accessibility []string             `json:"accessibility"`
	WindowsNames  []string             `json:"windowsNames"`
	LookAlikes    []string             `json:"lookAlikes"`
	Hosts         []string             `json:"hosts"`
	Inline        []string             `json:"inline"`
	Scripts       []string             `json:"scripts"`
	Patterns      map[string]string    `json:"patterns"`
	Hide          []string             `json:"hide"`
	Known         map[string][]string  `json:"known"`
	Tools         []tool               `json:"tools"`

	rx      map[string]*regexp.Regexp
	folders map[string][]*regexp.Regexp
	hide    []*regexp.Regexp
}

func readPersistRules(js []byte) (*persistRules, error) {
	r := &persistRules{rx: map[string]*regexp.Regexp{}, folders: map[string][]*regexp.Regexp{}}
	if err := json.Unmarshal(js, r); err != nil {
		return nil, fmt.Errorf("persist.json: %w", err)
	}
	compile := func(p string) (*regexp.Regexp, error) { return regexp.Compile("(?i)" + p) }
	for name, p := range r.Patterns {
		rx, err := compile(p)
		if err != nil {
			return nil, err
		}
		r.rx[name] = rx
	}
	for name, list := range r.Folders {
		for _, p := range list {
			rx, err := compile(p)
			if err != nil {
				return nil, err
			}
			r.folders[name] = append(r.folders[name], rx)
		}
	}
	for _, p := range r.Hide {
		rx, err := compile(p)
		if err != nil {
			return nil, err
		}
		r.hide = append(r.hide, rx)
	}
	return r, nil
}

const (
	rankFirst    = "first"
	rankLook     = "look"
	rankOrdinary = "ordinary"
)

// Entry is one thing that is set to run, or one setting that lets others in.
type Entry struct {
	Kind    string // a key of "kinds" in persist.json
	Name    string
	Runs    string // the command, as it is stored
	Where   string // the registry key or file it is set in
	Account string
	SetUp   time.Time

	Value   string // the registry value, or number, that the way of turning it off needs
	Usual   string // the ordinary value, where there is one
	Program string // the file that is started, as a full path, when it is known
	Target  string // what a script host is told to run
	Exists  string // yes, no or "" for not known: about Target when there is one, otherwise Program
	Signed  string // yes, no, unknown, or "" when there is nothing to sign
	Signer  string
	Running string // yes, no or ""
	Off     bool   // set up, but turned off
	Hidden  bool   // a task marked as hidden
	Signs   []string
	Extra   string // one more sentence, about this entry only

	Rank  string
	Score int
	Why   string
	part  string // the remote access program it belongs to
}

func (e *Entry) sign(id string) {
	for _, s := range e.Signs {
		if s == id {
			return
		}
	}
	e.Signs = append(e.Signs, id)
}

func has(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// bare is a file name in lower case without its folder or ".exe".
func bare(path string) string {
	return strings.TrimSuffix(strings.ToLower(baseName(strings.ReplaceAll(path, "/", `\`))), ".exe")
}

// place says what kind of folder a file is in: odd, windows, programs, outside,
// or "" when there is no full path.
func (r *persistRules) place(path string) string {
	p := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	p = strings.TrimPrefix(p, `\\?\`)
	if strings.HasPrefix(p, `\\`) {
		return "outside" // on another machine
	}
	if len(p) < 4 || p[1] != ':' || p[2] != '\\' {
		return ""
	}
	for _, kind := range []string{"odd", "windows", "programs"} {
		for _, rx := range r.folders[kind] {
			if rx.MatchString(p[3:]) {
				return kind
			}
		}
	}
	return "outside"
}

// subject is the file that matters: what a script host runs, when the entry
// starts one, and otherwise the program itself.
func (r *persistRules) subject(e *Entry) string {
	if e.Target != "" && has(r.Hosts, bare(e.Program)) {
		return e.Target
	}
	return e.Program
}

// isScript reports whether a file is one that is not expected to be signed.
func (r *persistRules) isScript(path string) bool { return has(r.Scripts, ending(baseName(path))) }

// judge gives an entry its rank and the reasons for it. now is when the tool
// ran and installed when this Windows was put on the machine, or last upgraded:
// everything looks new for a while after that, so it does not count.
func (r *persistRules) judge(e *Entry, now, installed time.Time) {
	if e.Off {
		e.Rank, e.Score, e.Why = rankOrdinary, 0, r.Words["offline"]
		return
	}
	cmd := e.Runs
	host := has(r.Hosts, bare(e.Program))
	subject := r.subject(e)
	place := r.place(subject)
	if r.rx["encoded"].MatchString(cmd) {
		e.sign("encoded")
	}
	if r.rx["fetches"].MatchString(cmd) || (host && r.rx["url"].MatchString(cmd)) {
		e.sign("fetches")
	}
	if r.rx["window"].MatchString(cmd) && host {
		e.sign("window")
	}
	if host {
		_, args := splitProgram(cmd)
		away := place == "odd" || place == "outside"
		if e.Target != "" && away || e.Target == "" && has(r.Inline, bare(e.Program)) && strings.TrimSpace(args) != "" && !r.rx["tidy"].MatchString(args) {
			e.sign("host")
		}
		if (e.Kind == "run" || e.Kind == "startup") && away && r.isScript(subject) {
			e.sign("startscript")
		}
	}
	// People's own programs live in their own folders, and so do the components
	// that belong to them: only an odd folder counts there.
	if place == "odd" || place == "outside" && e.Kind != "com" {
		e.sign(place)
	}
	if name := bare(subject); has(r.LookAlikes, name) || has(r.WindowsNames, name) && place != "windows" && place != "" {
		e.sign("copy")
	}
	switch {
	case e.Exists == "no":
		if subject != "" {
			e.sign("missing")
		}
	case e.Signed == "no" && !r.isScript(subject):
		e.sign("unsigned")
		if place == "windows" {
			e.sign("unsignedwindows")
		}
		if e.Kind == "driver" {
			e.sign("driver")
		}
	}
	if e.Hidden && len(e.Signs) > 0 {
		e.sign("hiddentask")
	}
	recent := false
	if len(e.Signs) > 0 && !e.SetUp.IsZero() && !e.SetUp.After(now.Add(24*time.Hour)) && now.Sub(e.SetUp) < time.Duration(r.RecentDays)*24*time.Hour &&
		(installed.IsZero() || e.SetUp.Sub(installed) > 48*time.Hour) {
		recent = true
		e.sign("recent")
	}

	strong := false
	e.Score = 0
	var why []string
	for _, id := range e.Signs {
		s := r.Signs[id]
		e.Score += s.points
		// With its file gone an entry cannot run, wherever it points to.
		strong = strong || s.strong && !(id == "odd" && e.Exists == "no")
		if recent && (id == "remote" || id == "tunnel" || id == "unsignedwindows") {
			strong = true
		}
		if s.say != "" && !(id == "recent" && has(e.Signs, "newadmin")) {
			why = append(why, s.say)
		}
	}
	if e.Extra != "" {
		why = append(why, e.Extra)
	}
	switch {
	case strong && e.Score >= 4:
		e.Rank = rankFirst
	case e.Score >= 3:
		e.Rank = rankLook
	default:
		e.Rank = rankOrdinary
	}
	if e.Rank != rankOrdinary && e.Signed == "unknown" && e.Exists != "no" && !r.isScript(subject) && subject != "" {
		why = append(why, r.Words["unchecked"])
	}
	e.Why = strings.Join(why, " ")
}

// judgeAll judges every entry and puts them in order: what to look at first,
// then what is worth a look, then the rest.
func (r *persistRules) judgeAll(list []*Entry, now, installed time.Time) {
	best := map[string]*Entry{}
	for _, e := range list {
		r.judge(e, now, installed)
		if e.part != "" && (best[e.part] == nil || e.Score > best[e.part].Score) {
			best[e.part] = e
		}
	}
	// The service, task or start-up entry of a remote access program is said
	// once, under the program, with whatever stood out about it.
	for _, e := range list {
		if b := best[e.Name]; e.Kind == "remote" && b != nil && !b.Off {
			for _, id := range b.Signs {
				if id != "recent" {
					e.sign(id)
				}
			}
			r.judge(e, now, installed)
		}
	}
	for _, e := range list {
		if e.part != "" && !e.Off {
			e.Rank, e.Why = rankOrdinary, strings.ReplaceAll(r.Words["part"], "{tool}", e.part)
		}
	}
	order := map[string]int{rankFirst: 0, rankLook: 1, rankOrdinary: 2}
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if order[a.Rank] != order[b.Rank] {
			return order[a.Rank] < order[b.Rank]
		}
		if a.Rank != rankOrdinary && a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.Kind < b.Kind
	})
}

// ---------------------------------------------------------------------------
// What is written down
// ---------------------------------------------------------------------------

var (
	longToken = regexp.MustCompile(`[A-Za-z0-9+/_-]{32,}={0,2}`)
	plainID   = regexp.MustCompile(`(?i)^(?:[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|S-1-[0-9-]+(?:_Classes)?)$`)
	valueHide = "(hidden)"
)

// hideSecrets takes passwords, keys and tokens out of a command line. It would
// sooner hide too much: the record itself is in the collection.
func (r *persistRules) hideSecrets(s string) string {
	for _, rx := range r.hide {
		s = rx.ReplaceAllString(s, "${1}"+valueHide)
	}
	return longToken.ReplaceAllStringFunc(s, func(m string) string {
		if plainID.MatchString(m) || !strings.ContainsAny(m, "0123456789") || strings.ToLower(m) == m || strings.ToUpper(m) == m {
			return m
		}
		return fmt.Sprintf("(hidden, %d characters)", len(m))
	})
}

// tidyText is text from the machine made safe to print: one line, with nothing
// in it that a terminal would act on.
func tidyText(s string) string {
	s = strings.Map(func(c rune) rune {
		if c == '\t' || c == '\n' || c == '\r' {
			return ' '
		}
		if unicode.IsControl(c) || unicode.Is(unicode.Cf, c) || c == unicode.ReplacementChar {
			return -1
		}
		return c
	}, s)
	return strings.TrimSpace(s)
}

func cutText(s string, n int) string {
	if c := []rune(s); len(c) > n {
		return string(c[:n]) + "..."
	}
	return s
}

// notForPaste are characters that would end a quoted name in a command, or
// start another one.
const notForPaste = "\"'`$%&|<>^!;\r\n\x00"

// turnOff is how to turn an entry off by hand: text, never run. A name that
// could turn into a second command when pasted is not put into one.
func (r *persistRules) turnOff(e *Entry) string {
	k := r.Kinds[e.Kind]
	text := k[1]
	parts := map[string]string{"{name}": e.Name, "{where}": e.Where, "{value}": e.Value, "{usual}": e.Usual}
	command := strings.Contains(text, ".exe")
	for mark, v := range parts {
		if !strings.Contains(text, mark) {
			continue
		}
		if v == "" || command && strings.ContainsAny(v, notForPaste) {
			return strings.ReplaceAll(r.Words["unsafe"], "{tool}", k[2])
		}
	}
	for _, mark := range []string{"{where}", "{value}", "{usual}", "{name}"} {
		text = strings.ReplaceAll(text, mark, parts[mark])
	}
	return tidyText(text)
}

// persistColumns are read by the website: their names must not change.
var persistColumns = []string{"Rank", "Kind", "Name", "Runs", "Where", "Account", "SetUpUtc", "Signed", "Running", "Why", "TurnOff"}

func (r *persistRules) row(e *Entry) []string {
	set := ""
	if !e.SetUp.IsZero() {
		set = e.SetUp.UTC().Format("2006-01-02T15:04:05Z")
	}
	signed := e.Signed
	if signed == "yes" && e.Signer != "" {
		signed = "yes: " + e.Signer
	}
	if e.Exists == "no" {
		signed = ""
	}
	where := e.Where
	if e.Kind == "bits" || e.Kind == "wmi" { // an address or a question, not a key or a file
		where = r.hideSecrets(where)
	}
	return []string{e.Rank, r.Kinds[e.Kind][0], tidyText(e.Name), tidyText(r.hideSecrets(e.Runs)), tidyText(where), tidyText(e.Account), set, tidyText(signed), e.Running, tidyText(r.hideSecrets(e.Why)), r.turnOff(e)}
}

// writePersistCSV writes every entry, the ordinary ones too.
func (r *persistRules) writePersistCSV(w io.Writer, list []*Entry) error {
	cw := csv.NewWriter(w)
	cw.UseCRLF = true
	if err := cw.Write(persistColumns); err != nil {
		return err
	}
	for _, e := range list {
		if err := cw.Write(r.row(e)); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// Checked is what the check looked at and what it could not see.
type Checked struct {
	Looked []string // "services (312)"
	Away   []string // "scheduled tasks of other people (needs administrator rights)"
}

// wrap breaks text into lines of at most width characters. A word that is
// longer, such as a path, has a line of its own.
func wrap(s string, width int) []string {
	var out []string
	line := ""
	for _, w := range strings.Fields(s) {
		if line != "" && len([]rune(line))+1+len([]rune(w)) > width {
			out, line = append(out, line), ""
		}
		if line != "" {
			line += " "
		}
		line += w
	}
	if line != "" || len(out) == 0 {
		out = append(out, line)
	}
	return out
}

func daysAgo(t, now time.Time) string {
	days := int(now.Sub(t).Hours() / 24)
	switch {
	case days < 1:
		return "in the last day"
	case days < 60:
		return plural(days, "day") + " ago"
	case days < 730:
		return plural(days/30, "month") + " ago"
	}
	return plural(days/365, "year") + " ago"
}

// screenList is the list shown at the end, and written beside the zip.
func (r *persistRules) screenList(list []*Entry, c Checked, now time.Time) []string {
	out := []string{r.Words["title"], strings.Repeat("-", len(r.Words["title"]))}
	n, waiting := 0, 0
	// A command, a key or a path stays on one line, so that it can be copied.
	field := func(label, text string) {
		if text != "" {
			out = append(out, fmt.Sprintf("    %-10s%s", label, text))
		}
	}
	reason := func(label, text string) {
		for i, line := range wrap(text, 84) {
			if i > 0 {
				label = ""
			}
			out = append(out, fmt.Sprintf("    %-10s%s", label, line))
		}
	}
	for _, rank := range []string{rankFirst, rankLook} {
		shown := false
		for _, e := range list {
			if e.Rank != rank {
				continue
			}
			if n >= r.Show {
				waiting++
				continue
			}
			if !shown {
				shown = true
				out = append(out, "", r.Words[rank])
			}
			n++
			row := r.row(e)
			out = append(out, "", fmt.Sprintf("%2d. %s: %s", n, row[1], cutText(row[2], 120)))
			field("Runs", cutText(row[3], 300))
			if row[4] != row[3] {
				field("Where", cutText(row[4], 300))
			}
			reason("Why", row[9])
			if !e.SetUp.IsZero() {
				field("Set up", e.SetUp.UTC().Format("2 January 2006 15:04")+" UTC, "+daysAgo(e.SetUp, now))
			}
			field("Turn off", row[10])
		}
	}
	if n == 0 {
		out = append(out, "")
		out = append(out, wrap(r.Words["none"], 90)...)
	}
	if waiting > 0 {
		out = append(out, "", strings.ReplaceAll(r.Words["more"], "{n}", strconv.Itoa(waiting)))
	}
	out = append(out, "")
	section := func(label string, items []string) {
		if len(items) > 0 {
			out = append(out, wrap(label+" "+strings.Join(items, ", ")+".", 90)...)
		}
	}
	section(r.Words["looked"], c.Looked)
	section(r.Words["away"], c.Away)
	if n > 0 {
		out = append(out, wrap(r.Words["advice"], 90)...)
	}
	return out
}

// counts is how many entries have each rank.
func counts(list []*Entry) (first, look, ordinary int) {
	for _, e := range list {
		switch e.Rank {
		case rankFirst:
			first++
		case rankLook:
			look++
		default:
			ordinary++
		}
	}
	return
}
