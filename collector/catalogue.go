package main

// catalogue.go: targets.json is the one list of what is collected. The program
// carries it and takes its patterns from it, Collect-Trawl.ps1 holds a copy
// that a test compares with it, and README.md has a table made from it.
//
// What a list of paths cannot say (which files have to be there, which are
// limited in size, which are chosen by age) is in the rules below, by item.

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

//go:embed targets.json
var targetsJSON []byte

// CatalogueItem is one kind of record.
type CatalogueItem struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Where  []string `json:"where"`  // full paths, with C: standing for the drive examined, or a file under Live\
	Why    string   `json:"why"`    // one plain sentence
	Kind   string   `json:"kind"`   // the site's reader; empty when the site does not read it yet
	Tools  string   `json:"tools"`  // both, program or script
	Switch string   `json:"switch"` // the program's switch it needs, when it is off by default
	Server bool     `json:"server"` // normally only there on a server
}

// CatalogueGroup is a question an investigator asks and the records that answer it.
type CatalogueGroup struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Question string          `json:"question"`
	Items    []CatalogueItem `json:"items"`
}

// The switches that turn on what is off by default.
const (
	switchSecrets  = "-secrets"
	switchSettings = "-tool-settings"
	switchScreens  = "-screens"
)

// readCatalogue parses targets.json.
func readCatalogue(js []byte) ([]CatalogueGroup, error) {
	var groups []CatalogueGroup
	if err := json.Unmarshal(js, &groups); err != nil {
		return nil, fmt.Errorf("targets.json: %w", err)
	}
	return groups, nil
}

// catalogue is the built-in list. It is part of the program, so an error in it
// is a mistake made when building, and the tests would have found it.
func catalogue() []CatalogueGroup {
	groups, err := readCatalogue(targetsJSON)
	if err != nil {
		panic(err)
	}
	return groups
}

// Options is what the person running the program asked for.
type Options struct {
	Secrets  bool // SAM and SECURITY
	Settings bool // settings that can hold saved passwords
	Screens  bool // the Remote Desktop picture cache
	Strange  bool // small files from places they do not belong
	Live     bool
	Persist  bool // the check of what is still set to run

	MaxEvtx int64         // bytes; 0 means no limit
	WebAge  time.Duration // 0 means no limit
	WebMax  int64         // bytes for all web logs together; 0 means no limit
}

const (
	defaultWebDays  = 60
	defaultWebMaxMB = 2048

	maxLogBytes     = 256 << 20 // the largest single tool log, listing or settings file taken
	maxScriptBytes  = 5 << 20   // the largest file taken from a start-up or policy scripts folder
	maxStrangeBytes = 1 << 20   // the largest file taken from a strange place
	maxStrangeTotal = 50 << 20  // and all of them together
)

func defaultOptions() Options {
	return Options{Strange: true, Live: true, Persist: true, WebAge: defaultWebDays * 24 * time.Hour, WebMax: defaultWebMaxMB << 20}
}

// given reports whether an item that needs this switch was asked for.
func (o Options) given(sw string) bool {
	switch sw {
	case "":
		return true
	case switchSecrets:
		return o.Secrets
	case switchSettings:
		return o.Settings
	case switchScreens:
		return o.Screens
	}
	return false
}

// rule is how one item is collected, where that is not "every file that matches".
type rule struct {
	must       bool   // every Windows has it, so not being there is reported
	whole      bool   // taken whatever its size
	evtx       bool   // -max-evtx-mb applies
	noPrograms bool   // programs in there are named, not copied
	way        string // wayWeb or wayStrange: chosen by age and size, together
}

const (
	wayWeb     = "web"
	wayStrange = "strange"
)

var rules = map[string]rule{
	"prefetch":         {must: true},
	"amcache":          {must: true, whole: true},
	"srum":             {must: true, whole: true},
	"event-logs":       {must: true, whole: true, evtx: true},
	"registry-system":  {must: true, whole: true},
	"registry-secrets": {must: true, whole: true},
	"registry-users":   {whole: true},
	"task-files":       {must: true},
	"user-access":      {whole: true},
	"activities":       {whole: true},
	"chromium-history": {whole: true},
	"firefox-history":  {whole: true},
	"wmi":              {whole: true},
	"bits":             {whole: true},
	"startup":          {noPrograms: true},
	"policy-scripts":   {noPrograms: true},
	"iis-logs":         {way: wayWeb},
	"http-errors":      {way: wayWeb},
	"apache-logs":      {way: wayWeb},
	"nginx-logs":       {way: wayWeb},
	"tomcat-logs":      {way: wayWeb},
	"exchange-logs":    {way: wayWeb},
	"strange-files":    {way: wayStrange},
	"strange-scripts":  {way: wayStrange},
}

const (
	anyDrive   = `C:\` // how every path on the examined drive starts in the catalogue
	livePrefix = `Live\`
	persistID  = "persistence"
)

// onDrive reports whether the item is ordinary files on the examined drive that
// this program copies. $MFT, $J and the live data have steps of their own.
func (it CatalogueItem) onDrive() bool {
	return it.Tools != "script" && it.Kind != "journal" && it.Kind != "index" && strings.HasPrefix(it.Where[0], anyDrive)
}

// target turns a catalogue item into patterns relative to the drive.
func (it CatalogueItem) target() Target {
	t := Target{ID: it.ID, Label: it.Name, rule: rules[it.ID]}
	for _, w := range it.Where {
		p := strings.TrimPrefix(w, anyDrive)
		// The log files of a registry hive are only there when it has changes in them.
		isLog := strings.HasSuffix(p, ".LOG1") || strings.HasSuffix(p, ".LOG2")
		t.Items = append(t.Items, Item{Pattern: p, Optional: !t.rule.must || isLog})
	}
	return t
}

// Targets is the file set that was asked for.
func Targets(o Options) []Target {
	var out []Target
	for _, g := range catalogue() {
		for _, it := range g.Items {
			if !it.onDrive() || !o.given(it.Switch) {
				continue
			}
			if rules[it.ID].way == wayStrange && !o.Strange {
				continue
			}
			out = append(out, it.target())
		}
	}
	return out
}

// notAskedFor is the items whose files are only named, because the switch they
// need was not given. The password hashes are left out: every Windows has them.
func notAskedFor(o Options) []CatalogueItem {
	var out []CatalogueItem
	for _, g := range catalogue() {
		for _, it := range g.Items {
			if it.onDrive() && !o.given(it.Switch) && it.Switch != switchSecrets {
				out = append(out, it)
			}
		}
	}
	return out
}

// findItem returns the catalogue item of this name.
func findItem(id string) (CatalogueItem, bool) {
	for _, g := range catalogue() {
		for _, it := range g.Items {
			if it.ID == id {
				return it, true
			}
		}
	}
	return CatalogueItem{}, false
}

// writeList prints the catalogue in groups. Nothing is collected.
func writeList(w io.Writer, groups []CatalogueGroup) {
	fmt.Fprintf(w, "What %s %s picks up. This is only the list: nothing was collected.\n", toolName, toolVersion)
	for _, g := range groups {
		fmt.Fprintf(w, "\n%s\n%s\n", strings.ToUpper(g.Name), g.Question)
		for _, it := range g.Items {
			var tags []string
			if it.Switch != "" {
				tags = append(tags, "only with "+it.Switch)
			}
			if it.Tools == "script" {
				tags = append(tags, "only Collect-Trawl.ps1")
			}
			if it.Server {
				tags = append(tags, "mostly on servers")
			}
			name := it.Name
			if len(tags) > 0 {
				name += " [" + strings.Join(tags, "; ") + "]"
			}
			fmt.Fprintf(w, "\n  %s\n    %s\n", name, it.Why)
			for _, p := range it.Where {
				fmt.Fprintf(w, "      %s\n", p)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// What was looked for, and how many there were
// ---------------------------------------------------------------------------

// Looked says, for one catalogue item, what came of looking for it. Found 0
// with no Unreadable and no Skipped means "looked, and there were none".
type Looked struct {
	ID         string `json:"id"`
	Found      int    `json:"found"`                // files that are there
	Copied     int    `json:"copied"`               // of those, files in the collection
	Bytes      int64  `json:"bytes"`                // their size
	Unreadable int    `json:"unreadable,omitempty"` // places that could not be looked in, so there may be more
	Skipped    string `json:"skipped,omitempty"`    // why this run did not collect it, when that was on purpose
}

// fillLooked writes one line for every catalogue item, in the catalogue's order.
func fillLooked(man *Manifest, o Options, seen map[string]*Looked) {
	live := map[string]int64{}
	for _, f := range man.Files {
		if strings.HasPrefix(f.Path, "Live/") {
			live[strings.ToLower(f.Path)] = f.Size
		}
	}
	man.Looked = []Looked{}
	for _, g := range catalogue() {
		for _, it := range g.Items {
			l := Looked{ID: it.ID}
			if s := seen[it.ID]; s != nil {
				l = *s
				l.ID = it.ID
			}
			switch {
			case it.Tools == "script":
				l.Skipped = "only Collect-Trawl.ps1 collects this"
			case !o.given(it.Switch):
				l.Skipped = "needs " + it.Switch
			case rules[it.ID].way == wayStrange && !o.Strange:
				l.Skipped = "-strange=false"
			case it.ID == persistID && !o.Persist:
				l.Skipped = "-persist=false"
			case strings.HasPrefix(it.Where[0], livePrefix):
				if !o.Live && it.ID != persistID {
					l.Skipped = "-live=false"
					break
				}
				for _, w := range it.Where {
					if size, ok := live[strings.ToLower(strings.ReplaceAll(w, `\`, "/"))]; ok {
						l.Found++
						l.Copied++
						l.Bytes += size
					}
				}
				if l.Found == 0 {
					l.Unreadable = 1
				}
			}
			man.Looked = append(man.Looked, l)
		}
	}
}

// summary is what was picked up, one line for each group.
func summary(looked []Looked) []string {
	by := map[string]Looked{}
	for _, l := range looked {
		by[l.ID] = l
	}
	var out []string
	for _, g := range catalogue() {
		var sum Looked
		skipped, left, because := 0, 0, ""
		for _, it := range g.Items {
			l := by[it.ID]
			sum.Copied += l.Copied
			sum.Bytes += l.Bytes
			sum.Unreadable += l.Unreadable
			left += l.Found - l.Copied
			if l.Skipped != "" {
				skipped++
				if because == "" || strings.HasPrefix(because, "only ") {
					because = l.Skipped
				}
			}
		}
		text := "none found"
		switch {
		case sum.Copied > 0:
			text = plural(sum.Copied, "file") + ", " + humanBytes(sum.Bytes)
		case skipped == len(g.Items):
			text = "not looked for (" + because + ")"
		}
		if left > 0 {
			text += fmt.Sprintf("; %d more seen and not copied", left)
		}
		if sum.Unreadable > 0 {
			text += "; " + plural(sum.Unreadable, "place") + " could not be looked in"
		}
		out = append(out, fmt.Sprintf("  %-32s %s", g.Name, text))
	}
	return out
}
