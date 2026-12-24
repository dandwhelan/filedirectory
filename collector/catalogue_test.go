package main

import (
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "write the shared parts into Collect-Trawl.ps1 and README.md again")

// readLF reads a text file with Windows line ends taken out, so that the tests
// give the same answer whichever way git checked it out.
func readLF(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

func TestCatalogue(t *testing.T) {
	for i, b := range targetsJSON {
		if b >= 0x80 {
			t.Fatalf("targets.json has a character that is not ASCII at byte %d: Windows PowerShell would misread it", i)
		}
	}
	kinds := map[string]bool{"": true, "index": true, "journal": true, "prefetch": true, "bin": true, "live": true}
	for k := range siteKinds(t) {
		kinds[k] = true
	}
	seen, places := map[string]bool{}, map[string]string{}
	for _, g := range catalogue() {
		if g.ID == "" || g.Name == "" || !strings.HasSuffix(g.Question, "?") || len(g.Items) == 0 || seen["group "+g.ID] {
			t.Errorf("group %q: id, name, question or items are not right", g.ID)
		}
		seen["group "+g.ID] = true
		for _, it := range g.Items {
			if !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(it.ID) || seen[it.ID] {
				t.Errorf("%q is not an id, or is there twice", it.ID)
			}
			seen[it.ID] = true
			if it.Name == "" || !strings.HasSuffix(it.Why, ".") || strings.Contains(strings.TrimSuffix(it.Why, "."), ". ") {
				t.Errorf("%s: name, or why is not one sentence: %q", it.ID, it.Why)
			}
			if it.Tools != "both" && it.Tools != "program" && it.Tools != "script" {
				t.Errorf("%s: tools %q", it.ID, it.Tools)
			}
			if sw := it.Switch; sw != "" && sw != switchSecrets && sw != switchSettings && sw != switchScreens {
				t.Errorf("%s: switch %q", it.ID, sw)
			}
			if !(len(kinds) == 6 || kinds[it.Kind]) {
				t.Errorf("%s: the site has no kind %q", it.ID, it.Kind)
			}
			if len(it.Where) == 0 {
				t.Errorf("%s has no place", it.ID)
			}
			for _, w := range it.Where {
				if !strings.HasPrefix(w, `C:\`) && !strings.HasPrefix(w, livePrefix) || strings.ContainsAny(w, `/"<>|?`) || strings.Contains(w, `\\`) {
					t.Errorf("%s: %q is not a path", it.ID, w)
				}
				if other := places[strings.ToLower(w)]; other != "" {
					t.Errorf("%s is in both %s and %s", w, other, it.ID)
				}
				places[strings.ToLower(w)] = it.ID
			}
		}
	}
	for id := range rules {
		if !seen[id] {
			t.Errorf("there is a rule for %q, which is not in the list", id)
		}
	}
}

// siteKinds are the patterns the website knows a file by, from its worker. It
// is nil when the website is not beside this folder.
func siteKinds(t *testing.T) map[string][]*regexp.Regexp {
	b, err := os.ReadFile("../docs/worker.js")
	if err != nil {
		return nil
	}
	js := string(b)
	i := strings.Index(js, "const LATER = [")
	if i < 0 {
		t.Fatal("the list of kinds was not found in worker.js")
	}
	js = js[i:]
	js = js[:strings.Index(js, "\n  ];")]
	out := map[string][]*regexp.Regexp{}
	entry := regexp.MustCompile(`(?m)^    \["([a-z]+)", `)
	marks := entry.FindAllStringSubmatchIndex(js, -1)
	for n, m := range marks {
		end := len(js)
		if n+1 < len(marks) {
			end = marks[n+1][0]
		}
		body, kind := js[m[1]:end], js[m[2]:m[3]]
		// Each pattern is between two slashes. One inside [...] or after a \ is part of it.
		for at := 0; at < len(body); at++ {
			if strings.HasPrefix(body[at:], "//") {
				for at < len(body) && body[at] != '\n' {
					at++
				}
				continue
			}
			if body[at] != '/' {
				if body[at] == '"' { // a string, such as the "|" they are joined with
					at++
					for at < len(body) && body[at] != '"' {
						at++
					}
				}
				continue
			}
			from, class := at+1, false
			for at++; at < len(body) && (class || body[at] != '/'); at++ {
				switch body[at] {
				case '\\':
					at++
				case '[':
					class = true
				case ']':
					class = false
				}
			}
			rx, err := regexp.Compile(strings.ReplaceAll(body[from:at], `\/`, "/"))
			if err != nil {
				t.Fatalf("a pattern of %s could not be read here: %v", kind, err)
			}
			out[kind] = append(out[kind], rx)
		}
	}
	if len(out) < 5 {
		t.Fatalf("only %d kinds were found in worker.js", len(out))
	}
	return out
}

// kindOf is what the site would make of a path.
func kindOf(site map[string][]*regexp.Regexp, path string) string {
	p := strings.ToLower(strings.TrimPrefix(path, `C:\`))
	name := baseName(p)
	switch {
	case strings.HasPrefix(path, livePrefix):
		if name == "files.csv" { // the script's list of files, read like the file table
			return "index"
		}
		if strings.HasSuffix(name, ".csv") {
			return "live"
		}
		return ""
	case name == "$mft":
		return "index"
	case name == "$j", name == "$usnjrnl:$j":
		return "journal"
	case strings.HasSuffix(name, ".pf"):
		return "prefetch"
	case regexp.MustCompile(`^\$i[a-z0-9]{6}`).MatchString(name):
		return "bin"
	}
	for k, list := range site {
		for _, rx := range list {
			if rx.MatchString(p) {
				return k
			}
		}
	}
	return ""
}

// TestCatalogueKinds checks the kind of every item against the website's own
// patterns: what it says the site reads, the site must recognise.
func TestCatalogueKinds(t *testing.T) {
	site := siteKinds(t)
	if site == nil {
		t.Skip("the website is not here")
	}
	examples := func(w string) []string {
		var out []string
		for _, last := range []string{"a1", "a1.lnk", "abc123", "a1.log", "access.log"} {
			s := strings.ReplaceAll(w, "**", `x\`+last)
			if i := strings.LastIndexByte(s, '*'); i > strings.LastIndexByte(s, '\\') {
				s = s[:i] + last + s[i+1:]
			}
			out = append(out, strings.ReplaceAll(s, "*", "a1"))
		}
		return out
	}
	for _, g := range catalogue() {
		for _, it := range g.Items {
			got := map[string]bool{}
			for _, w := range it.Where {
				if it.Kind == "" {
					got[kindOf(site, examples(w)[0])] = true
					continue
				}
				for _, e := range examples(w) {
					got[kindOf(site, e)] = true
				}
			}
			if !got[it.Kind] {
				t.Errorf("%s is said to be %q, and the site makes it %v", it.ID, it.Kind, got)
			}
			if it.Kind == "" && len(got) > 1 {
				t.Errorf("%s is said not to be read, and the site makes it %v", it.ID, got)
			}
		}
	}
}

// between returns the text between two marker lines, and where it is.
func between(t *testing.T, text, start, end string) (from, to int) {
	t.Helper()
	from = strings.Index(text, start+"\n")
	to = strings.Index(text, end+"\n")
	if from < 0 || to < from || strings.Count(text, start+"\n") != 1 {
		t.Fatalf("the lines %q and %q are not there once", start, end)
	}
	return from + len(start) + 1, to
}

// TestShared: the script is one file, so it holds copies of what both tools
// share, and the README has a table made from targets.json. Each copy must be
// the same as its source. "go test -run TestShared -update" writes them again.
func TestShared(t *testing.T) {
	save := func(name, text string) {
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	script := readLF(t, "Collect-Trawl.ps1")
	for _, name := range []string{"targets.json", "persist.json", "banner.txt"} {
		from, to := between(t, script, "#>>> "+name, "#<<< "+name)
		had := script[from:to]
		first := had[:strings.IndexByte(had, '\n')+1] // $script:Name = @'
		want := first + strings.TrimRight(readLF(t, name), "\n") + "\n'@\n"
		if strings.Contains(want[len(first):len(want)-3], "\n'@") {
			t.Fatalf("%s has a line that would end the text in the script", name)
		}
		if had == want {
			continue
		}
		if !*update {
			t.Errorf("Collect-Trawl.ps1 has an old copy of %s: run go test -run TestShared -update", name)
			continue
		}
		script = script[:from] + want + script[to:]
		save("Collect-Trawl.ps1", script)
	}
	readme := readLF(t, "README.md")
	from, to := between(t, readme, "<!-- made from targets.json: start -->", "<!-- made from targets.json: end -->")
	if want := readmeTable(); readme[from:to] != want {
		if !*update {
			t.Error("the table in README.md is old: run go test -run TestShared -update")
		} else {
			save("README.md", readme[:from]+want+readme[to:])
		}
	}
}

// readmeTable is "What it picks up" in the README.
func readmeTable() string {
	scriptSwitch := map[string]string{switchSecrets: "-IncludeSecrets", switchSettings: "-IncludeToolSettings", switchScreens: "-IncludeScreens"}
	var b strings.Builder
	for _, g := range catalogue() {
		fmt.Fprintf(&b, "\n### %s\n\n%s\n\n| What | Where | Why |\n| --- | --- | --- |\n", g.Name, g.Question)
		for _, it := range g.Items {
			what := it.Name
			switch it.Tools {
			case "program":
				what += " (program only)"
			case "script":
				what += " (script only)"
			}
			if it.Server {
				what += " (servers)"
			}
			if it.Switch != "" {
				what += fmt.Sprintf(" **only with `%s` or `%s`**", it.Switch, scriptSwitch[it.Switch])
			}
			var where []string
			for i, w := range it.Where {
				if i == 3 && len(it.Where) > 4 {
					where = append(where, fmt.Sprintf("and %d more", len(it.Where)-3))
					break
				}
				where = append(where, "`"+strings.ReplaceAll(w, "|", `\|`)+"`")
			}
			fmt.Fprintf(&b, "| %s | %s | %s |\n", what, strings.Join(where, "<br>"), it.Why)
		}
	}
	b.WriteString("\n")
	return b.String()
}

func TestList(t *testing.T) {
	var b strings.Builder
	writeList(&b, catalogue())
	out := strings.ToLower(b.String())
	for _, g := range catalogue() {
		if !strings.Contains(out, strings.ToLower(g.Name)) || !strings.Contains(out, strings.ToLower(g.Question)) {
			t.Errorf("-list leaves out the group %s", g.Name)
		}
		for _, it := range g.Items {
			if !strings.Contains(out, strings.ToLower(it.Name)) {
				t.Errorf("-list leaves out %s", it.Name)
			}
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if len(line) > 200 {
			t.Errorf("a line of -list is %d characters long: %s", len(line), line[:80])
		}
	}
}

// TestLookedPersist: what is said about the check when it was left out.
func TestLookedPersist(t *testing.T) {
	for _, c := range []struct {
		opt  Options
		want string
	}{{Options{Persist: false, Live: true}, "-persist=false"}, {Options{Persist: false}, "-persist=false"}, {Options{Persist: true}, ""}} {
		m := &Manifest{}
		fillLooked(m, c.opt, map[string]*Looked{})
		found := false
		for _, l := range m.Looked {
			if l.ID == persistID {
				found = true
				if l.Skipped != c.want {
					t.Errorf("%+v: %q, want %q", c.opt, l.Skipped, c.want)
				}
			}
		}
		if !found {
			t.Error("the check is not in what was looked for")
		}
	}
}
