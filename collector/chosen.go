package main

// chosen.go: files that are chosen by their age and size as well as by where
// they are: web server logs, which can be enormous, and small text and script
// files in folders where such files are unusual.

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"time"
)

func notThere(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// candidate is a file that could be taken.
type candidate struct {
	drive, rel string
	size       int64
	mod        time.Time
	script     bool
	t          *Target
}

// gather adds the files that match a pattern on the drive being read. pick says
// whether a file of this path is wanted at all, before it is opened.
func (c *Collector) gather(list *[]candidate, t *Target, pattern string, pick func(rel string) bool) {
	c.dirs = 0
	c.look(t.ID)
	c.expand("", splitPath(pattern), true, func(rel string) error {
		key := c.Drive + "/" + strings.ToLower(rel)
		if c.tried[key] || (pick != nil && !pick(rel)) {
			return nil
		}
		// Opened to ask its size and age: what a folder says of a file that is
		// still being written can be hours old.
		fd, err := c.Src.Open(rel)
		if err != nil {
			if !notThere(err) {
				c.mark(key)
				c.now.Found++
				c.Arch.Man.AddError("open", c.Drive+`:\`+rel, shortError(err))
			}
			return nil
		}
		defer fd.Close()
		c.mark(key)
		*list = append(*list, candidate{drive: c.Drive, rel: rel, size: fd.Size, mod: fd.ModTime, script: scriptEndings[ending(baseName(rel))], t: t})
		return nil
	})
}

// limits is what a set of candidates is cut down to, and how each is explained.
type limits struct {
	oldest          time.Time // older ones are left; zero is no limit
	each, total     int64     // bytes; 0 is no limit
	old, big, spent string    // the reasons, for collection.json
}

// take collects candidates, scripts first and then the newest, until the limits
// are reached. What is left is noted by folder.
func (c *Collector) take(list []candidate, l limits) error {
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].script != list[j].script {
			return list[i].script
		}
		return list[i].mod.After(list[j].mod)
	})
	left := map[string][]candidate{} // by reason and folder
	var order []string
	leave := func(f candidate, reason string) {
		c.look(f.t.ID).Found++
		key := reason + "\x00" + f.drive + "\x00" + strings.ToLower(folderOf(f.rel))
		if left[key] == nil {
			order = append(order, key)
		}
		left[key] = append(left[key], f)
	}
	start := c.Bytes
	for _, f := range list {
		f := f
		switch {
		case l.each > 0 && f.size > l.each:
			leave(f, l.big)
		case !l.oldest.IsZero() && !f.mod.IsZero() && f.mod.Before(l.oldest):
			leave(f, l.old)
		case l.total > 0 && c.Bytes-start+f.size > l.total:
			leave(f, l.spent)
		default:
			err := c.on(f.drive, func() error {
				delete(c.tried, c.Drive+"/"+strings.ToLower(f.rel)) // it was only looked at until now
				c.look(f.t.ID)
				return c.collectOne(f.rel, true, f.t)
			})
			if err != nil {
				return err
			}
		}
	}
	man := c.Arch.Man
	for _, key := range order {
		files := left[key]
		reason := strings.SplitN(key, "\x00", 2)[0]
		if len(files) <= 5 {
			for _, f := range files {
				man.NotCollected = append(man.NotCollected, NotCollected{Source: f.drive + `:\` + f.rel, Reason: fmt.Sprintf("%s; %s", humanBytes(f.size), reason)})
			}
			continue
		}
		var size int64
		for _, f := range files {
			size += f.size
		}
		man.NotCollected = append(man.NotCollected, NotCollected{
			Source: strings.TrimRight(files[0].drive+`:\`+folderOf(files[0].rel), `\`) + `\`,
			Reason: fmt.Sprintf("%d files here, %s together; %s", len(files), humanBytes(size), reason),
		})
	}
	return nil
}

// reportChosen prints a line for each of these items that something came of.
func (c *Collector) reportChosen(targets []Target) {
	for _, t := range targets {
		if l := c.Seen[t.ID]; l != nil && l.Found > 0 {
			line := fmt.Sprintf("%-44s %s, %s", t.Label+":", plural(l.Copied, "file"), humanBytes(l.Bytes))
			if l.Found > l.Copied {
				line += fmt.Sprintf(", %d left out (see notCollected in collection.json)", l.Found-l.Copied)
			}
			c.logf("%s", line)
		}
	}
}

// collectWebLogs takes the logs of web servers: from the usual folders and from
// the ones their settings name, the newest first.
func (c *Collector) collectWebLogs(targets []Target) error {
	if len(targets) == 0 {
		return nil
	}
	var list []candidate
	byID := map[string]*Target{}
	for i := range targets {
		t := &targets[i]
		byID[t.ID] = t
		for _, it := range t.Items {
			c.gather(&list, t, it.Pattern, nil)
		}
	}
	c.now = nil
	told := map[string]bool{}
	for _, n := range c.namedLogs() {
		t := byID[n.item]
		if t == nil {
			continue
		}
		drive, rel, err := c.place(n.pattern)
		if err != nil {
			if !told[n.path] {
				told[n.path] = true
				c.Arch.Man.NotCollected = append(c.Arch.Man.NotCollected, NotCollected{Source: n.path, Reason: "web logs, named in " + n.by + "; " + err.Error()})
				c.look(n.item).Unreadable++
			}
			continue
		}
		c.on(drive, func() error { c.gather(&list, t, rel, nil); return nil })
	}
	o := c.Options
	l := limits{total: o.WebMax,
		old:   fmt.Sprintf("web logs last written more than %d days before this run; -web-days takes older ones", int(o.WebAge/(24*time.Hour))),
		spent: fmt.Sprintf("over the %s for all web logs together, newest first; -web-max-mb takes more", humanBytes(o.WebMax))}
	if o.WebAge > 0 {
		l.oldest = c.Arch.start.Add(-o.WebAge)
	}
	if err := c.take(list, l); err != nil {
		return err
	}
	c.reportChosen(targets)
	return nil
}

// ---------------------------------------------------------------------------
// Strange places
// ---------------------------------------------------------------------------

// scriptEndings are files that do something when opened; textEndings are what
// people and tools write down. Between them they are what is worth a look in a
// folder where neither belongs.
var (
	scriptEndings = endings(".ps1 .psm1 .bat .cmd .vbs .js .hta .py .sh")
	textEndings   = endings(".txt .log .csv .json .xml .ini")

	// A name like this is a sign of what is inside. The file is named, never opened.
	secretName = regexp.MustCompile(`(?i)passw|passphrase|pwd|credential|creds|secret|logins?\.|id_(?:rsa|dsa|ecdsa|ed25519)|\.(?:kdbx?|pem|ppk|pfx|p12|key|rdg)$|(?:private|api|access|recovery|licen[cs]e)[ _.-]?key|token|wallet|seed[ _.-]?phrase|mnemonic|cookies|unattend|sysprep`)

	// Folders this tool, or the script, made for an earlier collection.
	ownFolder = regexp.MustCompile(`_\d{8}-\d{6}Z(?:-\d+)?\\`)
)

func endings(s string) map[string]bool {
	m := map[string]bool{}
	for _, e := range strings.Fields(s) {
		m[e] = true
	}
	return m
}

// strangeFile says whether a file in a strange place is one to take, and
// whether its name says it should be left alone.
func strangeFile(item, rel string) (take, secret bool) {
	name := strings.ToLower(baseName(rel))
	switch {
	case strings.HasPrefix(name, "__psscriptpolicytest_"): // PowerShell makes and removes these itself
		return false, false
	case name == "desktop.ini", strings.HasPrefix(name, "$r"), strings.HasPrefix(name, "$i"):
		return false, false
	case ownFolder.MatchString(rel):
		return false, false
	}
	// A password safe or a key is worth naming whatever its ending.
	script := scriptEndings[ending(name)]
	if secretName.MatchString(name) && (script || item == "strange-files") {
		return true, true
	}
	return script || (item == "strange-files" && textEndings[ending(name)]), false
}

// collectStrange takes small text and script files from folders where they are
// unusual.
func (c *Collector) collectStrange(targets []Target) error {
	if len(targets) == 0 {
		return nil
	}
	var list []candidate
	for i := range targets {
		t := &targets[i]
		for _, it := range t.Items {
			c.gather(&list, t, it.Pattern, func(rel string) bool {
				take, secret := strangeFile(t.ID, rel)
				if take && secret {
					c.mark(c.Drive + "/" + strings.ToLower(rel))
					c.now.Found++
					c.leave(rel, "its name suggests that it holds a password or a key, so it was not opened")
				}
				return take && !secret
			})
		}
	}
	err := c.take(list, limits{each: maxStrangeBytes, total: maxStrangeTotal,
		big:   "larger than the " + humanBytes(maxStrangeBytes) + " taken of one file from an unusual folder",
		spent: "over the " + humanBytes(maxStrangeTotal) + " for all files from unusual folders together"})
	if err != nil {
		return err
	}
	c.reportChosen(targets)
	return nil
}

// collectTranscripts looks in the folder that policy sends PowerShell
// transcripts to, which can be anywhere.
func (c *Collector) collectTranscripts(t *Target) error {
	drive, rel, err := c.place(c.Transcripts)
	if err != nil {
		c.Arch.Man.NotCollected = append(c.Arch.Man.NotCollected, NotCollected{Source: c.Transcripts, Reason: "the folder PowerShell transcripts go to by policy; " + err.Error()})
		c.now.Unreadable++
		return nil
	}
	return c.on(drive, func() error {
		for _, p := range []string{`PowerShell_transcript*.txt`, `*\PowerShell_transcript*.txt`} {
			if err := c.expand("", splitPath(rel+`\`+p), true, func(rel string) error { return c.collectOne(rel, true, t) }); err != nil {
				return err
			}
		}
		return nil
	})
}
