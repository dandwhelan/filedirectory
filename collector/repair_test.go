package main

// repair_test.go: what happens when part of the volume, or a time, is damaged.

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// flakyReader is a volume on which some reads fail or come back torn.
type flakyReader struct {
	b     []byte
	bad   func(off, end int64) bool        // the read fails
	patch func(off int64, p []byte, n int) // changes what the nth read gives
	n     int
}

func (f *flakyReader) ReadAt(p []byte, off int64) (int, error) {
	if f.bad != nil && f.bad(off, off+int64(len(p))) {
		return 0, errors.New("data error (cyclic redundancy check)")
	}
	n, err := bytes.NewReader(f.b).ReadAt(p, off)
	if f.patch != nil {
		f.patch(off, p, f.n)
	}
	f.n++
	return n, err
}

func TestRecord0IsReadAgainWhenTorn(t *testing.T) {
	ti := buildImage(false)
	torn := 0
	r := &flakyReader{b: ti.img, patch: func(off int64, p []byte, _ int) {
		if off == 4*tCS && torn < recordReadRetries-1 {
			torn++
			p[510] ^= 0xFF
		}
	}}
	v, err := OpenVolume(r)
	if err != nil || torn != recordReadRetries-1 || v.MirrorUsed != "" {
		t.Fatalf("torn %d times: %v", torn, err)
	}
}

func TestRecord0ComesFromTheMirror(t *testing.T) {
	for name, damage := range map[string]func(b []byte){
		"torn":              func(b []byte) { b[510] ^= 0xFF },
		"not a FILE record": func(b []byte) { copy(b, "BAAD") },
	} {
		ti := buildImage(false)
		rec0 := ti.img[4*tCS : 4*tCS+tRS]
		copy(ti.img[128*tCS:], rec0)
		damage(rec0)
		v, err := OpenVolume(bytes.NewReader(ti.img))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if v.MirrorUsed == "" || v.MFTSize() != tMFTRecs*tRS {
			t.Errorf("%s: mirror %q, size %d", name, v.MirrorUsed, v.MFTSize())
		}
		// $MFT itself is still streamed as it lies on the disk, damage and all.
		if got, err := io.ReadAll(v.MFTReader(nil)); err != nil || !bytes.Equal(got, ti.mftBytes()) {
			t.Errorf("%s: $MFT stream differs: %v", name, err)
		}
	}
	// A cluster number outside the volume must not be followed.
	ti := buildImage(false)
	put64(ti.img[0x38:], tClusters)
	ti.img[4*tCS+510] ^= 0xFF
	if _, err := OpenVolume(bytes.NewReader(ti.img)); err == nil {
		t.Error("mirror outside the volume: expected an error")
	}
}

func TestUnreadableRecordsAreZeros(t *testing.T) {
	ti := buildImage(false)
	r := &flakyReader{b: ti.img}
	v, err := OpenVolume(r)
	if err != nil {
		t.Fatal(err)
	}
	gone := int64(ti.recOffset(tJrnl)) // the record of $UsnJrnl
	r.bad = func(off, end int64) bool { return off < gone+tRS && end > gone }
	ix := NewIndex()
	mr := v.MFTReader(ix)
	got, err := io.ReadAll(mr)
	ix.Finish()
	if err != nil {
		t.Fatal(err)
	}
	want := ti.mftBytes()
	zero(want[tJrnl*tRS : (tJrnl+1)*tRS])
	if !bytes.Equal(got, want) {
		t.Error("every record but the bad one should be as it is on the disk, in its own place")
	}
	if mr.Bad != 1 || !ix.Incomplete {
		t.Errorf("bad %d, incomplete %v", mr.Bad, ix.Incomplete)
	}
	if msg := ix.noJournal(); !strings.Contains(msg, "not found in the index") || strings.Contains(msg, "has no change journal") {
		t.Errorf("journal: %q", msg)
	}
	if _, err := (&rawSource{vol: v, ix: ix}).Open(`Windows\nothing.here`); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Errorf("a name missing from an incomplete index: %v", err)
	}
	if msg := NewIndex().noJournal(); msg != "this volume has no change journal" {
		t.Errorf("complete index: %q", msg)
	}
}

// TestDeadDiskIsGivenUpOn: a disk that stops answering must not be asked for
// every one of millions of records.
func TestDeadDiskIsGivenUpOn(t *testing.T) {
	const records = 3 * maxBadRecordsInARow
	r := &flakyReader{b: make([]byte, 512), bad: func(off, end int64) bool { return true }}
	v := &Volume{r: r, Boot: &BootSector{ClusterSize: tCS, RecordSize: tRS}, mftRecords: records}
	clusters := uint64(records * tRS / tCS)
	v.mft = &Stream{vol: v, runs: []Run{{LCN: 1, Length: clusters}}, starts: []uint64{0}, clusters: clusters, size: records * tRS, init: records * tRS}
	mr := v.MFTReader(nil)
	if _, err := io.Copy(io.Discard, mr); err == nil {
		t.Error("expected an error")
	}
	if mr.Bad != maxBadRecordsInARow {
		t.Errorf("gave up after %d records, want %d", mr.Bad, maxBadRecordsInARow)
	}
}

// TestReparseAttributeIsRefused: the flag in $FILE_NAME is clear, as it is on
// a real volume when the reparse point was added later.
func TestReparseAttributeIsRefused(t *testing.T) {
	ti := buildImage(false)
	ti.put(18, newRec(18, recFlagInUse, 0).
		resident(attrFileName, "", fileNameValue(tWin, "sparse.bin", 1, 0)).
		nonRes(attrData, "", attrFlagSparse, 0, 4, []Run{{Sparse: true, Length: 5}}, 5*tCS, 5*tCS, 5*tCS).
		resident(attrReparsePoint, "", make([]byte, 24)).done())
	v, ix := openTestVolume(t, ti)
	if _, err := (&rawSource{vol: v, ix: ix}).Open(`Windows\sparse.bin`); !errors.Is(err, errReparse) {
		t.Errorf("got %v, want errReparse", err)
	}
}

func TestNamesWithAColonAreRefused(t *testing.T) {
	for _, bad := range []string{"C:/x", "C/a:b", "C/x:stream"} {
		if _, err := cleanZipName(bad); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
	ti := buildImage(false)
	ti.put(19, newRec(19, recFlagInUse, 0).
		resident(attrFileName, "", fileNameValue(tWin, "D:evil", 1, 0)).
		resident(attrData, "", []byte("x")).done())
	_, ix := openTestVolume(t, ti)
	if ix.BadNames != 1 {
		t.Errorf("BadNames = %d, want 1", ix.BadNames)
	}
}

// TestManifestKeepsRealTimes: the zip format cannot hold every date; the
// manifest must give the real one, or none, and never the stand-in.
func TestManifestKeepsRealTimes(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 6, 0, time.UTC)
	man := NewManifest("H", start, false)
	var out bytes.Buffer
	arch := NewArchive(&out, man, start)
	cases := []struct {
		name, want string
		mod        time.Time
		inZip      time.Time
	}{
		{"C/1979", "1979-05-06T07:08:09Z", time.Date(1979, 5, 6, 7, 8, 9, 0, time.UTC), start},
		{"C/1601", "1601-06-01T00:00:00Z", time.Date(1601, 6, 1, 0, 0, 0, 0, time.UTC), start},
		{"C/2200", "2200-01-01T00:00:00Z", time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC), start},
		{"C/2021", "2021-03-04T05:06:08.1234567Z", time.Date(2021, 3, 4, 5, 6, 8, 123456700, time.UTC), time.Date(2021, 3, 4, 5, 6, 8, 0, time.UTC)},
		{"C/none", "", time.Time{}, start},
	}
	for _, c := range cases {
		if _, err := arch.AddFile(c.name, "x", methodCopy, "", c.mod, 0, strings.NewReader("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := arch.Close(start); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range cases {
		if got := man.Files[i].ModifiedUTC; got != c.want {
			t.Errorf("%s: manifest says %q, want %q", c.name, got, c.want)
		}
		if got := zr.File[i].Modified.UTC(); !got.Equal(c.inZip) {
			t.Errorf("%s: zip says %v, want %v", c.name, got, c.inZip)
		}
	}
	if js, _ := json.Marshal(man.Files[4]); strings.Contains(string(js), "modifiedUtc") {
		t.Errorf("an unknown time should be left out: %s", js)
	}
}
