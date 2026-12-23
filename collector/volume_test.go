package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand"
	"sort"
	"strings"
	"testing"
	"time"
)

// sectorReader behaves like a raw Windows volume handle: it refuses any read
// that does not start and end on a sector boundary, or that runs off the end.
type sectorReader struct {
	b      []byte
	sector int64
	reads  int
}

func (s *sectorReader) ReadAt(p []byte, off int64) (int, error) {
	s.reads++
	if off%s.sector != 0 || int64(len(p))%s.sector != 0 {
		return 0, fmt.Errorf("unaligned read: offset %d, length %d", off, len(p))
	}
	if off < 0 || off+int64(len(p)) > int64(len(s.b)) {
		return 0, errors.New("read past the end of the volume")
	}
	copy(p, s.b[off:])
	return len(p), nil
}

// openTestVolume opens the image through the same aligned reader the Windows
// build puts in front of the volume handle.
func openTestVolume(t *testing.T, ti *testImage) (*Volume, *Index) {
	t.Helper()
	ar := &alignedReaderAt{r: &sectorReader{b: ti.img, sector: tBPS}, align: 4096}
	v, err := OpenVolume(ar)
	if err != nil {
		t.Fatalf("OpenVolume: %v", err)
	}
	ar.align = int64(v.Boot.BytesPerSector)
	ix := NewIndex()
	var mft bytes.Buffer
	if _, err := io.Copy(&mft, v.MFTReader(ix)); err != nil {
		t.Fatalf("streaming $MFT: %v", err)
	}
	ix.Finish()
	if !bytes.Equal(mft.Bytes(), ti.mftBytes()) {
		t.Fatalf("$MFT stream differs from the records on the volume (%d bytes read, %d expected)", mft.Len(), len(ti.mftBytes()))
	}
	return v, ix
}

func TestVolumeEndToEnd(t *testing.T) {
	for _, variant := range []struct {
		name     string
		attrList bool
	}{{"mft run list in record 0", false}, {"mft run list continued through an attribute list", true}} {
		t.Run(variant.name, func(t *testing.T) {
			ti := buildImage(variant.attrList)
			v, ix := openTestVolume(t, ti)

			if v.MFTSize() != tMFTRecs*tRS || v.MFTRecords() != tMFTRecs {
				t.Errorf("$MFT: %d bytes, %d records", v.MFTSize(), v.MFTRecords())
			}
			wantInUse := uint64(12)
			if variant.attrList {
				wantInUse = 13 // plus the $MFT's own extension record
			}
			if ix.InUse != wantInUse || ix.Torn != 1 {
				t.Errorf("index saw %d records in use and %d torn, want %d and 1", ix.InUse, ix.Torn, wantInUse)
			}

			// Paths resolve from the root down, ignoring case.
			for path, want := range map[string]uint64{
				`Windows`:                17 - 1,
				`windows\FRAG.BIN`:       17,
				`Windows\sparse.bin`:     18,
				`Windows/Small File.txt`: 19,
				`$Extend\$UsnJrnl`:       tJrnl,
				`$MFT`:                   0,
			} {
				rec, _, err := ix.Lookup(path)
				if err != nil || rec != want {
					t.Errorf("Lookup(%q) = %d, %v; want %d", path, rec, err, want)
				}
			}
			for _, path := range []string{
				`Windows\deleted.txt`,  // record not in use
				`Windows\torn.txt`,     // record failed its fixups
				`Windows\SMALLF~1.TXT`, // 8.3 names are not indexed
				`Windows\nothing.here`,
				`Nowhere\frag.bin`,
				`Windows\frag.bin\x`, // a file is not a folder
			} {
				if _, _, err := ix.Lookup(path); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("Lookup(%q): got %v, want not-exist", path, err)
				}
			}

			// Every kind of file content, through the raw source.
			src := &rawSource{vol: v, ix: ix}
			for path, want := range ti.want {
				fd, err := src.Open(path)
				if err != nil {
					t.Errorf("Open(%q): %v", path, err)
					continue
				}
				got, err := io.ReadAll(fd.R)
				if err != nil {
					t.Errorf("reading %q: %v", path, err)
				}
				if !bytes.Equal(got, want) {
					t.Errorf("%q: read %d bytes that differ from the %d expected", path, len(got), len(want))
				}
				if fd.Size != int64(len(want)) || fd.Method != methodRaw {
					t.Errorf("%q: size %d, method %q", path, fd.Size, fd.Method)
				}
			}
			if fd, err := src.Open(`Windows\frag.bin`); err != nil || fd.ModTime.Year() != 2024 {
				t.Errorf("modified time from $STANDARD_INFORMATION: %v, %v", fd, err)
			}

			// Odd offsets and lengths, across run boundaries.
			f, err := v.LoadFile(17)
			if err != nil {
				t.Fatal(err)
			}
			st, err := v.OpenAttr(f, attrData, "")
			if err != nil {
				t.Fatal(err)
			}
			frag := ti.want[`Windows\frag.bin`]
			rng := rand.New(rand.NewSource(3))
			for i := 0; i < 300; i++ {
				off := rng.Intn(len(frag))
				n := 1 + rng.Intn(9000)
				buf := make([]byte, n)
				got, err := st.ReadAt(buf, int64(off))
				want := frag[off:]
				if len(want) > n {
					want = want[:n]
				}
				if got != len(want) || !bytes.Equal(buf[:got], want) {
					t.Fatalf("ReadAt(%d bytes at %d): got %d bytes, err %v", n, off, got, err)
				}
				if (got < n) != (err == io.EOF) {
					t.Fatalf("ReadAt(%d bytes at %d): got %d bytes with err %v", n, off, got, err)
				}
			}
			if _, err := st.ReadAt(make([]byte, 1), st.Size()); err != io.EOF {
				t.Errorf("read at the end: %v", err)
			}
			if _, err := st.ReadAt(make([]byte, 1), -1); err == nil {
				t.Error("negative offset: expected an error")
			}

			// The journal: a named stream, reached through a non-resident
			// attribute list, in two extension records, with a sparse start.
			jf, err := v.LoadFile(tJrnl)
			if err != nil {
				t.Fatal(err)
			}
			j, err := v.OpenAttr(jf, attrData, "$J")
			if err != nil {
				t.Fatalf("opening $J: %v", err)
			}
			if j.LeadingSparseBytes() != ti.jSkip || j.Size() != ti.jSkip+int64(len(ti.jData)) {
				t.Errorf("$J: %d leading sparse bytes, size %d", j.LeadingSparseBytes(), j.Size())
			}
			got, err := io.ReadAll(io.NewSectionReader(j, j.LeadingSparseBytes(), j.Size()-j.LeadingSparseBytes()))
			if err != nil || !bytes.Equal(got, ti.jData) {
				t.Errorf("$J records: %d bytes, err %v", len(got), err)
			}
			head := make([]byte, ti.jSkip)
			if _, err := j.ReadAt(head, 0); err != nil || !bytes.Equal(head, make([]byte, ti.jSkip)) {
				t.Errorf("$J sparse start should read as zeros: %v", err)
			}
			if m, err := v.OpenAttr(jf, attrData, "$Max"); err != nil || m.Size() != 32 {
				t.Errorf("$Max: %v", err)
			}
			if _, err := v.OpenAttr(jf, attrData, ""); !errors.Is(err, errNoAttr) {
				t.Errorf("$UsnJrnl has no unnamed stream: got %v", err)
			}

			// Refusals.
			if _, err := src.Open(`Windows\comp.bin`); !errors.Is(err, ErrCompressed) {
				t.Errorf("compressed file: got %v, want ErrCompressed", err)
			}
			if _, err := src.Open(`Windows`); err == nil {
				t.Error("opening a folder as a file: expected an error")
			}
			if _, err := v.LoadFile(21); err == nil {
				t.Error("an extension record is not a file: expected an error")
			}
			if _, err := v.LoadFile(14); err == nil {
				t.Error("a record that is not in use: expected an error")
			}
			if _, _, err := v.ReadRecord(23); !errors.Is(err, errTornRecord) {
				t.Errorf("torn record: got %v", err)
			}
			if _, _, err := v.ReadRecord(tMFTRecs); err == nil {
				t.Error("record past the end of $MFT: expected an error")
			}

			// Folder listings from the index.
			ents, err := src.ReadDir(`Windows`)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, e := range ents {
				names = append(names, e.Name)
			}
			if got := strings.Join(names, "|"); got != "Small File.txt|comp.bin|frag.bin|sparse.bin|vdl.bin" {
				t.Errorf("ReadDir(Windows) = %s", got)
			}
			root, err := src.ReadDir(``)
			if err != nil || len(root) != 3 {
				t.Errorf("ReadDir(root) = %+v, %v", root, err)
			}
		})
	}
}

// TestEncryptedIsRefused changes one flag in the image: the same file, now
// marked EFS-encrypted, must not be read.
func TestEncryptedIsRefused(t *testing.T) {
	ti := buildImage(false)
	ti.put(17, newRec(17, recFlagInUse, 0).
		resident(attrFileName, "", fileNameValue(tWin, "frag.bin", 1, 0)).
		nonRes(attrData, "", attrFlagEncrypted, 0, 0, []Run{{LCN: 60, Length: 1}}, tCS, 100, 100).done())
	v, ix := openTestVolume(t, ti)
	if _, err := (&rawSource{vol: v, ix: ix}).Open(`Windows\frag.bin`); !errors.Is(err, ErrEncrypted) {
		t.Errorf("got %v, want ErrEncrypted", err)
	}
}

// TestBadRunListsAreRefused: a run list that disagrees with itself or with
// the volume must be an error, not a guess.
func TestBadRunListsAreRefused(t *testing.T) {
	cases := map[string]func(r *recB){
		"run outside the volume": func(r *recB) {
			r.nonRes(attrData, "", 0, 0, 0, []Run{{LCN: tClusters, Length: 1}}, tCS, tCS, tCS)
		},
		"run ends outside the volume": func(r *recB) {
			r.nonRes(attrData, "", 0, 0, 9, []Run{{LCN: tClusters - 2, Length: 10}}, 10*tCS, 10*tCS, 10*tCS)
		},
		"size larger than the runs": func(r *recB) {
			r.nonRes(attrData, "", 0, 0, 0, []Run{{LCN: 60, Length: 1}}, tCS, 5*tCS, 5*tCS)
		},
		"header disagrees about the last cluster": func(r *recB) {
			r.nonRes(attrData, "", 0, 0, 7, []Run{{LCN: 60, Length: 2}}, 2*tCS, 2*tCS, 2*tCS)
		},
		"does not start at the beginning": func(r *recB) {
			r.nonRes(attrData, "", 0, 3, 4, []Run{{LCN: 60, Length: 2}}, 2*tCS, 2*tCS, 2*tCS)
		},
		"gap between pieces": func(r *recB) {
			r.nonRes(attrData, "", 0, 0, 0, []Run{{LCN: 60, Length: 1}}, 3*tCS, 3*tCS, 3*tCS)
			r.nonRes(attrData, "", 0, 2, 2, []Run{{LCN: 62, Length: 1}}, 0, 0, 0)
		},
	}
	for name, add := range cases {
		ti := buildImage(false)
		r := newRec(17, recFlagInUse, 0).resident(attrFileName, "", fileNameValue(tWin, "frag.bin", 1, 0))
		add(r)
		ti.put(17, r.done())
		v, ix := openTestVolume(t, ti)
		if fd, err := (&rawSource{vol: v, ix: ix}).Open(`Windows\frag.bin`); err == nil {
			t.Errorf("%s: opened without error (size %d)", name, fd.Size)
		}
	}
}

// TestStaleIndexIsNoticed: if a record is reused for another file between
// the scan and the read, the read must fail rather than return the wrong file.
func TestStaleIndexIsNoticed(t *testing.T) {
	ti := buildImage(false)
	v, ix := openTestVolume(t, ti)
	ti.put(19, newRec(19, recFlagInUse, 0).
		resident(attrFileName, "", fileNameValue(tWin, "someone else.txt", 1, 0)).
		resident(attrData, "", []byte("different content")).done())
	if _, err := (&rawSource{vol: v, ix: ix}).Open(`Windows\Small File.txt`); err == nil {
		t.Error("expected an error for a record that now holds another file")
	}
}

func TestExtensionRecordMustBelongToTheFile(t *testing.T) {
	ti := buildImage(false)
	// Record 22 now claims to extend record 17 instead of the journal.
	ti.put(22, newRec(22, recFlagInUse, 17|1<<48).
		nonRes(attrData, "$J", attrFlagSparse, 10, 10, []Run{{LCN: 110, Length: 1}}, 0, 0, 0).done())
	v, _ := openTestVolume(t, ti)
	if _, err := v.LoadFile(tJrnl); err == nil {
		t.Error("expected an error for an extension record that points at another file")
	}
}

func TestOpenVolumeRefusals(t *testing.T) {
	mutate := func(f func(ti *testImage)) error {
		ti := buildImage(false)
		f(ti)
		_, err := OpenVolume(bytes.NewReader(ti.img))
		return err
	}
	if err := mutate(func(ti *testImage) {}); err != nil {
		t.Fatalf("unmodified image: %v", err)
	}
	for name, f := range map[string]func(ti *testImage){
		"record 0 is not a FILE record": func(ti *testImage) { copy(ti.img[4*tCS:], "BAAD") },
		"record 0 is torn":              func(ti *testImage) { ti.img[4*tCS+510] ^= 0xFF },
		"not NTFS":                      func(ti *testImage) { copy(ti.img[3:], "FAT32   ") },
		"$MFT run list has a hole": func(ti *testImage) {
			ti.put(0, newRec(0, recFlagInUse, 0).
				nonRes(attrData, "", 0, 0, 5, []Run{{LCN: 4, Length: 4}, {Sparse: true, Length: 2}}, 6*tCS, 6*tCS, 6*tCS).done())
		},
		"$MFT has no data": func(ti *testImage) {
			ti.put(0, newRec(0, recFlagInUse, 0).resident(attrFileName, "", fileNameValue(5, "$MFT", 3, 0)).done())
		},
	} {
		if err := mutate(f); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, err := OpenVolume(bytes.NewReader(make([]byte, 100))); err == nil {
		t.Error("a 100-byte volume: expected an error")
	}
}

func TestAlignedReaderAt(t *testing.T) {
	data := pattern(4, 64*512)
	for _, align := range []int64{512, 4096} {
		sr := &sectorReader{b: data, sector: align}
		ar := &alignedReaderAt{r: sr, align: align}
		rng := rand.New(rand.NewSource(align))
		for i := 0; i < 2000; i++ {
			off := rng.Intn(len(data))
			n := rng.Intn(len(data) - off + 1)
			buf := make([]byte, n)
			got, err := ar.ReadAt(buf, int64(off))
			if err != nil || got != n || !bytes.Equal(buf, data[off:off+n]) {
				t.Fatalf("align %d: ReadAt(%d bytes at %d) = %d, %v", align, n, off, got, err)
			}
		}
		if _, err := ar.ReadAt(make([]byte, 10), int64(len(data))-5); err == nil {
			t.Errorf("align %d: read past the end: expected an error", align)
		}
		if _, err := ar.ReadAt(make([]byte, 10), -1); err == nil {
			t.Errorf("align %d: negative offset: expected an error", align)
		}
	}
}

// TestCollectFromRawVolume runs the real collection code over the raw source
// and checks the zip and the manifest it writes.
func TestCollectFromRawVolume(t *testing.T) {
	ti := buildImage(false)
	v, ix := openTestVolume(t, ti)
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	man := NewManifest("TESTHOST", start, true)
	var zipped bytes.Buffer
	arch := NewArchive(&zipped, man, start)

	// $MFT and $J the way main does it.
	if _, err := arch.AddFile("C/$MFT", `C:\$MFT`, methodRaw, "", time.Time{}, 0, v.MFTReader(nil)); err != nil {
		t.Fatal(err)
	}
	jf, _ := v.LoadFile(tJrnl)
	j, err := v.OpenAttr(jf, attrData, "$J")
	if err != nil {
		t.Fatal(err)
	}
	skip := j.LeadingSparseBytes()
	if _, err := arch.AddFile("C/$Extend/$J", `C:\$Extend\$UsnJrnl:$J`, methodRaw, "", jf.Modified(), skip, io.NewSectionReader(j, skip, j.Size()-skip)); err != nil {
		t.Fatal(err)
	}

	c := &Collector{Src: &rawSource{vol: v, ix: ix}, Arch: arch, Drive: "C"}
	err = c.Run([]Target{
		{Label: "everything in Windows", Items: []Item{{Pattern: `Windows\**`}}},
		{Label: "again, must not duplicate", Items: []Item{{Pattern: `Windows\*.bin`}}},
		{Label: "missing but optional", Items: []Item{{Pattern: `Users\*\NTUSER.DAT`, Optional: true}}},
		{Label: "missing and required", Items: []Item{{Pattern: `Windows\System32\config\SYSTEM`}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := arch.Close(start.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	zr, err := zip.NewReader(bytes.NewReader(zipped.Bytes()), int64(zipped.Len()))
	if err != nil {
		t.Fatal(err)
	}
	inZip := map[string][]byte{}
	var names []string
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		inZip[f.Name] = b
		names = append(names, f.Name)
	}
	sort.Strings(names)
	wantNames := "C/$Extend/$J|C/$MFT|C/Windows/Small File.txt|C/Windows/frag.bin|C/Windows/sparse.bin|C/Windows/vdl.bin|collection.json"
	if got := strings.Join(names, "|"); got != wantNames {
		t.Errorf("zip holds\n %s\nwant\n %s", got, wantNames)
	}
	if !bytes.Equal(inZip["C/$MFT"], ti.mftBytes()) {
		t.Error("C/$MFT in the zip is not the $MFT on the volume")
	}
	if !bytes.Equal(inZip["C/$Extend/$J"], ti.jData) {
		t.Error("C/$Extend/$J in the zip is not the journal after its sparse start")
	}
	for path, want := range ti.want {
		if got := inZip["C/"+strings.ReplaceAll(path, `\`, "/")]; !bytes.Equal(got, want) {
			t.Errorf("%s in the zip differs", path)
		}
	}

	var back Manifest
	if err := json.Unmarshal(inZip["collection.json"], &back); err != nil {
		t.Fatalf("collection.json: %v", err)
	}
	if back.Tool != toolName || back.Host != "TESTHOST" || !back.Elevated || back.StartedUTC != "2026-01-02T03:04:05Z" || back.EndedUTC != "2026-01-02T03:05:05Z" {
		t.Errorf("manifest header: %+v", back)
	}
	if len(back.Files) != len(names)-1 {
		t.Errorf("manifest lists %d files, the zip holds %d", len(back.Files), len(names)-1)
	}
	for _, f := range back.Files {
		sum := sha256.Sum256(inZip[f.Path])
		if f.SHA256 != hex.EncodeToString(sum[:]) || f.Size != int64(len(inZip[f.Path])) || f.Method != methodRaw {
			t.Errorf("manifest entry does not match the zip: %+v", f)
		}
		if f.Path == "C/$Extend/$J" && f.SkippedLeadingBytes != ti.jSkip {
			t.Errorf("$J: skippedLeadingBytes = %d, want %d", f.SkippedLeadingBytes, ti.jSkip)
		}
	}
	var msgs []string
	for _, e := range back.Errors {
		msgs = append(msgs, e.Step+" "+e.Target+": "+e.Message)
	}
	all := strings.Join(msgs, "\n")
	if len(back.Errors) != 2 || !strings.Contains(all, `C:\Windows\comp.bin`) || !strings.Contains(all, "NTFS-compressed") ||
		!strings.Contains(all, `C:\Windows\System32\config\SYSTEM: not found`) {
		t.Errorf("manifest errors:\n%s", all)
	}
}

// TestVolumeSurvivesCorruption flips bytes in the boot sector and the MFT of
// a good image and then does everything the collector does. Whatever the
// damage, it must end with errors, not a panic, a hang or a huge allocation.
func TestVolumeSurvivesCorruption(t *testing.T) {
	base := buildImage(true)
	rng := rand.New(rand.NewSource(4))
	mftAreas := [][2]int{{4 * tCS, 8 * tCS}, {40 * tCS, 42 * tCS}, {130 * tCS, 130*tCS + 200}}
	paths := []string{`Windows\frag.bin`, `Windows\sparse.bin`, `Windows\Small File.txt`, `Windows\vdl.bin`, `Windows\comp.bin`, `$MFT`}
	const limit = 1 << 22
	opened := 0
	for i := 0; i < 4000; i++ {
		img := append([]byte(nil), base.img...)
		for k := 0; k < 1+rng.Intn(5); k++ {
			if rng.Intn(10) == 0 {
				img[rng.Intn(0x50)] = byte(rng.Intn(256)) // boot sector fields
				continue
			}
			a := mftAreas[rng.Intn(len(mftAreas))]
			pos := a[0] + rng.Intn(a[1]-a[0])
			// Half the time aim at the start of a record, where the header and
			// the attributes are, rather than anywhere in the area.
			if rng.Intn(2) == 0 && a[1]-a[0] >= tRS {
				pos = a[0] + rng.Intn((a[1]-a[0])/tRS)*tRS + rng.Intn(0x180)
			}
			img[pos] = byte(rng.Intn(256))
		}
		// Half the time, repair the fixups so damage inside a record is
		// actually parsed instead of being caught as a torn record.
		if i%2 == 0 {
			for n := 0; n < tMFTRecs; n++ {
				rec := img[base.recOffset(n) : base.recOffset(n)+tRS]
				if string(rec[0:4]) == "FILE" && le16(rec[4:]) == 0x30 && le16(rec[6:]) == 3 {
					put16(rec[510:], le16(rec[0x30:]))
					put16(rec[1022:], le16(rec[0x30:]))
				}
			}
		}
		v, err := OpenVolume(bytes.NewReader(img))
		if err != nil {
			continue
		}
		opened++
		ix := NewIndex()
		io.Copy(io.Discard, io.LimitReader(v.MFTReader(ix), limit))
		ix.Finish()
		src := &rawSource{vol: v, ix: ix}
		for _, p := range paths {
			if fd, err := src.Open(p); err == nil {
				io.Copy(io.Discard, io.LimitReader(fd.R, limit))
			}
		}
		for _, d := range []string{``, `Windows`, `$Extend`} {
			src.ReadDir(d)
		}
		if rec, _, err := ix.Lookup(`$Extend\$UsnJrnl`); err == nil {
			if f, err := v.LoadFile(rec); err == nil {
				if j, err := v.OpenAttr(f, attrData, "$J"); err == nil {
					skip := j.LeadingSparseBytes()
					io.Copy(io.Discard, io.LimitReader(io.NewSectionReader(j, skip, j.Size()-skip), limit))
				}
			}
		}
		man := NewManifest("H", time.Now(), false)
		c := &Collector{Src: src, Arch: NewArchive(io.Discard, man, time.Now()), Drive: "C"}
		c.Run([]Target{{Label: "all", Items: []Item{{Pattern: `**`}}}})
	}
	if opened < 500 {
		t.Errorf("only %d of the damaged images opened; the test is not reaching the readers", opened)
	}
}
