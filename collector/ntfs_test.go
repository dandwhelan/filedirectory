package main

import (
	"bytes"
	"errors"
	"math/rand"
	"reflect"
	"testing"
)

func TestDecodeRuns(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want []Run
	}{
		{"one run", []byte{0x21, 0x18, 0x34, 0x56, 0x00}, []Run{{LCN: 0x5634, Length: 0x18}}},
		{"empty", []byte{0x00}, nil},
		{"nothing at all", nil, nil},
		{
			// 16 clusters at 256; 4 clusters 16 BEFORE that (offset 0xF0 = -16);
			// an 8-cluster hole; 2 clusters 256 after the last real run.
			"negative offset and sparse",
			[]byte{
				0x31, 0x10, 0x00, 0x01, 0x00,
				0x11, 0x04, 0xF0,
				0x01, 0x08,
				0x21, 0x02, 0x00, 0x01,
				0x00,
			},
			[]Run{{LCN: 256, Length: 16}, {LCN: 240, Length: 4}, {Sparse: true, Length: 8}, {LCN: 496, Length: 2}},
		},
		{
			"sparse first",
			[]byte{0x02, 0x00, 0x20, 0x11, 0x03, 0x64, 0x00},
			[]Run{{Sparse: true, Length: 0x2000}, {LCN: 100, Length: 3}},
		},
		{
			"eight-byte fields",
			[]byte{0x88, 5, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0x00},
			[]Run{{LCN: 0x1000, Length: 5}},
		},
		{"no terminator, ends with the buffer", []byte{0x11, 0x02, 0x07}, []Run{{LCN: 7, Length: 2}}},
		{"0x80 is positive when the field is two bytes", []byte{0x21, 0x01, 0x80, 0x00, 0x00}, []Run{{LCN: 128, Length: 1}}},
	}
	for _, c := range cases {
		got, err := DecodeRuns(c.in)
		if err != nil {
			t.Errorf("%s: unexpected error %v", c.name, err)
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}

	bad := map[string][]byte{
		"truncated":              {0x21, 0x18, 0x34},
		"zero length":            {0x11, 0x00, 0x05, 0x00},
		"length field of zero":   {0x10, 0x05, 0x00},
		"length field too wide":  {0x19, 1, 2, 3, 4, 5, 6, 7, 8, 9, 1, 0},
		"offset field too wide":  {0x91, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0},
		"negative first cluster": {0x11, 0x04, 0xF0, 0x00},
		"goes below zero later":  {0x11, 0x04, 0x10, 0x11, 0x04, 0xE0, 0x00},
		"length too large":       {0x18, 0, 0, 0, 0, 0, 0, 0, 0x7F, 0x01, 0x00},
		"overflowing offsets":    {0x81, 1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x81, 1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0},
	}
	for name, in := range bad {
		if _, err := DecodeRuns(in); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestEncodeDecodeRunsRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for i := 0; i < 500; i++ {
		var runs []Run
		for k := 0; k < 1+rng.Intn(12); k++ {
			r := Run{Length: uint64(1 + rng.Int63n(1<<uint(1+rng.Intn(40))))}
			if rng.Intn(4) == 0 {
				r.Sparse = true
			} else {
				r.LCN = uint64(rng.Int63n(1 << uint(1+rng.Intn(50))))
			}
			runs = append(runs, r)
		}
		got, err := DecodeRuns(encodeRuns(runs))
		if err != nil {
			t.Fatalf("round trip %d: %v", i, err)
		}
		if !reflect.DeepEqual(got, runs) {
			t.Fatalf("round trip %d: got %+v, want %+v", i, got, runs)
		}
	}
}

func TestFixups(t *testing.T) {
	// A FILE record (two strides) and an INDX buffer (eight strides) use the
	// same scheme with the array at different offsets.
	for _, c := range []struct {
		magic  string
		size   int
		usaOff uint16
	}{{"FILE", 1024, 0x30}, {"INDX", 4096, 0x28}} {
		orig := pattern(9, c.size)
		copy(orig, c.magic)
		put16(orig[4:], c.usaOff)
		put16(orig[6:], uint16(c.size/512+1))
		// The array itself is overwritten by protect; note what the record
		// should look like once the fixups are undone.
		buf := append([]byte(nil), orig...)
		protect(buf, 0xBEEF)
		want := append([]byte(nil), buf...)
		for i := 1; i <= c.size/512; i++ {
			copy(want[i*512-2:], orig[i*512-2:i*512])
		}
		for i := 1; i <= c.size/512; i++ {
			if le16(buf[i*512-2:]) != 0xBEEF {
				t.Fatalf("%s: stride %d was not protected by the test builder", c.magic, i)
			}
		}
		good := append([]byte(nil), buf...)
		if err := ApplyFixups(good); err != nil {
			t.Fatalf("%s: good record: %v", c.magic, err)
		}
		if !bytes.Equal(good, want) {
			t.Errorf("%s: fixups were not undone correctly", c.magic)
		}

		// Torn: the last stride still holds bytes from an older write.
		torn := append([]byte(nil), buf...)
		put16(torn[c.size-2:], 0xBEEE)
		before := append([]byte(nil), torn...)
		err := ApplyFixups(torn)
		if !errors.Is(err, errTornRecord) {
			t.Errorf("%s: torn record: got %v, want errTornRecord", c.magic, err)
		}
		if !bytes.Equal(torn, before) {
			t.Errorf("%s: a torn record must be left untouched", c.magic)
		}
	}

	bad := func(name string, mutate func(b []byte)) {
		b := make([]byte, 1024)
		copy(b, "FILE")
		put16(b[4:], 0x30)
		put16(b[6:], 3)
		protect(b, 1)
		mutate(b)
		if err := ApplyFixups(b); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	bad("count covers more than the buffer", func(b []byte) { put16(b[6:], 4) })
	bad("count of one", func(b []byte) { put16(b[6:], 1) })
	bad("count of zero", func(b []byte) { put16(b[6:], 0) })
	bad("array past the first stride", func(b []byte) { put16(b[4:], 508) })
	bad("array inside the header", func(b []byte) { put16(b[4:], 2) })
	if err := ApplyFixups(make([]byte, 1000)); err == nil {
		t.Error("a length that is not a multiple of 512 must be refused")
	}
	if err := ApplyFixups(nil); err == nil {
		t.Error("an empty buffer must be refused")
	}
}

func TestParseAttributes(t *testing.T) {
	runs := []Run{{LCN: 60, Length: 2}, {Sparse: true, Length: 1}, {LCN: 50, Length: 1}}
	rec := newRec(33, recFlagInUse, 0).
		resident(attrStandardInformation, "", stdInfoValue()).
		resident(attrFileName, "", fileNameValue(5, "report.docx", 1, 0)).
		resident(attrData, "Zone.Identifier", []byte("[ZoneTransfer]")).
		nonRes(attrData, "", attrFlagSparse, 0, 3, runs, 16384, 12388, 12000).
		nonRes(attrData, "$J", 0, 7, 7, []Run{{LCN: 9, Length: 1}}, 0, 0, 0).done()

	if err := ApplyFixups(rec); err != nil {
		t.Fatal(err)
	}
	hdr, err := ParseRecordHeader(rec)
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Flags != recFlagInUse || !hdr.HasRecordNo || hdr.RecordNo != 33 || hdr.BaseRef != 0 || hdr.AttrOffset != 0x38 {
		t.Errorf("header: %+v", hdr)
	}
	attrs, err := ParseAttributes(rec, hdr)
	if err != nil {
		t.Fatal(err)
	}
	if len(attrs) != 5 {
		t.Fatalf("got %d attributes, want 5", len(attrs))
	}
	if a := attrs[2]; a.Type != attrData || a.NonResident || a.Name != "Zone.Identifier" || string(a.Value) != "[ZoneTransfer]" || a.ID != 2 {
		t.Errorf("named resident attribute: %+v", a)
	}
	a := attrs[3]
	if !a.NonResident || a.Name != "" || a.Flags != attrFlagSparse || a.StartVCN != 0 || a.LastVCN != 3 ||
		a.AllocSize != 16384 || a.RealSize != 12388 || a.InitSize != 12000 {
		t.Errorf("non-resident attribute: %+v", a)
	}
	got, err := DecodeRuns(a.RunData)
	if err != nil || !reflect.DeepEqual(got, runs) {
		t.Errorf("runs from the attribute: %+v, %v", got, err)
	}
	if a := attrs[4]; a.Name != "$J" || a.StartVCN != 7 {
		t.Errorf("named non-resident attribute: %+v", a)
	}

	// Damage: each of these must give an error, never a panic or a slice
	// outside the record.
	first := int(hdr.AttrOffset)
	damage := map[string]func(b []byte){
		"length of zero":              func(b []byte) { put32(b[first+4:], 0) },
		"length past the record":      func(b []byte) { put32(b[first+4:], 5000) },
		"huge length":                 func(b []byte) { put32(b[first+4:], 0xFFFFFFF8) },
		"value past the attribute":    func(b []byte) { put32(b[first+16:], 4000) },
		"value offset past the end":   func(b []byte) { put16(b[first+20:], 0xFFF0) },
		"name past the attribute":     func(b []byte) { b[first+9] = 200 },
		"no end marker":               func(b []byte) { put32(b[0x18:], uint32(first+72+8)) },
		"type zero":                   func(b []byte) { put32(b[first:], 0) },
		"used size beyond record":     func(b []byte) { put32(b[0x18:], 5000) },
		"first attribute off the end": func(b []byte) { put16(b[0x14:], 2000) },
	}
	for name, mutate := range damage {
		b := append([]byte(nil), rec...)
		mutate(b)
		h, err := ParseRecordHeader(b)
		if err == nil {
			_, err = ParseAttributes(b, h)
		}
		if err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	// A non-resident attribute whose run offset points outside it.
	b := append([]byte(nil), rec...)
	off := first
	for i := 0; i < 3; i++ {
		off += int(le32(b[off+4:]))
	}
	put16(b[off+32:], 0x7000)
	if _, err := ParseAttributes(b, hdr); err == nil {
		t.Error("run offset outside the attribute: expected an error")
	}

	if _, err := ParseRecordHeader(append([]byte("BAAD"), make([]byte, 1020)...)); !errors.Is(err, errNotFileRecord) {
		t.Errorf("BAAD record: got %v", err)
	}
}

func TestParseFileName(t *testing.T) {
	v := fileNameValue(1234, "Résumé 2024.docx", 1, fnFlagDirectory|fnFlagReparse)
	fn, err := ParseFileName(v)
	if err != nil {
		t.Fatal(err)
	}
	if fn.Parent != 1234 || fn.ParentSeq != 1 || fn.Name != "Résumé 2024.docx" || fn.Namespace != 1 ||
		fn.Flags != fnFlagDirectory|fnFlagReparse || fn.Modified != tFiletime {
		t.Errorf("got %+v", fn)
	}
	if got := filetimeToTime(fn.Modified).Year(); got != 2024 {
		t.Errorf("FILETIME converted to year %d, want 2024", got)
	}
	if _, err := ParseFileName(v[:60]); err == nil {
		t.Error("short value: expected an error")
	}
	v[64] = 255 // name longer than the value
	if _, err := ParseFileName(v); err == nil {
		t.Error("name past the value: expected an error")
	}
	if !filetimeToTime(0).IsZero() || !filetimeToTime(1<<63).IsZero() {
		t.Error("zero and absurd FILETIMEs must give the zero time")
	}
}

func TestParseAttributeList(t *testing.T) {
	var list []byte
	list = append(list, attrListEntry(attrStandardInformation, "", 0, 40, 0)...)
	list = append(list, attrListEntry(attrData, "$J", 0, 41, 5)...)
	list = append(list, attrListEntry(attrData, "$J", 1000, 42, 0)...)
	got, err := ParseAttributeList(list)
	if err != nil {
		t.Fatal(err)
	}
	want := []AttrListEntry{
		{Type: attrStandardInformation, RecordNo: 40, Seq: 1},
		{Type: attrData, Name: "$J", RecordNo: 41, Seq: 1, ID: 5},
		{Type: attrData, Name: "$J", StartVCN: 1000, RecordNo: 42, Seq: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	// Trailing padding shorter than an entry is ignored.
	if got, err := ParseAttributeList(append(append([]byte(nil), list...), 0, 0, 0, 0)); err != nil || len(got) != 3 {
		t.Errorf("padding: %d entries, %v", len(got), err)
	}
	short := append([]byte(nil), list...)
	put16(short[4:], 8) // entry length smaller than an entry
	if _, err := ParseAttributeList(short); err == nil {
		t.Error("entry length too small: expected an error")
	}
	long := append([]byte(nil), list...)
	put16(long[4:], 60000)
	if _, err := ParseAttributeList(long); err == nil {
		t.Error("entry length past the list: expected an error")
	}
	name := append([]byte(nil), list...)
	name[32+6] = 100 // second entry: name longer than the entry
	if _, err := ParseAttributeList(name); err == nil {
		t.Error("name past the entry: expected an error")
	}
}

func TestParseBootSector(t *testing.T) {
	img := buildImage(false).img
	bs, err := ParseBootSector(img[:512])
	if err != nil {
		t.Fatal(err)
	}
	if bs.BytesPerSector != 512 || bs.SectorsPerCluster != 8 || bs.ClusterSize != 4096 || bs.TotalClusters != tClusters ||
		bs.MFTLCN != 4 || bs.RecordSize != 1024 || bs.IndexBufferSize != 4096 || bs.Serial != 0x1122334455667788 {
		t.Errorf("got %+v", bs)
	}

	mut := func(f func(b []byte)) []byte {
		b := append([]byte(nil), img[:512]...)
		f(b)
		return b
	}
	// Record size given as a count of clusters, and a large cluster given as
	// a negative power of two (0xF7 = -9: 2^9 sectors, 256 KiB clusters).
	bs, err = ParseBootSector(mut(func(b []byte) {
		b[0x0D] = 1
		put64(b[0x28:], 1<<20)
		b[0x40] = 2
	}))
	if err != nil || bs.ClusterSize != 512 || bs.RecordSize != 1024 {
		t.Errorf("record size in clusters: %+v, %v", bs, err)
	}
	bs, err = ParseBootSector(mut(func(b []byte) {
		b[0x0D] = 0xF7
		put64(b[0x28:], 1<<30)
	}))
	if err != nil || bs.SectorsPerCluster != 512 || bs.ClusterSize != 256*1024 {
		t.Errorf("large cluster: %+v, %v", bs, err)
	}

	bad := map[string]func(b []byte){
		"not NTFS":                func(b []byte) { copy(b[3:], "EXFAT   ") },
		"no 55AA":                 func(b []byte) { b[511] = 0 },
		"bytes per sector":        func(b []byte) { put16(b[0x0B:], 513) },
		"zero sectors/cluster":    func(b []byte) { b[0x0D] = 0 },
		"sectors/cluster not 2^n": func(b []byte) { b[0x0D] = 3 },
		"cluster too large":       func(b []byte) { b[0x0D] = 0xE0 },
		"zero total sectors":      func(b []byte) { put64(b[0x28:], 0) },
		"absurd total sectors":    func(b []byte) { put64(b[0x28:], 1<<62) },
		"MFT outside the volume":  func(b []byte) { put64(b[0x30:], tClusters) },
		"MFT at cluster 0":        func(b []byte) { put64(b[0x30:], 0) },
		"record size zero":        func(b []byte) { b[0x40] = 0 },
		"record size too small":   func(b []byte) { b[0x40] = 0xF8 }, // 2^8 = 256 bytes
		"record size too large":   func(b []byte) { b[0x40] = 0xE8 }, // 2^24
	}
	for name, f := range bad {
		if _, err := ParseBootSector(mut(f)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, err := ParseBootSector(img[:100]); err == nil {
		t.Error("short boot sector: expected an error")
	}
}

// exercise runs every parser over one buffer. The tests below only care that
// nothing panics and nothing reads outside the buffer.
func exercise(b []byte) {
	ParseBootSector(b)
	if runs, err := DecodeRuns(b); err == nil {
		_ = runs
	}
	ParseFileName(b)
	ParseAttributeList(b)
	walk := func(buf []byte) {
		h, err := ParseRecordHeader(buf)
		if err != nil {
			return
		}
		attrs, _ := ParseAttributes(buf, h)
		for _, a := range attrs {
			DecodeRuns(a.RunData)
			ParseFileName(a.Value)
			ParseAttributeList(a.Value)
		}
	}
	walk(b)
	c := append([]byte(nil), b...)
	if ApplyFixups(c) == nil {
		walk(c)
	}
	ix := NewIndex()
	ix.AddRecord(7, append([]byte(nil), b...))
	ix.Finish()
	ix.Lookup(`a\b`)
}

func TestParsersSurviveRandomBytes(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 30000; i++ {
		var b []byte
		switch i % 3 {
		case 0: // any length, any bytes
			b = make([]byte, rng.Intn(2049))
			rng.Read(b)
		case 1: // random bytes dressed as a FILE record with valid fixups, so the walk gets further
			b = make([]byte, 1024)
			rng.Read(b)
			copy(b, "FILE")
			put16(b[4:], 0x30)
			put16(b[6:], 3)
			put16(b[0x14:], uint16(0x38+8*rng.Intn(4)))
			put16(b[0x16:], recFlagInUse)
			put32(b[0x18:], uint32(rng.Intn(1100)))
			protect(b, uint16(rng.Intn(65536)))
		default: // short run lists with plausible headers
			b = make([]byte, rng.Intn(40))
			rng.Read(b)
			for k := 0; k < len(b); k += 1 + rng.Intn(6) {
				b[k] = byte(rng.Intn(9))<<4 | byte(rng.Intn(9))
			}
		}
		exercise(b)
	}
}

func TestParsersSurviveDamagedRecords(t *testing.T) {
	// Start from real records and flip a few bytes: this reaches the code
	// behind the first checks, which pure noise rarely does.
	ti := buildImage(false)
	rng := rand.New(rand.NewSource(2))
	for i := 0; i < 30000; i++ {
		n := rng.Intn(tMFTRecs)
		rec := append([]byte(nil), ti.img[ti.recOffset(n):ti.recOffset(n)+tRS]...)
		if ApplyFixups(rec) != nil {
			continue
		}
		for k := 0; k < 1+rng.Intn(4); k++ {
			rec[rng.Intn(600)] = byte(rng.Intn(256))
		}
		exercise(rec)
		// And again as it would look on disk, with valid fixups. (The test's
		// own protect needs a sane array position to write to.)
		put16(rec[4:], 0x30)
		put16(rec[6:], 3)
		protect(rec, 0x77)
		exercise(rec)
	}
}

func FuzzParsers(f *testing.F) {
	ti := buildImage(false)
	for _, n := range []int{0, 5, 17, 18, 20, 21} {
		f.Add(ti.img[ti.recOffset(n) : ti.recOffset(n)+tRS])
	}
	f.Add(ti.img[:512])
	f.Add([]byte{0x31, 0x10, 0x00, 0x01, 0x00, 0x11, 0x04, 0xF0, 0x01, 0x08, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 {
			return
		}
		exercise(b)
	})
}
