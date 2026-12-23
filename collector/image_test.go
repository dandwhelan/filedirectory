package main

// image_test.go: builds a small NTFS volume in memory for the tests. It has
// its own encoders (run lists, records, fixups) so the parsers are checked
// against something they did not write themselves.

import (
	"encoding/binary"
	"unicode/utf16"
)

const (
	tBPS      = 512         // bytes per sector
	tSPC      = 8           // sectors per cluster
	tCS       = tBPS * tSPC // 4096-byte clusters
	tRS       = 1024        // file record size
	tClusters = 256         // a 1 MiB volume
	tMFTRecs  = 24

	tFiletime = 133500000000000000 // some day in 2024
)

func put16(b []byte, v uint16) { binary.LittleEndian.PutUint16(b, v) }
func put32(b []byte, v uint32) { binary.LittleEndian.PutUint32(b, v) }
func put64(b []byte, v uint64) { binary.LittleEndian.PutUint64(b, v) }

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		put16(b[2*i:], c)
	}
	return b
}

func align8(n int) int { return (n + 7) &^ 7 }

// minimalUnsigned and minimalSigned give the shortest little-endian form,
// which is what NTFS writes in a run list.
func minimalUnsigned(v uint64) []byte {
	var b []byte
	for {
		b = append(b, byte(v))
		v >>= 8
		if v == 0 {
			return b
		}
	}
}

func minimalSigned(v int64) []byte {
	n := 8
	for k := 1; k < 8; k++ {
		lo := -(int64(1) << (8*uint(k) - 1))
		hi := int64(1)<<(8*uint(k)-1) - 1
		if v >= lo && v <= hi {
			n = k
			break
		}
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(uint64(v) >> (8 * uint(i)))
	}
	return b
}

// encodeRuns writes a run list: header nibbles, length, signed offset
// relative to the previous non-sparse run, a zero byte at the end.
func encodeRuns(runs []Run) []byte {
	var out []byte
	var prev int64
	for _, r := range runs {
		lb := minimalUnsigned(r.Length)
		var ob []byte
		if !r.Sparse {
			ob = minimalSigned(int64(r.LCN) - prev)
			prev = int64(r.LCN)
		}
		out = append(out, byte(len(ob)<<4|len(lb)))
		out = append(out, lb...)
		out = append(out, ob...)
	}
	return append(out, 0)
}

// protect installs an update sequence: the last two bytes of each 512-byte
// stride are saved in the array and replaced by the sequence number.
func protect(b []byte, usn uint16) {
	usaOff := int(le16(b[4:]))
	count := int(le16(b[6:]))
	put16(b[usaOff:], usn)
	for i := 1; i < count; i++ {
		tail := i*512 - 2
		copy(b[usaOff+2*i:], b[tail:tail+2])
		put16(b[tail:], usn)
	}
}

// recB builds one MFT file record.
type recB struct {
	b   []byte
	off int
	id  uint16
}

func newRec(no uint32, flags uint16, base uint64) *recB {
	b := make([]byte, tRS)
	copy(b, "FILE")
	put16(b[4:], 0x30)    // update sequence array offset
	put16(b[6:], 3)       // sequence number + one slot per 512-byte stride
	put16(b[0x10:], 1)    // sequence number of the record
	put16(b[0x12:], 1)    // hard links
	put16(b[0x14:], 0x38) // first attribute
	put16(b[0x16:], flags)
	put32(b[0x1C:], tRS)
	put64(b[0x20:], base)
	put32(b[0x2C:], no)
	return &recB{b: b, off: 0x38}
}

func (r *recB) header(typ uint32, length int, nonRes bool, name string, nameOff int, flags uint16) []byte {
	if r.off+length+8 > len(r.b) {
		panic("test record is full")
	}
	a := r.b[r.off : r.off+length]
	put32(a[0:], typ)
	put32(a[4:], uint32(length))
	if nonRes {
		a[8] = 1
	}
	a[9] = byte(len(utf16le(name)) / 2)
	put16(a[10:], uint16(nameOff))
	put16(a[12:], flags)
	put16(a[14:], r.id)
	copy(a[nameOff:], utf16le(name))
	r.id++
	r.off += length
	return a
}

func (r *recB) resident(typ uint32, name string, val []byte) *recB {
	nameLen := len(utf16le(name))
	valOff := align8(24 + nameLen)
	length := align8(valOff + len(val))
	a := r.header(typ, length, false, name, 24, 0)
	put32(a[16:], uint32(len(val)))
	put16(a[20:], uint16(valOff))
	copy(a[valOff:], val)
	return r
}

func (r *recB) nonRes(typ uint32, name string, flags uint16, startVCN, lastVCN uint64, runs []Run, alloc, real, init uint64) *recB {
	nameLen := len(utf16le(name))
	enc := encodeRuns(runs)
	runOff := align8(64 + nameLen)
	length := align8(runOff + len(enc))
	a := r.header(typ, length, true, name, 64, flags)
	put64(a[16:], startVCN)
	put64(a[24:], lastVCN)
	put16(a[32:], uint16(runOff))
	if flags&attrFlagCompressed != 0 {
		put16(a[34:], 4) // compression unit: 16 clusters
	}
	put64(a[40:], alloc)
	put64(a[48:], real)
	put64(a[56:], init)
	copy(a[runOff:], enc)
	return r
}

func (r *recB) done() []byte {
	put32(r.b[r.off:], attrEnd)
	put32(r.b[0x18:], uint32(r.off+8)) // bytes in use
	protect(r.b, uint16(0x1000+le32(r.b[0x2C:])))
	return r.b
}

func fileNameValue(parent uint64, name string, ns uint8, flags uint32) []byte {
	n := utf16le(name)
	v := make([]byte, 66+len(n))
	put64(v[0:], parent|1<<48)
	for i := 8; i < 40; i += 8 {
		put64(v[i:], tFiletime)
	}
	put32(v[56:], flags)
	v[64] = byte(len(n) / 2)
	v[65] = ns
	copy(v[66:], n)
	return v
}

func stdInfoValue() []byte {
	v := make([]byte, 48)
	for i := 0; i < 32; i += 8 {
		put64(v[i:], tFiletime)
	}
	return v
}

func attrListEntry(typ uint32, name string, startVCN, rec uint64, id uint16) []byte {
	n := utf16le(name)
	e := make([]byte, align8(26+len(n)))
	put32(e[0:], typ)
	put16(e[4:], uint16(len(e)))
	e[6] = byte(len(n) / 2)
	e[7] = 26
	put64(e[8:], startVCN)
	put64(e[16:], rec|1<<48)
	put16(e[24:], id)
	copy(e[26:], n)
	return e
}

// pattern returns n bytes that are never zero, so zeros in what is read back
// can only have come from a sparse run or from past the initialised size.
func pattern(seed uint32, n int) []byte {
	b := make([]byte, n)
	x := seed*2654435761 + 12345
	for i := range b {
		x = x*1664525 + 1013904223
		b[i] = byte(x>>24) | 1
	}
	return b
}

// testImage is the built volume and what should be read back from it.
type testImage struct {
	img     []byte
	mftRuns []Run
	want    map[string][]byte // expected content by path
	jSkip   int64             // leading sparse bytes of $J
	jData   []byte            // $J after the sparse part
}

func (ti *testImage) recOffset(n int) int {
	vcn := uint64(n*tRS) / tCS
	var start uint64
	for _, r := range ti.mftRuns {
		if vcn < start+r.Length {
			return int((r.LCN+vcn-start)*tCS) + n*tRS%tCS
		}
		start += r.Length
	}
	panic("record outside the test MFT")
}

func (ti *testImage) put(n int, rec []byte) { copy(ti.img[ti.recOffset(n):], rec) }

// place writes content along a run list and returns what a read of the whole
// allocation should give (zeros in the sparse runs).
func (ti *testImage) place(runs []Run, content []byte) {
	pos := 0
	for _, r := range runs {
		n := int(r.Length) * tCS
		if !r.Sparse && pos < len(content) {
			end := pos + n
			if end > len(content) {
				end = len(content)
			}
			copy(ti.img[int(r.LCN)*tCS:], content[pos:end])
		}
		pos += n
	}
}

const (
	dirFlags = recFlagInUse | recFlagDir
	tWin     = 16 // record of the Windows folder
	tExtend  = 11 // record of $Extend
	tJrnl    = 20 // record of $UsnJrnl
)

// buildImage builds the volume. With mftAttrList the $MFT's own run list is
// split: the second half lives in an extension record named by an
// $ATTRIBUTE_LIST in record 0, as on a badly fragmented real volume.
//
// Layout (clusters): 0 boot sector; 4-7 and 40-41 the $MFT (fragmented);
// the rest is file data, see below.
func buildImage(mftAttrList bool) *testImage {
	ti := &testImage{
		img:     make([]byte, tClusters*tCS),
		mftRuns: []Run{{LCN: 4, Length: 4}, {LCN: 40, Length: 2}},
		want:    map[string][]byte{},
	}
	img := ti.img

	// Boot sector.
	copy(img[3:], "NTFS    ")
	put16(img[0x0B:], tBPS)
	img[0x0D] = tSPC
	put64(img[0x28:], tClusters*tSPC)
	put64(img[0x30:], 4)   // $MFT starts at cluster 4
	put64(img[0x38:], 128) // $MFTMirr (not used)
	img[0x40] = 0xF6       // -10: file records are 2^10 bytes
	img[0x44] = 1          // index buffers are one cluster
	put64(img[0x48:], 0x1122334455667788)
	img[510], img[511] = 0x55, 0xAA

	const mftSize = tMFTRecs * tRS // 6 clusters

	// Record 0: $MFT.
	r0 := newRec(0, recFlagInUse, 0).
		resident(attrStandardInformation, "", stdInfoValue()).
		resident(attrFileName, "", fileNameValue(rootRecord, "$MFT", 3, 0))
	if mftAttrList {
		var list []byte
		list = append(list, attrListEntry(attrStandardInformation, "", 0, 0, 0)...)
		list = append(list, attrListEntry(attrFileName, "", 0, 0, 1)...)
		list = append(list, attrListEntry(attrData, "", 0, 0, 3)...)
		list = append(list, attrListEntry(attrData, "", 4, 15, 0)...)
		r0.resident(attrAttributeList, "", list)
		r0.nonRes(attrData, "", 0, 0, 3, ti.mftRuns[:1], mftSize, mftSize, mftSize)
		ti.put(15, newRec(15, recFlagInUse, 0|1<<48).
			nonRes(attrData, "", 0, 4, 5, ti.mftRuns[1:], 0, 0, 0).done())
	} else {
		r0.nonRes(attrData, "", 0, 0, 5, ti.mftRuns, mftSize, mftSize, mftSize)
	}
	ti.put(0, r0.done())

	// Record 5: the root directory, which names itself ".".
	ti.put(5, newRec(5, dirFlags, 0).
		resident(attrStandardInformation, "", stdInfoValue()).
		resident(attrFileName, "", fileNameValue(rootRecord, ".", 3, fnFlagDirectory)).done())
	ti.put(tExtend, newRec(tExtend, dirFlags, 0).
		resident(attrFileName, "", fileNameValue(rootRecord, "$Extend", 3, fnFlagDirectory)).done())
	ti.put(tWin, newRec(tWin, dirFlags, 0).
		resident(attrFileName, "", fileNameValue(rootRecord, "Windows", 3, fnFlagDirectory)).done())

	// Record 17: Windows\frag.bin, in three pieces, the second one BEFORE
	// the first on disk (a negative offset in the run list). The last
	// cluster is only partly used; the rest of it is filled with 0xEE that
	// must not be read.
	fragRuns := []Run{{LCN: 60, Length: 2}, {LCN: 50, Length: 1}, {LCN: 70, Length: 1}}
	frag := pattern(1, 3*tCS+100)
	for i := 70 * tCS; i < 71*tCS; i++ {
		img[i] = 0xEE
	}
	ti.place(fragRuns, frag)
	ti.want[`Windows\frag.bin`] = frag
	ti.put(17, newRec(17, recFlagInUse, 0).
		resident(attrStandardInformation, "", stdInfoValue()).
		resident(attrFileName, "", fileNameValue(tWin, "frag.bin", 1, 0)).
		nonRes(attrData, "", 0, 0, 3, fragRuns, 4*tCS, uint64(len(frag)), uint64(len(frag))).done())

	// Record 18: Windows\sparse.bin: data, a three-cluster hole, data.
	sparseRuns := []Run{{LCN: 80, Length: 1}, {Sparse: true, Length: 3}, {LCN: 90, Length: 1}}
	sparse := make([]byte, 5*tCS)
	copy(sparse, pattern(2, tCS))
	copy(sparse[4*tCS:], pattern(22, tCS))
	ti.place(sparseRuns, sparse)
	ti.want[`Windows\sparse.bin`] = sparse
	ti.put(18, newRec(18, recFlagInUse, 0).
		resident(attrFileName, "", fileNameValue(tWin, "sparse.bin", 1, 0)).
		nonRes(attrData, "", attrFlagSparse, 0, 4, sparseRuns, 5*tCS, 5*tCS, 5*tCS).done())

	// Record 19: a small file whose content is inside the record, with a
	// long name and a separate 8.3 short name.
	small := []byte("hello from a resident file")
	ti.want[`Windows\Small File.txt`] = small
	ti.put(19, newRec(19, recFlagInUse, 0).
		resident(attrStandardInformation, "", stdInfoValue()).
		resident(attrFileName, "", fileNameValue(tWin, "Small File.txt", 1, 0)).
		resident(attrFileName, "", fileNameValue(tWin, "SMALLF~1.TXT", 2, 0)).
		resident(attrData, "", small).done())

	// Record 12: Windows\vdl.bin: two clusters allocated and both full of
	// old bytes on disk, but only 5000 bytes were ever written to the file.
	// The rest must read as zero.
	vdlRuns := []Run{{LCN: 95, Length: 2}}
	disk := pattern(3, 2*tCS)
	ti.place(vdlRuns, disk)
	vdl := make([]byte, 2*tCS)
	copy(vdl, disk[:5000])
	ti.want[`Windows\vdl.bin`] = vdl
	ti.put(12, newRec(12, recFlagInUse, 0).
		resident(attrFileName, "", fileNameValue(tWin, "vdl.bin", 1, 0)).
		nonRes(attrData, "", 0, 0, 1, vdlRuns, 2*tCS, 2*tCS, 5000).done())

	// Record 13: an NTFS-compressed file. It must be refused.
	ti.put(13, newRec(13, recFlagInUse, 0).
		resident(attrFileName, "", fileNameValue(tWin, "comp.bin", 1, 0)).
		nonRes(attrData, "", attrFlagCompressed, 0, 0, []Run{{LCN: 120, Length: 1}}, 16*tCS, 40000, 40000).done())

	// Record 14: a deleted file (record not in use). It must not be found.
	ti.put(14, newRec(14, 0, 0).
		resident(attrFileName, "", fileNameValue(tWin, "deleted.txt", 1, 0)).
		resident(attrData, "", []byte("gone")).done())

	// Records 20-22: $Extend\$UsnJrnl. Its base record holds a NON-RESIDENT
	// $ATTRIBUTE_LIST (at cluster 130) that says the named stream $J is in
	// two extension records. $J starts with an 8-cluster hole.
	jRunsA := []Run{{Sparse: true, Length: 8}, {LCN: 100, Length: 2}}
	jRunsB := []Run{{LCN: 110, Length: 1}}
	ti.jSkip = 8 * tCS
	ti.jData = pattern(5, 3*tCS-500)
	jFull := make([]byte, ti.jSkip, 11*tCS)
	jFull = append(jFull, ti.jData...)
	ti.place(append(append([]Run{}, jRunsA...), jRunsB...), jFull)
	jSize := uint64(len(jFull))
	var list []byte
	list = append(list, attrListEntry(attrStandardInformation, "", 0, tJrnl, 0)...)
	list = append(list, attrListEntry(attrFileName, "", 0, tJrnl, 1)...)
	list = append(list, attrListEntry(attrData, "$J", 0, 21, 0)...)
	list = append(list, attrListEntry(attrData, "$J", 10, 22, 0)...)
	list = append(list, attrListEntry(attrData, "$Max", 0, tJrnl, 3)...)
	copy(img[130*tCS:], list)
	ti.put(tJrnl, newRec(tJrnl, recFlagInUse, 0).
		resident(attrStandardInformation, "", stdInfoValue()).
		resident(attrFileName, "", fileNameValue(tExtend, "$UsnJrnl", 3, 0)).
		nonRes(attrAttributeList, "", 0, 0, 0, []Run{{LCN: 130, Length: 1}}, tCS, uint64(len(list)), uint64(len(list))).
		resident(attrData, "$Max", make([]byte, 32)).done())
	ti.put(21, newRec(21, recFlagInUse, tJrnl|1<<48).
		nonRes(attrData, "$J", attrFlagSparse, 0, 9, jRunsA, 11*tCS, jSize, jSize).done())
	ti.put(22, newRec(22, recFlagInUse, tJrnl|1<<48).
		nonRes(attrData, "$J", attrFlagSparse, 10, 10, jRunsB, 0, 0, 0).done())

	// Record 23: a torn record. It is valid except that one stride does not
	// end in the update sequence number, as if only half of it was written.
	torn := newRec(23, recFlagInUse, 0).
		resident(attrFileName, "", fileNameValue(tWin, "torn.txt", 1, 0)).done()
	torn[1022] ^= 0xFF
	ti.put(23, torn)
	return ti
}

// mftBytes is the $MFT exactly as it lies on the test volume.
func (ti *testImage) mftBytes() []byte {
	var out []byte
	for _, r := range ti.mftRuns {
		out = append(out, ti.img[int(r.LCN)*tCS:int(r.LCN+r.Length)*tCS]...)
	}
	return out
}
