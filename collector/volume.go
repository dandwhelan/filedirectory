package main

// volume.go: reading files out of an NTFS volume through an io.ReaderAt.
// The Windows build hands this a raw volume handle; the tests hand it an
// image built in memory. There is no Windows-specific code in this file.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"sort"
	"strings"
	"time"
)

const (
	maxAttrListSize     = 1 << 20   // NTFS itself stops at 256 KiB
	maxExtensionRecords = 16384     // extension records followed for one file
	mftChunkBytes       = 1 << 20   // read size when streaming $MFT
	maxIndexNameBytes   = 1 << 30   // cap on the name table built from the MFT scan
	maxIndexLinks       = 1 << 26   // cap on names kept from the MFT scan
	maxWalkDepth        = 48        // deepest folder nesting followed by "**"
	recordReadRetries   = 3         // a live volume can hand back a record mid-write
	maxBadRecordsInARow = 4096      // unreadable $MFT records in a row before giving up on the disk
	maxRecordNumber     = 1<<32 - 1 // Windows never creates more MFT records than this
)

// readFull reads exactly len(p) bytes at off, or returns an error.
func readFull(r io.ReaderAt, p []byte, off int64) error {
	done := 0
	for done < len(p) {
		n, err := r.ReadAt(p[done:], off+int64(done))
		if n < 0 || n > len(p)-done {
			return errors.New("reader returned an impossible byte count")
		}
		done += n
		if done == len(p) {
			return nil
		}
		if err != nil {
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	return nil
}

// Volume is an opened NTFS volume.
type Volume struct {
	r          io.ReaderAt
	Boot       *BootSector
	mft        *Stream // the unnamed $DATA of $MFT (record 0)
	mftRecords uint64  // number of records readable through mft

	// MirrorUsed is why record 0 was taken from $MFTMirr; empty when it was not.
	MirrorUsed string
}

// Stream is the content of one attribute (for example a file's unnamed
// $DATA). It implements io.ReaderAt.
type Stream struct {
	vol      *Volume
	isRes    bool
	resident []byte   // resident content (a private copy)
	runs     []Run    // non-resident: extents in file order
	starts   []uint64 // starts[i] is the first VCN of runs[i]
	clusters uint64   // total clusters described by runs
	size     int64    // real size in bytes
	init     int64    // initialised size: bytes from here to size read as zero
}

// Size is the real size of the stream in bytes.
func (s *Stream) Size() int64 { return s.size }

// LeadingSparseBytes is how many bytes at the start of the stream are sparse
// (have no clusters on disk). The change journal $J is one long sparse hole
// followed by the live records, so the collector leaves this part out.
func (s *Stream) LeadingSparseBytes() int64 {
	if s.isRes {
		return 0
	}
	var clusters uint64
	for _, r := range s.runs {
		if !r.Sparse {
			break
		}
		clusters += r.Length
	}
	// clusters*ClusterSize cannot overflow: buildStream checked the total.
	n := int64(clusters * s.vol.Boot.ClusterSize)
	if n > s.size {
		n = s.size
	}
	return n
}

// ReadAt reads from the stream. Sparse runs and everything past the
// initialised size read as zeros, as they would through the file system.
func (s *Stream) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("stream: negative offset")
	}
	if off >= s.size {
		return 0, io.EOF
	}
	if s.isRes {
		n := copy(p, s.resident[off:])
		if n < len(p) {
			return n, io.EOF
		}
		return n, nil
	}
	cs := s.vol.Boot.ClusterSize
	n := 0
	for n < len(p) && off < s.size {
		want := int64(len(p) - n)
		if want > s.size-off {
			want = s.size - off
		}
		if off >= s.init {
			zero(p[n : n+int(want)])
			n += int(want)
			off += want
			continue
		}
		if want > s.init-off {
			want = s.init - off
		}
		vcn := uint64(off) / cs
		i := sort.Search(len(s.runs), func(i int) bool { return s.starts[i]+s.runs[i].Length > vcn })
		if i == len(s.runs) {
			return n, fmt.Errorf("stream: offset %d is past the end of the run list", off)
		}
		run := s.runs[i]
		inRun := (vcn-s.starts[i])*cs + uint64(off)%cs // bytes into this run
		left := run.Length*cs - inRun                  // bytes left in this run
		if uint64(want) > left {
			want = int64(left)
		}
		dst := p[n : n+int(want)]
		if run.Sparse {
			zero(dst)
		} else if err := readFull(s.vol.r, dst, int64(run.LCN*cs+inRun)); err != nil {
			return n, err
		}
		n += int(want)
		off += want
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// buildStream turns the pieces ("extents") of one non-resident attribute into
// a Stream. A fragmented file can have its run list split over several MFT
// records; each piece says which VCN it starts at. partial is only used while
// bootstrapping $MFT, when later pieces are not known yet.
func (v *Volume) buildStream(extents []Attr, partial bool) (*Stream, error) {
	if len(extents) == 0 {
		return nil, errors.New("attribute has no extents")
	}
	ext := make([]Attr, len(extents))
	copy(ext, extents)
	sort.SliceStable(ext, func(i, j int) bool { return ext[i].StartVCN < ext[j].StartVCN })
	first := ext[0]
	if first.StartVCN != 0 {
		return nil, fmt.Errorf("first extent starts at VCN %d, not 0", first.StartVCN)
	}
	// Compressed data is stored as LZNT1 blocks and encrypted data as
	// ciphertext. Copying the clusters would produce a file of the right name
	// with the wrong bytes, so both are refused.
	if first.Flags&attrFlagCompressed != 0 {
		return nil, ErrCompressed
	}
	if first.Flags&attrFlagEncrypted != 0 {
		return nil, ErrEncrypted
	}
	cs := v.Boot.ClusterSize
	maxClusters := uint64(math.MaxInt64) / cs
	s := &Stream{vol: v}
	for _, e := range ext {
		if !e.NonResident {
			return nil, errors.New("attribute mixes resident and non-resident pieces")
		}
		if e.StartVCN != s.clusters {
			if partial && e.StartVCN > s.clusters {
				break // a later piece whose predecessor is not loaded yet
			}
			return nil, fmt.Errorf("extent starts at VCN %d but the previous ones end at %d", e.StartVCN, s.clusters)
		}
		runs, err := DecodeRuns(e.RunData)
		if err != nil {
			return nil, err
		}
		var sum uint64
		for _, r := range runs {
			if !r.Sparse && (r.LCN >= v.Boot.TotalClusters || r.Length > v.Boot.TotalClusters-r.LCN) {
				return nil, fmt.Errorf("data run (cluster %d, length %d) is outside the volume", r.LCN, r.Length)
			}
			sum += r.Length // each length <= 2^48 and there are < 2^16 runs per record
			if s.clusters+sum > maxClusters {
				return nil, errors.New("run list describes more data than can be addressed")
			}
			s.starts = append(s.starts, s.clusters+sum-r.Length)
			s.runs = append(s.runs, r)
		}
		// The header also says where this piece ends. If it disagrees with
		// the runs, something is corrupt; do not guess. (Zero and all-ones
		// are written by some tools when the value is unknown.)
		if sum > 0 && e.LastVCN != 0 && e.LastVCN != math.MaxUint64 && e.StartVCN+sum-1 != e.LastVCN {
			return nil, fmt.Errorf("run list covers VCN %d to %d but the header says it ends at %d", e.StartVCN, e.StartVCN+sum-1, e.LastVCN)
		}
		s.clusters += sum
	}
	// Sizes are only valid in the first piece.
	covered := s.clusters * cs
	if first.RealSize > uint64(math.MaxInt64) {
		return nil, errors.New("attribute size is not believable")
	}
	s.size = int64(first.RealSize)
	s.init = s.size
	if first.InitSize < first.RealSize {
		s.init = int64(first.InitSize)
	}
	if !partial && uint64(s.size) > covered {
		return nil, fmt.Errorf("attribute says it holds %d bytes but its run list only covers %d", s.size, covered)
	}
	return s, nil
}

// readRecord0 reads the record that describes $MFT from the given cluster. On
// a live volume it can be caught half written, so a torn one is read again.
func readRecord0(r io.ReaderAt, boot *BootSector, lcn uint64) ([]Attr, error) {
	buf := make([]byte, boot.RecordSize)
	var lastErr error
	for try := 0; try < recordReadRetries; try++ {
		if err := readFull(r, buf, int64(lcn*boot.ClusterSize)); err != nil {
			return nil, err
		}
		if string(buf[0:4]) != "FILE" {
			return nil, errNotFileRecord
		}
		if err := ApplyFixups(buf); err != nil {
			lastErr = err
			continue
		}
		hdr, err := ParseRecordHeader(buf)
		if err != nil {
			return nil, err
		}
		if hdr.HasRecordNo && hdr.RecordNo != 0 {
			return nil, fmt.Errorf("the record there says it is record %d", hdr.RecordNo)
		}
		return ParseAttributes(buf, hdr)
	}
	return nil, lastErr
}

// OpenVolume reads the boot sector, then MFT record 0, and works out where
// the whole of $MFT lives.
func OpenVolume(r io.ReaderAt) (*Volume, error) {
	sec := make([]byte, 512)
	if err := readFull(r, sec, 0); err != nil {
		return nil, fmt.Errorf("reading the boot sector: %w", err)
	}
	boot, err := ParseBootSector(sec)
	if err != nil {
		return nil, err
	}
	v := &Volume{r: r, Boot: boot}
	rs := uint64(boot.RecordSize)

	// Record 0 describes $MFT itself. Until its run list is known the only
	// way to find it is the cluster number in the boot sector. Windows keeps a
	// copy of the first records in $MFTMirr for when the original is damaged.
	attrs, err := readRecord0(r, boot, boot.MFTLCN)
	if err != nil {
		if boot.MFTMirrLCN == 0 || boot.MFTMirrLCN >= boot.TotalClusters {
			return nil, fmt.Errorf("MFT record 0: %w", err)
		}
		var err2 error
		if attrs, err2 = readRecord0(r, boot, boot.MFTMirrLCN); err2 != nil {
			return nil, fmt.Errorf("MFT record 0: %w; its copy in $MFTMirr: %v", err, err2)
		}
		v.MirrorUsed = err.Error()
	}
	var extents []Attr
	var list *Attr
	for i := range attrs {
		switch {
		case attrs[i].Type == attrData && attrs[i].Name == "":
			extents = append(extents, attrs[i])
		case attrs[i].Type == attrAttributeList && list == nil:
			list = &attrs[i]
		}
	}
	if len(extents) == 0 {
		return nil, errors.New("MFT record 0 has no $DATA attribute")
	}
	if !extents[0].NonResident {
		return nil, errors.New("MFT record 0: $DATA is resident, which is not possible for $MFT")
	}
	setMFT := func(partial bool) error {
		st, err := v.buildStream(extents, partial)
		if err != nil {
			return fmt.Errorf("$MFT run list: %w", err)
		}
		// $MFT is never sparse. A hole here means the run list is damaged,
		// and following it would stream zeros in place of records.
		for _, r := range st.runs {
			if r.Sparse {
				return errors.New("$MFT run list has a sparse run, which is not possible; refusing to read it")
			}
		}
		v.mft = st
		// Only records inside the clusters known so far can be read.
		covered := st.clusters * boot.ClusterSize
		usable := uint64(st.size)
		if covered < usable {
			usable = covered
		}
		v.mftRecords = usable / rs
		return nil
	}
	if list == nil {
		if err := setMFT(false); err != nil {
			return nil, err
		}
		return v, nil
	}

	// A badly fragmented $MFT does not fit its run list in record 0. The rest
	// is in other MFT records, named by an $ATTRIBUTE_LIST. Those records are
	// themselves inside $MFT, so each one must lie in the part already
	// mapped: read them in order and extend the map as we go.
	if err := setMFT(true); err != nil {
		return nil, err
	}
	listBytes, err := v.attrBytes(*list, maxAttrListSize)
	if err != nil {
		return nil, fmt.Errorf("MFT record 0 $ATTRIBUTE_LIST: %w", err)
	}
	entries, err := ParseAttributeList(listBytes)
	if err != nil {
		return nil, fmt.Errorf("MFT record 0: %w", err)
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].StartVCN < entries[j].StartVCN })
	seen := map[uint64]bool{0: true}
	for _, e := range entries {
		if e.Type != attrData || e.Name != "" || seen[e.RecordNo] {
			continue
		}
		if len(seen) > maxExtensionRecords {
			return nil, errors.New("$MFT has too many extension records")
		}
		seen[e.RecordNo] = true
		xbuf, xhdr, err := v.ReadRecord(e.RecordNo)
		if err != nil {
			return nil, fmt.Errorf("$MFT extension record %d: %w", e.RecordNo, err)
		}
		if xhdr.Flags&recFlagInUse == 0 || xhdr.BaseRef == 0 || xhdr.BaseRef&refMask != 0 {
			return nil, fmt.Errorf("$MFT extension record %d does not belong to record 0", e.RecordNo)
		}
		xattrs, err := ParseAttributes(xbuf, xhdr)
		if err != nil {
			return nil, fmt.Errorf("$MFT extension record %d: %w", e.RecordNo, err)
		}
		for _, a := range xattrs {
			if a.Type == attrData && a.Name == "" {
				extents = append(extents, a)
			}
		}
		if err := setMFT(true); err != nil {
			return nil, err
		}
	}
	if err := setMFT(false); err != nil {
		return nil, err
	}
	return v, nil
}

// MFTSize is the size of $MFT in bytes.
func (v *Volume) MFTSize() int64 { return v.mft.size }

// MFTRecords is the number of file records in $MFT.
func (v *Volume) MFTRecords() uint64 { return v.mftRecords }

// attrBytes returns the whole content of a small attribute.
func (v *Volume) attrBytes(a Attr, max int) ([]byte, error) {
	if !a.NonResident {
		if len(a.Value) > max {
			return nil, errors.New("attribute is larger than expected")
		}
		return a.Value, nil
	}
	st, err := v.buildStream([]Attr{a}, false)
	if err != nil {
		return nil, err
	}
	if st.size > int64(max) {
		return nil, fmt.Errorf("attribute is %d bytes, larger than the %d allowed", st.size, max)
	}
	buf := make([]byte, st.size)
	if st.size == 0 {
		return buf, nil
	}
	if _, err := st.ReadAt(buf, 0); err != nil {
		return nil, err
	}
	return buf, nil
}

// IsReparse reports whether the file has a $REPARSE_POINT attribute.
func (f *File) IsReparse() bool {
	for _, a := range f.Attrs {
		if a.Type == attrReparsePoint {
			return true
		}
	}
	return false
}

// ReadRecord reads MFT record n, applies and verifies its fixups and parses
// its header. The returned buffer is private to the caller.
func (v *Volume) ReadRecord(n uint64) ([]byte, RecordHeader, error) {
	var hdr RecordHeader
	if n >= v.mftRecords {
		return nil, hdr, fmt.Errorf("MFT record %d is past the end of $MFT (%d records)", n, v.mftRecords)
	}
	rs := uint64(v.Boot.RecordSize)
	buf := make([]byte, rs)
	var lastErr error
	for try := 0; try < recordReadRetries; try++ {
		if _, err := v.mft.ReadAt(buf, int64(n*rs)); err != nil {
			return nil, hdr, fmt.Errorf("MFT record %d: %w", n, err)
		}
		if string(buf[0:4]) != "FILE" {
			return nil, hdr, fmt.Errorf("MFT record %d: %w", n, errNotFileRecord)
		}
		if err := ApplyFixups(buf); err != nil {
			// On a mounted volume Windows may be half way through writing
			// this record. Read it again rather than use torn data.
			lastErr = err
			continue
		}
		hdr, err := ParseRecordHeader(buf)
		if err != nil {
			return nil, hdr, fmt.Errorf("MFT record %d: %w", n, err)
		}
		if hdr.HasRecordNo && uint64(hdr.RecordNo) != n&0xFFFFFFFF {
			return nil, hdr, fmt.Errorf("MFT record %d says it is record %d", n, hdr.RecordNo)
		}
		return buf, hdr, nil
	}
	return nil, hdr, fmt.Errorf("MFT record %d: %w", n, lastErr)
}

// File is one file's base record together with the attributes held in its
// extension records.
type File struct {
	RecordNo uint64
	Header   RecordHeader
	Attrs    []Attr
}

// LoadFile reads base record n and, when the file has an $ATTRIBUTE_LIST,
// every extension record it names. The list may itself be non-resident.
func (v *Volume) LoadFile(n uint64) (*File, error) {
	buf, hdr, err := v.ReadRecord(n)
	if err != nil {
		return nil, err
	}
	if hdr.Flags&recFlagInUse == 0 {
		return nil, fmt.Errorf("MFT record %d is not in use", n)
	}
	if hdr.BaseRef != 0 {
		return nil, fmt.Errorf("MFT record %d is an extension record, not a file", n)
	}
	attrs, err := ParseAttributes(buf, hdr)
	if err != nil {
		return nil, fmt.Errorf("MFT record %d: %w", n, err)
	}
	f := &File{RecordNo: n, Header: hdr, Attrs: attrs}
	for _, a := range attrs {
		if a.Type != attrAttributeList {
			continue
		}
		listBytes, err := v.attrBytes(a, maxAttrListSize)
		if err != nil {
			return nil, fmt.Errorf("MFT record %d $ATTRIBUTE_LIST: %w", n, err)
		}
		entries, err := ParseAttributeList(listBytes)
		if err != nil {
			return nil, fmt.Errorf("MFT record %d: %w", n, err)
		}
		seen := map[uint64]bool{n: true}
		for _, e := range entries {
			if seen[e.RecordNo] {
				continue
			}
			if len(seen) > maxExtensionRecords {
				return nil, fmt.Errorf("MFT record %d has too many extension records", n)
			}
			seen[e.RecordNo] = true
			xbuf, xhdr, err := v.ReadRecord(e.RecordNo)
			if err != nil {
				return nil, fmt.Errorf("extension record of %d: %w", n, err)
			}
			// An extension record points back at its base. If it does not
			// point at this file it has been reused since the list was read.
			if xhdr.Flags&recFlagInUse == 0 || xhdr.BaseRef == 0 || xhdr.BaseRef&refMask != n {
				return nil, fmt.Errorf("MFT record %d is listed as part of record %d but does not belong to it", e.RecordNo, n)
			}
			xattrs, err := ParseAttributes(xbuf, xhdr)
			if err != nil {
				return nil, fmt.Errorf("MFT record %d: %w", e.RecordNo, err)
			}
			f.Attrs = append(f.Attrs, xattrs...)
		}
		break
	}
	return f, nil
}

// IsDir reports whether the record is a directory.
func (f *File) IsDir() bool { return f.Header.Flags&recFlagDir != 0 }

// HasName reports whether the file has a $FILE_NAME with this name in this
// parent directory. It is how a path looked up in the index is confirmed
// against the record actually read, in case the record was reused meanwhile.
func (f *File) HasName(parent uint64, name string) bool {
	for _, a := range f.Attrs {
		if a.Type != attrFileName || a.NonResident {
			continue
		}
		fn, err := ParseFileName(a.Value)
		if err == nil && fn.Parent == parent && strings.EqualFold(fn.Name, name) {
			return true
		}
	}
	return false
}

// Modified is the last-modified time from $STANDARD_INFORMATION.
func (f *File) Modified() time.Time {
	for _, a := range f.Attrs {
		if a.Type == attrStandardInformation && !a.NonResident && len(a.Value) >= 16 {
			return filetimeToTime(le64(a.Value[8:]))
		}
	}
	return time.Time{}
}

// errNoAttr is returned when a file has no attribute of the wanted type and name.
var errNoAttr = errors.New("the file has no such data stream")

// OpenAttr opens one attribute of a file by type and name ("" is the unnamed
// stream: a file's ordinary content).
func (v *Volume) OpenAttr(f *File, typ uint32, name string) (*Stream, error) {
	var ext []Attr
	for _, a := range f.Attrs {
		if a.Type == typ && strings.EqualFold(a.Name, name) {
			ext = append(ext, a)
		}
	}
	if len(ext) == 0 {
		return nil, errNoAttr
	}
	if !ext[0].NonResident {
		if len(ext) != 1 {
			return nil, errors.New("attribute mixes resident and non-resident pieces")
		}
		if ext[0].Flags&attrFlagEncrypted != 0 {
			return nil, ErrEncrypted
		}
		val := make([]byte, len(ext[0].Value))
		copy(val, ext[0].Value)
		return &Stream{vol: v, isRes: true, resident: val, size: int64(len(val)), init: int64(len(val))}, nil
	}
	return v.buildStream(ext, false)
}

// ---------------------------------------------------------------------------
// Streaming $MFT and building the name index in the same pass
// ---------------------------------------------------------------------------

// mftReader streams $MFT exactly as it is on disk (fixups NOT applied, which
// is what MFT parsers expect) and shows every record to the index on the way.
type mftReader struct {
	v    *Volume
	ix   *Index
	off  int64  // next stream offset to read
	raw  []byte // chunk handed to the caller
	work []byte // copy of the chunk for the index, which undoes fixups in place
	pos  int
	n    int

	Bad   uint64 // records that could not be read and were written as zeros
	inRow int    // of those, how many in a row up to now
}

// MFTReader returns a reader over the whole of $MFT. ix may be nil.
func (v *Volume) MFTReader(ix *Index) *mftReader {
	rs := int(v.Boot.RecordSize)
	chunk := mftChunkBytes / rs * rs
	m := &mftReader{v: v, ix: ix, raw: make([]byte, chunk)}
	if ix != nil {
		m.work = make([]byte, chunk)
	}
	return m
}

// salvage reads a chunk that failed as a whole again, one record at a time.
// A record that still cannot be read is zeros, so that every record after it
// keeps its place: a record's number is its position in the file. A disk that
// has stopped answering is given up on instead of being asked for every record.
func (m *mftReader) salvage(n int) error {
	rs := int(m.v.Boot.RecordSize)
	for i := 0; i < n; i += rs {
		end := i + rs
		if end > n {
			end = n
		}
		_, err := m.v.mft.ReadAt(m.raw[i:end], m.off+int64(i))
		if err == nil {
			m.inRow = 0
			continue
		}
		zero(m.raw[i:end])
		m.Bad++
		if m.ix != nil {
			m.ix.Incomplete = true
		}
		if m.inRow++; m.inRow >= maxBadRecordsInARow {
			return fmt.Errorf("%d records in a row could not be read: %w", m.inRow, err)
		}
	}
	return nil
}

func (m *mftReader) Read(p []byte) (int, error) {
	if m.pos == m.n {
		size := m.v.mft.size
		if m.off >= size {
			return 0, io.EOF
		}
		n := len(m.raw)
		if int64(n) > size-m.off {
			n = int(size - m.off)
		}
		if _, err := m.v.mft.ReadAt(m.raw[:n], m.off); err != nil {
			if err := m.salvage(n); err != nil {
				return 0, err
			}
		} else {
			m.inRow = 0
		}
		if m.ix != nil {
			rs := int(m.v.Boot.RecordSize)
			copy(m.work[:n], m.raw[:n])
			first := uint64(m.off) / uint64(rs)
			for i := 0; i+rs <= n; i += rs {
				m.ix.AddRecord(first+uint64(i/rs), m.work[i:i+rs])
			}
		}
		m.pos, m.n = 0, n
		m.off += int64(n)
	}
	c := copy(p, m.raw[m.pos:m.n])
	m.pos += c
	return c, nil
}

// ---------------------------------------------------------------------------
// Name index: paths resolved from $FILE_NAME parent references
// ---------------------------------------------------------------------------

const (
	linkDir     uint8 = 1
	linkReparse uint8 = 2
)

// link is one name of one file: "record rec is called <name> in directory parent".
type link struct {
	parent  uint32
	rec     uint32
	nameOff uint32
	nameLen uint16
	flags   uint8
}

// Index maps directory records to the names inside them. It is built from one
// pass over $MFT: every in-use record's $FILE_NAME attributes say what the
// file is called and which directory record it lives in. A path is then
// resolved from the top down, starting at the root directory (record 5).
type Index struct {
	names  []byte
	links  []link
	sorted bool

	Records uint64 // FILE records seen
	InUse   uint64 // of those, in use
	Torn    uint64 // FILE records whose fixups did not verify
	Full    bool   // a cap was reached and some names were left out

	BadNames   uint64 // names left out because Windows could not have made them
	Incomplete bool   // part of the $MFT could not be read, so names may be missing
}

// NewIndex returns an empty index.
func NewIndex() *Index { return &Index{} }

// validName rejects names that would be dangerous as part of a path in the
// output zip. Windows cannot create them, but a damaged or hostile MFT can
// hold anything.
func validName(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	return !strings.ContainsAny(s, "/\\:\x00")
}

// AddRecord indexes one raw MFT record. buf is modified (fixups are undone in
// place). Records that are unused, not FILE records or torn are skipped.
func (ix *Index) AddRecord(recNo uint64, buf []byte) {
	if len(buf) < 48 || string(buf[0:4]) != "FILE" {
		return
	}
	ix.Records++
	if err := ApplyFixups(buf); err != nil {
		ix.Torn++
		return
	}
	hdr, err := ParseRecordHeader(buf)
	if err != nil || hdr.Flags&recFlagInUse == 0 {
		return
	}
	if hdr.HasRecordNo && uint64(hdr.RecordNo) != recNo&0xFFFFFFFF {
		return
	}
	ix.InUse++
	// Names can sit in an extension record when a file has many hard links;
	// they belong to the base record the extension points back at.
	owner := recNo
	if hdr.BaseRef != 0 {
		owner = hdr.BaseRef & refMask
	}
	if owner > maxRecordNumber {
		return
	}
	attrs, _ := ParseAttributes(buf, hdr) // use whatever parsed cleanly
	for _, a := range attrs {
		if a.Type != attrFileName || a.NonResident {
			continue
		}
		fn, err := ParseFileName(a.Value)
		if err != nil || fn.Namespace == nsDOS || fn.Parent > maxRecordNumber {
			continue // 8.3 short names are skipped: paths are asked for by long name
		}
		if owner == fn.Parent {
			continue // the root directory lists itself as "."; nothing else may be its own parent
		}
		if !validName(fn.Name) || len(fn.Name) > math.MaxUint16 {
			ix.BadNames++
			continue
		}
		if len(ix.links) >= maxIndexLinks || len(ix.names)+len(fn.Name) > maxIndexNameBytes {
			ix.Full = true
			return
		}
		var flags uint8
		if fn.Flags&fnFlagDirectory != 0 || (hdr.BaseRef == 0 && hdr.Flags&recFlagDir != 0) {
			flags |= linkDir
		}
		if fn.Flags&fnFlagReparse != 0 {
			flags |= linkReparse
		}
		ix.links = append(ix.links, link{
			parent:  uint32(fn.Parent),
			rec:     uint32(owner),
			nameOff: uint32(len(ix.names)),
			nameLen: uint16(len(fn.Name)),
			flags:   flags,
		})
		ix.names = append(ix.names, fn.Name...)
		ix.sorted = false
	}
}

// Finish sorts the index so directories can be looked up. Call it once after
// the last AddRecord.
func (ix *Index) Finish() {
	sort.Slice(ix.links, func(i, j int) bool {
		if ix.links[i].parent != ix.links[j].parent {
			return ix.links[i].parent < ix.links[j].parent
		}
		return ix.links[i].nameOff < ix.links[j].nameOff
	})
	ix.sorted = true
}

func (ix *Index) name(l link) string {
	return string(ix.names[l.nameOff : l.nameOff+uint32(l.nameLen)])
}

// children returns the links whose parent is the given directory record.
func (ix *Index) children(parent uint64) []link {
	if !ix.sorted {
		ix.Finish()
	}
	if parent > maxRecordNumber {
		return nil
	}
	p := uint32(parent)
	lo := sort.Search(len(ix.links), func(i int) bool { return ix.links[i].parent >= p })
	hi := lo
	for hi < len(ix.links) && ix.links[hi].parent == p {
		hi++
	}
	return ix.links[lo:hi]
}

// complete reports whether every record was seen, so that a name that is not in
// the index is not on the drive.
func (ix *Index) complete() bool { return !ix.Incomplete && !ix.Full && ix.Torn == 0 }

// noJournal words the finding that $UsnJrnl is not in the index. It is only
// "there is none" when every record was seen.
func (ix *Index) noJournal() string {
	if ix.Incomplete || ix.Full {
		return "$UsnJrnl was not found in the index of names, which is incomplete; the volume may still have a change journal"
	}
	if ix.Torn > 0 {
		return fmt.Sprintf("$UsnJrnl was not found in the index of names; %d records could not be checked because they were being written, so the volume may still have a change journal", ix.Torn)
	}
	return "this volume has no change journal"
}

// splitPath splits a relative path on either kind of slash, dropping empty parts.
func splitPath(rel string) []string {
	return strings.FieldsFunc(rel, func(r rune) bool { return r == '\\' || r == '/' })
}

// lookup resolves a path relative to the volume root. It returns the record,
// the record of its parent directory, the name as stored, and its flags.
func (ix *Index) lookup(rel string) (rec, parent uint64, name string, flags uint8, err error) {
	cur := rootRecord
	parent = rootRecord
	flags = linkDir
	parts := splitPath(rel)
	for i, part := range parts {
		found := false
		for _, l := range ix.children(cur) {
			if strings.EqualFold(ix.name(l), part) {
				if i < len(parts)-1 && l.flags&linkDir == 0 {
					continue
				}
				parent, cur, name, flags = cur, uint64(l.rec), ix.name(l), l.flags
				found = true
				break
			}
		}
		if !found {
			return 0, 0, "", 0, &fs.PathError{Op: "lookup", Path: rel, Err: fs.ErrNotExist}
		}
	}
	return cur, parent, name, flags, nil
}

// Lookup resolves a path relative to the volume root to its MFT record.
func (ix *Index) Lookup(rel string) (rec uint64, isDir bool, err error) {
	rec, _, _, flags, err := ix.lookup(rel)
	return rec, flags&linkDir != 0, err
}
