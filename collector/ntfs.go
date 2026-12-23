package main

// ntfs.go: pure parsing of NTFS on-disk structures. Nothing in this file does
// I/O. Every offset and length that comes from disk is checked against the
// buffer it points into before it is used; nothing here trusts the disk.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
	"unicode/utf16"
)

// Attribute type codes used by the collector.
const (
	attrStandardInformation uint32 = 0x10
	attrAttributeList       uint32 = 0x20
	attrFileName            uint32 = 0x30
	attrData                uint32 = 0x80
	attrReparsePoint        uint32 = 0xC0
	attrEnd                 uint32 = 0xFFFFFFFF
)

const (
	recFlagInUse uint16 = 0x0001 // MFT record header flag: record is allocated
	recFlagDir   uint16 = 0x0002 // MFT record header flag: record is a directory

	attrFlagCompressed uint16 = 0x0001
	attrFlagEncrypted  uint16 = 0x4000
	attrFlagSparse     uint16 = 0x8000

	fnFlagReparse   uint32 = 0x00000400 // $FILE_NAME copy of FILE_ATTRIBUTE_REPARSE_POINT
	fnFlagDirectory uint32 = 0x10000000 // $FILE_NAME: the file is a directory

	nsDOS uint8 = 2 // $FILE_NAME namespace: 8.3 short name only

	// The update sequence array always protects 512-byte strides, whatever the
	// physical sector size of the disk is.
	fixupStride = 512

	// A file reference is 48 bits of record number and 16 bits of sequence.
	refMask uint64 = 0x0000FFFFFFFFFFFF

	rootRecord uint64 = 5 // the root directory is always MFT record 5

	maxRecordSize  = 64 * 1024 // largest file record we accept
	maxClusterSize = 16 << 20  // largest cluster we accept (NTFS itself stops at 2 MiB)
	maxRunClusters = 1 << 48   // largest single run we accept, in clusters
)

var (
	// ErrCompressed and ErrEncrypted: the raw reader does not decompress or
	// decrypt. It refuses rather than writing bytes that are not the file.
	ErrCompressed = errors.New("data is NTFS-compressed; the raw reader does not decompress, so it was not collected")
	ErrEncrypted  = errors.New("data is EFS-encrypted; the raw reader cannot decrypt, so it was not collected")

	errNotFileRecord = errors.New("not a FILE record")
	errTornRecord    = errors.New("update sequence mismatch (record is torn or was being written)")
)

func le16(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }
func le32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
func le64(b []byte) uint64 { return binary.LittleEndian.Uint64(b) }

// decodeUTF16 turns little-endian UTF-16 bytes into a Go string. An odd
// trailing byte is ignored.
func decodeUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// filetimeToTime converts a Windows FILETIME (100 ns ticks since 1601, UTC).
// Zero and absurd values give the zero time.
func filetimeToTime(ft uint64) time.Time {
	const epochDiff = 11644473600 // seconds between 1601-01-01 and 1970-01-01
	if ft == 0 || ft >= 1<<63 {
		return time.Time{}
	}
	sec := int64(ft/10000000) - epochDiff
	nsec := int64(ft%10000000) * 100
	return time.Unix(sec, nsec).UTC()
}

// ---------------------------------------------------------------------------
// Boot sector
// ---------------------------------------------------------------------------

// BootSector holds the fields of the NTFS boot sector the collector needs.
type BootSector struct {
	BytesPerSector    uint32
	SectorsPerCluster uint32
	ClusterSize       uint64 // bytes
	TotalSectors      uint64
	TotalClusters     uint64
	MFTLCN            uint64 // first cluster of $MFT
	MFTMirrLCN        uint64
	RecordSize        uint32 // bytes per MFT file record
	IndexBufferSize   uint32 // bytes per index buffer (0 if the field is odd)
	Serial            uint64
}

func isPow2(v uint64) bool { return v != 0 && v&(v-1) == 0 }

// sizeField decodes the "clusters per record" style fields: a positive value
// is a count of clusters, a negative value n means 2^(-n) bytes.
func sizeField(v int8, clusterSize uint64) (uint64, bool) {
	if v > 0 {
		return uint64(v) * clusterSize, true
	}
	if v < 0 && v >= -31 {
		return 1 << uint(-int(v)), true
	}
	return 0, false
}

// ParseBootSector validates and decodes the first sector of an NTFS volume.
func ParseBootSector(b []byte) (*BootSector, error) {
	if len(b) < 512 {
		return nil, errors.New("boot sector: fewer than 512 bytes")
	}
	if string(b[3:11]) != "NTFS    " {
		return nil, errors.New("boot sector: this is not an NTFS volume (no NTFS signature)")
	}
	if b[510] != 0x55 || b[511] != 0xAA {
		return nil, errors.New("boot sector: missing 55 AA end marker")
	}
	bs := &BootSector{}
	bs.BytesPerSector = uint32(le16(b[0x0B:]))
	switch bs.BytesPerSector {
	case 512, 1024, 2048, 4096:
	default:
		return nil, fmt.Errorf("boot sector: unsupported bytes per sector %d", bs.BytesPerSector)
	}
	// Sectors per cluster is one byte. Values above 0x80 are a negative power
	// of two: 0xF4 (-12) means 2^12 sectors. That is how clusters larger than
	// 64 KiB are written.
	raw := b[0x0D]
	if raw <= 0x80 {
		bs.SectorsPerCluster = uint32(raw)
	} else {
		shift := 256 - int(raw)
		if shift > 16 {
			return nil, fmt.Errorf("boot sector: bad sectors per cluster byte 0x%02X", raw)
		}
		bs.SectorsPerCluster = 1 << uint(shift)
	}
	if !isPow2(uint64(bs.SectorsPerCluster)) {
		return nil, fmt.Errorf("boot sector: sectors per cluster %d is not a power of two", bs.SectorsPerCluster)
	}
	bs.ClusterSize = uint64(bs.BytesPerSector) * uint64(bs.SectorsPerCluster)
	if bs.ClusterSize > maxClusterSize {
		return nil, fmt.Errorf("boot sector: cluster size %d is too large", bs.ClusterSize)
	}
	bs.TotalSectors = le64(b[0x28:])
	// Keep every byte offset on the volume below 2^62 so offset arithmetic in
	// int64 cannot overflow anywhere else in the program.
	if bs.TotalSectors == 0 || bs.TotalSectors > (1<<62)/uint64(bs.BytesPerSector) {
		return nil, fmt.Errorf("boot sector: bad total sector count %d", bs.TotalSectors)
	}
	bs.TotalClusters = bs.TotalSectors / uint64(bs.SectorsPerCluster)
	if bs.TotalClusters == 0 {
		return nil, errors.New("boot sector: volume is smaller than one cluster")
	}
	bs.MFTLCN = le64(b[0x30:])
	bs.MFTMirrLCN = le64(b[0x38:])
	if bs.MFTLCN == 0 || bs.MFTLCN >= bs.TotalClusters {
		return nil, fmt.Errorf("boot sector: $MFT cluster %d is outside the volume", bs.MFTLCN)
	}
	rs, ok := sizeField(int8(b[0x40]), bs.ClusterSize)
	if !ok || !isPow2(rs) || rs < 1024 || rs > maxRecordSize {
		return nil, fmt.Errorf("boot sector: bad file record size (field 0x%02X)", b[0x40])
	}
	bs.RecordSize = uint32(rs)
	// The index buffer size is not needed to read files, so an odd value is
	// recorded as zero instead of failing the whole volume.
	if is, ok := sizeField(int8(b[0x44]), bs.ClusterSize); ok && isPow2(is) && is >= 512 && is <= 1<<20 {
		bs.IndexBufferSize = uint32(is)
	}
	bs.Serial = le64(b[0x48:])
	return bs, nil
}

// ---------------------------------------------------------------------------
// Update sequence ("fixups")
// ---------------------------------------------------------------------------

// ApplyFixups verifies and undoes the update sequence array of a multi-sector
// structure (a FILE record or an INDX buffer), in place.
//
// NTFS overwrites the last two bytes of every 512-byte stride with a sequence
// number and keeps the real bytes in an array near the start of the
// structure. If any stride does not end in the sequence number, the structure
// was only partly written (torn). All strides are verified before any byte is
// changed, so on error the buffer is left exactly as it was read.
func ApplyFixups(buf []byte) error {
	if len(buf) < fixupStride || len(buf)%fixupStride != 0 {
		return fmt.Errorf("fixup: buffer length %d is not a multiple of %d", len(buf), fixupStride)
	}
	usaOff := int(le16(buf[4:]))
	usaCount := int(le16(buf[6:]))
	if usaCount < 2 {
		return fmt.Errorf("fixup: update sequence count %d is too small", usaCount)
	}
	strides := usaCount - 1
	if strides*fixupStride > len(buf) {
		return fmt.Errorf("fixup: update sequence covers %d bytes but the buffer has %d", strides*fixupStride, len(buf))
	}
	// The array must sit inside the first stride, before that stride's own
	// protected last two bytes.
	if usaOff < 8 || usaOff+2*usaCount > fixupStride-2 {
		return fmt.Errorf("fixup: update sequence array at offset %d (count %d) is out of range", usaOff, usaCount)
	}
	usn0, usn1 := buf[usaOff], buf[usaOff+1]
	for i := 1; i <= strides; i++ {
		tail := i*fixupStride - 2
		if buf[tail] != usn0 || buf[tail+1] != usn1 {
			return fmt.Errorf("fixup: stride %d: %w", i, errTornRecord)
		}
	}
	for i := 1; i <= strides; i++ {
		tail := i*fixupStride - 2
		buf[tail] = buf[usaOff+2*i]
		buf[tail+1] = buf[usaOff+2*i+1]
	}
	return nil
}

// ---------------------------------------------------------------------------
// MFT file record
// ---------------------------------------------------------------------------

// RecordHeader is the fixed header of an MFT file record.
type RecordHeader struct {
	Seq         uint16
	LinkCount   uint16
	AttrOffset  uint16
	Flags       uint16
	UsedSize    uint32
	AllocSize   uint32
	BaseRef     uint64 // zero for a base record; otherwise a reference to the base record
	RecordNo    uint32 // only meaningful when HasRecordNo
	HasRecordNo bool   // NTFS 3.1 and later store the record number in the header
}

// ParseRecordHeader decodes the header of a file record whose fixups have
// already been applied.
func ParseRecordHeader(buf []byte) (RecordHeader, error) {
	var h RecordHeader
	if len(buf) < 48 {
		return h, errors.New("file record: shorter than its header")
	}
	if string(buf[0:4]) != "FILE" {
		return h, errNotFileRecord
	}
	usaOff := le16(buf[4:])
	h.Seq = le16(buf[0x10:])
	h.LinkCount = le16(buf[0x12:])
	h.AttrOffset = le16(buf[0x14:])
	h.Flags = le16(buf[0x16:])
	h.UsedSize = le32(buf[0x18:])
	h.AllocSize = le32(buf[0x1C:])
	h.BaseRef = le64(buf[0x20:])
	if usaOff >= 0x30 {
		h.RecordNo = le32(buf[0x2C:])
		h.HasRecordNo = true
	}
	if uint64(h.UsedSize) > uint64(len(buf)) {
		return h, fmt.Errorf("file record: used size %d is larger than the record (%d)", h.UsedSize, len(buf))
	}
	if h.AttrOffset < 0x2A || uint32(h.AttrOffset) > h.UsedSize {
		return h, fmt.Errorf("file record: first attribute offset %d is out of range", h.AttrOffset)
	}
	return h, nil
}

// Attr is one attribute of a file record. Value and RunData are slices into
// the record buffer they were parsed from.
type Attr struct {
	Type        uint32
	NonResident bool
	Name        string
	Flags       uint16
	ID          uint16

	// Resident attributes.
	Value []byte

	// Non-resident attributes.
	StartVCN        uint64
	LastVCN         uint64
	CompressionUnit uint16
	AllocSize       uint64
	RealSize        uint64
	InitSize        uint64 // bytes past this read as zero, whatever is on disk
	RunData         []byte // encoded data runs, bounded by the attribute
}

// ParseAttributes walks the attributes of a file record (fixups applied).
// On a malformed attribute it returns what was parsed up to that point
// together with an error.
func ParseAttributes(buf []byte, hdr RecordHeader) ([]Attr, error) {
	limit := len(buf)
	if uint64(hdr.UsedSize) < uint64(limit) {
		limit = int(hdr.UsedSize)
	}
	off := int(hdr.AttrOffset)
	var attrs []Attr
	for {
		if off+4 > limit {
			return attrs, errors.New("attributes: ran past the end of the record without an end marker")
		}
		typ := le32(buf[off:])
		if typ == attrEnd {
			return attrs, nil
		}
		if typ == 0 {
			return attrs, fmt.Errorf("attributes: type 0 at offset %d", off)
		}
		if off+16 > limit {
			return attrs, fmt.Errorf("attributes: header at offset %d runs past the record", off)
		}
		// Every attribute is at least 24 bytes, so the walk always advances.
		length64 := uint64(le32(buf[off+4:]))
		if length64 < 24 || length64 > uint64(limit-off) {
			return attrs, fmt.Errorf("attributes: type 0x%X at offset %d has bad length %d", typ, off, length64)
		}
		length := int(length64)
		a := buf[off : off+length]
		at := Attr{
			Type:        typ,
			NonResident: a[8] != 0,
			Flags:       le16(a[12:]),
			ID:          le16(a[14:]),
		}
		nameLen := int(a[9]) // in UTF-16 code units
		nameOff := int(le16(a[10:]))
		if nameLen > 0 {
			if nameOff+2*nameLen > length {
				return attrs, fmt.Errorf("attributes: type 0x%X at offset %d: name runs past the attribute", typ, off)
			}
			at.Name = decodeUTF16(a[nameOff : nameOff+2*nameLen])
		}
		if !at.NonResident {
			valLen := uint64(le32(a[16:]))
			valOff := uint64(le16(a[20:]))
			if valOff+valLen > uint64(length) || (valLen > 0 && valOff < 24) {
				return attrs, fmt.Errorf("attributes: type 0x%X at offset %d: value runs past the attribute", typ, off)
			}
			at.Value = a[valOff : valOff+valLen]
		} else {
			if length < 64 {
				return attrs, fmt.Errorf("attributes: type 0x%X at offset %d: non-resident header is truncated", typ, off)
			}
			at.StartVCN = le64(a[16:])
			at.LastVCN = le64(a[24:])
			runOff := int(le16(a[32:]))
			at.CompressionUnit = le16(a[34:])
			at.AllocSize = le64(a[40:])
			at.RealSize = le64(a[48:])
			at.InitSize = le64(a[56:])
			if runOff < 64 || runOff > length {
				return attrs, fmt.Errorf("attributes: type 0x%X at offset %d: data run offset %d is out of range", typ, off, runOff)
			}
			at.RunData = a[runOff:]
		}
		attrs = append(attrs, at)
		off += length
	}
}

// ---------------------------------------------------------------------------
// Data runs
// ---------------------------------------------------------------------------

// Run is one extent of a non-resident attribute: Length clusters starting at
// cluster LCN, or Length clusters of zeros when Sparse.
type Run struct {
	LCN    uint64
	Length uint64
	Sparse bool
}

// DecodeRuns decodes an NTFS run list ("mapping pairs").
//
// Each run starts with a header byte: the low nibble is the size in bytes of
// the length field, the high nibble the size of the offset field. The length
// is unsigned. The offset is SIGNED and relative to the start of the previous
// non-sparse run (the first is relative to cluster 0), so a file that moves
// backwards on disk has a negative offset. An offset size of zero means the
// run is sparse: it has no clusters on disk and reads as zeros. A header byte
// of zero ends the list.
func DecodeRuns(b []byte) ([]Run, error) {
	var runs []Run
	var lcn int64
	i := 0
	for i < len(b) {
		h := b[i]
		if h == 0 {
			break
		}
		lenSize := int(h & 0x0F)
		offSize := int(h >> 4)
		if lenSize == 0 || lenSize > 8 || offSize > 8 {
			return nil, fmt.Errorf("data runs: bad header byte 0x%02X at offset %d", h, i)
		}
		if i+1+lenSize+offSize > len(b) {
			return nil, fmt.Errorf("data runs: run at offset %d is truncated", i)
		}
		var length uint64
		for k := 0; k < lenSize; k++ {
			length |= uint64(b[i+1+k]) << (8 * uint(k))
		}
		if length == 0 || length > maxRunClusters {
			return nil, fmt.Errorf("data runs: run at offset %d has bad length %d", i, length)
		}
		r := Run{Length: length}
		if offSize == 0 {
			r.Sparse = true
		} else {
			var d uint64
			for k := 0; k < offSize; k++ {
				d |= uint64(b[i+1+lenSize+k]) << (8 * uint(k))
			}
			// Sign-extend from offSize bytes.
			if offSize < 8 && b[i+lenSize+offSize]&0x80 != 0 {
				d |= ^uint64(0) << (8 * uint(offSize))
			}
			delta := int64(d)
			next := lcn + delta
			if (delta > 0 && next < lcn) || (delta < 0 && next > lcn) || next < 0 {
				return nil, fmt.Errorf("data runs: run at offset %d points before the start of the volume or overflows", i)
			}
			lcn = next
			r.LCN = uint64(lcn)
		}
		runs = append(runs, r)
		i += 1 + lenSize + offSize
	}
	return runs, nil
}

// ---------------------------------------------------------------------------
// $FILE_NAME
// ---------------------------------------------------------------------------

// FileName is the decoded value of a $FILE_NAME attribute.
type FileName struct {
	Parent    uint64 // record number of the parent directory
	ParentSeq uint16
	Created   uint64 // FILETIMEs
	Modified  uint64
	Changed   uint64
	Accessed  uint64
	AllocSize uint64
	RealSize  uint64
	Flags     uint32
	Namespace uint8
	Name      string
}

// ParseFileName decodes the value of a $FILE_NAME attribute.
func ParseFileName(v []byte) (FileName, error) {
	var fn FileName
	if len(v) < 66 {
		return fn, errors.New("$FILE_NAME: value is shorter than its fixed part")
	}
	n := int(v[64]) // name length in UTF-16 code units
	if 66+2*n > len(v) {
		return fn, errors.New("$FILE_NAME: name runs past the value")
	}
	ref := le64(v[0:])
	fn.Parent = ref & refMask
	fn.ParentSeq = uint16(ref >> 48)
	fn.Created = le64(v[8:])
	fn.Modified = le64(v[16:])
	fn.Changed = le64(v[24:])
	fn.Accessed = le64(v[32:])
	fn.AllocSize = le64(v[40:])
	fn.RealSize = le64(v[48:])
	fn.Flags = le32(v[56:])
	fn.Namespace = v[65]
	fn.Name = decodeUTF16(v[66 : 66+2*n])
	return fn, nil
}

// ---------------------------------------------------------------------------
// $ATTRIBUTE_LIST
// ---------------------------------------------------------------------------

// AttrListEntry is one entry of an $ATTRIBUTE_LIST: it says which MFT record
// holds (one piece of) an attribute of the file.
type AttrListEntry struct {
	Type     uint32
	Name     string
	StartVCN uint64
	RecordNo uint64
	Seq      uint16
	ID       uint16
}

// ParseAttributeList decodes the value of an $ATTRIBUTE_LIST attribute.
func ParseAttributeList(v []byte) ([]AttrListEntry, error) {
	var out []AttrListEntry
	off := 0
	// The fixed part of an entry is 26 bytes; anything shorter left at the
	// end is padding.
	for off+26 <= len(v) {
		entLen := int(le16(v[off+4:]))
		if entLen < 26 || off+entLen > len(v) {
			return out, fmt.Errorf("$ATTRIBUTE_LIST: entry at offset %d has bad length %d", off, entLen)
		}
		e := v[off : off+entLen]
		nameLen := int(e[6])
		nameOff := int(e[7])
		ent := AttrListEntry{
			Type:     le32(e[0:]),
			StartVCN: le64(e[8:]),
			RecordNo: le64(e[16:]) & refMask,
			Seq:      uint16(le64(e[16:]) >> 48),
			ID:       le16(e[24:]),
		}
		if nameLen > 0 {
			if nameOff+2*nameLen > entLen {
				return out, fmt.Errorf("$ATTRIBUTE_LIST: entry at offset %d: name runs past the entry", off)
			}
			ent.Name = decodeUTF16(e[nameOff : nameOff+2*nameLen])
		}
		out = append(out, ent)
		off += entLen // entLen >= 26, so this always advances
	}
	return out, nil
}
