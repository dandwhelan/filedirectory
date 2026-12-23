package main

import (
	"errors"
	"io"
)

// alignedReaderAt turns arbitrary ReadAt calls into reads whose offset and
// length are both multiples of align. A raw Windows volume handle refuses
// anything else, and the NTFS reader asks for things like "1024 bytes at
// offset 3221226496 + 37*1024".
type alignedReaderAt struct {
	r     io.ReaderAt
	align int64 // sector size; a power of two
}

func (a *alignedReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("aligned read: negative offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if a.align <= 1 || (off%a.align == 0 && int64(len(p))%a.align == 0) {
		if err := readFull(a.r, p, off); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	start := off - off%a.align
	end := off + int64(len(p))
	if rem := end % a.align; rem != 0 {
		end += a.align - rem
	}
	// The scratch buffer is at most len(p) plus two sectors.
	buf := make([]byte, end-start)
	if err := readFull(a.r, buf, start); err != nil {
		return 0, err
	}
	copy(p, buf[off-start:])
	return len(p), nil
}
