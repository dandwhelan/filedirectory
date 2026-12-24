//go:build windows

package main

// os_windows.go: the Windows calls. Only the standard library's syscall
// package is used; everything is opened read-only.

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const (
	fileFlagSequentialScan = 0x08000000
	fileFlagOpenNoRecall   = 0x00100000 // do not pull an offline/cloud file back just to read it
	tokenElevationClass    = 20         // TokenElevation
	errorVirusInfected     = syscall.Errno(225)
	errorVirusDeleted      = syscall.Errno(226)
	driveFixed             = 3 // DRIVE_FIXED
	shareAll               = syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procIsWow64Process = kernel32.NewProc("IsWow64Process")
	procGetDriveType   = kernel32.NewProc("GetDriveTypeW")

	wow64Once sync.Once
	wow64     bool
)

// isWow64 reports whether this is a 32-bit program on 64-bit Windows. There
// Windows silently redirects C:\Windows\System32 to SysWOW64, which holds
// none of the files this tool wants.
func isWow64() bool {
	wow64Once.Do(func() {
		if procIsWow64Process.Find() != nil {
			return
		}
		h, err := syscall.GetCurrentProcess()
		if err != nil {
			return
		}
		var flag int32
		r, _, _ := procIsWow64Process.Call(uintptr(h), uintptr(unsafe.Pointer(&flag)))
		wow64 = r != 0 && flag != 0
	})
	return wow64
}

// redirectPath undoes the System32 redirection for a 32-bit build: the
// "Sysnative" alias reaches the real System32.
func redirectPath(path string) string {
	if !isWow64() {
		return path
	}
	root := os.Getenv("SystemRoot")
	if root == "" {
		return path
	}
	sys32 := filepath.Join(root, "System32")
	if len(path) >= len(sys32) && strings.EqualFold(path[:len(sys32)], sys32) &&
		(len(path) == len(sys32) || path[len(sys32)] == '\\') {
		return filepath.Join(root, "Sysnative") + path[len(sys32):]
	}
	return path
}

// openForRead opens a file for reading while letting every other program
// keep reading, writing and deleting it. It never asks for write access.
func openForRead(path string) (*os.File, error) {
	p := redirectPath(path)
	// Paths over MAX_PATH need the \\?\ prefix when CreateFile is called directly.
	if len(p) >= 240 && filepath.IsAbs(p) && !strings.HasPrefix(p, `\\`) {
		p = `\\?\` + p
	}
	name, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ, shareAll, nil, syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL|fileFlagSequentialScan|fileFlagOpenNoRecall, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	if f == nil {
		syscall.CloseHandle(h)
		return nil, &fs.PathError{Op: "open", Path: path, Err: errors.New("could not use the file handle")}
	}
	return f, nil
}

// otherDrive opens another disk of this machine for ordinary reads. It returns
// nil for anything that is not a fixed disk: a network drive would mean
// contacting another machine.
func otherDrive(letter string) Source {
	root := letter + `:\`
	name, err := syscall.UTF16PtrFromString(root)
	if err != nil || procGetDriveType.Find() != nil {
		return nil
	}
	if kind, _, _ := procGetDriveType.Call(uintptr(unsafe.Pointer(name))); kind != driveFixed {
		return nil
	}
	return &osSource{root: root}
}

// transcriptFolder is the folder that policy sends PowerShell transcripts to,
// or nothing. It is read from the registry of the running system.
func transcriptFolder() string {
	for _, sub := range []string{
		`SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription`,
		`SOFTWARE\Policies\Microsoft\PowerShellCore\Transcription`,
	} {
		if v := registryText(sub, "OutputDirectory"); v != "" {
			return v
		}
	}
	return ""
}

// registryText reads one text value under HKEY_LOCAL_MACHINE, or nothing.
func registryText(sub, value string) string {
	subPtr, err := syscall.UTF16PtrFromString(sub)
	if err != nil {
		return ""
	}
	valuePtr, err := syscall.UTF16PtrFromString(value)
	if err != nil {
		return ""
	}
	var key syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, subPtr, 0, syscall.KEY_QUERY_VALUE|syscall.KEY_WOW64_64KEY, &key) != nil {
		return ""
	}
	defer syscall.RegCloseKey(key)
	var buf [2048]uint16
	size := uint32(len(buf) * 2)
	var kind uint32
	if syscall.RegQueryValueEx(key, valuePtr, nil, &kind, (*byte)(unsafe.Pointer(&buf[0])), &size) != nil {
		return ""
	}
	if kind != syscall.REG_SZ && kind != syscall.REG_EXPAND_SZ {
		return ""
	}
	return strings.TrimSpace(syscall.UTF16ToString(buf[:size/2]))
}

// refusedAsMalware reports whether Windows refused a file because a security
// product says it is, or was, malware. (A product can also answer with an
// ordinary "access denied", which looks the same as any other.)
func refusedAsMalware(err error) bool {
	var en syscall.Errno
	return errors.As(err, &en) && (en == errorVirusInfected || en == errorVirusDeleted)
}

// writeHeld writes a new file and returns it open for reading in a way that
// lets others read it but not write, rename or delete it until it is closed.
// Windows also refuses to rename the folders above an open file.
//
// The file has to be closed between writing and holding it, because a program
// that opens it to read would be refused while a writer has it. So it is read
// back through the held handle and compared: a change made in between is an
// error, and after that there can be none.
func writeHeld(path string, content []byte) (*os.File, error) {
	w, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = w.Write(content)
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	p := path
	if len(p) >= 240 && filepath.IsAbs(p) && !strings.HasPrefix(p, `\\`) {
		p = `\\?\` + p
	}
	name, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	back, err := io.ReadAll(io.LimitReader(f, int64(len(content))+1))
	if err == nil && !bytes.Equal(back, content) {
		err = errors.New("the file was changed by something else right after it was written")
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// entryIsReparse reports whether a directory entry is a reparse point
// (symlink, junction, mount point, cloud placeholder ...).
func entryIsReparse(e fs.DirEntry) bool {
	info, err := e.Info()
	if err != nil {
		return false
	}
	if d, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		return d.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0
	}
	return false
}

// isElevated reports whether the process token is elevated (administrator).
func isElevated() bool {
	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return false
	}
	var tok syscall.Token
	if err := syscall.OpenProcessToken(proc, syscall.TOKEN_QUERY, &tok); err != nil {
		return false
	}
	defer tok.Close()
	var elevated, n uint32
	err = syscall.GetTokenInformation(tok, tokenElevationClass, (*byte)(unsafe.Pointer(&elevated)), uint32(unsafe.Sizeof(elevated)), &n)
	return err == nil && elevated != 0
}

// volumeReader reads a raw volume handle at absolute offsets.
type volumeReader struct {
	mu sync.Mutex
	h  syscall.Handle
}

// openVolume opens \\.\X: for reading only. FILE_SHARE_READ|WRITE|DELETE
// means the running system is not disturbed. Windows refuses this without
// administrator rights.
func openVolume(letter string) (*volumeReader, error) {
	path := `\\.\` + letter + `:`
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ, shareAll, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return &volumeReader{h: h}, nil
}

func (v *volumeReader) Close() error { return syscall.CloseHandle(v.h) }

// ReadAt reads at an absolute offset. The handle is synchronous, so the
// OVERLAPPED structure only carries the offset. Callers go through
// alignedReaderAt: a volume handle wants whole sectors.
func (v *volumeReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("volume read: negative offset")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	total := 0
	for total < len(p) {
		chunk := p[total:]
		if len(chunk) > 16<<20 {
			chunk = chunk[:16<<20]
		}
		pos := off + int64(total)
		ov := syscall.Overlapped{Offset: uint32(pos), OffsetHigh: uint32(pos >> 32)}
		var done uint32
		if err := syscall.ReadFile(v.h, chunk, &done, &ov); err != nil {
			if err == syscall.ERROR_HANDLE_EOF {
				return total, io.EOF
			}
			return total, err
		}
		if done == 0 {
			return total, io.EOF
		}
		total += int(done)
	}
	return total, nil
}
