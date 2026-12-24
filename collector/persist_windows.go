//go:build windows

package main

// persist_windows.go: the questions gather.go asks, put to Windows. Every call
// here reads: keys are opened with KEY_READ, the service manager with the right
// to list, processes with the right to ask their path. Nothing is started but a
// copy of this program, which does the check, and schtasks.exe, to list tasks
// when their files may not be read.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	wintrust = syscall.NewLazyDLL("wintrust.dll")
	crypt32  = syscall.NewLazyDLL("crypt32.dll")

	procRegEnumValue         = advapi32.NewProc("RegEnumValueW")
	procOpenSCManager        = advapi32.NewProc("OpenSCManagerW")
	procCloseServiceHandle   = advapi32.NewProc("CloseServiceHandle")
	procEnumServicesStatusEx = advapi32.NewProc("EnumServicesStatusExW")
	procFullImageName        = kernel32.NewProc("QueryFullProcessImageNameW")
	procConsoleProcessList   = kernel32.NewProc("GetConsoleProcessList")
	procFileAttributes       = kernel32.NewProc("GetFileAttributesW")

	procWinVerifyTrust   = wintrust.NewProc("WinVerifyTrust")
	procCatAcquire       = wintrust.NewProc("CryptCATAdminAcquireContext2")
	procCatHash          = wintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	procCatFind          = wintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCatInfo          = wintrust.NewProc("CryptCATCatalogInfoFromContext")
	procCatRelease       = wintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	procCatDone          = wintrust.NewProc("CryptCATAdminReleaseContext")
	procProviderData     = wintrust.NewProc("WTHelperProvDataFromStateData")
	procSignerFromChain  = wintrust.NewProc("WTHelperGetProvSignerFromChain")
	procCertNameToString = crypt32.NewProc("CertGetNameStringW")
)

func wide(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		p, _ = syscall.UTF16PtrFromString("")
	}
	return p
}

// fileTimeOf turns a Windows time into Go's, and the "never" value into none.
func fileTimeOf(t syscall.Filetime) time.Time {
	if t.HighDateTime == 0 {
		return time.Time{}
	}
	return time.Unix(0, t.Nanoseconds()).UTC()
}

// readRegKey reads a key with its values and the names of the keys below it.
func readRegKey(path string) (*regKey, error) {
	root := syscall.Handle(syscall.HKEY_LOCAL_MACHINE)
	rest := strings.TrimPrefix(path, `HKLM\`)
	if strings.HasPrefix(path, `HKU\`) {
		root, rest = syscall.HKEY_USERS, path[4:]
	}
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(root, wide(rest), 0, syscall.KEY_READ|syscall.KEY_WOW64_64KEY, &h); err != nil {
		return nil, err // a missing key is ERROR_FILE_NOT_FOUND, which is fs.ErrNotExist
	}
	defer syscall.RegCloseKey(h)
	var keys, values, longestKey, longestName, longestValue uint32
	var mod syscall.Filetime
	if err := syscall.RegQueryInfoKey(h, nil, nil, nil, &keys, &longestKey, nil, &values, &longestName, &longestValue, nil, &mod); err != nil {
		return nil, err
	}
	k := &regKey{Text: map[string]string{}, Data: map[string][]byte{}, Mod: fileTimeOf(mod)}
	name := make([]uint16, longestKey+2)
	for i := uint32(0); i < keys; i++ {
		n := uint32(len(name))
		if syscall.RegEnumKeyEx(h, i, &name[0], &n, nil, nil, nil, nil) == nil {
			k.Keys = append(k.Keys, syscall.UTF16ToString(name[:n]))
		}
	}
	if longestValue > 1<<20 {
		longestValue = 1 << 20
	}
	name = make([]uint16, longestName+2)
	for i := uint32(0); i < values; i++ {
		data := make([]byte, longestValue+4)
		n, size, kind := uint32(len(name)), uint32(len(data)), uint32(0)
		r, _, _ := procRegEnumValue.Call(uintptr(h), uintptr(i), uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&n)), 0,
			uintptr(unsafe.Pointer(&kind)), uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(&size)))
		if r != 0 || int(size) > len(data) {
			continue
		}
		id := syscall.UTF16ToString(name[:n])
		k.Names = append(k.Names, id)
		id = strings.ToLower(id)
		data = data[:size]
		k.Data[id] = data
		switch kind {
		case syscall.REG_SZ, syscall.REG_EXPAND_SZ:
			k.Text[id] = strings.TrimRight(wideText(append(data, 0, 0), 0), " ")
		case syscall.REG_MULTI_SZ:
			var parts []string
			for o := 0; o < len(data); {
				s := wideText(append(data[:len(data):len(data)], 0, 0), o)
				if s == "" {
					break
				}
				parts = append(parts, s)
				o += 2 * (len(syscall.StringToUTF16(s)))
			}
			k.Text[id] = strings.Join(parts, "; ")
		}
	}
	return k, nil
}

func listFolder(dir string) ([]listed, error) {
	ents, err := os.ReadDir(redirectPath(dir))
	if err != nil {
		return nil, err
	}
	var out []listed
	for _, e := range ents {
		f := listed{Name: e.Name(), Dir: e.IsDir()}
		if info, err := e.Info(); err == nil {
			if d, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
				f.Created = fileTimeOf(d.CreationTime)
			}
		}
		out = append(out, f)
	}
	return out, nil
}

func readSmall(path string) ([]byte, error) {
	f, err := openForRead(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 8<<20))
}

// onFixedDisk reports whether a full path is on a disk of this machine. Asking
// about one on a network drive would contact another machine.
func onFixedDisk(path string) bool {
	return len(path) > 3 && path[1] == ':' && otherDrive(path[:1]) != nil
}

// hereNow reports whether a file can be read without fetching it from a cloud.
func hereNow(path string) bool {
	const offline, recallOnRead = 0x1000, 0x400000 // 0x40000 only means "recall" in a folder's list; here it is an ordinary file with extra attributes
	a, _, _ := procFileAttributes.Call(uintptr(unsafe.Pointer(wide(redirectPath(path)))))
	return uint32(a) != 0xffffffff && uint32(a)&(offline|recallOnRead) == 0
}

func factsOf(path string) facts {
	if !onFixedDisk(path) {
		return facts{Signed: "unknown"}
	}
	st, err := os.Stat(redirectPath(path))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return facts{Exists: "no"}
		}
		return facts{Signed: "unknown"}
	}
	f := facts{Exists: "yes", Signed: "unknown"}
	if d, ok := st.Sys().(*syscall.Win32FileAttributeData); ok {
		f.Created = fileTimeOf(d.CreationTime)
	}
	// The files of an app from the Store are not signed one by one: the package
	// is, and only Windows can write to its folder.
	if st.IsDir() || !hereNow(path) || strings.Contains(strings.ToLower(path), `\program files\windowsapps\`) {
		return f
	}
	f.Signed, f.Signer = signatureOf(redirectPath(path))
	return f
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

type guid struct {
	a    uint32
	b, c uint16
	d    [8]byte
}

var verifyV2 = guid{0xaac56b, 0xcd44, 0x11d0, [8]byte{0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee}}

type trustFile struct {
	size  uint32
	path  *uint16
	file  syscall.Handle
	known *guid
}

type trustCatalog struct {
	size     uint32
	version  uint32
	catalog  *uint16
	tag      *uint16
	path     *uint16
	file     syscall.Handle
	hash     *byte
	hashSize uint32
	context  uintptr
	admin    uintptr
}

type trustData struct {
	size        uint32
	policy, sip uintptr
	ui          uint32
	revocation  uint32
	choice      uint32
	what        unsafe.Pointer
	action      uint32
	state       uintptr
	url         *uint16
	flags       uint32
	uiContext   uint32
	settings    uintptr
}

type catalogInfo struct {
	size uint32
	path [260]uint16
}

const (
	trustNoUI        = 2
	trustChoiceFile  = 1
	trustChoiceCat   = 2
	trustVerify      = 1
	trustClose       = 2
	trustSafer       = 0x100
	trustCacheOnly   = 0x1000 // never fetch anything from the network
	trustNoSignature = 0x800B0100
	trustUnknownForm = 0x800B0003
	trustNoProvider  = 0x800B0001
	invalidHandle    = ^uintptr(0)
)

// verify asks Windows whether a signature is good, without checking for
// revocation, which would use the network.
func verify(choice uint32, what unsafe.Pointer) (status uint32, signer string) {
	d := trustData{ui: trustNoUI, choice: choice, what: what, action: trustVerify, flags: trustSafer | trustCacheOnly}
	d.size = uint32(unsafe.Sizeof(d))
	r, _, _ := procWinVerifyTrust.Call(invalidHandle, uintptr(unsafe.Pointer(&verifyV2)), uintptr(unsafe.Pointer(&d)))
	if uint32(r) == 0 {
		signer = signerOf(d.state)
	}
	d.action = trustClose
	procWinVerifyTrust.Call(invalidHandle, uintptr(unsafe.Pointer(&verifyV2)), uintptr(unsafe.Pointer(&d)))
	return uint32(r), signer
}

// signerOf is the name on the certificate of a signature that was just checked.
func signerOf(state uintptr) string {
	if state == 0 || procProviderData.Find() != nil || procSignerFromChain.Find() != nil {
		return ""
	}
	data, _, _ := procProviderData.Call(state)
	if data == 0 {
		return ""
	}
	sgnr, _, _ := procSignerFromChain.Call(data, 0, 0, 0)
	if sgnr == 0 {
		return ""
	}
	// CRYPT_PROVIDER_SGNR: size, time, number of certificates, the certificates.
	s := *(**struct {
		size  uint32
		when  syscall.Filetime
		n     uint32
		chain *struct {
			size uint32
			cert uintptr
		}
	})(unsafe.Pointer(&sgnr))
	if s.n == 0 || s.chain == nil || s.chain.cert == 0 {
		return ""
	}
	var name [256]uint16
	const simpleName = 4
	procCertNameToString.Call(s.chain.cert, simpleName, 0, 0, uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)))
	return syscall.UTF16ToString(name[:])
}

// signatureOf checks the signature inside a file and, when there is none, looks
// for the file in the catalogues Windows keeps of its own files and drivers.
func signatureOf(path string) (signed, signer string) {
	if procWinVerifyTrust.Find() != nil {
		return "unknown", ""
	}
	f, err := openForRead(path)
	if err != nil {
		return "unknown", ""
	}
	defer f.Close()
	h := syscall.Handle(f.Fd())
	tf := trustFile{path: wide(path), file: h}
	tf.size = uint32(unsafe.Sizeof(tf))
	status, signer := verify(trustChoiceFile, unsafe.Pointer(&tf))
	if status == 0 {
		return "yes", signer
	}
	if ok, who := inCatalogue(path, h); ok {
		return "yes", who
	}
	switch status {
	case trustNoSignature, trustUnknownForm, trustNoProvider:
		return "no", ""
	}
	return "no", "" // there is a signature, and it is not good
}

func inCatalogue(path string, h syscall.Handle) (bool, string) {
	if procCatAcquire.Find() != nil || procCatHash.Find() != nil {
		return false, ""
	}
	for _, algorithm := range []string{"SHA256", "SHA1"} {
		var admin uintptr
		if r, _, _ := procCatAcquire.Call(uintptr(unsafe.Pointer(&admin)), 0, uintptr(unsafe.Pointer(wide(algorithm))), 0, 0); r == 0 {
			continue
		}
		ok, who := searchCatalogues(admin, path, h)
		procCatDone.Call(admin, 0)
		if ok {
			return true, who
		}
	}
	return false, ""
}

func searchCatalogues(admin uintptr, path string, h syscall.Handle) (bool, string) {
	hash := make([]byte, 64)
	size := uint32(len(hash))
	if r, _, _ := procCatHash.Call(admin, uintptr(h), uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&hash[0])), 0); r == 0 || size == 0 {
		return false, ""
	}
	hash = hash[:size]
	var tag strings.Builder
	for _, b := range hash {
		tag.WriteString(strings.ToUpper(strconv.FormatUint(uint64(b)|0x100, 16)[1:]))
	}
	context, _, _ := procCatFind.Call(admin, uintptr(unsafe.Pointer(&hash[0])), uintptr(size), 0, 0)
	if context == 0 {
		return false, ""
	}
	defer procCatRelease.Call(admin, context, 0)
	var info catalogInfo
	info.size = uint32(unsafe.Sizeof(info))
	if r, _, _ := procCatInfo.Call(context, uintptr(unsafe.Pointer(&info)), 0); r == 0 {
		return false, ""
	}
	c := trustCatalog{catalog: &info.path[0], tag: wide(tag.String()), path: wide(path), file: h, hash: &hash[0], hashSize: size, admin: admin}
	c.size = uint32(unsafe.Sizeof(c))
	status, who := verify(trustChoiceCat, unsafe.Pointer(&c))
	return status == 0, who
}

// ---------------------------------------------------------------------------
// Services, processes and tasks
// ---------------------------------------------------------------------------

func runningServices() (map[string]bool, error) {
	const canConnect, canEnumerate, allTypes, active, info = 1, 4, 0x3f, 1, 0
	m, _, err := procOpenSCManager.Call(0, 0, canConnect|canEnumerate)
	if m == 0 {
		return nil, err
	}
	defer procCloseServiceHandle.Call(m)
	type status struct {
		name, display *uint16
		state         [9]uint32
	}
	out := map[string]bool{}
	buf := make([]byte, 256<<10)
	var next uint32
	for round := 0; round < 100; round++ {
		var need, n uint32
		r, _, err := procEnumServicesStatusEx.Call(m, info, allTypes, active, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
			uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&next)), 0)
		if r == 0 && err != syscall.ERROR_MORE_DATA {
			return nil, err
		}
		size := unsafe.Sizeof(status{})
		for i := uintptr(0); i < uintptr(n); i++ {
			s := (*status)(unsafe.Pointer(&buf[i*size]))
			o := int(uintptr(unsafe.Pointer(s.name)) - uintptr(unsafe.Pointer(&buf[0])))
			if o >= 0 && o < len(buf) && s.state[1] == 4 { // SERVICE_RUNNING
				out[strings.ToLower(wideText(buf, o))] = true
			}
		}
		if r != 0 {
			return out, nil
		}
	}
	return out, nil
}

func runningPrograms() []runningProc {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer syscall.CloseHandle(snap)
	var out []runningProc
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(snap, &e); err == nil; err = syscall.Process32Next(snap, &e) {
		p := runningProc{PID: strconv.FormatUint(uint64(e.ProcessID), 10), Name: syscall.UTF16ToString(e.ExeFile[:])}
		const limitedInformation = 0x1000
		if h, err := syscall.OpenProcess(limitedInformation, false, e.ProcessID); err == nil {
			var name [2048]uint16
			n := uint32(len(name))
			if r, _, _ := procFullImageName.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&n))); r != 0 {
				p.Path = syscall.UTF16ToString(name[:n])
			}
			syscall.CloseHandle(h)
		}
		out = append(out, p)
	}
	return out
}

// taskFiles reads the tasks from their files, which an administrator may do.
// Otherwise schtasks.exe lists the ones this person may see.
func taskFiles(root string, admin bool) ([]taskText, []string, error) {
	top := redirectPath(root + `\System32\Tasks`)
	var out []taskText
	var away []string
	if admin {
		err := filepath.WalkDir(top, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				away = append(away, "some scheduled tasks")
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			b, err := readSmall(path)
			if err != nil {
				away = append(away, "some scheduled tasks")
				return nil
			}
			t := taskText{Name: path[len(top):], XML: b}
			if info, err := d.Info(); err == nil {
				t.Mod = info.ModTime()
			}
			out = append(out, t)
			return nil
		})
		if err == nil && len(out) > 0 {
			return out, away, nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, redirectPath(root+`\System32\schtasks.exe`), "/query", "/xml", "ONE")
	cmd.WaitDelay = 5 * time.Second
	text, err := cmd.Output()
	if out = splitTasks(text); len(out) == 0 && err != nil {
		return nil, nil, err
	}
	if !admin {
		away = append(away, "scheduled tasks of other people and some of Windows' own")
	}
	return out, away, nil
}

// inDomain reports whether this machine belongs to a domain.
func inDomain() bool {
	var name *uint16
	var kind uint32
	if syscall.NetGetJoinInformation(nil, &name, &kind) != nil {
		return false
	}
	syscall.NetApiBufferFree((*byte)(unsafe.Pointer(name)))
	return kind == syscall.NetSetupDomainName
}

// realMachine is the machine this program is running on. live has the files the
// script wrote, by name.
func realMachine(live map[string][]byte, now time.Time) *probe {
	root := os.Getenv("SystemRoot")
	admin := isElevated()
	names := map[string]string{}
	var procs []runningProc
	return &probe{
		reg: readRegKey, list: listFolder, read: readSmall, facts: factsOf, running: runningServices, now: now, admin: admin, joined: inDomain(),
		exists: func(path string) bool {
			if !onFixedDisk(path) {
				return false
			}
			st, err := os.Stat(redirectPath(path))
			return err == nil && !st.IsDir()
		},
		account: func(sid string) string {
			if n, ok := names[sid]; ok {
				return n
			}
			n := sid
			if s, err := syscall.StringToSid(sid); err == nil {
				if name, domain, _, err := s.LookupAccount(""); err == nil {
					n = strings.TrimPrefix(domain+`\`+name, `\`)
				}
			}
			names[sid] = n
			return n
		},
		procs: func() []runningProc {
			if procs == nil {
				procs = runningPrograms()
			}
			return procs
		},
		tasks:  func() ([]taskText, []string, error) { return taskFiles(root, admin) },
		live:   func(name string) []byte { return live[strings.ToLower(name)] },
		getenv: os.Getenv,
	}
}

// checkFlag is how this program asks another copy of itself to run the check.
// The check goes through a lot of Windows' own code, and a fault in there could
// end the program. In a copy it cannot take the unfinished zip with it, and a
// copy that takes too long can be stopped.
const checkFlag = "-check-still-running"

// answer is what the copy sends back.
type answer struct {
	Screen               []string
	Table                []byte
	First, Look, Entries int
	Away                 []string
	Err                  string
}

// checkMachine runs the check on this machine. live has the files the script wrote.
func checkMachine(live map[string][]byte, now time.Time) (a answer) {
	defer func() {
		if e := recover(); e != nil {
			a = answer{Err: fmt.Sprint("the check stopped because of a mistake in this program: ", e)}
		}
	}()
	r, list, c, err := check(realMachine(live, now))
	if err != nil {
		return answer{Err: err.Error()}
	}
	var b bytes.Buffer
	if err := r.writePersistCSV(&b, list); err != nil {
		return answer{Err: err.Error()}
	}
	first, look, _ := counts(list)
	return answer{Screen: r.screenList(list, c, now), Table: b.Bytes(), First: first, Look: look, Entries: len(list), Away: c.Away}
}

// answerCheck is the copy's side: the live files come in, the answer goes out.
func answerCheck(in io.Reader, out io.Writer) int {
	var live map[string][]byte
	if err := json.NewDecoder(in).Decode(&live); err != nil {
		return 1
	}
	if json.NewEncoder(out).Encode(checkMachine(live, time.Now().UTC())) != nil {
		return 1
	}
	return 0
}

// askCheck runs the check in a copy of this program.
func askCheck(live map[string][]byte, limit time.Duration) (answer, error) {
	self, err := os.Executable()
	if err != nil {
		return answer{}, err
	}
	in, err := json.Marshal(live)
	if err != nil {
		return answer{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, checkFlag)
	cmd.Stdin = bytes.NewReader(in)
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return answer{}, fmt.Errorf("it took longer than %s", limit)
	}
	var a answer
	if json.Unmarshal(out, &a) != nil {
		if err == nil {
			err = errors.New("its answer could not be read")
		}
		return answer{}, err
	}
	if a.Err != "" {
		return answer{}, errors.New(a.Err)
	}
	return a, nil
}

// ownWindow reports whether this program is alone in its console window, which
// is so when it was opened with a double click: the window closes with it.
func ownWindow() bool {
	var ids [4]uint32
	n, _, _ := procConsoleProcessList.Call(uintptr(unsafe.Pointer(&ids[0])), uintptr(len(ids)))
	return n == 1
}

// isConsole reports whether a stream is a console window, not a file or a pipe.
func isConsole(f *os.File) bool {
	var mode uint32
	return syscall.GetConsoleMode(syscall.Handle(f.Fd()), &mode) == nil
}
