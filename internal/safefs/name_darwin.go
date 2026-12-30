package safefs

import (
	"encoding/binary"
	"syscall"
	"unsafe"
)

// Values of getattrlist(2).
const (
	attrBitMapCount = 5
	attrCmnName     = 0x1
	fsoptNoFollow   = 0x1
	// nameBuffer holds the length, the reference and the longest name.
	nameBuffer = 1024 + 12
)

type attrList struct {
	count, _                        uint16
	common, volume, dir, file, fork uint32
}

// nameOnDisk asks the system for the name an entry has on disk, or returns "" when it gives none.
// It reads metadata only, as lstat does: nothing is opened or listed and no link is followed.
func nameOnDisk(path string) string {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return ""
	}
	list := attrList{count: attrBitMapCount, common: attrCmnName}
	var buf [nameBuffer]byte
	_, _, errno := syscall.Syscall6(syscall.SYS_GETATTRLIST,
		uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&list)), //nolint:gosec // arguments of getattrlist(2), which the standard library does not wrap
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), fsoptNoFollow, 0) //nolint:gosec // as above
	if errno != 0 {
		return ""
	}
	// The reference after the total length gives the name's offset, from the reference itself, and
	// its length with the closing NUL.
	start := 4 + uint64(binary.LittleEndian.Uint32(buf[4:]))
	end := start + uint64(binary.LittleEndian.Uint32(buf[8:]))
	if end <= start || end > uint64(len(buf)) {
		return ""
	}
	return string(buf[start : end-1])
}
