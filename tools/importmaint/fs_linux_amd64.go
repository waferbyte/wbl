package importmaint

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

func identity(s *syscall.Stat_t) Identity {
	return Identity{Device: uint64(s.Dev), Inode: s.Ino, Mode: s.Mode, UID: s.Uid, GID: s.Gid, Links: uint64(s.Nlink), ModifiedNS: s.Mtim.Sec*1e9 + s.Mtim.Nsec, ChangedNS: s.Ctim.Sec*1e9 + s.Ctim.Nsec}
}
func writableIdentity(path string, id Identity) error {
	if id.UID != uint32(os.Geteuid()) || id.Links != 1 || id.Mode&0200 == 0 || id.Mode&07000 != 0 || id.XattrBytes != 0 {
		return problem("E-IMPORT-OWNERSHIP", path, "owned source must be a single-link regular file writable by its current user owner, without special mode bits or extended ACL/attributes (unsupported metadata is never silently discarded)")
	}
	return nil
}
func openDirectory(path string) (int, error) {
	if !filepath.IsAbs(path) {
		return -1, problem("E-IMPORT-PATH", path, "absolute directory required")
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, part := range strings.Split(filepath.Clean(path), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		next, er := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		syscall.Close(fd)
		if er != nil {
			return -1, problem("E-IMPORT-PATH", path, "directory must exist without symlink traversal: "+er.Error())
		}
		fd = next
	}
	return fd, nil
}
func safeDirectory(path string) error {
	fd, err := openDirectory(path)
	if err == nil {
		syscall.Close(fd)
	}
	return err
}
func parent(path string) (int, string, error) {
	if !filepath.IsAbs(path) {
		return -1, "", problem("E-IMPORT-PATH", path, "absolute file required")
	}
	fd, err := openDirectory(filepath.Dir(path))
	return fd, filepath.Base(path), err
}
func readAt(fd int, name string) ([]byte, Identity, error) {
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return nil, Identity{}, fmt.Errorf("unsafe relative file name")
	}
	pinned, err := syscall.Openat(fd, name, 0x200000|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0) // Linux O_PATH
	if err != nil {
		return nil, Identity{}, err
	}
	defer syscall.Close(pinned)
	var selected syscall.Stat_t
	if err = syscall.Fstat(pinned, &selected); err != nil {
		return nil, Identity{}, err
	}
	if selected.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, Identity{}, fmt.Errorf("not a regular source file")
	}
	// Reopen our already validated regular inode, not a raced pathname. This
	// Linux profile requires procfs. A FIFO/device is never opened for reading.
	n, err := syscall.Open("/proc/self/fd/"+strconv.Itoa(pinned), syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, Identity{}, err
	}
	f := os.NewFile(uintptr(n), name)
	defer f.Close()
	var a, b syscall.Stat_t
	if err = syscall.Fstat(n, &a); err != nil {
		return nil, Identity{}, err
	}
	if a.Dev != selected.Dev || a.Ino != selected.Ino {
		return nil, Identity{}, fmt.Errorf("pinned source identity changed")
	}
	if a.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, Identity{}, fmt.Errorf("not a regular source file")
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, Identity{}, err
	}
	if err = syscall.Fstat(n, &b); err != nil {
		return nil, Identity{}, err
	}
	if identity(&a) != identity(&b) {
		return nil, Identity{}, problem("E-IMPORT-CONCURRENT", name, "file changed while being read")
	}
	id := identity(&b)
	names, _, errno := syscall.Syscall(syscall.SYS_FLISTXATTR, uintptr(n), 0, 0)
	if errno != 0 && errno != syscall.ENOTSUP {
		return nil, Identity{}, errno
	}
	if errno == 0 {
		id.XattrBytes = uint64(names)
	}
	return raw, id, nil
}
func safeRead(path string) ([]byte, Identity, error) {
	fd, name, err := parent(path)
	if err != nil {
		return nil, Identity{}, err
	}
	defer syscall.Close(fd)
	raw, id, err := readAt(fd, name)
	if err != nil {
		if _, ok := err.(*Error); ok {
			return nil, Identity{}, err
		}
		return nil, Identity{}, problem("E-IMPORT-PATH", path, "regular no-symlink source required: "+err.Error())
	}
	return raw, id, nil
}
func writeAt(fd int, name string, raw []byte, mode uint32) error {
	f, _, err := anonymousFile(fd, raw, mode, -1)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = linkAnonymous(int(f.Fd()), fd, name); err != nil {
		return err
	}
	return syncFD(fd)
}

// Complete bytes and metadata are durable before a name becomes visible. A
// source stage's inode receipt can therefore be persisted before its link.
func anonymousFile(parent int, raw []byte, mode uint32, gid int) (*os.File, Identity, error) {
	n, err := syscall.Openat(parent, ".", 0x410000|syscall.O_RDWR|syscall.O_CLOEXEC, 0600) // Linux/amd64 O_TMPFILE
	if err != nil {
		return nil, Identity{}, problem("E-IMPORT-FILESYSTEM", "", "filesystem must support anonymous atomic staging: "+err.Error())
	}
	f := os.NewFile(uintptr(n), "wbl-import-anonymous-stage")
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()
	if _, err = f.Write(raw); err != nil {
		return nil, Identity{}, err
	}
	if gid >= 0 {
		var s syscall.Stat_t
		if err = syscall.Fstat(n, &s); err != nil {
			return nil, Identity{}, err
		}
		if s.Gid != uint32(gid) {
			if err = syscall.Fchown(n, -1, gid); err != nil {
				return nil, Identity{}, err
			}
		}
	}
	if err = f.Chmod(os.FileMode(mode & 0777)); err != nil {
		return nil, Identity{}, err
	}
	if err = f.Sync(); err != nil {
		return nil, Identity{}, err
	}
	var s syscall.Stat_t
	if err = syscall.Fstat(n, &s); err != nil {
		return nil, Identity{}, err
	}
	id := identity(&s)
	id.Links = 1
	names, _, errno := syscall.Syscall(syscall.SYS_FLISTXATTR, uintptr(n), 0, 0)
	if errno != 0 && errno != syscall.ENOTSUP {
		return nil, Identity{}, errno
	}
	if errno == 0 {
		id.XattrBytes = uint64(names)
	}
	ok = true
	return f, id, nil
}
func linkAnonymous(fd, parent int, name string) error {
	old, err := syscall.BytePtrFromString("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return err
	}
	target, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	oldDir := -100
	_, _, errno := syscall.Syscall6(syscall.SYS_LINKAT, uintptr(oldDir), uintptr(unsafe.Pointer(old)), uintptr(parent), uintptr(unsafe.Pointer(target)), 0x400, 0) // AT_SYMLINK_FOLLOW for our owned anonymous FD only
	if errno != 0 {
		return errno
	}
	return nil
}
func syncFD(fd int) error { return syscall.Fsync(fd) }
func closeFD(fd int)      { _ = syscall.Close(fd) }

// Exchange retains the displaced source instead of unlinking a concurrent edit.
// Unsupported kernels/filesystems fail during the preflight exchange probe.
func exchange(fd int, a, b string) error {
	return renameFlags(fd, a, b, 2)
}
func renameNoReplace(fd int, a, b string) error { return renameFlags(fd, a, b, 1) }
func renameFlags(fd int, a, b string, flags uintptr) error {
	ap, err := syscall.BytePtrFromString(a)
	if err != nil {
		return err
	}
	bp, err := syscall.BytePtrFromString(b)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(316, uintptr(fd), uintptr(unsafe.Pointer(ap)), uintptr(fd), uintptr(unsafe.Pointer(bp)), flags, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
func sameAfterRename(a, b Identity) bool { a.ChangedNS = 0; b.ChangedNS = 0; return a == b }
func removeDirectoryAt(fd int, name string) error {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(syscall.SYS_UNLINKAT, uintptr(fd), uintptr(unsafe.Pointer(p)), 0x200)
	if errno != 0 {
		return errno
	}
	return nil
}
func dirSame(fd int, path string) error {
	current, err := openDirectory(path)
	if err != nil {
		return err
	}
	defer syscall.Close(current)
	var a, b syscall.Stat_t
	if err = syscall.Fstat(fd, &a); err != nil {
		return err
	}
	if err = syscall.Fstat(current, &b); err != nil {
		return err
	}
	if a.Dev != b.Dev || a.Ino != b.Ino {
		return problem("E-IMPORT-CONCURRENT", path, "parent directory changed")
	}
	return nil
}
