package core

import (
	"bufio"
	"bytes"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"reflect"
)

type deltaFile struct {
	f   *os.File
	pos int64
	old [65536]byte
}

func (d *deltaFile) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := min(len(p), len(d.old))
		got, err := d.f.ReadAt(d.old[:n], d.pos)
		if err != nil && err != io.EOF {
			return total, err
		}
		for j := 0; j < n; j += 4096 {
			end := min(j+4096, n)
			if end > got || !bytes.Equal(d.old[j:end], p[j:end]) {
				if _, err = d.f.WriteAt(p[j:end], d.pos+int64(j)); err != nil {
					return total, err
				}
			}
		}
		d.pos += int64(n)
		total += n
		p = p[n:]
	}
	return total, nil
}

type alignedJSON struct {
	*bufio.Writer
	disk *deltaFile
}

func (a *alignedJSON) align() error {
	pad := (-a.disk.pos - int64(a.Buffered())) & 65535
	if pad == 0 {
		return nil
	}
	_, err := a.Write(bytes.Repeat([]byte{' '}, int(pad)))
	return err
}
func init() { deltaSave = saveBlocks }

// Only the unpublished previous inode can be modified. A reader holding
// the previous snapshot prevents a write lease, forcing fresh staging.
func saveBlocks(s *Store) error {
	dir := filepath.Dir(s.path)
	live, err := os.Lstat(s.path)
	if err != nil || !live.Mode().IsRegular() || live.Mode().Perm() != 0600 {
		return s.saveFull()
	}
	var f *os.File
	if s.slot != "" {
		fd, e := unix.Open(s.slot, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if e == nil {
			t := os.NewFile(uintptr(fd), s.slot)
			info, e := t.Stat()
			if e == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0600 && os.SameFile(info, s.previous) && !os.SameFile(info, live) {
				var st unix.Stat_t
				if unix.Fstat(fd, &st) == nil && st.Nlink == 1 {
					if _, e = unix.FcntlInt(t.Fd(), unix.F_SETLEASE, unix.F_WRLCK); e == nil {
						f = t
					}
				}
			}
			if f == nil {
				t.Close()
			}
		}
		if f == nil {
			os.Remove(s.slot)
			s.slot = ""
		}
	}
	if f == nil {
		f, err = os.CreateTemp(dir, ".incident-block-*")
		if err != nil {
			return err
		}
	}
	name := f.Name()
	done := false
	defer func() {
		f.Close()
		if !done {
			os.Remove(name)
			s.slot = ""
		}
	}()
	d := &deltaFile{f: f}
	a := &alignedJSON{bufio.NewWriterSize(d, 65536), d}
	if err = streamJSON(a, reflect.ValueOf(s.state)); err != nil {
		return err
	}
	if err = a.Flush(); err != nil {
		return err
	}
	if err = f.Truncate(d.pos); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = unix.Renameat2(unix.AT_FDCWD, name, unix.AT_FDCWD, s.path, unix.RENAME_EXCHANGE); err != nil {
		return os.Rename(name, s.path)
	}
	done = true
	s.slot = name
	s.previous = live
	return nil
}
