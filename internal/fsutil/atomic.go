// Package fsutil holds the one atomic file replacement used for small state
// and configuration files: write a fresh temporary file in the same
// directory, fsync it, then rename it over the destination.
package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// WriteFileAtomic replaces path with data, whole or not at all. The
// temporary file is created with a random name and O_EXCL (os.CreateTemp),
// so a symbolic link planted at a predictable temporary name is never
// followed, and the rename replaces a symbolic link at path itself rather
// than its target. Permissions are set before any data is written, so the
// file is never briefly readable with a wider mode.
//
// The directory is synced after the rename on a best-effort basis: some
// filesystems refuse to sync a directory, and by then the new file is
// already in place, so a sync failure there must not report the save as
// failed.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error {
		return errors.Join(err, f.Close(), os.Remove(tmp))
	}
	if err := f.Chmod(perm); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	if err := os.Rename(tmp, path); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	_ = SyncDir(dir) // best effort: the rename already put the new file in place
	return nil
}

// SyncDir flushes a directory entry to disk. It is best effort: Windows has
// no directory sync, and some filesystems answer EINVAL, EBADF or
// EOPNOTSUPP for it; those are not failures. Any other error is returned
// for callers that want to know.
func SyncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	serr := d.Sync()
	cerr := d.Close()
	if ignoreSyncErr(serr) {
		serr = nil
	}
	return errors.Join(serr, cerr)
}

// ignoreSyncErr reports whether a directory sync error only means the
// filesystem does not support syncing directories.
func ignoreSyncErr(err error) bool {
	return errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.EBADF) ||
		errors.Is(err, syscall.EOPNOTSUPP)
}
