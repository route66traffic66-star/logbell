package syslog

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"
)

// Rotation moves a log file away between two looks at it, in one of two ways. The file is renamed (a.log to a.log.1, or
// to a.log-20261228 with logrotate's dateext) and a new one takes its name; or it is copied and emptied (copytruncate).
// Either way the lines written since the last look are only in the rotated file, which the watched path need not match,
// and with a whole directory watched, a copy looks like a new file full of new lines.

// tailBytes is how much of what was read last is kept to recognize the same content again.
const tailBytes = 256

// renameSearch is how long after a watched file was last seen a file it may have been renamed to is looked for.
const renameSearch = time.Minute

// withRotations finds the files that watched ones were rotated to since the last scan, notes how far they are read, and
// returns the paths to read: files, and before them the rotated ones that still hold unread lines and are not among them.
func (t *FileTailer) withRotations(files []string, now time.Time) []string {
	watched := make(map[string]bool, len(files))
	for _, path := range files {
		watched[path] = true
	}
	t.mu.Lock()
	known := make(map[string]fileOffset, len(t.state.Files))
	for path, rec := range t.state.Files {
		known[path] = rec
	}
	t.mu.Unlock()
	paths := make([]string, 0, len(known))
	for path := range known {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		rec := known[path]
		if rec.Rotated || rec.CopyOf != "" || rec.LastSeen.IsZero() {
			continue
		}
		fi, err := os.Stat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && now.Sub(rec.LastSeen) < renameSearch {
				if to := t.renamedTo(path, rec); to != "" { // the new file is not there yet
					rec.Rotated = true
					t.record(to, rec)
					t.forget(path)
				}
			}
			continue
		}
		if !watched[path] {
			continue
		}
		id, hasID := fileIdentity(fi)
		switch {
		case hasID && rec.ID != id:
			if to := t.renamedTo(path, rec); to != "" {
				rec.Rotated = true
				t.record(to, rec)
			}
		case fi.Size() < rec.Offset || fi.Size() > rec.Offset && !sameTail(path, rec):
			if to, toID := t.copiedTo(path, rec); to != "" {
				t.record(to, fileOffset{ID: toID, Offset: rec.Offset, Skipping: rec.Skipping, Tail: rec.Tail, LastSeen: now, Rotated: true})
			}
			t.record(path, fileOffset{ID: id, LastSeen: now}) // it was emptied
		}
	}
	return append(t.unreadRotated(files, watched), files...)
}

// unreadRotated lists the rotated files with unread lines that no watched path matches. A program that still has such
// a file open goes on writing to it until it is told to open the new one.
func (t *FileTailer) unreadRotated(files []string, watched map[string]bool) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, path := range files { // noted by versions up to 3.11.8, which knew only this name
		if rec, ok := t.state.Files[path+".1"]; ok && !watched[path+".1"] && !rec.Rotated {
			rec.Rotated = true
			t.state.Files[path+".1"] = rec
		}
	}
	var out []string
	for path, rec := range t.state.Files {
		if !rec.Rotated || watched[path] {
			continue
		}
		fi, err := os.Lstat(path)
		if err == nil && fi.Mode().IsRegular() {
			if id, ok := fileIdentity(fi); ok && id == rec.ID {
				if fi.Size() > rec.Offset {
					out = append(out, path)
				}
				continue
			}
		}
		delete(t.state.Files, path) // rotated again, compressed or deleted
		t.dirty = true
	}
	sort.Strings(out)
	return out
}

func (t *FileTailer) record(path string, rec fileOffset) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.state.Files[path], t.dirty = rec, true
}

func (t *FileTailer) forget(path string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.state.Files, path)
	t.dirty = true
}

// besides lists the regular files in the directory of path that have a name it can have been rotated to.
func besides(path string) (out []string, infos []os.FileInfo) {
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return nil, nil // the scan reports a directory that cannot be read
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !rotatedName(filepath.Base(path), e.Name()) || !isWatchableFile(e.Name()) {
			continue
		}
		if fi, err := e.Info(); err == nil {
			out, infos = append(out, filepath.Join(filepath.Dir(path), e.Name())), append(infos, fi)
		}
	}
	return out, infos
}

// renamedTo finds the new name of the file that rec is about.
func (t *FileTailer) renamedTo(path string, rec fileOffset) string {
	names, infos := besides(path)
	for i, name := range names {
		if id, ok := fileIdentity(infos[i]); ok && id == rec.ID && infos[i].Size() >= rec.Offset {
			return name
		}
	}
	return ""
}

// copiedTo finds the file that holds what path held before it was emptied.
func (t *FileTailer) copiedTo(path string, rec fileOffset) (string, fileID) {
	names, infos := besides(path)
	for i, name := range names {
		if id, _ := fileIdentity(infos[i]); infos[i].Size() >= rec.Offset && len(rec.Tail) > 0 && sameTail(name, rec) {
			return name, id
		}
	}
	return "", fileID{}
}

// copyOf reports whether a new file is a copy that logrotate is making of a watched one, and of which. The original is
// still being read, so the copy is not, until the original is emptied; withRotations then notes where to go on in the
// copy. While the copy is not complete, wait is true.
func (t *FileTailer) copyOf(path string, fi os.FileInfo) (original string, wait bool) {
	t.mu.Lock()
	var names []string
	recs := map[string]fileOffset{}
	for name, rec := range t.state.Files {
		if !rec.Rotated && rec.CopyOf == "" && len(rec.Tail) > 0 && filepath.Dir(name) == filepath.Dir(path) && rotatedName(filepath.Base(name), filepath.Base(path)) {
			names, recs[name] = append(names, name), rec
		}
	}
	t.mu.Unlock()
	sort.Strings(names)
	for _, name := range names {
		rec := recs[name]
		if fi.Size() >= rec.Offset {
			if sameTail(path, rec) {
				return name, false
			}
			continue
		}
		if of, err := os.Stat(name); err == nil && of.Size() >= rec.Offset && sameHead(path, name, fi.Size()) {
			return name, true
		}
	}
	return "", false
}

// sameTail reports whether a file holds, at the place up to which rec was read, what was read there last.
func sameTail(path string, rec fileOffset) bool {
	if len(rec.Tail) == 0 {
		return true // nothing to compare: the file was not read yet, or by a version that did not keep it
	}
	return bytes.Equal(readAt(path, rec.Offset-int64(len(rec.Tail)), int64(len(rec.Tail))), rec.Tail)
}

func sameHead(a, b string, size int64) bool {
	n := min(size, 4096)
	head := readAt(a, 0, n)
	return int64(len(head)) == n && bytes.Equal(head, readAt(b, 0, n))
}

// readAt reads n bytes of a file, or what there is of them.
func readAt(path string, from, n int64) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }() // read-only
	return tailOf(f, from, n)
}

func tailOf(f io.ReaderAt, from, n int64) []byte {
	b := make([]byte, n)
	got, _ := f.ReadAt(b, max(0, from)) // a short read is seen by its length
	return slices.Clip(b[:got])
}
