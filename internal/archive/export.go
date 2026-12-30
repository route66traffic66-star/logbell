package archive

import (
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Device is what the archive holds of one source.
type Device struct {
	Dir   string `json:"dir"` // its directory: the address, with _ for every colon
	Days  int    `json:"days"`
	From  string `json:"from"`
	To    string `json:"to"`
	Bytes int64  `json:"bytes"`
}

// DirName is the directory that the logs of a source are kept in.
func DirName(source string) string { return dirName(source) }

// dayFile is what there is of one device and day: the .log of a day that is not over, the .log.gz, or both.
type dayFile struct{ dir, day string }

// dayFiles lists the days of the archive, the oldest first. An empty dir is every device.
func (w *Writer) dayFiles(dir, from, to string, each func(d dayFile, size int64)) ([]dayFile, error) {
	hosts, err := os.ReadDir(w.dir)
	if err != nil {
		return nil, err
	}
	var out []dayFile
	for _, h := range hosts {
		if !h.IsDir() || (dir != "" && h.Name() != dir) {
			continue
		}
		files, err := os.ReadDir(filepath.Join(w.dir, h.Name()))
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			day, ok := fileDay(f.Name())
			if !ok || (from != "" && day < from) || (to != "" && day > to) {
				continue
			}
			d := dayFile{h.Name(), day}
			if each != nil {
				if info, err := os.Stat(filepath.Join(w.dir, d.dir, f.Name())); err == nil {
					each(d, info.Size())
				}
			}
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b dayFile) int { return cmp.Or(cmp.Compare(a.day, b.day), cmp.Compare(a.dir, b.dir)) })
	return slices.Compact(out), nil
}

// Devices lists the sources that the archive has files of.
func (w *Writer) Devices() ([]Device, error) {
	by := map[string]*Device{}
	days, err := w.dayFiles("", "", "", func(d dayFile, size int64) {
		if by[d.dir] == nil {
			by[d.dir] = &Device{Dir: d.dir}
		}
		by[d.dir].Bytes += size
	})
	if err != nil {
		return nil, err
	}
	out := []Device{}
	for _, d := range days {
		x := by[d.dir]
		if x == nil {
			continue // deleted while it was counted
		}
		if x.Days++; x.From == "" {
			x.From = d.day
		}
		x.To = d.day
	}
	for _, x := range by {
		out = append(out, *x)
	}
	slices.SortFunc(out, func(a, b Device) int { return cmp.Compare(a.Dir, b.Dir) })
	return out, nil
}

// ErrNothing means that the archive has no file of that device and time.
var ErrNothing = errors.New("the archive has nothing of this device in this time")

// Export is what was chosen of the archive, ready to be written.
type Export struct {
	w    *Writer
	days []dayFile
}

// Export chooses the days from and to (2026-12-09, both included) of one device, or of all when dir is empty.
func (w *Writer) Export(dir, from, to string) (*Export, error) {
	for _, d := range []string{from, to} {
		if _, err := time.Parse(dateLayout, d); err != nil {
			return nil, errors.New("give the first and the last day as 2026-12-09")
		}
	}
	if from > to {
		return nil, errors.New("the first day is after the last one")
	}
	days, err := w.dayFiles(dir, from, to, nil)
	if err != nil {
		return nil, err
	}
	if len(days) == 0 {
		return nil, ErrNothing
	}
	return &Export{w, days}, nil
}

// Send writes the lines as they were received, day by day, as one gzip file. What is already compressed is
// passed on as it is: several gzip members one after the other are one file to every program that reads gzip.
func (e *Export) Send(ctx context.Context, out io.Writer) error {
	for _, d := range e.days {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.w.writeDay(d, out); err != nil {
			return err
		}
	}
	return nil
}

func (w *Writer) writeDay(d dayFile, out io.Writer) (err error) {
	packed, open, rest, err := w.openDay(filepath.Join(w.dir, d.dir, d.day+".log"))
	if err != nil {
		return err
	}
	if packed != nil {
		defer func() { _ = packed.Close() }() // read-only
		if _, err := io.Copy(out, packed); err != nil {
			return err
		}
	}
	if open == nil {
		return nil
	}
	defer func() { _ = open.Close() }() // read-only
	z := gzip.NewWriter(out)
	if _, err := io.CopyN(z, open, rest); err != nil {
		return err
	}
	return z.Close()
}

// openDay opens what there is of a day at one moment: the compressed file, and the .log from where the compressed file
// ends, with the number of bytes to read of it. Compression puts its file in place and removes the .log under the same
// lock, so no line can be missed or come twice. A file that was opened can still be read after it is removed.
func (w *Writer) openDay(p string) (packed, open *os.File, rest int64, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if hf := w.files[p]; hf != nil && len(hf.buf) > 0 {
		if err := w.flushLocked(hf); err != nil {
			return nil, nil, 0, err
		}
	}
	defer func() {
		if err != nil {
			for _, f := range []*os.File{packed, open} {
				if f != nil {
					_ = f.Close() // read-only
				}
			}
		}
	}()
	if packed, err = openIfThere(p + ".gz"); err != nil {
		return packed, nil, 0, err
	}
	if open, err = openIfThere(p); err != nil || open == nil {
		return packed, open, 0, err
	}
	st, err := open.Stat()
	if err != nil {
		return packed, open, 0, err
	}
	_, err = open.Seek(w.packed[p], io.SeekStart)
	return packed, open, st.Size() - w.packed[p], err
}

func openIfThere(p string) (*os.File, error) {
	f, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return f, err
}

// ---- check ----

// What is wrong with a file of the archive.
const (
	Altered  = "altered"  // its checksum is another one than on the day it was compressed
	Missing  = "missing"  // it has a checksum, and is gone
	Unlisted = "unlisted" // it is there and has no checksum
)

// Problem is one file that is not as Logbell left it.
type Problem struct {
	File string `json:"file"`
	What string `json:"what"`
}

// maxProblems bounds how many are named; the counts always hold for all.
const maxProblems = 1000

// Check is how far a check of the archive has come, and what it found.
type Check struct {
	Total    int       `json:"total"` // files to look at
	Done     int       `json:"done"`
	Bytes    int64     `json:"bytes"`
	Wrong    int       `json:"wrong"`
	Problems []Problem `json:"problems"`
	Busy     int       `json:"busy"` // being compressed at that moment, so not judged
}

func (c *Check) found(file, what string) {
	c.Wrong++
	if len(c.Problems) < maxProblems {
		c.Problems = append(c.Problems, Problem{file, what})
	}
}

// Verify compares every compressed file with its checksum in SHA256SUMS, as sha256sum -c does, and also names the files
// that have none. progress is told after every file.
func (w *Writer) Verify(ctx context.Context, progress func(Check)) (Check, error) {
	c := Check{Problems: []Problem{}}
	sums, err := w.sums()
	if err != nil {
		return c, err
	}
	there, err := filepath.Glob(filepath.Join(w.dir, "*", "*.log.gz"))
	if err != nil {
		return c, err
	}
	names := map[string]bool{}
	for rel := range sums {
		names[rel] = true
	}
	for _, p := range there {
		if rel, err := filepath.Rel(w.dir, p); err == nil {
			names[filepath.ToSlash(rel)] = true
		}
	}
	list := make([]string, 0, len(names))
	for rel := range names {
		list = append(list, rel)
	}
	slices.Sort(list)
	c.Total = len(list)
	for _, rel := range list {
		if err := ctx.Err(); err != nil {
			return c, err
		}
		if err := w.verify(rel, sums[rel], &c); err != nil {
			return c, err
		}
		c.Done++
		if progress != nil {
			progress(c)
		}
	}
	return c, nil
}

func (w *Writer) verify(rel, want string, c *Check) error {
	p := filepath.Join(w.dir, filepath.FromSlash(rel))
	for again := false; ; again = true {
		got, err := fileSHA256(p)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil && want != "" && got == want {
			if st, err := os.Stat(p); err == nil {
				c.Bytes += st.Size()
			}
			return nil
		}
		// The day may be on its way into the archive: its checksum is written just before the file is put in place.
		w.mu.Lock()
		busy := w.queued[strings.TrimSuffix(p, ".gz")]
		w.mu.Unlock()
		if busy {
			c.Busy++
			return nil
		}
		if !again { // or it was, when the checksums were read
			sums, err := w.sums()
			if err != nil {
				return err
			}
			want = sums[rel]
			continue
		}
		switch {
		case err != nil && want != "":
			c.found(rel, Missing)
		case err == nil && want == "":
			c.found(rel, Unlisted)
		case err == nil:
			c.found(rel, Altered)
		}
		return nil // neither the file nor a checksum: deleted meanwhile, for want of space
	}
}

// sums reads SHA256SUMS; of several lines for one file the last one holds.
func (w *Writer) sums() (map[string]string, error) {
	w.sumMu.Lock()
	defer w.sumMu.Unlock()
	b, err := os.ReadFile(filepath.Join(w.dir, sumsFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	out := map[string]string{}
	for l := range strings.Lines(string(b)) {
		if sum, rel, ok := strings.Cut(strings.TrimRight(l, "\r\n"), "  "); ok {
			out[rel] = sum
		}
	}
	return out, nil
}
