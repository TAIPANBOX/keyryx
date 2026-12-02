package wlog

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/keyryx/internal/merkle"
	"github.com/TAIPANBOX/keyryx/internal/statement"
)

// The edges of what an open log writes, compacts and refuses, each found by
// breaking the code on purpose and seeing no test go red.

func lineCount(t *testing.T, path string) int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(raw), "\n")
}

// Of several heads of one size, a time-stamp was taken of the last: the
// compaction keeps that one and no other of that size.
func TestACompactionKeepsOnlyTheStampedHeadOfItsSize(t *testing.T) {
	defer func(old int) { maxLoose = old }(maxLoose)
	maxLoose = 2
	s := newStand(t)
	s.grow(t, 0, 2)
	s.now = s.now.Add(time.Minute)
	stamped, err := s.log.Sign(s.store)
	if err != nil || stamped.Size != 2 {
		t.Fatalf("a second head over the same entries: %+v %v", stamped, err)
	}
	if err := s.log.Anchor(stamped, "dG9rZW4", s.now.Unix()); err != nil {
		t.Fatal(err)
	}
	var last Head
	for i := range 3 {
		last = s.grow(t, 10+i, 1)
	}
	got := heads(t, s.log)
	if len(got) != 2 || got[0] != stamped || got[1] != last {
		t.Fatalf("after the compaction the heads are %+v, want the stamped one and the latest", got)
	}
}

// The heads file holds the latest and at most maxLoose others before a
// compaction, and the head that passes the bound compacts it.
func TestTheHeadsFileGrowsToTheBoundAndNoFurther(t *testing.T) {
	defer func(old int) { maxLoose = old }(maxLoose)
	maxLoose = 3
	s := newStand(t)
	p := filepath.Join(s.dir, HeadsFile)
	for i := range 4 {
		s.grow(t, i, 1)
		if n := lineCount(t, p); n != i+1 {
			t.Fatalf("after head %d the heads file holds %d lines, want %d", i+1, n, i+1)
		}
	}
	s.grow(t, 4, 1)
	if n := lineCount(t, p); n != 1 {
		t.Fatalf("the head past the bound left %d lines, want the latest alone", n)
	}
}

// Entries no head covers are cut from the file, not only from memory, so
// what is appended next sits where the index says it does.
func TestUnsignedEntriesAreCutFromTheFile(t *testing.T) {
	s := newStand(t)
	s.grow(t, 0, 3)
	if err := s.log.Append(entry(3), entry(4)); err != nil {
		t.Fatal(err)
	}
	_ = s.log.Close()
	s.reopen(t)
	if n := lineCount(t, filepath.Join(s.dir, LogFile)); n != 3 || s.log.Size() != 3 {
		t.Fatalf("after a reopen the log file holds %d lines and the log %d entries, want 3 and 3", n, s.log.Size())
	}
	h := s.grow(t, 7, 2)
	lines, err := s.log.Lines(3, 5)
	if err != nil || len(lines) != 2 || !strings.Contains(string(lines[0]), `"lines":7,`) {
		t.Fatalf("the entries appended after the cut read back as %q, %v", lines, err)
	}
	s.reopen(t)
	if latest, _ := s.log.Latest(); latest != h || s.log.Size() != 5 {
		t.Fatalf("after the cut and a reopen: %d entries, latest %+v", s.log.Size(), latest)
	}
}

// halfWriter writes part of what it is given and then fails, as a full disk
// does.
type halfWriter struct{ appendFile }

func (h halfWriter) Write(b []byte) (int, error) {
	n, _ := h.appendFile.Write(b[:len(b)/2])
	return n, errors.New("no space left on device")
}

func TestAWriteThatFailsHalfwayLeavesNoTrace(t *testing.T) {
	s := newStand(t)
	s.grow(t, 0, 2)
	logPath, headsPath := filepath.Join(s.dir, LogFile), filepath.Join(s.dir, HeadsFile)
	logBefore, _ := os.ReadFile(logPath)
	headsBefore, _ := os.ReadFile(headsPath)

	real := s.log.logF
	s.log.logF = halfWriter{real}
	if err := s.log.Append(entry(2), entry(3)); err == nil {
		t.Fatal("a write that failed halfway was not refused")
	}
	s.log.logF = real
	if raw, _ := os.ReadFile(logPath); string(raw) != string(logBefore) || s.log.Size() != 2 {
		t.Fatalf("a failed append left %d bytes more and %d entries", len(raw)-len(logBefore), s.log.Size())
	}

	realIdx := s.log.idxF
	ro, err := os.Open(filepath.Join(s.dir, IndexFile))
	if err != nil {
		t.Fatal(err)
	}
	s.log.idxF = ro
	if err := s.log.Append(entry(2)); err == nil {
		t.Fatal("an append whose index could not be written was not refused")
	}
	s.log.idxF = realIdx
	_ = ro.Close()
	if raw, _ := os.ReadFile(logPath); string(raw) != string(logBefore) || s.log.Size() != 2 {
		t.Fatal("an append whose index failed left its lines in the log")
	}

	if err := s.log.Append(entry(2)); err != nil {
		t.Fatal(err)
	}
	realHeads := s.log.headsF
	s.log.headsF = halfWriter{realHeads}
	if _, err := s.log.Sign(s.store); err == nil {
		t.Fatal("a head that failed halfway was not refused")
	}
	s.log.headsF = realHeads
	if raw, _ := os.ReadFile(headsPath); string(raw) != string(headsBefore) {
		t.Fatalf("a failed head left %d bytes in the heads file", len(raw)-len(headsBefore))
	}
	h := s.grow(t, 3, 1)
	s.reopen(t)
	if latest, _ := s.log.Latest(); latest != h || s.log.Size() != 4 {
		t.Fatalf("after the failures and a reopen: %d entries, latest %+v", s.log.Size(), latest)
	}
}

// A last line with no LF is torn whatever its length, as it was when the
// whole file was read: a crash in the middle of a long line loses that line.
func TestATornLineLongerThanTheCapIsDiscarded(t *testing.T) {
	s := newStand(t)
	s.grow(t, 0, 2)
	f, _ := os.OpenFile(filepath.Join(s.dir, LogFile), os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString(strings.Repeat("x", 3*MaxLine))
	_ = f.Close()
	_ = s.log.Close()
	s.reopen(t)
	if s.log.Size() != 2 {
		t.Fatalf("after a long torn line the log holds %d entries", s.log.Size())
	}
	if n := lineCount(t, filepath.Join(s.dir, LogFile)); n != 2 {
		t.Fatalf("the long torn line was left in the file: %d lines", n)
	}
}

// A head over no entry is refused even signed by the witness's own key: the
// empty tree's root would otherwise match it.
func TestAHeadOverNoEntryRefusesTheStart(t *testing.T) {
	s := newStand(t)
	s.grow(t, 0, 2)
	var f merkle.Frontier
	empty, _ := json.Marshal(s.signHead(t, &f, t0.Unix()))
	p := filepath.Join(s.dir, HeadsFile)
	raw, _ := os.ReadFile(p)
	_ = os.WriteFile(p, append(append(empty, '\n'), raw...), 0o600)
	_ = s.log.Close()
	if _, err := Open(s.dir, statement.StoreKeys(s.store, KeyES384, KeyMLDSA), func() time.Time { return s.now }); err == nil {
		t.Fatal("a head over no entry opened")
	}
}

// A compaction writes only a heads file that ends in the latest head; one
// that does not (replaced under the open log) is left as it is.
func TestACompactionRefusesAHeadsFileThatDoesNotEndInTheLatest(t *testing.T) {
	s := newStand(t)
	s.grow(t, 0, 1)
	p := filepath.Join(s.dir, HeadsFile)
	old, _ := os.ReadFile(p)
	s.grow(t, 1, 1)
	tmp := p + ".replaced"
	_ = os.WriteFile(tmp, old, 0o600)
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
	if err := s.log.compact(); err == nil {
		t.Fatal("a heads file that does not end in the latest head was compacted")
	}
	if raw, _ := os.ReadFile(p); string(raw) != string(old) {
		t.Fatal("a refused compaction changed the heads file")
	}
}
