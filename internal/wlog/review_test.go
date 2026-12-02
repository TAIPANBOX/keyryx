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

// What a T3 review of the bounded log found: each a way the witness could
// end up below a head it had already given out, or serve what it did not
// verify.

// A rename that went through and a directory sync that then failed must not
// leave the log writing heads into the file the rename unlinked.
func TestADirectorySyncThatFailsAfterTheRenameLosesNoHead(t *testing.T) {
	defer func(old int) { maxLoose = old }(maxLoose)
	maxLoose = 0
	s := newStand(t)
	s.grow(t, 0, 2)
	s.grow(t, 2, 2)
	defer func(old func(string) error) { syncDir = old }(syncDir)
	failed := false
	syncDir = func(dir string) error {
		if !failed {
			failed = true
			return errors.New("EIO")
		}
		return nil
	}
	s.grow(t, 4, 1)
	if !failed {
		t.Fatal("no compaction ran, so this test measured nothing")
	}
	last := s.grow(t, 5, 1)
	last = s.grow(t, 6, 1)
	s.reopen(t)
	if latest, ok := s.log.Latest(); !ok || latest != last || s.log.Size() != 7 {
		t.Fatalf("after a failed directory sync and a reopen: %d entries, latest of size %d, want 7 and %d", s.log.Size(), latest.Size, last.Size)
	}
}

// A time-stamp is of the head that is latest when it goes into the log; one
// of any other head would name a head the compaction does not keep.
func TestAnAnchorIsTakenOnlyOfTheLatestHead(t *testing.T) {
	s := newStand(t)
	if err := s.log.Anchor(Head{Size: 1}, "dG9rZW4", t0.Unix()); err == nil {
		t.Fatal("an anchor was taken with no head at all")
	}
	h1 := s.grow(t, 0, 2)
	s.now = s.now.Add(time.Minute)
	h2, err := s.log.Sign(s.store)
	if err != nil || h2.Size != h1.Size {
		t.Fatalf("a second head of the same size: %+v %v", h2, err)
	}
	if err := s.log.Anchor(h1, "dG9rZW4", s.now.Unix()); err == nil {
		t.Fatal("an anchor of a head that is no longer the latest was taken")
	}
	if err := s.log.Append(Entry{Kind: "anchor", Size: h2.Size, Token: "dG9rZW4"}); err == nil {
		t.Fatal("an anchor went in through Append, past the check of its head")
	}
	if err := s.log.Anchor(h2, "dG9rZW4", s.now.Unix()); err != nil {
		t.Fatalf("an anchor of the latest head: %v", err)
	}
	es := entries(t, s.log)
	if a := es[len(es)-1]; a.Kind != "anchor" || a.Size != h2.Size || a.Token != "dG9rZW4" {
		t.Fatalf("the anchor entry is %+v", a)
	}
	last := s.grow(t, 2, 1)
	s.reopen(t)
	if got := heads(t, s.log); len(got) != 2 || got[0] != h2 || got[1] != last {
		t.Fatalf("after a reopen the heads are %+v, want the stamped one and the latest", got)
	}
}

func TestOpeningALogOfManyHeadsHoldsWhatOneHeadHolds(t *testing.T) {
	if testing.Short() {
		t.Skip("signs a witness log of 5000 heads")
	}
	const n, every = 20_000, 4
	s := bigLog(t, n, every, entry)
	keys := statement.StoreKeys(s.store, KeyES384, KeyMLDSA)
	var l *Log
	peak := heapPeak(func() {
		var err error
		if l, err = Open(s.dir, keys, func() time.Time { return s.now }); err != nil {
			t.Fatalf("Open: %v", err)
		}
	})
	defer l.Close()
	// Five thousand heads are some 24 MB; a start that holds a head for each
	// holds them twice over, one that streams them holds one.
	if peak > 12<<20 {
		t.Fatalf("opening a log of %d heads held %d MiB at its peak", n/every, peak>>20)
	}
	if got := heads(t, l); len(got) != 1 || got[0].Size != n {
		t.Fatalf("the open compacted the heads to %d, want the latest alone", len(got))
	}
}

// failingFile fails where it is told to: a write part of the way through,
// a sync, or the truncation that undoes a write.
type failingFile struct {
	appendFile
	write, sync, truncate bool
}

func (f failingFile) Write(b []byte) (int, error) {
	if !f.write {
		return f.appendFile.Write(b)
	}
	n, _ := f.appendFile.Write(b[:len(b)/2])
	return n, errors.New("no space left on device")
}

func (f failingFile) Sync() error {
	if f.sync {
		return errors.New("EIO")
	}
	return f.appendFile.Sync()
}

func (f failingFile) Truncate(n int64) error {
	if f.truncate {
		return errors.New("EIO")
	}
	return f.appendFile.Truncate(n)
}

func TestASyncThatFailsLeavesNoTrace(t *testing.T) {
	s := newStand(t)
	s.grow(t, 0, 2)
	logPath, headsPath := filepath.Join(s.dir, LogFile), filepath.Join(s.dir, HeadsFile)
	logBefore, _ := os.ReadFile(logPath)
	headsBefore, _ := os.ReadFile(headsPath)
	real := s.log.logF
	s.log.logF = failingFile{appendFile: real, sync: true}
	if err := s.log.Append(entry(2)); err == nil {
		t.Fatal("an append whose sync failed was not refused")
	}
	s.log.logF = real
	if raw, _ := os.ReadFile(logPath); string(raw) != string(logBefore) || s.log.Size() != 2 {
		t.Fatal("an append whose sync failed left its lines")
	}
	if err := s.log.Append(entry(2)); err != nil {
		t.Fatal(err)
	}
	realHeads := s.log.headsF
	s.log.headsF = failingFile{appendFile: realHeads, sync: true}
	if _, err := s.log.Sign(s.store); err == nil {
		t.Fatal("a head whose sync failed was not refused")
	}
	s.log.headsF = realHeads
	if raw, _ := os.ReadFile(headsPath); string(raw) != string(headsBefore) {
		t.Fatal("a head whose sync failed was left in the file")
	}
}

// A failed write that could not be undone leaves the file and the log apart;
// nothing more is written until a reopen reads the file again.
func TestAFailedWriteThatCannotBeUndoneStopsTheLog(t *testing.T) {
	s := newStand(t)
	s.grow(t, 0, 2)
	real := s.log.logF
	s.log.logF = failingFile{appendFile: real, write: true, truncate: true}
	if err := s.log.Append(entry(2), entry(3)); err == nil {
		t.Fatal("a failed write was not refused")
	}
	s.log.logF = real
	if err := s.log.Append(entry(2)); err == nil || !strings.Contains(err.Error(), "reopen") {
		t.Fatalf("an append after a write that could not be undone: %v", err)
	}
	if _, err := s.log.Sign(s.store); err == nil {
		t.Fatal("a head was signed after a write that could not be undone")
	}
	_ = s.log.Close()
	s.reopen(t)
	if s.log.Size() != 2 {
		t.Fatalf("the reopen holds %d entries, want 2", s.log.Size())
	}
	s.grow(t, 2, 2)
	s.reopen(t)
	if s.log.Size() != 4 {
		t.Fatalf("the log did not go on after the reopen: %d entries", s.log.Size())
	}
}

// A first head before the epoch is refused, as the head-by-head check of
// v0.2.0 refused it against its zero start.
func TestAFirstHeadBeforeTheEpochRefusesTheStart(t *testing.T) {
	s := newStand(t)
	if err := s.log.Append(entry(0)); err != nil {
		t.Fatal(err)
	}
	var f merkle.Frontier
	line, _ := json.Marshal(entry(0))
	f.Add(merkle.LeafHash(line))
	h, _ := json.Marshal(s.signHead(t, &f, -60))
	_ = os.WriteFile(filepath.Join(s.dir, HeadsFile), append(h, '\n'), 0o600)
	_ = s.log.Close()
	if _, err := Open(s.dir, statement.StoreKeys(s.store, KeyES384, KeyMLDSA), func() time.Time { return s.now }); err == nil {
		t.Fatal("a first head before the epoch opened")
	}
}

// A proof is built from the index only while the index is the tree the log
// verified: one edited under the open log gives no proof at all.
func TestAProofIsNotBuiltFromAnIndexEditedUnderTheOpenLog(t *testing.T) {
	s := newStand(t)
	s.grow(t, 0, 6)
	idx := filepath.Join(s.dir, IndexFile)
	b, _ := os.ReadFile(idx)
	b[4*indexRecord+12] ^= 1
	if err := os.WriteFile(idx, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.log.InclusionProof(1, 6); err == nil {
		t.Fatal("an inclusion proof was built from an edited index")
	}
	if _, err := s.log.ConsistencyProof(2, 6); err == nil {
		t.Fatal("a consistency proof was built from an edited index")
	}
	if _, err := s.log.RootAt(6); err == nil {
		t.Fatal("a root was given from an edited index")
	}
}
