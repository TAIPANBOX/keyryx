package wlog

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TAIPANBOX/keyryx/internal/merkle"
	"github.com/TAIPANBOX/keyryx/internal/policy"
	"github.com/TAIPANBOX/keyryx/internal/statement"
)

// The witness's log only grows, and a restart reads it from its first byte.
// On forge, after six weeks, it held 184 MB of entries and 305 MB of heads,
// and a start that read both whole into memory was killed by a 1 GiB limit at
// every try. What a start holds must not grow with the files.

// heapPeak runs f and returns the most heap it held above where it started,
// sampled while it runs, with the collector made eager so garbage does not
// pass for memory kept.
func heapPeak(f func()) uint64 {
	old := debug.SetGCPercent(5)
	defer debug.SetGCPercent(old)
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak atomic.Uint64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > base.HeapAlloc && m.HeapAlloc-base.HeapAlloc > peak.Load() {
				peak.Store(m.HeapAlloc - base.HeapAlloc)
			}
		}
	}()
	f()
	close(stop)
	wg.Wait()
	return peak.Load()
}

// heapHeld is the heap still held after a collection, above base.
func heapHeld(base uint64) uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	if m.HeapAlloc < base {
		return 0
	}
	return m.HeapAlloc - base
}

// signHead signs a head over the tree of the leaves in f, as the witness
// does, without going through a Log.
func (s *stand) signHead(t *testing.T, f *merkle.Frontier, at int64) Head {
	t.Helper()
	root := f.Root()
	h := Head{Size: int64(f.Size()), Root: hex.EncodeToString(root[:]), At: at}
	in := HeadInput(h.Size, root, h.At)
	for _, half := range []struct {
		name string
		into *Sig
	}{{KeyES384, &h.ES384}, {KeyMLDSA, &h.MLDSA65}} {
		sig, err := s.store.SignInput(half.name, func(policy.Alg, string) ([]byte, error) { return in, nil })
		if err != nil {
			t.Fatal(err)
		}
		*half.into = Sig{Kid: sig.Kid, Sig: base64.RawURLEncoding.EncodeToString(sig.Sig)}
	}
	return h
}

// bigLog writes n entries straight into a fresh stand's directory, with a
// head every `every` entries and one over all of them, as a witness that ran
// for a long time leaves it. It returns the stand with no log open.
func bigLog(t *testing.T, n, every int, mk func(i int) Entry) *stand {
	t.Helper()
	s := newStand(t)
	if err := s.log.Close(); err != nil {
		t.Fatal(err)
	}
	s.log = nil
	lf, err := os.Create(filepath.Join(s.dir, LogFile))
	if err != nil {
		t.Fatal(err)
	}
	hf, err := os.Create(filepath.Join(s.dir, HeadsFile))
	if err != nil {
		t.Fatal(err)
	}
	lw, hw := bufio.NewWriterSize(lf, 1<<20), bufio.NewWriter(hf)
	var f merkle.Frontier
	at := t0.Unix()
	sign := func() {
		line, _ := json.Marshal(s.signHead(t, &f, at))
		_, _ = hw.Write(append(line, '\n'))
		at += 60
	}
	for i := 0; i < n; i++ {
		line, err := json.Marshal(mk(i))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = lw.Write(append(line, '\n'))
		f.Add(merkle.LeafHash(line))
		if every > 0 && (i+1)%every == 0 && i+1 < n {
			sign()
		}
	}
	sign()
	for _, w := range []*bufio.Writer{lw, hw} {
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	_ = lf.Close()
	_ = hf.Close()
	s.now = time.Unix(at, 0)
	return s
}

func TestOpeningALargeLogHoldsWhatASmallOneHolds(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a witness log of 200000 entries")
	}
	const n = 200_000
	s := bigLog(t, n, 0, entry)
	keys := statement.StoreKeys(s.store, KeyES384, KeyMLDSA)
	var base runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&base)
	var l *Log
	peak := heapPeak(func() {
		var err error
		if l, err = Open(s.dir, keys, func() time.Time { return s.now }); err != nil {
			t.Fatalf("Open: %v", err)
		}
	})
	defer l.Close()
	if l.Size() != n {
		t.Fatalf("the log opened with %d entries, want %d", l.Size(), n)
	}
	// The log is some 40 MB here. A start that holds a line, an entry or a
	// leaf for each of them holds far more than this; one that streams them
	// holds its buffers and the tree's right edge.
	if peak > 16<<20 {
		t.Fatalf("opening a log of %d entries held %d MiB at its peak", n, peak>>20)
	}
	if held := heapHeld(base.HeapAlloc); held > 8<<20 {
		t.Fatalf("the open log of %d entries holds %d MiB", n, held>>20)
	}
	h, _ := l.Latest()
	var count int64
	peak = heapPeak(func() {
		if err := l.Each(func(e Entry) error {
			if e.Lines != count {
				t.Fatalf("entry %d reads back as %+v", count, e)
			}
			count++
			return nil
		}); err != nil {
			t.Fatalf("Each: %v", err)
		}
		leaf, p, err := l.InclusionProof(n/3, n)
		if err != nil || !merkle.VerifyInclusion(leaf, n/3, n, p, mustRoot(t, h)) {
			t.Fatalf("the inclusion proof of entry %d does not verify: %v", n/3, err)
		}
		if _, err := l.ConsistencyProof(n/2, n); err != nil {
			t.Fatalf("ConsistencyProof: %v", err)
		}
	})
	if count != n || peak > 16<<20 {
		t.Fatalf("reading %d of %d entries and two proofs held %d MiB at the peak", count, n, peak>>20)
	}
	if got, err := l.Lines(n-2, n); err != nil || len(got) != 2 || !strings.Contains(string(got[1]), `"lines":199999`) {
		t.Fatalf("the last entries read back as %q, %v", got, err)
	}
}

func TestTheHeadsFileKeepsTheLatestHeadAndEveryAnchoredOne(t *testing.T) {
	s := newStand(t)
	// A compaction at every head, so the file is what it keeps after each.
	defer func(old int) { maxLoose = old }(maxLoose)
	maxLoose = 0
	var signed []Head
	for i := 0; i < 50; i++ {
		signed = append(signed, s.grow(t, i*2, 2))
		if i == 9 {
			// What cmd/keyryx's anchor writes after a time-stamp of the
			// latest head: the head it stamped is named by its size.
			if err := s.log.Anchor(signed[9], "dG9rZW4", s.now.Unix()); err != nil {
				t.Fatal(err)
			}
		}
	}
	want := []Head{signed[9], signed[49]}
	check := func(when string) {
		t.Helper()
		got := heads(t, s.log)
		if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("%s: the log keeps %d heads, want the anchored one and the latest", when, len(got))
		}
		raw, _ := os.ReadFile(filepath.Join(s.dir, HeadsFile))
		if n := strings.Count(string(raw), "\n"); n != 2 {
			t.Fatalf("%s: the heads file holds %d lines, want 2", when, n)
		}
	}
	check("after signing")
	s.reopen(t)
	check("after a reopen")
	if s.log.Size() != 101 {
		t.Fatalf("the log holds %d entries, want 101", s.log.Size())
	}
	if rep := VerifyDir(s.dir, statement.StoreKeys(s.store, KeyES384, KeyMLDSA)); rep.Broken || !rep.Measured {
		t.Fatalf("the compacted log does not verify offline: %+v", rep)
	}
}

func TestALeafIndexDamagedWhileDownIsRebuiltFromTheLog(t *testing.T) {
	s := newStand(t)
	s.grow(t, 0, 5)
	h := s.grow(t, 5, 4)
	idx := filepath.Join(s.dir, IndexFile)
	honest, err := os.ReadFile(idx)
	if err != nil || len(honest) != 9*indexRecord {
		t.Fatalf("the index holds %d bytes, want %d: %v", len(honest), 9*indexRecord, err)
	}
	for name, damage := range map[string]func(){
		"a leaf edited":    func() { b := append([]byte(nil), honest...); b[3*indexRecord+20] ^= 1; _ = os.WriteFile(idx, b, 0o600) },
		"an offset edited": func() { b := append([]byte(nil), honest...); b[4*indexRecord+7] ^= 8; _ = os.WriteFile(idx, b, 0o600) },
		"cut short":        func() { _ = os.WriteFile(idx, honest[:2*indexRecord+5], 0o600) },
		"grown":            func() { _ = os.WriteFile(idx, append(append([]byte(nil), honest...), honest[:indexRecord]...), 0o600) },
		"removed":          func() { _ = os.Remove(idx) },
	} {
		_ = s.log.Close()
		damage()
		s.reopen(t)
		if b, _ := os.ReadFile(idx); string(b) != string(honest) {
			t.Fatalf("%s: the index was not rebuilt from the log", name)
		}
		for i := range 9 {
			leaf, p, err := s.log.InclusionProof(i, 9)
			if err != nil || !merkle.VerifyInclusion(leaf, i, 9, p, mustRoot(t, h)) {
				t.Fatalf("%s: entry %d's proof does not verify: %v", name, i, err)
			}
		}
		lines, err := s.log.Lines(0, 9)
		if err != nil || len(lines) != 9 || !strings.Contains(string(lines[4]), `"lines":4,`) {
			t.Fatalf("%s: the entries read back as %q, %v", name, lines, err)
		}
	}
	// An index damaged while the log is open is never served as the log's:
	// a line that is not its leaf's is refused, not handed out.
	b := append([]byte(nil), honest...)
	b[2*indexRecord+30] ^= 1
	if err := os.WriteFile(idx, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.log.Lines(2, 3); err == nil {
		t.Fatalf("a line whose leaf was edited under the open log was served: %q", got)
	}
	if err := s.log.Each(func(Entry) error { return nil }); err == nil {
		t.Fatal("Each read past a leaf edited under the open log")
	}
}
