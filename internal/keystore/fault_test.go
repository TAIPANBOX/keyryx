package keystore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TAIPANBOX/keyryx/internal/policy"
)

// A write that fails half way must leave memory and disk agreeing with each
// other, and a restart must find a store it opens. Each step of the write is
// failed in turn.

var steps = []string{"mkdir", "create", "write", "sync", "close", "rename", "dirsync"}

var errDisk = errors.New("no space left on device")

// failNth fails the nth time (from 0) step is reached, and counts in hit.
func failNth(t *testing.T, step string, nth int) (hit *bool) {
	t.Helper()
	hit = new(bool)
	seen := 0
	old := fault
	fault = func(s string) error {
		if s == step {
			if seen == nth {
				seen++
				*hit = true
				return errDisk
			}
			seen++
		}
		return nil
	}
	t.Cleanup(func() { fault = old })
	return hit
}

func heal() { fault = func(string) error { return nil } }

// broken fails step every time it is reached, until heal.
func broken(t *testing.T, step string) {
	t.Helper()
	old := fault
	fault = func(s string) error {
		if s == step {
			return errDisk
		}
		return nil
	}
	t.Cleanup(func() { fault = old })
}

// unused fails when kid signs, or is published, for name.
func unused(t *testing.T, s *Store, name, kid string) {
	t.Helper()
	if sig, err := s.Sign(name, []byte("x")); err == nil && sig.Kid == kid {
		t.Fatal("the revoked key signed")
	}
	if sig, err := s.SignInput(name, func(policy.Alg, string) ([]byte, error) { return []byte("x"), nil }); err == nil && sig.Kid == kid {
		t.Fatal("the revoked key signed a statement")
	}
	if r, ok := s.Active(name); ok && r.Kid == kid {
		t.Fatal("the revoked key is the active one")
	}
	recs, _ := s.Published(name)
	for _, r := range recs {
		if r.Kid == kid {
			t.Fatal("the revoked key is in the key set")
		}
	}
	if got := stateOf(s, kid); got != Revoked {
		t.Fatalf("memory holds the revoked key as %s", got)
	}
}

// atMostOne opens the directory again, as a restart does, and checks that no
// name holds two active or two next keys.
func atMostOne(t *testing.T, dir string, c *clock) *Store {
	t.Helper()
	s, err := Open(dir, rootA, declared, c.Now)
	if err != nil {
		t.Fatalf("custody does not start after the failed write: %v", err)
	}
	for _, k := range declared {
		n := map[State]int{}
		for _, r := range s.Inventory() {
			if r.Name == k.Name {
				n[r.State]++
			}
		}
		if n[Active] != 1 || n[Next] > 1 {
			t.Fatalf("%s after a restart: %v", k.Name, n)
		}
	}
	return s
}

func stateOf(s *Store, kid string) State {
	for _, r := range s.Inventory() {
		if r.Kid == kid {
			return r.State
		}
	}
	return ""
}

// A revocation is closed when its write fails: the key is out of use at once,
// and no ask answers success until the record is on disk.
func TestARevocationWhoseWriteFailedIsWrittenByTheNextAsk(t *testing.T) {
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			dir, c := dataDir(t), &clock{t0}
			s := open(t, dir, rootA, declared, c)
			kid := activeKid(t, s, "approval")
			broken(t, step)
			for ask := range 2 {
				if _, err := s.Revoke(kid); err == nil {
					t.Fatalf("ask %d: a revocation that did not write answered success", ask)
				}
				unused(t, s, "approval", kid)
			}
			heal()
			if _, err := s.Revoke(kid); err != nil {
				t.Fatalf("with the disk working: %v", err)
			}
			unused(t, s, "approval", kid)
			if _, err := s.Sign("approval", []byte("x")); err != nil {
				t.Fatalf("nothing signs after the revocation was written: %v", err)
			}
			again := atMostOne(t, dir, c)
			if got := stateOf(again, kid); got != Revoked {
				t.Fatalf("after a restart the revoked key is %s", got)
			}
		})
	}
}

// A next key whose revocation did not write is still Next on disk: a rotation
// writes the revocation before it makes another, or two would be.
func TestAnUnwrittenRevocationIsWrittenBeforeAnotherKey(t *testing.T) {
	for _, step := range steps {
		dir, c := dataDir(t), &clock{t0}
		s := open(t, dir, rootA, declared, c)
		next, err := s.Rotate("approval", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		broken(t, step)
		if _, err := s.Revoke(next.Kid); err == nil {
			t.Fatalf("%s: answered success", step)
		}
		if _, err := s.Rotate("approval", time.Hour); err == nil {
			t.Fatalf("%s: a key was made beside an unwritten revocation on a broken disk", step)
		}
		atMostOne(t, dir, c)
		// The disk is back but for one more write, the one the use itself
		// tries: the rotation writes the revocation again before its key.
		heal()
		failNth(t, step, 0)
		if _, err := s.Rotate("approval", time.Hour); err != nil {
			t.Fatalf("%s: rotating with the disk working: %v", step, err)
		}
		if got := stateOf(atMostOne(t, dir, c), next.Kid); got != Revoked {
			t.Fatalf("%s: after a restart the revoked next key is %s", step, got)
		}
	}
}

// The same for the active key and a next one whose time comes: the switch
// writes the revocation first.
func TestAPromotionWritesAnUnwrittenRevocationFirst(t *testing.T) {
	for _, step := range steps {
		dir, c := dataDir(t), &clock{t0}
		s := open(t, dir, rootA, declared, c)
		kid := activeKid(t, s, "approval")
		next, err := s.Rotate("approval", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		broken(t, step)
		if _, err := s.Revoke(kid); err == nil {
			t.Fatalf("%s: answered success", step)
		}
		c.now = t0.Add(time.Hour)
		unused(t, s, "approval", kid)
		// A restart now, over a copy of what is on disk.
		disk := dataDir(t)
		if err := os.CopyFS(disk, os.DirFS(dir)); err != nil {
			t.Fatal(err)
		}
		heal()
		atMostOne(t, disk, c)
		// The first write of the use fails once more; the switch writes the
		// revocation again before it makes the next key active.
		failNth(t, step, 0)
		if sig, err := s.Sign("approval", []byte("x")); err != nil || sig.Kid != next.Kid {
			t.Fatalf("%s: signs %s, %v", step, sig.Kid, err)
		}
		if got := stateOf(atMostOne(t, dir, c), kid); got != Revoked {
			t.Fatalf("%s: after a restart the revoked key is %s", step, got)
		}
	}
}

// The write of the revocation holds and the write of the replacement fails:
// the next ask makes the replacement, with a next key or without one.
func TestARevocationWhoseReplacementFailedIsCompletedByTheNextAsk(t *testing.T) {
	for _, rotated := range []bool{true, false} {
		for _, step := range steps {
			dir, c := dataDir(t), &clock{t0}
			s := open(t, dir, rootA, declared, c)
			kid := activeKid(t, s, "approval")
			if rotated {
				if _, err := s.Rotate("approval", time.Hour); err != nil {
					t.Fatal(err)
				}
			}
			hit := failNth(t, step, 1)
			_, err := s.Revoke(kid)
			if !*hit {
				t.Fatalf("%s rotated=%v: the replacement's write was never reached", step, rotated)
			}
			if err == nil {
				t.Fatalf("%s rotated=%v: a revocation with no replacement answered success", step, rotated)
			}
			// A restart at once finds a store it opens, and the key stays out.
			if got := stateOf(atMostOne(t, dir, c), kid); got != Revoked {
				t.Fatalf("%s rotated=%v: after a restart the key is %s", step, rotated, got)
			}
			// The same ask again, on a copy of the same failure without the
			// restart in between.
			dir = dataDir(t)
			s = open(t, dir, rootA, declared, c)
			kid = activeKid(t, s, "approval")
			if rotated {
				if _, err := s.Rotate("approval", time.Hour); err != nil {
					t.Fatal(err)
				}
			}
			failNth(t, step, 1)
			_, _ = s.Revoke(kid)
			heal()
			if _, err := s.Revoke(kid); err != nil {
				t.Fatalf("%s rotated=%v: the second ask: %v", step, rotated, err)
			}
			if _, err := s.Sign("approval", []byte("x")); err != nil {
				t.Fatalf("%s rotated=%v: nothing signs after the second ask: %v", step, rotated, err)
			}
			if got := stateOf(atMostOne(t, dir, c), kid); got != Revoked {
				t.Fatalf("%s rotated=%v: the key is %s", step, rotated, got)
			}
		}
	}
}

// A promotion writes two records; failing either leaves at most one active
// key, on disk and in memory, and the next use finishes it.
func TestAPromotionThatFailsHalfWayNeverLeavesTwoActiveKeys(t *testing.T) {
	for nth := range 2 {
		for _, step := range steps {
			dir, c := dataDir(t), &clock{t0}
			s := open(t, dir, rootA, declared, c)
			old := activeKid(t, s, "approval")
			next, err := s.Rotate("approval", time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			c.now = t0.Add(time.Hour)
			hit := failNth(t, step, nth)
			_, _ = s.Sign("approval", []byte("x"))
			if !*hit {
				t.Fatalf("%s write %d: never reached", step, nth)
			}
			// The retry while the process lives, then the restart.
			heal()
			sig, err := s.Sign("approval", []byte("x"))
			if err != nil || sig.Kid != next.Kid {
				t.Fatalf("%s write %d: after the fault signs %s, %v; want %s", step, nth, sig.Kid, err, next.Kid)
			}
			again := atMostOne(t, dir, c)
			if stateOf(again, old) != Retired || stateOf(again, next.Kid) != Active {
				t.Fatalf("%s write %d: old %s, new %s", step, nth, stateOf(again, old), stateOf(again, next.Kid))
			}
			// And a restart with no retry at all.
			dir = dataDir(t)
			c.now = t0
			s = open(t, dir, rootA, declared, c)
			if _, err := s.Rotate("approval", time.Minute); err != nil {
				t.Fatal(err)
			}
			c.now = t0.Add(time.Hour)
			failNth(t, step, nth)
			_, _ = s.Sign("approval", []byte("x"))
			heal()
			atMostOne(t, dir, c)
		}
	}
}

// A rotation that failed leaves no next key behind, so the next rotation
// does not make a second one.
func TestARotationWhoseWriteFailedLeavesNoSecondNextKey(t *testing.T) {
	for _, step := range steps {
		dir, c := dataDir(t), &clock{t0}
		s := open(t, dir, rootA, declared, c)
		hit := failNth(t, step, 0)
		if _, err := s.Rotate("approval", time.Hour); err == nil {
			t.Fatalf("%s: a rotation that did not write answered success", step)
		}
		if !*hit {
			t.Fatalf("%s: never reached", step)
		}
		heal()
		atMostOne(t, dir, c)
		if _, err := s.Rotate("approval", time.Hour); err != nil {
			t.Fatalf("%s: the second ask: %v", step, err)
		}
		atMostOne(t, dir, c)
	}
}

// The first key of a name: a failed creation refuses the open, and the next
// open makes exactly one.
func TestAFirstKeyWhoseWriteFailedIsMadeByTheNextStart(t *testing.T) {
	for _, step := range steps {
		dir, c := dataDir(t), &clock{t0}
		hit := failNth(t, step, 0)
		if _, err := Open(dir, rootA, []policy.Key{declared[0]}, c.Now); err == nil {
			t.Fatalf("%s: custody started with a key it did not write", step)
		}
		if !*hit {
			t.Fatalf("%s: never reached", step)
		}
		heal()
		atMostOne(t, dir, c)
	}
}

// A record is not written until the directory that names it is synced, and
// its parent, which names a new key's directory.
func TestADirectoryThatCannotBeSyncedIsAFailedWrite(t *testing.T) {
	dir, c := dataDir(t), &clock{t0}
	s := open(t, dir, rootA, declared, c)
	kid := activeKid(t, s, "approval")
	old := syncDir
	t.Cleanup(func() { syncDir = old })
	keys := filepath.Join(dir, "keys")
	for _, failing := range []string{filepath.Join(keys, "approval"), keys} {
		syncDir = func(d string) error {
			if d == failing {
				return errDisk
			}
			return old(d)
		}
		if _, err := s.Revoke(kid); !errors.Is(err, errDisk) {
			t.Fatalf("a sync of %s that failed answered %v", failing, err)
		}
		unused(t, s, "approval", kid)
	}
	syncDir = old
	if _, err := s.Revoke(kid); err != nil {
		t.Fatal(err)
	}
}

// A next or a retired key has no replacement to write, so the second ask is
// the only thing that writes its revocation.
func TestARevocationOfANextOrRetiredKeyThatDidNotWriteIsWrittenByTheNextAsk(t *testing.T) {
	for _, which := range []State{Next, Retired} {
		for _, step := range steps {
			dir, c := dataDir(t), &clock{t0}
			s := open(t, dir, rootA, declared, c)
			kid := activeKid(t, s, "approval")
			next, err := s.Rotate("approval", time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			if which == Next {
				kid = next.Kid
			} else {
				c.now = t0.Add(time.Hour)
				activeKid(t, s, "approval")
			}
			if got := stateOf(s, kid); got != which {
				t.Fatalf("control: the key is %s, want %s", got, which)
			}
			broken(t, step)
			for ask := range 2 {
				if _, err := s.Revoke(kid); err == nil {
					t.Fatalf("%s %s ask %d: answered success", which, step, ask)
				}
				unused(t, s, "approval", kid)
			}
			heal()
			if _, err := s.Revoke(kid); err != nil {
				t.Fatalf("%s %s: with the disk working: %v", which, step, err)
			}
			if got := stateOf(atMostOne(t, dir, c), kid); got != Revoked {
				t.Fatalf("%s %s: after a restart the key is %s", which, step, got)
			}
		}
	}
}

// An unwritten revocation is a debt custody shows, and pays on its next use
// once the disk works. The replacement of an active key stays with the next
// ask, which announces it.
func TestAnUnwrittenRevocationIsShownAndWrittenOnTheNextUse(t *testing.T) {
	dir, c := dataDir(t), &clock{t0}
	s := open(t, dir, rootA, declared, c)
	kid := activeKid(t, s, "approval")
	broken(t, "rename")
	if _, err := s.Revoke(kid); err == nil {
		t.Fatal("answered success")
	}
	debt := s.Unwritten()
	if len(debt) != 1 || debt[0] != (Alarm{Kind: "key", Name: "approval", Kid: kid, Reason: "revocation_not_durable"}) {
		t.Fatalf("the debt: %+v", debt)
	}
	heal()
	s.Published("approval") // any use
	if debt := s.Unwritten(); len(debt) != 0 {
		t.Fatalf("still owed after a use with the disk working: %+v", debt)
	}
	// What is on disk now, without another ask.
	disk := dataDir(t)
	if err := os.CopyFS(disk, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	if got := stateOf(atMostOne(t, disk, c), kid); got != Revoked {
		t.Fatalf("after a restart the key is %s", got)
	}
	if _, ok := s.Active("approval"); ok {
		t.Fatal("a replacement was made with nobody asking")
	}
	if _, err := s.Revoke(kid); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign("approval", []byte("x")); err != nil {
		t.Fatalf("nothing signs after the second ask: %v", err)
	}
}

// The bytes of a record are synced before it takes its name.
func TestAFileThatCannotBeSyncedIsAFailedWrite(t *testing.T) {
	dir, c := dataDir(t), &clock{t0}
	s := open(t, dir, rootA, declared, c)
	old := syncFile
	t.Cleanup(func() { syncFile = old })
	syncFile = func(*os.File) error { return errDisk }
	if _, err := s.Rotate("approval", time.Hour); err == nil {
		t.Fatal("a rotation whose bytes were not synced answered success")
	}
	syncFile = old
	atMostOne(t, dir, c)
}
