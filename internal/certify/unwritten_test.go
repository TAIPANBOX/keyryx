package certify

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A revocation is closed when its write fails, for a delegated key as for a
// held one: the key is out of the key set at once, and no ask answers success
// until the record is on disk.

var errDisk = errors.New("no space left on device")

// failSync makes the directory sync of the named directories fail until the
// returned heal is called.
func failSync(t *testing.T, fail func(dir string) bool) (heal func()) {
	t.Helper()
	old := syncDir
	syncDir = func(dir string) error {
		if fail(dir) {
			return errDisk
		}
		return old(dir)
	}
	heal = func() { syncDir = old }
	t.Cleanup(heal)
	return heal
}

// readOnly makes the statement directory of name take no new file.
func readOnly(t *testing.T, dir string) (heal func()) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("root writes a directory of mode 0500")
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	heal = func() { _ = os.Chmod(dir, 0o700) }
	t.Cleanup(heal)
	return heal
}

var breaks = map[string]func(t *testing.T, s *stand) (heal func()){
	"the record cannot be written": func(t *testing.T, s *stand) func() {
		return readOnly(t, filepath.Join(s.dir, "statements", "vouchryx-token"))
	},
	"the directory cannot be synced": func(t *testing.T, _ *stand) func() {
		return failSync(t, func(string) bool { return true })
	},
}

func revocable(t *testing.T) (*stand, holder) {
	t.Helper()
	s := newStand(t)
	h := newHolder(t)
	if _, _, err := s.certify(h, "vouchryx", "vouchryx-token", time.Hour); err != nil {
		t.Fatal(err)
	}
	return s, h
}

func (s *stand) out(t *testing.T, kid string) {
	t.Helper()
	if s.published("vouchryx-token")[kid] {
		t.Fatal("the revoked key is still published")
	}
	if _, rev, ok := s.reg.Statement(kid); !ok || rev == 0 {
		t.Fatalf("the statement does not say revoked: ok %v revoked %d", ok, rev)
	}
}

func TestADelegatedRevocationThatDidNotWriteHoldsAndIsWrittenByTheNextAsk(t *testing.T) {
	for what, brk := range breaks {
		t.Run(what, func(t *testing.T) {
			s, h := revocable(t)
			heal := brk(t, s)
			for ask := range 2 {
				st, err := s.reg.Revoke(h.kid)
				if err == nil {
					t.Fatalf("ask %d: a revocation that did not write answered success", ask)
				}
				if st.Kid != h.kid {
					t.Fatalf("ask %d: the answer names %q", ask, st.Kid)
				}
				s.out(t, h.kid)
			}
			if _, _, err := s.certify(h, "vouchryx", "vouchryx-token", time.Hour); !errors.Is(err, ErrKidRevoked) {
				t.Fatalf("certifying the revoked key again: %v", err)
			}
			heal()
			if _, err := s.reg.Revoke(h.kid); err != nil {
				t.Fatalf("with the disk working: %v", err)
			}
			s.reopen()
			s.out(t, h.kid)
		})
	}
}

func TestAnUnwrittenDelegatedRevocationIsShownAndWrittenOnUse(t *testing.T) {
	for _, use := range []string{"a key set read", "the state read"} {
		t.Run(use, func(t *testing.T) {
			s, h := revocable(t)
			heal := breaks["the record cannot be written"](t, s)
			if _, err := s.reg.Revoke(h.kid); err == nil {
				t.Fatal("answered success")
			}
			debt := s.reg.Unwritten()
			if len(debt) != 1 || debt[0].Kid != h.kid || debt[0].Name != "vouchryx-token" || debt[0].Kind != "statement" || debt[0].Reason != "revocation_not_durable" {
				t.Fatalf("the debt: %+v", debt)
			}
			heal()
			if use == "a key set read" {
				s.reg.Published("vouchryx-token")
				s.reopen() // on disk without another ask
			}
			if debt := s.reg.Unwritten(); len(debt) != 0 {
				t.Fatalf("still owed: %+v", debt)
			}
			s.reopen()
			s.out(t, h.kid)
		})
	}
}

// A record is written when its directory, the one that names it and the data
// directory are synced: a first record of a name is in a directory that is new.
func TestAStatementDirectoryThatCannotBeSyncedIsAFailedWrite(t *testing.T) {
	for _, up := range []int{0, 1, 2} {
		s := newStand(t)
		bad := filepath.Join(s.dir, "statements", "vouchryx-token")
		for range up {
			bad = filepath.Dir(bad)
		}
		heal := failSync(t, func(d string) bool { return d == bad })
		if _, _, err := s.certify(newHolder(t), "vouchryx", "vouchryx-token", time.Hour); !errors.Is(err, errDisk) {
			t.Fatalf("certifying with %s not synced: %v", bad, err)
		}
		heal()
		if _, _, err := s.certify(newHolder(t), "vouchryx", "vouchryx-token", time.Hour); err != nil {
			t.Fatalf("with the disk working: %v", err)
		}
	}
}
