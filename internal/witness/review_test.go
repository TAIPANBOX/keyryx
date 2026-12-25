package witness

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/keyryx/internal/statement"
	"github.com/TAIPANBOX/keyryx/internal/wlog"
)

// The alert stream lies where other planes may write. A link, a second name or
// anything that is no file of the witness's own put at it is never written
// through, and the finding waits.
func TestAnAlertStreamSwappedForALinkIsNotWrittenThrough(t *testing.T) {
	for what, plant := range map[string]func(t *testing.T, alerts, victim string) error{
		"a symbolic link": func(t *testing.T, alerts, victim string) error { return os.Symlink(victim, alerts) },
		"a hard link":     func(t *testing.T, alerts, victim string) error { return os.Link(victim, alerts) },
	} {
		for _, start := range []bool{false, true} {
			dir := t.TempDir()
			alerts, victim := filepath.Join(dir, "keyryx.ndjson"), filepath.Join(dir, "victim")
			write(t, victim, []byte("untouched\n"))
			clock := func() time.Time { return t0 }
			var ea *EventAlerter
			var err error
			if !start {
				if ea, err = NewEventAlerter(alerts, clock); err != nil {
					t.Fatal(err)
				}
				remove(t, alerts)
			}
			if err := plant(t, alerts, victim); err != nil {
				t.Fatal(err)
			}
			if start {
				_, err = NewEventAlerter(alerts, clock)
			} else {
				err = ea.Alert(Finding{Type: StreamTruncated, Severity: "high", Data: map[string]any{"stream": stream}})
			}
			if err == nil {
				t.Errorf("%s at start=%v: written through, no error", what, start)
			}
			if got := string(read(t, victim)); got != "untouched\n" {
				t.Errorf("%s at start=%v: the other file now holds %q", what, start, got)
			}
		}
	}
}

// inLog counts the entries of the witness's log that pass.
func inLog(t *testing.T, s *stand, pass func(wlog.Entry) bool) int {
	t.Helper()
	n := 0
	for _, e := range logEntries(t, s.log) {
		if pass(e) {
			n++
		}
	}
	return n
}

func saidGone(e wlog.Entry) bool {
	return e.Kind == "finding" && e.Type == StreamTruncated && e.Stream == stream
}

// A finding is said once, so an interval that fails after it was found still
// sends it and still logs it.
func TestAFindingOfAnIntervalThatFailsIsNotLost(t *testing.T) {
	t.Run("an attestation that is refused", func(t *testing.T) {
		s := seen(t)
		old := setMode
		t.Cleanup(func() { setMode = old })
		setMode = func(string, os.FileMode) error { return errors.New("refused") }
		writeManifest(t, s.records, 0, 1, nil)
		remove(t, s.streamPath(stream))
		s.now = s.now.Add(time.Minute)
		if _, err := s.w.Tick(); err == nil {
			t.Fatal("control: the attestation was not refused")
		}
		if n := len(gone(s.alerts.got)); n != 1 {
			t.Fatalf("the deletion was sent %d times", n)
		}
		setMode = old
		if got := gone(s.tick()); len(got) != 0 {
			t.Fatalf("said again: %+v", got)
		}
		if n := inLog(t, s, saidGone); n != 1 {
			t.Fatalf("the log holds the finding %d times", n)
		}
	})
	t.Run("a log that does not take it", func(t *testing.T) {
		s := seen(t)
		remove(t, s.streamPath(stream))
		_ = s.log.Close()
		s.now = s.now.Add(time.Minute)
		if _, err := s.w.Tick(); err == nil {
			t.Fatal("control: a closed log took the interval")
		}
		l, err := wlog.Open(s.wdata, statement.StoreKeys(s.store, wlog.KeyES384, wlog.KeyMLDSA), s.clock)
		if err != nil {
			t.Fatal(err)
		}
		s.log, s.w.log = l, l
		s.tick()
		if n := inLog(t, s, saidGone); n != 1 {
			t.Fatalf("the log holds the finding %d times", n)
		}
		quiet(t, s, "after the log took it")
	})
}

// A stream that is gone leaves its checkpoint file to be held to what was read
// of it, as a stream that is there does.
func TestTheCheckpointFileOfAGoneStreamIsHeldToWhatWasRead(t *testing.T) {
	for what, c := range map[string]struct {
		damage func(t *testing.T, path string, raw []byte)
		typ    string
		reason string
	}{
		"rewritten": {func(t *testing.T, p string, raw []byte) {
			write(t, p, []byte(strings.Replace(string(raw), `"count":4`, `"count":3`, 1)))
		}, CheckpointInvalid, "rewritten"},
		"cut short":   {func(t *testing.T, p string, raw []byte) { write(t, p, raw[:10]) }, CheckpointInvalid, "shrank"},
		"emptied":     {func(t *testing.T, p string, raw []byte) { write(t, p, nil) }, CheckpointInvalid, "shrank"},
		"a directory": {func(t *testing.T, p string, raw []byte) { remove(t, p); _ = os.Mkdir(p, 0o755) }, StreamTruncated, "cannot be read"},
	} {
		s := seen(t)
		p := filepath.Join(s.ckpts, ckptFile)
		c.damage(t, p, read(t, p))
		remove(t, s.streamPath(stream))
		got := s.tick()
		f, ok := types(got)[c.typ]
		if !ok || len(got) != 2 || !strings.Contains(f.Data["reason"].(string), c.reason) {
			t.Errorf("%s: %+v", what, got)
			continue
		}
		quiet(t, s, what+" still so")
	}
	// Reported gone, and put back as something else while the stream is away:
	// not taken as back.
	s := seen(t)
	p := filepath.Join(s.ckpts, ckptFile)
	raw := read(t, p)
	remove(t, p)
	remove(t, s.streamPath(stream))
	s.tick()
	write(t, p, raw[:10])
	if f, ok := types(s.tick())[CheckpointInvalid]; !ok || !strings.Contains(f.Data["reason"].(string), "shrank") {
		t.Fatalf("a shorter file put back: %+v", f)
	}
	quiet(t, s, "after it was said")
}

// Entries a log did not take wait for it, up to a bound.
func TestEntriesWaitingForTheLogAreBounded(t *testing.T) {
	s := seen(t)
	for i := range MaxPending + 5 {
		s.w.carried = append(s.w.carried, wlog.Entry{Kind: "finding", SeenAt: int64(i)})
	}
	_ = s.log.Close()
	s.now = s.now.Add(time.Minute)
	if _, err := s.w.Tick(); err == nil {
		t.Fatal("control: a closed log took the interval")
	}
	// The interval adds an entry for each of its two streams.
	if n := len(s.w.carried); n != MaxPending || s.w.carried[0].SeenAt != 7 {
		t.Fatalf("%d entries wait, the oldest of %d", n, s.w.carried[0].SeenAt)
	}
}
