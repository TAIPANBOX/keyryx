package witness

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/event"

	"github.com/TAIPANBOX/keyryx/internal/statement"
	"github.com/TAIPANBOX/keyryx/internal/wlog"
)

// A file that is deleted is the largest cut there is. The witness remembers
// every stream it read, so the file that is no longer there is a finding, once,
// and what it saw is kept to hold the file to when it returns.

const stream, ckptFile = "wardryx.ndjson", "wardryx.ndjson.ckpt.ndjson"

// gone returns the truncation findings that say a file holds nothing.
func gone(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Type == StreamTruncated && f.Data["bytes_now"] == int64(0) {
			out = append(out, f)
		}
	}
	return out
}

func remove(t *testing.T, path string) {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func write(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// quiet fails when the next two intervals raise anything, before and after a
// restart.
func quiet(t *testing.T, s *stand, when string) {
	t.Helper()
	for i := range 4 {
		if i == 2 {
			_ = s.log.Close()
			s.restart()
		}
		if got := s.tick(); len(got) != 0 {
			t.Fatalf("%s, interval %d: %+v", when, i, got)
		}
	}
}

func seen(t *testing.T) *stand {
	t.Helper()
	s := newStand(t, nil)
	s.emit(stream, 4)
	s.checkpoint(stream, "checkpoint", true, nil)
	s.emit("vouchryx.ndjson", 2)
	if got := s.tick(); len(got) != 0 {
		t.Fatalf("control: %+v", got)
	}
	return s
}

func TestADeletedStreamIsReportedTruncatedToNothingOnce(t *testing.T) {
	s := seen(t)
	remove(t, s.streamPath(stream))
	got := s.tick()
	if f := gone(got); len(got) != 1 || len(f) != 1 || f[0].Severity != "high" || f[0].Data["stream"] != stream || f[0].Data["lines_seen"] != int64(4) {
		t.Fatalf("a deleted stream: %+v", got)
	}
	quiet(t, s, "after one finding")
}

func TestAStreamDeletedWhileTheWitnessWasDownIsReported(t *testing.T) {
	s := seen(t)
	_ = s.log.Close()
	remove(t, s.streamPath(stream))
	s.restart()
	got := s.tick()
	if f := gone(got); len(got) != 1 || len(f) != 1 || f[0].Data["lines_seen"] != int64(4) {
		t.Fatalf("a stream deleted while the witness was down: %+v", got)
	}
}

func TestADeletedCheckpointFileIsReportedOnce(t *testing.T) {
	s := seen(t)
	path := filepath.Join(s.ckpts, ckptFile)
	raw := read(t, path)
	remove(t, path)
	got := s.tick()
	if f := gone(got); len(got) != 1 || len(f) != 1 || f[0].Data["stream"] != stream || f[0].Data["file"] != ckptFile {
		t.Fatalf("a deleted checkpoint file: %+v", got)
	}
	// The stream goes on growing while the file is away, and it stays said.
	s.emit(stream, 1)
	quiet(t, s, "while the checkpoint file is away")
	// Back as it was: nothing to say. Away again: said again.
	// The same process sees it return and go again, no restart in between.
	write(t, path, raw)
	if got := s.tick(); len(got) != 0 {
		t.Fatalf("the same file back: %+v", got)
	}
	remove(t, path)
	if got := gone(s.tick()); len(got) != 1 {
		t.Fatalf("deleted again in the same process: %+v", got)
	}
	write(t, path, raw)
	quiet(t, s, "the same file back")
	remove(t, path)
	if got := gone(s.tick()); len(got) != 1 {
		t.Fatalf("the checkpoint file deleted a second time: %+v", got)
	}
	// Back rewritten: held to what was read.
	write(t, path, []byte(strings.Replace(string(raw), `"count":4`, `"count":3`, 1)))
	if f, ok := types(s.tick())[CheckpointInvalid]; !ok || !strings.Contains(f.Data["reason"].(string), "rewritten") {
		t.Fatalf("a rewritten checkpoint file put back: %+v", f)
	}
}

func TestAStreamThatComesBackIsHeldToWhatWasSeen(t *testing.T) {
	s := seen(t)
	path := s.streamPath(stream)
	raw := read(t, path)
	remove(t, path)
	if got := gone(s.tick()); len(got) != 1 {
		t.Fatalf("control: %+v", got)
	}
	write(t, path, raw)
	if got := s.tick(); len(got) != 0 {
		t.Fatalf("the same bytes back: %+v", got)
	}
	remove(t, path)
	if got := gone(s.tick()); len(got) != 1 {
		t.Fatalf("deleted again in the same process: %+v", got)
	}
	write(t, path, raw)
	quiet(t, s, "the same bytes back")
	remove(t, path)
	if got := gone(s.tick()); len(got) != 1 {
		t.Fatalf("deleted a second time: %+v", got)
	}
	_ = s.log.Close()
	s.restart()
	// Back with a line rewritten, the chain re-linked and more lines after.
	ls := relinked(t, strings.Split(strings.TrimRight(string(raw), "\n"), "\n"), 1, func(m map[string]any) { m["type"] = "policy_deny" })
	s.rewrite(stream, append(ls, ls[len(ls)-1]))
	if _, ok := types(s.tick())[StreamRewritten]; !ok {
		t.Fatal("a rewritten stream put back after its deletion raised no rewrite")
	}
}

func TestAStreamNeverSeenOrNeverWrittenIsNotReportedGone(t *testing.T) {
	s := seen(t)
	write(t, s.streamPath("empty.ndjson"), nil)
	if got := s.tick(); len(got) != 0 {
		t.Fatalf("an empty stream: %+v", got)
	}
	remove(t, s.streamPath("empty.ndjson"))
	quiet(t, s, "an empty stream removed, and one that never was")
}

func TestAStreamReplacedByWhatIsNoFileIsReported(t *testing.T) {
	s := seen(t)
	path := s.streamPath(stream)
	remove(t, path)
	if err := os.Symlink(s.streamPath("vouchryx.ndjson"), path); err != nil {
		t.Fatal(err)
	}
	if got := gone(s.tick()); len(got) != 1 {
		t.Fatalf("a stream replaced by a link: %+v", got)
	}
}

func unreadable(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("root reads a file of mode 0")
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, mode) })
}

func TestAStreamOrCheckpointFileThatCannotBeReadIsReported(t *testing.T) {
	for what, path := range map[string]func(s *stand) string{
		"the stream":          func(s *stand) string { return s.streamPath(stream) },
		"the checkpoint file": func(s *stand) string { return filepath.Join(s.ckpts, ckptFile) },
	} {
		s := seen(t)
		p := path(s)
		unreadable(t, p, 0o644)
		got := gone(s.tick())
		if len(got) != 1 || !strings.Contains(got[0].Data["reason"].(string), "cannot be read") {
			t.Fatalf("%s: %+v", what, got)
		}
		quiet(t, s, what+" still unreadable")
		_ = os.Chmod(p, 0o644)
		quiet(t, s, what+" readable again")
	}
}

// The whole directory gone, or not to be listed, is never a quiet interval:
// every stream is reported once and every interval answers an error.
func TestAnEventsDirectoryGoneOrUnreadableIsNotSilent(t *testing.T) {
	for what, take := range map[string]func(t *testing.T, s *stand){
		"gone":       func(t *testing.T, s *stand) { remove(t, s.events) },
		"unreadable": func(t *testing.T, s *stand) { unreadable(t, s.events, 0o755) },
	} {
		t.Run(what, func(t *testing.T) {
			s := seen(t)
			take(t, s)
			for i := range 3 {
				if i == 2 {
					_ = s.log.Close()
					s.restart()
				}
				s.now = s.now.Add(time.Minute)
				got, err := s.w.Tick()
				if err == nil {
					t.Fatalf("interval %d answered no error", i)
				}
				want := 0
				if i == 0 {
					want = 2
				}
				if len(gone(got)) != want || len(got) != want {
					t.Fatalf("interval %d: %+v, want %d gone", i, got, want)
				}
			}
			if h, ok := s.log.Latest(); !ok || h.Size != s.log.Size() {
				t.Fatalf("what was found is under no head: %+v of %d", h, s.log.Size())
			}
		})
	}
}

// The alert stream lies in the events directory. Deleted, or gone with the
// directory, it is made again, and what could not be written is written when
// it can be.
func TestAFindingReachesTheBusThoughTheAlertStreamWasDeleted(t *testing.T) {
	for _, whole := range []bool{false, true} {
		s := newStand(t, nil)
		alerts := s.streamPath("keyryx.ndjson")
		ea, err := NewEventAlerter(alerts, s.clock)
		if err != nil {
			t.Fatal(err)
		}
		_ = s.log.Close()
		l, err := wlog.Open(s.wdata, statement.StoreKeys(s.store, wlog.KeyES384, wlog.KeyMLDSA), s.clock)
		if err != nil {
			t.Fatal(err)
		}
		if s.w, err = New(s.cfg, l, s.store, s.keys, ea, s.clock); err != nil {
			t.Fatal(err)
		}
		s.emit(stream, 3)
		tick := func() error {
			s.now = s.now.Add(time.Minute)
			_, err := s.w.Tick()
			return err
		}
		if err := tick(); err != nil {
			t.Fatal(err)
		}
		if whole {
			remove(t, s.events)
			if err := tick(); err == nil {
				t.Fatal("no error for a directory that is gone")
			}
			if err := os.Mkdir(s.events, 0o755); err != nil {
				t.Fatal(err)
			}
		} else {
			remove(t, alerts)
			remove(t, s.streamPath(stream))
		}
		if err := tick(); err != nil {
			t.Fatalf("whole=%v: %v", whole, err)
		}
		evs, err := event.ReadFile(alerts)
		if err != nil {
			t.Fatalf("whole=%v: the alert stream was not made again: %v", whole, err)
		}
		n := 0
		for _, e := range evs {
			if e.Type == StreamTruncated && e.Data["stream"] == stream {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("whole=%v: the deletion is on the bus %d times: %+v", whole, n, evs)
		}
	}
}

type refusing struct{}

func (refusing) Alert(Finding) error { return errors.New("the alert stream is gone") }

func TestFindingsWaitingForTheAlertStreamAreBounded(t *testing.T) {
	w := &Witness{alerts: refusing{}}
	found := make([]Finding, MaxUnsent+5)
	for i := range found {
		found[i].Data = map[string]any{"n": i}
	}
	if err := w.alert(found); err == nil {
		t.Fatal("a refused alert answered no error")
	}
	if len(w.unsent) != MaxUnsent || w.unsent[0].Data["n"] != 5 {
		t.Fatalf("%d wait, the oldest is %v", len(w.unsent), w.unsent[0].Data["n"])
	}
}

// A checkpoint accepted in the interval that read a stream anew is still kept
// after a restart.
func TestACheckpointAcceptedInARebaselineReadSurvivesARestart(t *testing.T) {
	s := seen(t)
	s.rewrite(stream, s.lines(stream)[:2])
	s.checkpoint(stream, "checkpoint", true, nil)
	got := s.tick()
	if _, ok := types(got)[StreamTruncated]; !ok || len(got) != 1 {
		t.Fatalf("control: %+v", got)
	}
	kept := len(s.w.streams[stream].kept)
	_ = s.log.Close()
	s.restart()
	if n := len(s.w.streams[stream].kept); kept == 0 || n != kept {
		t.Fatalf("%d checkpoints were kept, %d after a restart", kept, n)
	}
}
