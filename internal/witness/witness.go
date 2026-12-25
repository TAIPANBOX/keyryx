// Package witness is the witness role's observer (CLAUDE.md invariants 31 to
// 36): it reads every stream, its checkpoints and every trailryx data
// directory read-only, once an interval, and says when what it saw before is
// no longer there.
//
// # What it keeps, and where
//
// Its state is its own log (internal/wlog): for each stream the lines and
// bytes it has read, the SHA-256 of those bytes (the prefix, agent-passport
// SPEC 6.5.1's member), the chain hash of the last line and how far it has
// read the stream's checkpoint file; every checkpoint it accepted; for each
// trailryx tenant the store root and each shard's root and segment count. A
// restart rebuilds all of it from the log, so a rewrite made while the
// witness was down is caught on its first read.
//
// # What it checks each interval
//
//   - The bytes it saw are still there: it hashes the stream again from byte
//     zero up to what it read, and at each accepted checkpoint's N on the way,
//     so a rewrite, a re-link the SPEC 6.5 chain accepts and a whitespace edit
//     no chain hash sees are all caught, and the finding names the earliest
//     checkpoint the producer signed that the rewrite contradicts. A stream
//     larger than FullBytes is hashed from zero once every FullInterval and
//     forward from where it stopped in between, and its log entry says which.
//   - Nothing shrank, and nothing is gone: a stream or checkpoint file it read
//     that is not there, or cannot be read, holds nothing for it, which is
//     witness_stream_truncated with bytes_now 0, said once until the file is
//     back. What it saw is kept, so the file that returns is held to it.
//   - The new lines chain: a line with no prev_hash after the first, or one
//     whose prev_hash is not the chain hash of the line before, is a restart,
//     medium when an accepted resume checkpoint at the line before explains it
//     and high otherwise.
//   - Each new checkpoint holds, by SPEC 6.5.1's steps, its key valid at its
//     time and not revoked by the time the witness read it; a record ahead of
//     the stream waits for the stream.
//   - Each trailryx tenant's sealed manifests are still the ones it saw, and a
//     new store root is attested in trailryx-sign's byte format with the
//     witness key's ES384 half; a record that grew past a seal's worth with no
//     new root for two seal intervals is reported once.
//
// Every finding is an agent-event in keyryx.ndjson (SPEC 6.2's keyryx row)
// carrying counts and clipped hashes, never record content, and an entry in
// the log; the interval ends with a tree head signed by both halves.
package witness

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"encoding"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/event"

	"github.com/TAIPANBOX/keyryx/internal/announce"
	"github.com/TAIPANBOX/keyryx/internal/checkpoint"
	"github.com/TAIPANBOX/keyryx/internal/policy"
	"github.com/TAIPANBOX/keyryx/internal/statement"
	"github.com/TAIPANBOX/keyryx/internal/trailryx"
	"github.com/TAIPANBOX/keyryx/internal/wlog"
)

// The finding types the witness writes, SPEC 6.2's keyryx row.
const (
	StreamRewritten   = "witness_stream_rewritten"
	StreamTruncated   = "witness_stream_truncated"
	ChainRestarted    = "witness_chain_restarted"
	CheckpointInvalid = "witness_checkpoint_invalid"
	CheckpointUnsign  = "witness_checkpoint_unsigned"
	RootMissing       = "witness_root_missing"
	RootEquivocated   = "witness_root_equivocated"
	// Subject is the witness's own subject on the bus.
	Subject = "agent://keyryx.internal/witness"
	// MaxLine bounds one stream line the witness reads.
	MaxLine = 4 << 20
	// MaxUnsent bounds the findings kept for an alert stream that refused
	// them; past it the oldest is dropped from the retry, never from the log.
	MaxUnsent = 1024
	// MaxPending bounds the entries kept for a log that did not take them.
	MaxPending = 1 << 16
)

// Tenant is one trailryx data directory.
type Tenant struct{ Name, Dir string }

// Config is what the witness reads and how often it reads it in full.
type Config struct {
	Events, Checkpoints, Attestations string
	Records                           []Tenant
	FullBytes                         int64
	FullInterval, SealEvery           time.Duration
	SealLines                         int64
	Name                              string
	// StreamKeys binds each stream to the delegated key name its producer's
	// checkpoint key is certified under: a key certified for another name
	// does not sign that stream's checkpoints.
	StreamKeys map[string]string
	// RootPin is an operator's pin of the delegation root's kids. Unset, the
	// witness pins the set custody serves when it first reads it.
	RootPin []string
}

// Certified is a key a statement certifies, and for whom.
type Certified struct {
	Public      []byte
	Name, Owner string
}

// Keys answers which key a statement certifies for a checkpoint's kid at the
// record's time, given when the witness saw the record.
type Keys interface {
	Key(kid string, at, seen time.Time) (Certified, error)
}

// RootChecker is a Keys that reads its delegation root from somewhere the
// witness does not control: the witness pins the set it first accepts, and
// the client verifies statements only under the pin.
type RootChecker interface {
	RootKids(seen time.Time) ([]string, error)
	Pin(kids []string)
}

// RootSubject is the subject of a finding about the delegation root itself.
const RootSubject = "delegation-root"

// Finding is one thing the witness disagrees with.
type Finding struct {
	Type, Severity string
	Data           map[string]any
}

// Alerter is where findings go.
type Alerter interface{ Alert(Finding) error }

// Attestation is a trailryx witness attestation: the fields trailryx's
// WitnessAttestation carries, and the tenant and root it is about.
type Attestation struct {
	Witness   string `json:"witness"`
	Tenant    string `json:"tenant"`
	StoreRoot string `json:"store_root"`
	Segments  uint64 `json:"segments"`
	SeenAt    uint64 `json:"seen_at"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

// The stream entry modes that say a file the witness read is not there, and
// that a checkpoint file is back. They are values of the entry's mode, so a
// release that does not know them reads the entry as the state it carries.
const (
	modeGone     = "gone"
	modeCkptGone = "checkpoint-gone"
	modeCkptBack = "checkpoint-back"
)

type kept struct {
	count, end   int64
	prefix, kind string
}

type streamState struct {
	lines, bytes int64
	prefix, head string
	h            hash.Hash
	lastFull     time.Time
	kept         []kept
	ckptBytes    int64
	ckptPrefix   string
	ckptLast     string
	ckptHash     hash.Hash
	// gone and ckptGone: the file is not there, and that has been said.
	gone, ckptGone bool
}

type rootState struct {
	shards   []wlog.ShardSeen
	root     string
	segments uint64
}

// Witness is the observer. Tick is called from one goroutine.
type Witness struct {
	cfg         Config
	log         *wlog.Log
	signer      statement.Signer
	keys        Keys
	alerts      Alerter
	now         func() time.Time
	streams     map[string]*streamState
	roots       map[string]*rootState
	lastRootAt  map[string]time.Time
	linesAtRoot map[string]int64
	missing     map[string]bool
	pin         []string
	rootSaid    string
	// recordsSaid is, per tenant, what was last said about a record directory
	// that does not read as it did: said once, forgotten when it does again.
	recordsSaid map[string]string
	unsent      []Finding
	// carried are the entries of an interval the log did not take.
	carried []wlog.Entry
}

// New rebuilds the witness's state from its log.
func New(cfg Config, log *wlog.Log, signer statement.Signer, keys Keys, alerts Alerter, now func() time.Time) (*Witness, error) {
	if cfg.Events == "" {
		return nil, errors.New("witness: no events directory")
	}
	if err := trailryx.CheckWitnessName(cfg.Name); err != nil {
		return nil, err
	}
	if log == nil || signer == nil || alerts == nil || now == nil || (cfg.Checkpoints != "" && keys == nil) {
		return nil, errors.New("witness: a log, a signer, an alerter, a clock, and keys for checkpoints, are all required")
	}
	if cfg.Checkpoints != "" && len(cfg.StreamKeys) == 0 {
		return nil, errors.New("witness: checkpoints are read, and no stream is bound to the key that signs them")
	}
	w := &Witness{cfg: cfg, log: log, signer: signer, keys: keys, alerts: alerts, now: now,
		streams: map[string]*streamState{}, roots: map[string]*rootState{}, lastRootAt: map[string]time.Time{},
		linesAtRoot: map[string]int64{}, missing: map[string]bool{}, recordsSaid: map[string]string{}}
	// The log is read one entry at a time: what the rebuild holds is the
	// state, never the log.
	err := log.Each(func(e wlog.Entry) error {
		switch e.Kind {
		case "stream":
			st := w.streams[e.Stream]
			if st == nil || e.Mode == "rebaseline" {
				ckptGone := st != nil && st.ckptGone
				st = &streamState{ckptGone: ckptGone}
				w.streams[e.Stream] = st
			}
			st.lines, st.bytes, st.prefix, st.head = e.Lines, e.Bytes, e.Prefix, e.Head
			st.ckptBytes, st.ckptPrefix, st.ckptLast = e.CkptBytes, e.CkptPrefix, e.CkptLast
			switch e.Mode {
			case modeGone:
				st.gone = true
			case modeCkptGone:
				st.ckptGone = true
			case modeCkptBack:
				st.ckptGone = false
			default:
				st.gone = false
			}
			// The running hash is not in the log, so the first read after a
			// restart is a full one.
			st.h, st.ckptHash = nil, nil
		case "checkpoint":
			st := w.streams[e.Stream]
			if st == nil {
				st = &streamState{}
				w.streams[e.Stream] = st
			}
			st.kept = append(st.kept, kept{count: e.Count, end: e.End, prefix: e.Prefix, kind: e.CkptKind})
		case "root":
			w.roots[e.Tenant] = &rootState{shards: e.Shards, root: e.StoreRoot, segments: e.Segments}
			w.lastRootAt[e.Tenant], w.linesAtRoot[e.Tenant], w.missing[e.Tenant] = time.Unix(e.SeenAt, 0), e.LinesTotal, false
		case "finding":
			if e.Type == RootMissing {
				w.missing[e.Tenant] = true
			}
		case "delegation_root":
			w.pin = append([]string(nil), e.Kids...)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("witness: rebuilding from its log: %w", err)
	}
	return w, nil
}

func clip(h string) string {
	h = strings.TrimPrefix(h, "sha256:")
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

func severity(t string, explained bool) string {
	switch t {
	case CheckpointUnsign, RootMissing:
		return "medium"
	case ChainRestarted:
		if explained {
			return "medium"
		}
	}
	return "high"
}

type tick struct {
	now      time.Time
	entries  []wlog.Entry
	findings []Finding
	// wait is custody unreachable: checkpoints stay where they are.
	wait bool
}

func (t *tick) find(typ string, explained bool, data map[string]any) {
	t.findings = append(t.findings, Finding{Type: typ, Severity: severity(typ, explained), Data: data})
	e := wlog.Entry{Kind: "finding", SeenAt: t.now.Unix(), Type: typ, Severity: severity(typ, explained)}
	if s, ok := data["stream"].(string); ok {
		e.Stream = s
	}
	if s, ok := data["tenant"].(string); ok {
		e.Tenant = s
	}
	t.entries = append(t.entries, e)
}

// Tick observes once, writes every finding to the alerter and the log, and
// signs a tree head.
func (w *Witness) Tick() ([]Finding, error) {
	t := &tick{now: w.now(), entries: w.carried}
	w.carried = nil
	entries, listErr := os.ReadDir(w.cfg.Events)
	if listErr != nil {
		listErr = fmt.Errorf("witness: reading %s: %w", w.cfg.Events, listErr)
		if len(w.streams) == 0 {
			return nil, listErr
		}
		// A directory that is gone or not to be listed holds nothing the
		// witness can read: every stream it saw is said below, and the
		// interval still answers the error.
		entries = nil
	}
	var names []string
	listed := map[string]bool{}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".ndjson") && e.Type().IsRegular() {
			names = append(names, e.Name())
			listed[e.Name()] = true
		}
	}
	sort.Strings(names)
	w.checkRoot(t)
	// From here an error is carried to the end: what was already found is
	// said once, so it is sent and logged whatever else fails.
	failed := listErr
	for _, name := range names {
		failed = errors.Join(failed, w.stream(t, name))
	}
	// What was read before and is not in the directory now.
	var unlisted []string
	for name := range w.streams {
		if !listed[name] {
			unlisted = append(unlisted, name)
		}
	}
	sort.Strings(unlisted)
	for _, name := range unlisted {
		st := w.streams[name]
		w.streamGone(t, name, st, cmp.Or(listErr, error(fs.ErrNotExist)))
		w.checkpointStillThere(t, name, st)
	}
	var total int64
	for _, st := range w.streams {
		total += st.lines
	}
	for _, tn := range w.cfg.Records {
		failed = errors.Join(failed, w.root(t, tn, total))
	}
	alertErr := errors.Join(failed, w.alert(t.findings))
	if len(t.entries) == 0 && w.log.Size() == 0 {
		// Nothing has been seen yet, so there is nothing to sign.
		return t.findings, alertErr
	}
	if err := w.log.Append(t.entries...); err != nil {
		w.carried = t.entries
		if n := len(w.carried); n > MaxPending {
			w.carried = w.carried[n-MaxPending:]
		}
		return t.findings, errors.Join(alertErr, fmt.Errorf("witness: the log does not take this interval: %w", err))
	}
	if _, err := w.log.Sign(w.signer); err != nil {
		return t.findings, errors.Join(alertErr, fmt.Errorf("witness: signing the tree head: %w", err))
	}
	return t.findings, alertErr
}

// alert writes what an earlier interval could not, then this one's findings.
// What is refused waits for the next interval: a finding is said once, and the
// alert stream may be the file that is gone.
func (w *Witness) alert(found []Finding) error {
	queue := append(w.unsent, found...)
	w.unsent = nil
	var errs error
	for _, f := range queue {
		if err := w.alerts.Alert(f); err != nil {
			errs = errors.Join(errs, err)
			w.unsent = append(w.unsent, f)
		}
	}
	if n := len(w.unsent); n > MaxUnsent {
		w.unsent = w.unsent[n-MaxUnsent:]
	}
	return errs
}

func goneReason(what string, err error) string {
	if errors.Is(err, fs.ErrNotExist) {
		return what + " is gone"
	}
	return what + " cannot be read"
}

func (t *tick) state(name string, st *streamState, mode string) wlog.Entry {
	return wlog.Entry{Kind: "stream", SeenAt: t.now.Unix(), Stream: name, Lines: st.lines, Bytes: st.bytes,
		Prefix: st.prefix, Head: st.head, Mode: mode, CkptBytes: st.ckptBytes, CkptPrefix: st.ckptPrefix, CkptLast: st.ckptLast}
}

// streamGone says, once, that a stream the witness read holds nothing for it
// now. A stream that never held a byte loses none.
func (w *Witness) streamGone(t *tick, name string, st *streamState, err error) {
	if st.gone || st.bytes == 0 {
		return
	}
	// The next read of it, if it returns, is from byte zero.
	st.gone, st.h, st.ckptHash = true, nil, nil
	t.find(StreamTruncated, false, map[string]any{"stream": name, "lines_seen": st.lines, "bytes_seen": st.bytes, "bytes_now": int64(0),
		"reason": goneReason("the stream file", err)})
	t.entries = append(t.entries, t.state(name, st, modeGone))
}

func (w *Witness) checkpointPath(name string) string {
	return filepath.Join(w.cfg.Checkpoints, name+".ckpt.ndjson")
}

// checkpointGone is streamGone for a stream's checkpoint file.
func (w *Witness) checkpointGone(t *tick, name string, st *streamState, err error) {
	if st.ckptGone || st.ckptBytes == 0 {
		return
	}
	st.ckptGone, st.ckptHash = true, nil
	t.find(StreamTruncated, false, map[string]any{"stream": name, "file": name + ".ckpt.ndjson", "bytes_seen": st.ckptBytes, "bytes_now": int64(0),
		"reason": goneReason("the checkpoint file", err)})
	t.entries = append(t.entries, t.state(name, st, modeCkptGone))
}

// checkpointBack keeps that a checkpoint file said to be gone is read again.
func (w *Witness) checkpointBack(t *tick, name string, st *streamState) {
	if st.ckptGone {
		st.ckptGone = false
		t.entries = append(t.entries, t.state(name, st, modeCkptBack))
	}
}

// openCheckpoints opens a stream's checkpoint file, a regular file or
// nothing: opening a pipe put at the name does not wait for a writer.
func (w *Witness) openCheckpoints(name string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(w.checkpointPath(name), os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- a checkpoint file in the directory the operator named
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

// resetCheckpoints says why what was read of a checkpoint file no longer
// holds, and starts again from the file as it now stands, so one rewrite is
// one finding rather than one every interval.
func (w *Witness) resetCheckpoints(t *tick, name string, st *streamState, f *os.File, why string) {
	t.find(CheckpointInvalid, false, map[string]any{"stream": name, "count": int64(0), "reason": why})
	h := sha256.New()
	_, _ = f.Seek(0, io.SeekStart)
	r := bufio.NewReaderSize(f, 64<<10)
	st.ckptBytes, st.ckptLast = 0, ""
	for {
		line, size, err := nextLine(r, h, checkpoint.MaxRecord)
		if err != nil {
			break
		}
		st.ckptBytes += size
		st.ckptLast = oversized
		if line != nil {
			h.Write(line)
			st.ckptLast = checkpoint.HashOf(line[:len(line)-1])
		}
	}
	st.ckptHash, st.ckptPrefix = h, checkpoint.SumOf(h)
}

const (
	ckptShrank    = "the checkpoint file shrank"
	ckptRewritten = "the checkpoint file was rewritten"
)

// checkpointStillThere holds the checkpoint file of a stream that was not read
// this interval to the bytes already read of it.
func (w *Witness) checkpointStillThere(t *tick, name string, st *streamState) {
	if w.cfg.Checkpoints == "" {
		return
	}
	f, info, err := w.openCheckpoints(name)
	if err != nil {
		w.checkpointGone(t, name, st, err)
		return
	}
	defer f.Close()
	why := ""
	if info.Size() < st.ckptBytes {
		why = ckptShrank
	} else if st.ckptBytes > 0 {
		h := sha256.New()
		if _, err := io.CopyN(h, f, st.ckptBytes); err != nil || checkpoint.SumOf(h) != st.ckptPrefix {
			why = ckptRewritten
		}
	}
	if why == "" {
		w.checkpointBack(t, name, st)
		return
	}
	st.ckptGone = false
	w.resetCheckpoints(t, name, st, f, why)
	t.entries = append(t.entries, t.state(name, st, modeCkptBack))
}

// checkRoot keeps the delegation root pinned: an operator's pin replaces the
// one in the log, the first set custody serves is pinned when there is none,
// and a served set that differs from the pin is a high finding, once per
// set. Statements are verified only under the pin, whatever is served.
func (w *Witness) checkRoot(t *tick) {
	rc, ok := w.keys.(RootChecker)
	if w.cfg.Checkpoints == "" || !ok {
		return
	}
	if len(w.cfg.RootPin) > 0 {
		want := sortedCopy(w.cfg.RootPin)
		if !slices.Equal(want, w.pin) {
			w.pin, w.rootSaid = want, ""
			t.entries = append(t.entries, wlog.Entry{Kind: "delegation_root", SeenAt: t.now.Unix(), Kids: want, Mode: "operator"})
		}
	}
	served, err := rc.RootKids(t.now)
	switch {
	case errors.Is(err, ErrUnavailable):
		t.wait = true
	case err != nil:
		w.rootFinding(t, "custody serves a delegation root key set that does not read: "+err.Error(), nil)
	case len(w.pin) == 0 && len(served) > 0:
		w.pin = sortedCopy(served)
		t.entries = append(t.entries, wlog.Entry{Kind: "delegation_root", SeenAt: t.now.Unix(), Kids: w.pin, Mode: "first-use"})
	case !slices.Equal(served, w.pin):
		w.rootFinding(t, "custody serves a delegation root other than the one this witness pinned; it is not used until an operator pins it", served)
	default:
		w.rootSaid = ""
	}
	if len(w.pin) > 0 {
		rc.Pin(w.pin)
	}
}

func (w *Witness) rootFinding(t *tick, reason string, served []string) {
	said := reason + "|" + strings.Join(served, ",")
	if said == w.rootSaid {
		return
	}
	w.rootSaid = said
	t.find(CheckpointInvalid, false, map[string]any{"subject": RootSubject, "count": int64(0), "reason": reason,
		"pinned": strings.Join(w.pin, ","), "served": strings.Join(served, ",")})
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// oversized is what a checkpoint file's last record is remembered as when it
// was a line longer than any record: no record's `prev` names it.
const oversized = "oversized"

// MaxRestartFindings bounds the chain_restarted findings one read of one stream
// raises: a stream written with no prev_hash restarts at every line, and one
// finding per line would be a flood in the witness's own log. The last one
// raised counts the rest (`more_restarts`).
const MaxRestartFindings = 8

// lineView answers what the stream holds at a line count from what this read
// saw, and by reading the stream again for a line before it.
//
// The read remembers only the lines a pending checkpoint names (wanted): a line
// remembered for every line read grows with the stream, and a first read of a
// bus that was never rotated is millions of lines.
type lineView struct {
	st     *streamState
	window map[int64]checkpoint.LineAt
	path   string
}

func (v lineView) At(count int64) (checkpoint.LineAt, bool) {
	if count < 1 || count > v.st.lines {
		return checkpoint.LineAt{}, false
	}
	if l, ok := v.window[count]; ok {
		return l, true
	}
	return lineAt(v.path, count)
}

// MaxWanted bounds the line counts one read remembers for the stream's pending
// checkpoint records; a record past it is answered by reading the stream again
// (lineAt), which costs time and no memory.
const MaxWanted = 1 << 16

// pending is what the stream's checkpoint records not yet read name, read
// ahead of the stream so the stream's read keeps only those lines: every
// count a record names (at most MaxWanted records), and the counts of the
// `resume` records among them. It reads the checkpoint file from where the
// last read stopped and changes nothing: checkpoints() reads and judges the
// same records after, and reads no more of them in one interval than this
// collected.
type pending struct {
	counts  map[int64]bool
	resumes map[int64]bool
	records int
}

func (w *Witness) pending(name string, st *streamState) pending {
	out := pending{counts: map[int64]bool{}, resumes: map[int64]bool{}}
	if w.cfg.Checkpoints == "" {
		return out
	}
	f, info, err := w.openCheckpoints(name)
	if err != nil {
		return out
	}
	defer f.Close()
	if info.Size() < st.ckptBytes {
		return out // shrunk: checkpoints() starts it over and reads no record
	}
	if _, err := f.Seek(st.ckptBytes, io.SeekStart); err != nil {
		return out
	}
	r := bufio.NewReaderSize(f, 64<<10)
	for out.records < MaxWanted {
		line, _, err := nextLine(r, nil, checkpoint.MaxRecord)
		if err != nil {
			break
		}
		out.records++
		if line == nil {
			continue
		}
		if rec, err := checkpoint.ParseRecord(line[:len(line)-1]); err == nil {
			out.counts[rec.Count] = true
			if rec.Kind == "resume" {
				out.resumes[rec.Count] = true
			}
		}
	}
	return out
}

// rereads counts the reads of a stream from byte zero made to answer a line
// count, for the tests that hold a read to answering from what it read.
var rereads atomic.Int64

// lineAt reads a stream from byte zero to its count-th line.
func lineAt(path string, count int64) (checkpoint.LineAt, bool) {
	got := linesAt(path, map[int64]bool{count: true})
	l, ok := got[count]
	return l, ok
}

// linesAt reads a stream once from byte zero and returns what it holds at each
// of counts: one pass, however many counts.
func linesAt(path string, counts map[int64]bool) map[int64]checkpoint.LineAt {
	out := map[int64]checkpoint.LineAt{}
	if len(counts) == 0 {
		return out
	}
	rereads.Add(1)
	last := int64(0)
	for c := range counts {
		last = max(last, c)
	}
	f, err := os.Open(path) // #nosec G304 -- a stream in the events directory the operator named
	if err != nil {
		return out
	}
	defer f.Close()
	h := sha256.New()
	r := bufio.NewReaderSize(f, 64<<10)
	var n, end int64
	for n < last {
		line, size, err := nextLine(r, h, MaxLine)
		if err != nil {
			return out
		}
		n, end = n+1, end+size
		head := ""
		if line != nil {
			h.Write(line)
			head, _ = event.ChainHashRaw(line[:len(line)-1])
		}
		if counts[n] {
			out[n] = checkpoint.LineAt{Count: n, End: end, Prefix: checkpoint.SumOf(h), Head: head}
		}
	}
	return out
}

// nextLine reads one LF-terminated line. A line no longer than limit (its LF
// not counted) is returned whole, LF included, and not written to h: the
// caller writes it. A longer line is never held: it is written to h in pieces
// as it is read (when h is not nil) and returned as nil, with its length. A
// final line with no LF is io.EOF, never a line, and leaves h as it found it.
func nextLine(r *bufio.Reader, h hash.Hash, limit int) ([]byte, int64, error) {
	var held []byte
	var size int64
	var saved []byte
	for {
		chunk, err := r.ReadSlice('\n')
		size += int64(len(chunk))
		switch {
		case err == nil && held != nil && size <= int64(limit)+1:
			return append(held, chunk...), size, nil
		case err == nil && held == nil && saved == nil && size <= int64(limit)+1:
			return append([]byte(nil), chunk...), size, nil
		case err == nil:
			// Over the bound on its last piece: what was held so far is
			// part of the line too.
			if h != nil {
				h.Write(held)
				h.Write(chunk)
			}
			return nil, size, nil
		case errors.Is(err, bufio.ErrBufferFull):
			if saved == nil && held == nil && h != nil {
				if m, ok := h.(encoding.BinaryMarshaler); ok {
					saved, _ = m.MarshalBinary()
				}
			}
			if size <= int64(limit)+1 {
				held = append(held, chunk...)
				continue
			}
			if h != nil {
				h.Write(held)
				h.Write(chunk)
			}
			held = nil
			if saved == nil {
				saved = []byte{}
			}
		default:
			// A torn final line: whatever of it was written goes back out.
			if len(saved) > 0 && h != nil {
				if u, ok := h.(encoding.BinaryUnmarshaler); ok {
					_ = u.UnmarshalBinary(saved)
				}
			}
			return nil, 0, io.EOF
		}
	}
}

// copyChecking hashes the first n bytes of f into h, comparing the running
// prefix at each kept checkpoint's end on the way; it returns the earliest
// kept checkpoint the bytes no longer match.
func copyChecking(h hash.Hash, f io.Reader, n int64, ks []kept) (*kept, error) {
	sorted := append([]kept(nil), ks...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].end < sorted[j].end })
	var pos int64
	var bad *kept
	for i := range sorted {
		k := sorted[i]
		if k.end > n || k.end < pos {
			continue
		}
		if _, err := io.CopyN(h, f, k.end-pos); err != nil {
			return nil, err
		}
		pos = k.end
		if bad == nil && checkpoint.SumOf(h) != k.prefix {
			bad = &sorted[i]
		}
	}
	if _, err := io.CopyN(h, f, n-pos); err != nil {
		return nil, err
	}
	return bad, nil
}

// rebaselined is a stream's state after a finding: the stream is read again
// from byte zero and its kept checkpoints are dropped, since they no longer
// describe it; how far the checkpoint file was read is kept, so one rewrite is
// one finding and not one for every record ever accepted.
func rebaselined(st *streamState) streamState {
	return streamState{ckptBytes: st.ckptBytes, ckptPrefix: st.ckptPrefix, ckptLast: st.ckptLast, ckptHash: st.ckptHash, ckptGone: st.ckptGone}
}

func (w *Witness) stream(t *tick, name string) error {
	path := filepath.Join(w.cfg.Events, name)
	st := w.streams[name]
	if st == nil {
		st = &streamState{}
		w.streams[name] = st
	}
	f, err := os.Open(path) // #nosec G304 -- a stream in the events directory the operator named
	if err != nil {
		w.streamGone(t, name, st, err)
		w.checkpointStillThere(t, name, st)
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		w.streamGone(t, name, st, err)
		return nil
	}
	st.gone = false
	mode := "forward"
	if info.Size() < st.bytes {
		t.find(StreamTruncated, false, map[string]any{"stream": name, "lines_seen": st.lines, "bytes_seen": st.bytes, "bytes_now": info.Size()})
		*st = rebaselined(st)
		mode = "rebaseline"
	}
	full := st.h == nil || st.bytes <= w.cfg.FullBytes || t.now.Sub(st.lastFull) >= w.cfg.FullInterval
	var h hash.Hash
	if full {
		h = sha256.New()
		bad, err := copyChecking(h, f, st.bytes, st.kept)
		rewritten := err != nil || checkpoint.SumOf(h) != st.prefix
		if st.bytes == 0 {
			rewritten = false
		}
		if bad != nil || rewritten {
			data := map[string]any{"stream": name, "lines": st.lines, "bytes": st.bytes, "prefix_seen": clip(st.prefix), "prefix_now": clip(checkpoint.SumOf(h))}
			if bad != nil {
				data["checkpoint_count"] = bad.count
			}
			t.find(StreamRewritten, false, data)
			*st = rebaselined(st)
			mode = "rebaseline"
			h = sha256.New()
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return nil
			}
		} else if mode != "rebaseline" {
			mode = "full"
		}
		st.lastFull = t.now
	} else {
		h = st.h
		if _, err := f.Seek(st.bytes, io.SeekStart); err != nil {
			return nil
		}
	}
	before := st.bytes
	// The lines pending checkpoint records name: those already behind this
	// read are answered in one pass from byte zero, the new ones as they pass.
	pend := w.pending(name, st)
	behind := map[int64]bool{}
	for c := range pend.counts {
		if c <= st.lines {
			behind[c] = true
		}
	}
	window := linesAt(path, behind)
	// A resume record explains the restart on the line after its count; the
	// ones this box kept, and those pending, are what a collapsed restart is
	// checked against.
	resumeAt := map[int64]bool{}
	for _, k := range st.kept {
		if k.kind == "resume" {
			resumeAt[k.count] = true
		}
	}
	for c := range pend.resumes {
		resumeAt[c] = true
	}
	var restarts []int64       // raised one by one, at most MaxRestartFindings
	var collapsedMaybe []int64 // past the bound, with a resume record that may explain them
	collapsed, collapsedUnexplained, firstCollapsed := int64(0), int64(0), int64(0)
	r := bufio.NewReaderSize(f, 64<<10)
	for {
		line, size, err := nextLine(r, h, MaxLine)
		if err != nil {
			break
		}
		if line != nil {
			h.Write(line)
		}
		st.bytes += size
		st.lines++
		var content []byte
		if line != nil {
			content = line[:len(line)-1]
		}
		var probe struct {
			PrevHash *string `json:"prev_hash"`
		}
		head := ""
		if line != nil && json.Unmarshal(content, &probe) == nil {
			switch {
			case probe.PrevHash == nil && st.lines > 1, probe.PrevHash != nil && st.head != "" && *probe.PrevHash != st.head:
				switch {
				case len(restarts) < MaxRestartFindings:
					restarts = append(restarts, st.lines)
				default:
					if collapsed == 0 {
						firstCollapsed = st.lines
					}
					collapsed++
					if resumeAt[st.lines-1] {
						collapsedMaybe = append(collapsedMaybe, st.lines)
					} else {
						collapsedUnexplained++
					}
				}
			}
			head, _ = event.ChainHashRaw(content)
		}
		st.head = head
		if pend.counts[st.lines] {
			window[st.lines] = checkpoint.LineAt{Count: st.lines, End: st.bytes, Prefix: checkpoint.SumOf(h), Head: head}
		}
	}
	st.prefix, st.h = checkpoint.SumOf(h), h
	ckptChanged := false
	// A stream read anew says so ahead of the checkpoints this read accepts:
	// a restart drops what is kept at that entry, and they are kept after it.
	anew := len(t.entries)
	if w.cfg.Checkpoints != "" {
		ckptChanged = w.checkpoints(t, name, st, lineView{st: st, window: window, path: path}, full, max(pend.records, 1))
	}
	explainedBy := func(line int64) bool {
		for _, k := range st.kept {
			if k.kind == "resume" && k.count == line-1 {
				return true
			}
		}
		return false
	}
	for _, line := range restarts {
		explained := explainedBy(line)
		t.find(ChainRestarted, explained, map[string]any{"stream": name, "line": line, "explained": explained})
	}
	if collapsed > 0 {
		// The rest of this read's restarts in one finding, judged as each
		// would have been: unexplained if any one of them is, so a real
		// break is never hidden behind explained ones.
		for _, line := range collapsedMaybe {
			if !explainedBy(line) {
				collapsedUnexplained++
			}
		}
		explained := collapsedUnexplained == 0
		t.find(ChainRestarted, explained, map[string]any{"stream": name, "line": firstCollapsed, "explained": explained,
			"more_restarts": collapsed, "unexplained_restarts": collapsedUnexplained})
	}
	switch {
	case mode == "rebaseline":
		t.entries = slices.Insert(t.entries, anew, t.state(name, st, mode))
	case st.bytes != before || mode != "forward" || ckptChanged:
		t.entries = append(t.entries, t.state(name, st, mode))
	}
	return nil
}

// checkpoints reads the stream's checkpoint file from where it stopped, and
// reports whether it moved.
func (w *Witness) checkpoints(t *tick, name string, st *streamState, view lineView, full bool, budget int) bool {
	f, info, err := w.openCheckpoints(name)
	if err != nil {
		w.checkpointGone(t, name, st, err)
		return false
	}
	defer f.Close()
	w.checkpointBack(t, name, st)
	if t.wait {
		return false
	}
	resetToEnd := func(why string) bool {
		w.resetCheckpoints(t, name, st, f, why)
		return true
	}
	if info.Size() < st.ckptBytes {
		return resetToEnd(ckptShrank)
	}
	if full || st.ckptHash == nil {
		h := sha256.New()
		if _, err := io.CopyN(h, f, st.ckptBytes); err != nil || (st.ckptBytes > 0 && checkpoint.SumOf(h) != st.ckptPrefix) {
			return resetToEnd(ckptRewritten)
		}
		st.ckptHash = h
	} else if _, err := f.Seek(st.ckptBytes, io.SeekStart); err != nil {
		return false
	}
	moved := false
	unavailable := false
	keys := func(kid string, at time.Time) ([]byte, error) {
		c, err := w.keys.Key(kid, at, t.now)
		if err != nil {
			unavailable = errors.Is(err, ErrUnavailable)
			return nil, err
		}
		if err := CheckBound(w.cfg.StreamKeys, name, c); err != nil {
			return nil, err
		}
		return c.Public, nil
	}
	r := bufio.NewReaderSize(f, 64<<10)
	read := 0
records:
	for ; read < budget; read++ {
		line, size, err := nextLine(r, st.ckptHash, checkpoint.MaxRecord)
		if err != nil {
			break
		}
		if line == nil {
			// Longer than any record: read and hashed without being held,
			// and refused.
			t.find(CheckpointInvalid, false, map[string]any{"stream": name, "count": int64(0), "reason": "a line longer than any record"})
			st.ckptBytes += size
			st.ckptLast = oversized
			moved = true
			continue
		}
		content := line[:len(line)-1]
		rec, perr := checkpoint.ParseRecord(content)
		if perr == nil && rec.Count > st.lines {
			// Ahead of the stream as read: the stream's line is on its way.
			break
		}
		prev := st.ckptLast
		if prev == "" {
			prev = checkpoint.Genesis
		}
		switch {
		case perr != nil:
			t.find(CheckpointInvalid, false, map[string]any{"stream": name, "count": int64(0), "reason": perr.Error()})
		case rec.Stream != name:
			t.find(CheckpointInvalid, false, map[string]any{"stream": name, "count": rec.Count, "reason": "the record names another stream"})
		default:
			status, reason := checkpoint.Verify(rec, prev, view, keys)
			if unavailable {
				// Custody did not answer, so nothing was refused: the record
				// is read again next interval.
				break records
			}
			switch status {
			case checkpoint.Accepted:
				at, _ := view.At(rec.Count)
				st.kept = append(st.kept, kept{count: rec.Count, end: at.End, prefix: rec.Prefix, kind: rec.Kind})
				t.entries = append(t.entries, wlog.Entry{Kind: "checkpoint", SeenAt: t.now.Unix(), Stream: name, Count: rec.Count, End: at.End,
					Prefix: rec.Prefix, CkptKind: rec.Kind, Record: rec.Hash()})
			case checkpoint.Unsigned:
				t.find(CheckpointUnsign, false, map[string]any{"stream": name, "count": rec.Count, "reason": rec.UnsignedReason})
			default:
				t.find(CheckpointInvalid, false, map[string]any{"stream": name, "count": rec.Count, "reason": reason})
			}
		}
		st.ckptHash.Write(line)
		st.ckptBytes += int64(len(line))
		st.ckptLast = checkpoint.HashOf(content)
		moved = true
	}
	st.ckptPrefix = checkpoint.SumOf(st.ckptHash)
	return moved
}

func (w *Witness) root(t *tick, tn Tenant, total int64) error {
	store, err := trailryx.ReadStore(tn.Dir)
	if err != nil {
		if w.recordsSaid[tn.Name] != "unreadable" {
			w.recordsSaid[tn.Name] = "unreadable"
			t.find(RootEquivocated, false, map[string]any{"tenant": tn.Name, "reason": "the record directory does not read as sealed segments"})
		}
		// The finding is said once; the log says it every interval.
		log.Printf("keyryx witness: the records of %s do not read: %v", tn.Name, err)
		return nil
	}
	rs := w.roots[tn.Name]
	rootHex := hex.EncodeToString(store.Root[:])
	differs := false
	if rs != nil {
		for _, seen := range rs.shards {
			var cur *trailryx.Shard
			for i := range store.Shards {
				if store.Shards[i].Shard == seen.Shard {
					cur = &store.Shards[i]
				}
			}
			ok := cur != nil && cur.Segments >= seen.Segments
			if ok {
				r := trailryx.ShardRootOf(cur.Manifests[:seen.Segments])
				ok = hex.EncodeToString(r[:]) == seen.Root
			}
			if !ok {
				if w.recordsSaid[tn.Name] != rootHex {
					t.find(RootEquivocated, false, map[string]any{"tenant": tn.Name, "shard": int64(seen.Shard), "segments": int64(seen.Segments),
						"root_seen": clip(rs.root), "root_now": clip(rootHex)})
				}
				w.recordsSaid[tn.Name], rs, differs = rootHex, nil, true
				break
			}
		}
	}
	if !differs {
		delete(w.recordsSaid, tn.Name)
	} else if store.Segments == 0 {
		// Nothing to take the place of what was seen: it is owed every
		// interval until the records are back.
		log.Printf("keyryx witness: the records of %s no longer hold what was seen", tn.Name)
	}
	if store.Segments > 0 && (rs == nil || rs.root != rootHex) {
		if err := w.attest(tn, store, t.now); err != nil {
			return err
		}
		var shards []wlog.ShardSeen
		for _, s := range store.Shards {
			shards = append(shards, wlog.ShardSeen{Shard: s.Shard, Segments: s.Segments, Root: hex.EncodeToString(s.Root[:])})
		}
		w.roots[tn.Name] = &rootState{shards: shards, root: rootHex, segments: store.Segments}
		w.lastRootAt[tn.Name], w.linesAtRoot[tn.Name], w.missing[tn.Name] = t.now, total, false
		t.entries = append(t.entries, wlog.Entry{Kind: "root", SeenAt: t.now.Unix(), Tenant: tn.Name, StoreRoot: rootHex, Segments: store.Segments,
			Shards: shards, LinesTotal: total})
		return nil
	}
	if rs == nil {
		return nil
	}
	since := t.now.Sub(w.lastRootAt[tn.Name])
	if !w.missing[tn.Name] && total-w.linesAtRoot[tn.Name] > w.cfg.SealLines && since > 2*w.cfg.SealEvery {
		t.find(RootMissing, false, map[string]any{"tenant": tn.Name, "segments": int64(rs.segments), "lines_since": total - w.linesAtRoot[tn.Name],
			"since_s": int64(since / time.Second)})
		w.missing[tn.Name] = true
	}
	return nil
}

var errRotated = errors.New("witness: the witness key rotated while signing")

// setMode sets an attestation's mode and its directories' explicitly, so the
// umask cannot change it. A test swaps it to see a refused mode change fail the
// attestation; nothing else replaces it.
var setMode = os.Chmod

// attest signs trailryx-sign's witness statement for a new store root with the
// witness key's ES384 half, the one trailryx-verify checks.
func (w *Witness) attest(tn Tenant, store trailryx.Store, now time.Time) error {
	rec, ok := w.signer.Active(wlog.KeyES384)
	if !ok {
		return errors.New("witness: the witness key has no active ES384 half")
	}
	seen := uint64(now.UnixNano()) // #nosec G115 -- a time after 1970
	stmt := trailryx.WitnessStatement(w.cfg.Name, store.Root, seen, "es384", rec.Public)
	sig, err := w.signer.SignInput(wlog.KeyES384, func(alg policy.Alg, kid string) ([]byte, error) {
		if kid != rec.Kid {
			return nil, errRotated
		}
		return stmt, nil
	})
	if err != nil {
		return err
	}
	if w.cfg.Attestations == "" {
		return nil
	}
	a := Attestation{Witness: w.cfg.Name, Tenant: tn.Name, StoreRoot: hex.EncodeToString(store.Root[:]), Segments: store.Segments, SeenAt: seen,
		Algorithm: "es384", PublicKey: base64.RawURLEncoding.EncodeToString(rec.Public), Signature: base64.RawURLEncoding.EncodeToString(sig.Sig)}
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	dir := filepath.Join(w.cfg.Attestations, tn.Name)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	// The modes are set, not left to the umask, so a reader in the witness's
	// group (the record plane, another uid) can open the file and its
	// directories. An attestation is a public statement: a signature over
	// trailryx's witness statement and the public key, no secret. Keys and the
	// witness's own log keep their modes.
	if err := setMode(w.cfg.Attestations, 0o750); err != nil {
		return err
	}
	if err := setMode(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := setMode(tmp.Name(), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, a.StoreRoot+".json"))
}

// EventAlerter writes findings as agent-events into keyryx.ndjson.
type EventAlerter struct {
	path string
	w    *event.ChainedWriter
	// file is the file w writes, to see that the path still names it.
	file os.FileInfo
	now  func() time.Time
}

// NewEventAlerter opens the alert stream.
func NewEventAlerter(path string, now func() time.Time) (*EventAlerter, error) {
	e := &EventAlerter{path: path, now: now}
	if err := e.open(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *EventAlerter) open() error {
	// The alert stream may lie in a directory other planes write, so it is
	// opened as custody opens its own: never through a link, and only a
	// regular file of one name that is this process's.
	w, info, err := announce.OpenOwn(e.path, os.Geteuid())
	if err != nil {
		return err
	}
	if e.w != nil {
		_ = e.w.Close()
	}
	e.w, e.file = w, info
	return nil
}

// Alert writes one finding as a v1.0 event from keyryx under the witness's
// own subject.
func (e *EventAlerter) Alert(f Finding) error {
	// A writer holds its file open: one deleted or replaced under it would
	// take every later finding where nobody reads.
	if now, err := os.Lstat(e.path); err != nil || !os.SameFile(now, e.file) {
		if err := e.open(); err != nil {
			return err
		}
	}
	return e.w.Write(event.Event{Schema: event.SchemaV10, TS: e.now().UTC().Format("2006-01-02T15:04:05.000Z"), Source: "keyryx",
		Type: f.Type, AgentID: Subject, Severity: f.Severity, Data: f.Data})
}
