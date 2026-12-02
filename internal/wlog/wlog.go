// Package wlog is the witness's own append-only log (CLAUDE.md invariant 33).
//
// `log.ndjson` holds one JSON entry per observation, each line a leaf of an
// RFC 9162 Merkle tree over SHA-384; `heads.ndjson` holds the signed tree
// heads, `{size, root, at}` signed by both halves of the witness key, ES384
// and ML-DSA-65, over a domain-separated input. A verifier that kept an old
// head can ask for a consistency proof and see that the log only grew, which
// is what makes the witness itself accountable.
//
// Opening the log verifies all of it: every entry is the form the witness
// writes, every head is the root of the entries it covers, signed by keys the
// witness holds, and no head goes back in size or time. Anything else refuses
// the open. Entries after the last signed head were never the witness's word,
// since a crash came between writing them and signing, so they are dropped and
// observed again.
package wlog

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/TAIPANBOX/keyryx/internal/keystore"
	"github.com/TAIPANBOX/keyryx/internal/merkle"
	"github.com/TAIPANBOX/keyryx/internal/policy"
	"github.com/TAIPANBOX/keyryx/internal/statement"
)

const (
	// KeyES384 and KeyMLDSA are the witness key's two halves, in the
	// witness's own store.
	KeyES384  = "keyryx.witness.es384"
	KeyMLDSA  = "keyryx.witness.ml-dsa-65"
	LogFile   = "log.ndjson"
	HeadsFile = "heads.ndjson"
	// IndexFile holds, for each signed entry, the offset of its line in
	// LogFile and its leaf hash: a cache of the log, rebuilt from it at every
	// open, which proofs and reads are served from.
	IndexFile = "leaves.idx"
	// MaxLine bounds one entry or head line.
	MaxLine = 64 << 10

	indexRecord = 8 + 48
)

// maxLoose is how many heads the heads file keeps beside the latest and those
// a time-stamp names before Sign compacts it.
var maxLoose = 1024

// Keys are the witness key's two halves.
var Keys = []policy.Key{{Name: KeyES384, Alg: policy.ES384, Mode: policy.Held}, {Name: KeyMLDSA, Alg: policy.MLDSA65, Mode: policy.Held}}

// ShardSeen is one trailryx shard as witnessed.
type ShardSeen struct {
	Shard     uint16   `json:"shard"`
	Segments  uint64   `json:"segments"`
	Root      string   `json:"root"`
	Manifests []string `json:"manifests,omitempty"`
}

// Entry is one observation. Kind is stream, checkpoint, root, finding,
// anchor or delegation_root; the members a kind does not use are left out.
type Entry struct {
	Kind       string      `json:"kind"`
	SeenAt     int64       `json:"seen_at"`
	Stream     string      `json:"stream,omitempty"`
	Tenant     string      `json:"tenant,omitempty"`
	Lines      int64       `json:"lines,omitempty"`
	Bytes      int64       `json:"bytes,omitempty"`
	Prefix     string      `json:"prefix,omitempty"`
	Head       string      `json:"head,omitempty"`
	Mode       string      `json:"mode,omitempty"`
	CkptBytes  int64       `json:"checkpoint_bytes,omitempty"`
	CkptPrefix string      `json:"checkpoint_prefix,omitempty"`
	CkptLast   string      `json:"checkpoint_last,omitempty"`
	Count      int64       `json:"count,omitempty"`
	End        int64       `json:"end,omitempty"`
	CkptKind   string      `json:"checkpoint_kind,omitempty"`
	Record     string      `json:"record,omitempty"`
	StoreRoot  string      `json:"store_root,omitempty"`
	Segments   uint64      `json:"segments,omitempty"`
	Shards     []ShardSeen `json:"shards,omitempty"`
	LinesTotal int64       `json:"lines_total,omitempty"`
	Type       string      `json:"type,omitempty"`
	Severity   string      `json:"severity,omitempty"`
	Size       int64       `json:"size,omitempty"`
	Token      string      `json:"token,omitempty"`
	GenTime    int64       `json:"gen_time,omitempty"`
	Kids       []string    `json:"kids,omitempty"`
}

// Sig is one half of a head's signature.
type Sig struct {
	Kid string `json:"kid"`
	Sig string `json:"sig"`
}

// Head is a signed tree head.
type Head struct {
	Size    int64  `json:"size"`
	Root    string `json:"root"`
	At      int64  `json:"at"`
	ES384   Sig    `json:"es384"`
	MLDSA65 Sig    `json:"ml_dsa_65"`
}

// HeadInput is what both halves sign: a domain, the size, the root, the time.
func HeadInput(size int64, root merkle.Hash, at int64) []byte {
	b := []byte("keyryx/witness-head/v1\x00")
	b = binary.BigEndian.AppendUint64(b, uint64(size))
	b = append(b, root[:]...)
	return binary.BigEndian.AppendUint64(b, uint64(at))
}

func decodeB64(s string) ([]byte, error) { return base64.RawURLEncoding.Strict().DecodeString(s) }

func strictDecode(line []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the object")
	}
	return nil
}

// headRoot reads a head's root.
func headRoot(h Head) (merkle.Hash, error) {
	var r merkle.Hash
	b, err := hex.DecodeString(h.Root)
	if err != nil || len(b) != len(r) {
		return r, errors.New("a head's root is not 96 hex digits")
	}
	copy(r[:], b)
	return r, nil
}

// Log is the open log. Safe for concurrent use.
//
// It holds no entry, line or leaf: the entries are on disk in LogFile, their
// offsets and leaf hashes in IndexFile, and what it keeps in memory is the
// tree's right edge, the latest head and the sizes a time-stamp names. So
// what an open witness holds does not grow with its log.
type Log struct {
	mu        sync.Mutex
	dir       string
	logF      appendFile
	headsF    appendFile
	idxF      *os.File
	size      int64
	logEnd    int64
	headsEnd  int64
	frontier  merkle.Frontier
	latest    Head
	hasLatest bool
	// loose is how many heads in the heads file are neither the latest nor
	// one a time-stamp names; anchors are the sizes time-stamps name.
	loose   int
	anchors map[int64]bool
	// dirDirty is a rename of the heads file whose directory sync failed;
	// broken is a failed write that could not be taken back, after which the
	// log writes nothing until a reopen reads its files again.
	dirDirty bool
	broken   error
	now      func() time.Time
}

// appendFile is a file the log appends to: an *os.File, or in a test one
// that fails part of the way through a write.
type appendFile interface {
	io.Writer
	Sync() error
	Truncate(size int64) error
	Close() error
}

// lineReader reads LF-terminated lines of at most MaxLine bytes, counting
// the bytes the whole lines took; a last line with no LF is torn.
type lineReader struct {
	r    *bufio.Reader
	path string
	off  int64
	torn int
}

func newLineReader(r io.Reader, path string) *lineReader {
	return &lineReader{r: bufio.NewReaderSize(r, MaxLine+1), path: path}
}

// next is the next whole line without its LF, valid until the next call, or
// ok false at the end of the file.
func (lr *lineReader) next() ([]byte, bool, error) {
	b, err := lr.r.ReadSlice('\n')
	switch {
	case err == nil:
		lr.off += int64(len(b))
		return b[:len(b)-1], true, nil
	case errors.Is(err, io.EOF):
		lr.torn = len(b)
		return nil, false, nil
	case !errors.Is(err, bufio.ErrBufferFull):
		return nil, false, err
	}
	// Longer than the cap: refused if it ends, torn if the file ends first.
	n := len(b)
	for {
		b, err = lr.r.ReadSlice('\n')
		n += len(b)
		switch {
		case err == nil:
			return nil, false, fmt.Errorf("%s holds a line over %d bytes", lr.path, MaxLine)
		case errors.Is(err, io.EOF):
			lr.torn = n
			return nil, false, nil
		case !errors.Is(err, bufio.ErrBufferFull):
			return nil, false, err
		}
	}
}

// openLines opens a file of lines; a file that is not there reads as empty.
func openLines(path string) (*lineReader, func(), error) {
	f, err := os.Open(path) // #nosec G304 -- the witness's own data directory
	if errors.Is(err, os.ErrNotExist) {
		return newLineReader(bytes.NewReader(nil), path), func() {}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return newLineReader(f, path), func() { _ = f.Close() }, nil
}

// sink is what an open does with what load verified: the offset and leaf of
// each signed entry, and the line of each head a compacted heads file keeps.
// VerifyDir passes none.
type sink struct {
	entry func(off int64, leaf merkle.Hash) error
	head  func(line []byte) error
}

type loaded struct {
	// entries is how many whole entries the log holds, signed how many the
	// last head covers, and signedBytes the bytes of LogFile those take.
	entries, signed, signedBytes int64
	frontier                     merkle.Frontier
	// heads is how many the heads file holds and kept how many a compacted
	// one keeps; first and last are the first and the last.
	heads, kept int
	first, last Head
	anchors     map[int64]bool
	// logTorn and headsTorn are how many bytes of a half-written last line
	// each file ends in.
	logTorn, headsTorn int
}

// keeps is the compaction rule: a head that is not the latest stays in the
// heads file only when a time-stamp names its size and the head after it is
// past that size, which makes it the last head of that size, the one the
// time-stamp was taken of.
func keeps(h, next Head, anchors map[int64]bool) bool {
	return next.Size != h.Size && anchors[h.Size]
}

// load reads and checks everything, one line at a time: the heads in order,
// the log read forward as far as each head covers, every head the root of
// what it covers and signed by both halves, then the entries no head covers.
// What it holds is a line, a head and the tree's right edge.
func load(dir string, keys statement.RootKey, out sink) (loaded, error) {
	l := loaded{anchors: map[int64]bool{}}
	logR, closeLog, err := openLines(filepath.Join(dir, LogFile))
	if err != nil {
		return l, err
	}
	defer closeLog()
	headsR, closeHeads, err := openLines(filepath.Join(dir, HeadsFile))
	if err != nil {
		return l, err
	}
	defer closeHeads()
	// entry reads and checks the next entry; ok false at the end of the log.
	entry := func(index bool) (merkle.Hash, Entry, bool, error) {
		var e Entry
		off := logR.off
		line, ok, err := logR.next()
		if err != nil || !ok {
			return merkle.Hash{}, e, false, err
		}
		if err := strictDecode(line, &e); err != nil {
			return merkle.Hash{}, e, false, fmt.Errorf("entry %d of %s is not an entry: %v", l.entries+1, LogFile, err)
		}
		if again, _ := json.Marshal(e); !bytes.Equal(again, line) {
			return merkle.Hash{}, e, false, fmt.Errorf("entry %d of %s is not in the form the witness writes", l.entries+1, LogFile)
		}
		l.entries++
		leaf := merkle.LeafHash(line)
		if index && out.entry != nil {
			if err := out.entry(off, leaf); err != nil {
				return merkle.Hash{}, e, false, err
			}
		}
		return leaf, e, true, nil
	}
	keep := func(line []byte) error {
		l.kept++
		if out.head == nil {
			return nil
		}
		return out.head(line)
	}
	var f merkle.Frontier
	var prev []byte
	for i := 1; ; i++ {
		line, ok, err := headsR.next()
		if err != nil {
			return l, err
		}
		if !ok {
			break
		}
		var h Head
		if err := strictDecode(line, &h); err != nil {
			return l, fmt.Errorf("head %d of %s is not a head: %v", i, HeadsFile, err)
		}
		if h.Size < 1 {
			return l, fmt.Errorf("head %d covers %d entries", i, h.Size)
		}
		if h.At < 0 || (l.heads > 0 && (h.Size < l.last.Size || h.At < l.last.At)) {
			return l, fmt.Errorf("head %d goes back from the head before it", i)
		}
		for int64(f.Size()) < h.Size {
			leaf, e, ok, err := entry(true)
			if err != nil {
				return l, err
			}
			if !ok {
				return l, fmt.Errorf("head %d covers %d entries and the log holds %d", i, h.Size, l.entries)
			}
			f.Add(leaf)
			if e.Kind == "anchor" {
				l.anchors[e.Size] = true
			}
		}
		root, err := headRoot(h)
		if err != nil {
			return l, fmt.Errorf("head %d: %v", i, err)
		}
		if root != f.Root() {
			return l, fmt.Errorf("head %d is not the root of the %d entries it covers", i, h.Size)
		}
		in := HeadInput(h.Size, root, h.At)
		for _, half := range []struct {
			alg policy.Alg
			sig Sig
		}{{policy.ES384, h.ES384}, {policy.MLDSA65, h.MLDSA65}} {
			alg, pub, ok := keys(half.sig.Kid)
			sig, derr := decodeB64(half.sig.Sig)
			if !ok || alg != half.alg || derr != nil || keystore.Verify(alg, pub, in, sig) != nil {
				return l, fmt.Errorf("head %d: its %s half does not verify under the witness's keys", i, half.alg)
			}
		}
		if l.heads > 0 && keeps(l.last, h, l.anchors) {
			if err := keep(prev); err != nil {
				return l, err
			}
		}
		prev = append(prev[:0], line...)
		if l.heads == 0 {
			l.first = h
		}
		l.heads, l.last = l.heads+1, h
	}
	l.headsTorn = headsR.torn
	if l.heads > 0 {
		if err := keep(prev); err != nil {
			return l, err
		}
	}
	l.signed, l.signedBytes, l.frontier = int64(f.Size()), logR.off, f
	for {
		_, _, ok, err := entry(false)
		if err != nil {
			return l, err
		}
		if !ok {
			break
		}
	}
	l.logTorn = logR.torn
	return l, nil
}

// syncDir makes a rename in dir durable.
var syncDir = func(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the witness's own data directory
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// headsTmp is a new heads file being written beside the old one, which it
// replaces only once it is whole and synced.
type headsTmp struct {
	dir, path string
	f         *os.File
	w         *bufio.Writer
}

func newHeadsTmp(dir string) (*headsTmp, error) {
	path := filepath.Join(dir, HeadsFile+".tmp")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_APPEND, 0o600) // #nosec G304 -- the witness's own data directory
	if err != nil {
		return nil, err
	}
	return &headsTmp{dir: dir, path: path, f: f, w: bufio.NewWriter(f)}, nil
}

func (t *headsTmp) line(b []byte) error {
	if _, err := t.w.Write(b); err != nil {
		return err
	}
	return t.w.WriteByte('\n')
}

func (t *headsTmp) abort() {
	_ = t.f.Close()
	_ = os.Remove(t.path)
}

// commit puts the new file in place of the old one and returns it open for
// appending, with its length. Once the rename went through the new file is
// returned whatever follows: a directory sync that failed after it is the
// error beside the file, and the old file it replaced is no longer the heads
// file, so nothing may be written to it.
func (t *headsTmp) commit() (*os.File, int64, error) {
	fail := func(err error) (*os.File, int64, error) {
		t.abort()
		return nil, 0, err
	}
	if err := t.w.Flush(); err != nil {
		return fail(err)
	}
	if err := t.f.Sync(); err != nil {
		return fail(err)
	}
	end, err := t.f.Seek(0, io.SeekEnd)
	if err != nil {
		return fail(err)
	}
	if err := os.Rename(t.path, filepath.Join(t.dir, HeadsFile)); err != nil {
		return fail(err)
	}
	return t.f, end, syncDir(t.dir)
}

// Open reads and verifies the log in dir, one line at a time, drops a torn
// last line and every entry no head covers, rebuilds the leaf index from the
// log, compacts the heads file to the heads it keeps, and opens the files for
// appending.
func Open(dir string, keys statement.RootKey, now func() time.Time) (*Log, error) {
	idx, err := os.OpenFile(filepath.Join(dir, IndexFile), os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600) // #nosec G304 -- the witness's own data directory
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Log, error) {
		_ = idx.Close()
		return nil, err
	}
	iw := bufio.NewWriterSize(idx, 1<<20)
	var rec [indexRecord]byte
	// The heads a compaction keeps go to a new heads file as they are read,
	// which replaces the old one only once the whole log is known good.
	tmp, err := newHeadsTmp(dir)
	if err != nil {
		return fail(err)
	}
	fail = func(err error) (*Log, error) {
		tmp.abort()
		_ = idx.Close()
		return nil, err
	}
	l, err := load(dir, keys, sink{
		entry: func(off int64, leaf merkle.Hash) error {
			binary.BigEndian.PutUint64(rec[:8], uint64(off)) // #nosec G115 -- an offset is never negative
			copy(rec[8:], leaf[:])
			_, err := iw.Write(rec[:])
			return err
		},
		head: tmp.line,
	})
	if err != nil {
		return fail(fmt.Errorf("the witness log in %s: %w", dir, err))
	}
	if err := iw.Flush(); err != nil {
		return fail(err)
	}
	if l.logTorn > 0 || l.entries > l.signed {
		if err := truncate(filepath.Join(dir, LogFile), l.signedBytes); err != nil {
			return fail(err)
		}
	}
	out := &Log{dir: dir, now: now, idxF: idx, size: l.signed, logEnd: l.signedBytes, frontier: l.frontier,
		latest: l.last, hasLatest: l.heads > 0, anchors: l.anchors}
	if l.headsTorn > 0 || l.kept != l.heads {
		f, end, err := tmp.commit()
		if err != nil {
			if f != nil {
				_ = f.Close()
			}
			_ = idx.Close()
			return nil, err
		}
		out.headsF, out.headsEnd = f, end
	} else {
		tmp.abort()
		hf, err := os.OpenFile(filepath.Join(dir, HeadsFile), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- the same directory
		if err != nil {
			return fail(err)
		}
		if out.headsEnd, err = hf.Seek(0, io.SeekEnd); err != nil {
			_ = hf.Close()
			return fail(err)
		}
		out.headsF = hf
	}
	lf, err := os.OpenFile(filepath.Join(dir, LogFile), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- the witness's own data directory
	if err != nil {
		_ = out.headsF.Close()
		return fail(err)
	}
	out.logF = lf
	return out, nil
}

// truncate cuts the file at path to n bytes, durably.
func truncate(path string, n int64) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0o600) // #nosec G304 -- the witness's own data directory
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(n); err != nil {
		return err
	}
	return f.Sync()
}

// Append writes entries and returns once they reached the disk. What it
// cannot write whole leaves no trace, in memory or in the files.
// An anchor goes in only through Anchor.
func (l *Log) Append(es ...Entry) error {
	if len(es) == 0 {
		return nil
	}
	for _, e := range es {
		if e.Kind == "anchor" {
			return errors.New("an anchor goes into the witness log through Anchor, which checks its head")
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.appendLocked(es)
}

// brokenBy is the error a failed write that could not be taken back leaves.
func brokenBy(err error) error {
	return fmt.Errorf("the witness log could not take back a failed write and takes nothing more until a reopen: %w", err)
}

func (l *Log) appendLocked(es []Entry) error {
	if l.broken != nil {
		return l.broken
	}
	var b bytes.Buffer
	var leaves []merkle.Hash
	recs := make([]byte, 0, len(es)*indexRecord)
	off := l.logEnd
	for _, e := range es {
		line, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if len(line) > MaxLine {
			return fmt.Errorf("an entry of %d bytes is over the line cap", len(line))
		}
		leaf := merkle.LeafHash(line)
		leaves = append(leaves, leaf)
		recs = binary.BigEndian.AppendUint64(recs, uint64(off)) // #nosec G115 -- an offset is never negative
		recs = append(recs, leaf[:]...)
		off += int64(len(line)) + 1
		b.Write(line)
		b.WriteByte('\n')
	}
	undo := func(err error) error {
		if terr := l.logF.Truncate(l.logEnd); terr != nil {
			l.broken = brokenBy(terr)
		}
		return err
	}
	if _, err := l.logF.Write(b.Bytes()); err != nil {
		return undo(err)
	}
	if err := l.logF.Sync(); err != nil {
		return undo(err)
	}
	if _, err := l.idxF.WriteAt(recs, l.size*indexRecord); err != nil {
		return undo(err)
	}
	for i, leaf := range leaves {
		l.frontier.Add(leaf)
		if es[i].Kind == "anchor" {
			l.anchors[es[i].Size] = true
		}
	}
	l.size += int64(len(es))
	l.logEnd = off
	return nil
}

// Anchor writes a time-stamp of h into the log, and only while h is the
// latest head: the entry names its head by size, and the heads file keeps
// the last head of that size, so a head signed between the stamp and its
// entry would be kept in place of the one stamped.
func (l *Log) Anchor(h Head, token string, genTime int64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.hasLatest || h != l.latest {
		return errors.New("a time-stamp goes into the witness log only of its latest head")
	}
	return l.appendLocked([]Entry{{Kind: "anchor", SeenAt: l.now().Unix(), Size: h.Size, Token: token, GenTime: genTime}})
}

// Sign signs a head over every entry appended so far, with both halves, and
// compacts the heads file once it holds more than maxLoose heads that are
// neither the latest nor one a time-stamp names.
func (l *Log) Sign(s statement.Signer) (Head, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.broken != nil {
		return Head{}, l.broken
	}
	if l.size == 0 {
		return Head{}, errors.New("the witness log is empty, so there is nothing to sign")
	}
	h := Head{Size: l.size, At: l.now().Unix()}
	if l.hasLatest && h.At < l.latest.At {
		h.At = l.latest.At
	}
	root := l.frontier.Root()
	h.Root = hex.EncodeToString(root[:])
	in := HeadInput(h.Size, root, h.At)
	for _, half := range []struct {
		name string
		into *Sig
	}{{KeyES384, &h.ES384}, {KeyMLDSA, &h.MLDSA65}} {
		sig, err := s.SignInput(half.name, func(policy.Alg, string) ([]byte, error) { return in, nil })
		if err != nil {
			return Head{}, err
		}
		*half.into = Sig{Kid: sig.Kid, Sig: base64.RawURLEncoding.EncodeToString(sig.Sig)}
	}
	line, err := json.Marshal(h)
	if err != nil {
		return Head{}, err
	}
	line = append(line, '\n')
	undo := func(err error) (Head, error) {
		if terr := l.headsF.Truncate(l.headsEnd); terr != nil {
			l.broken = brokenBy(terr)
		}
		return Head{}, err
	}
	if _, err := l.headsF.Write(line); err != nil {
		return undo(err)
	}
	if err := l.headsF.Sync(); err != nil {
		return undo(err)
	}
	if l.dirDirty && syncDir(l.dir) == nil {
		l.dirDirty = false
	}
	l.headsEnd += int64(len(line))
	if l.hasLatest && !keeps(l.latest, h, l.anchors) {
		l.loose++
	}
	l.latest, l.hasLatest = h, true
	if l.loose > maxLoose && l.compact() == nil {
		l.loose = 0
	}
	return h, nil
}

// compact rewrites the heads file to the heads it keeps. The head it was
// called for is signed and written either way; a compaction that failed is
// tried again at the next head, and an open compacts too.
func (l *Log) compact() error {
	r, done, err := openLines(filepath.Join(l.dir, HeadsFile))
	if err != nil {
		return err
	}
	defer done()
	tmp, err := newHeadsTmp(l.dir)
	if err != nil {
		return err
	}
	var prev []byte
	var last Head
	for n := 0; ; n++ {
		line, ok, err := r.next()
		if err != nil {
			tmp.abort()
			return err
		}
		if !ok {
			break
		}
		var h Head
		if err := strictDecode(line, &h); err != nil {
			tmp.abort()
			return err
		}
		if n > 0 && keeps(last, h, l.anchors) {
			if err := tmp.line(prev); err != nil {
				tmp.abort()
				return err
			}
		}
		prev, last = append(prev[:0], line...), h
	}
	if last != l.latest {
		tmp.abort()
		return errors.New("the heads file does not end in the latest head")
	}
	if err := tmp.line(prev); err != nil {
		tmp.abort()
		return err
	}
	f, end, err := tmp.commit()
	if f == nil {
		return err
	}
	_ = l.headsF.Close()
	l.headsF, l.headsEnd = f, end
	// The rename is made; until a directory sync holds, every head asks for
	// one again.
	l.dirDirty = err != nil
	return nil
}

// Size is the number of entries.
func (l *Log) Size() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.size
}

// errRange is a range outside the log.
var errRange = errors.New("the range is outside the witness log")

// source hands out the leaf hashes [start, end) from the index, in order.
func (l *Log) source(start, end int, fn func(merkle.Hash)) error {
	r := bufio.NewReaderSize(io.NewSectionReader(l.idxF, int64(start)*indexRecord, int64(end-start)*indexRecord), 64<<10)
	var rec [indexRecord]byte
	var h merkle.Hash
	for i := start; i < end; i++ {
		if _, err := io.ReadFull(r, rec[:]); err != nil {
			return fmt.Errorf("the leaf index: %w", err)
		}
		copy(h[:], rec[8:])
		fn(h)
	}
	return nil
}

// record reads the index record of entry i: its line's offset and its leaf.
func (l *Log) record(i int) (int64, merkle.Hash, error) {
	var rec [indexRecord]byte
	var h merkle.Hash
	if _, err := l.idxF.ReadAt(rec[:], int64(i)*indexRecord); err != nil {
		return 0, h, fmt.Errorf("the leaf index: %w", err)
	}
	copy(h[:], rec[8:])
	return int64(binary.BigEndian.Uint64(rec[:8])), h, nil // #nosec G115 -- written from a non-negative offset
}

// checkIndex holds the index to the tree the log verified: the root of every
// leaf in it must be the root the log keeps in memory. It costs a read of the
// index, as a proof does, and it is what keeps an index damaged under the
// open log from giving proofs that the log's own heads do not back.
func (l *Log) checkIndex() error {
	l.mu.Lock()
	n, want := int(l.size), l.frontier.Root()
	l.mu.Unlock()
	got, err := merkle.RootFrom(l.source, 0, n)
	if err != nil {
		return err
	}
	if got != want {
		return errors.New("the leaf index is not the tree the witness log verified")
	}
	return nil
}

// RootAt is the root of the tree of the first size entries.
func (l *Log) RootAt(size int) (merkle.Hash, error) {
	if size < 0 || int64(size) > l.Size() {
		return merkle.Hash{}, errRange
	}
	if err := l.checkIndex(); err != nil {
		return merkle.Hash{}, err
	}
	return merkle.RootFrom(l.source, 0, size)
}

// InclusionProof is the leaf of entry index and its RFC 9162 inclusion proof
// in the tree of the first size entries.
func (l *Log) InclusionProof(index, size int) (merkle.Hash, []merkle.Hash, error) {
	if index < 0 || size < 1 || index >= size || int64(size) > l.Size() {
		return merkle.Hash{}, nil, errRange
	}
	if err := l.checkIndex(); err != nil {
		return merkle.Hash{}, nil, err
	}
	_, leaf, err := l.record(index)
	if err != nil {
		return merkle.Hash{}, nil, err
	}
	p, err := merkle.InclusionProofFrom(l.source, size, index)
	return leaf, p, err
}

// ConsistencyProof is the RFC 9162 proof that the tree of the first second
// entries extends the tree of the first first entries.
func (l *Log) ConsistencyProof(first, second int) ([]merkle.Hash, error) {
	if first < 1 || first > second || int64(second) > l.Size() {
		return nil, errRange
	}
	if err := l.checkIndex(); err != nil {
		return nil, err
	}
	return merkle.ConsistencyProofFrom(l.source, second, first)
}

// Lines are the entries [start, end) as written, read from the log and each
// checked against its leaf in the index.
func (l *Log) Lines(start, end int) ([][]byte, error) {
	if start < 0 || start > end || int64(end) > l.Size() {
		return nil, errRange
	}
	if start == end {
		return nil, nil
	}
	off, _, err := l.record(start)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(l.dir, LogFile)) // #nosec G304 -- the witness's own data directory
	if err != nil {
		return nil, err
	}
	defer f.Close()
	lr := newLineReader(io.NewSectionReader(f, off, l.logEndNow()-off), LogFile)
	var out [][]byte
	var stop error
	err = l.source(start, end, func(leaf merkle.Hash) {
		if stop != nil {
			return
		}
		line, ok, err := lr.next()
		switch {
		case err != nil:
			stop = err
		case !ok:
			stop = fmt.Errorf("%s ends before entry %d", LogFile, start+len(out)+1)
		case merkle.LeafHash(line) != leaf:
			stop = fmt.Errorf("entry %d of %s is not the entry the witness signed", start+len(out)+1, LogFile)
		default:
			out = append(out, append([]byte(nil), line...))
		}
	})
	if err = errors.Join(err, stop); err != nil {
		return nil, err
	}
	return out, nil
}

func (l *Log) logEndNow() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.logEnd
}

// Each hands every entry to fn in order, one at a time, read from the log
// and each checked against its leaf in the index, so the state rebuilt from
// it is the log that was verified. It stops at fn's first error.
func (l *Log) Each(fn func(Entry) error) error {
	l.mu.Lock()
	n, end := int(l.size), l.logEnd
	l.mu.Unlock()
	f, err := os.Open(filepath.Join(l.dir, LogFile)) // #nosec G304 -- the witness's own data directory
	if err != nil {
		return err
	}
	defer f.Close()
	lr := newLineReader(io.NewSectionReader(f, 0, end), LogFile)
	i := 0
	var stop error
	err = l.source(0, n, func(leaf merkle.Hash) {
		if stop != nil {
			return
		}
		i++
		line, ok, err := lr.next()
		switch {
		case err != nil:
			stop = err
			return
		case !ok:
			stop = fmt.Errorf("%s ends before entry %d", LogFile, i)
			return
		case merkle.LeafHash(line) != leaf:
			stop = fmt.Errorf("entry %d of %s is not the entry the witness verified", i, LogFile)
			return
		}
		var e Entry
		if err := strictDecode(line, &e); err != nil {
			stop = fmt.Errorf("entry %d of %s is not an entry: %v", i, LogFile, err)
			return
		}
		stop = fn(e)
	})
	return errors.Join(err, stop)
}

// Heads are the heads the heads file holds: the latest, every one a
// time-stamp names, and those signed since it was last compacted.
func (l *Log) Heads() ([]Head, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, done, err := openLines(filepath.Join(l.dir, HeadsFile))
	if err != nil {
		return nil, err
	}
	defer done()
	var out []Head
	for {
		line, ok, err := r.next()
		if err != nil {
			return nil, err
		}
		if !ok {
			return out, nil
		}
		var h Head
		if err := strictDecode(line, &h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
}

// Latest is the newest signed head.
func (l *Log) Latest() (Head, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.latest, l.hasLatest
}

// Close releases the files.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return errors.Join(l.logF.Close(), l.headsF.Close(), l.idxF.Close())
}

// Report is what VerifyDir found, in trailryx-verify's vocabulary.
type Report struct {
	Lines    []string
	Broken   bool
	Measured bool
}

// VerifyDir checks a witness log offline, against keys a verifier was given,
// writing nothing.
func VerifyDir(dir string, keys statement.RootKey) Report {
	var r Report
	_, e1 := os.Stat(filepath.Join(dir, LogFile))
	_, e2 := os.Stat(filepath.Join(dir, HeadsFile))
	if errors.Is(e1, os.ErrNotExist) && errors.Is(e2, os.ErrNotExist) {
		r.Lines = append(r.Lines, "[broken] log: no witness log in "+dir+", so this check measured nothing")
		return r
	}
	l, err := load(dir, keys, sink{})
	if err != nil {
		r.Measured, r.Broken = true, true
		r.Lines = append(r.Lines, "[broken] log: "+err.Error())
		return r
	}
	if l.heads == 0 {
		r.Lines = append(r.Lines, fmt.Sprintf("[broken] log: %d entries and no signed head, so this check measured nothing", l.entries))
		return r
	}
	r.Measured = true
	r.Lines = append(r.Lines, fmt.Sprintf("[ok] log: %d entries under %d heads, each head the root of the entries it covers, signed by both halves of the witness key", l.last.Size, l.heads))
	r.Lines = append(r.Lines, fmt.Sprintf("[ok] log: the heads only grow, from %d to %d entries", l.first.Size, l.last.Size))
	if l.entries > l.signed {
		r.Lines = append(r.Lines, fmt.Sprintf("[weak] log: %d entries after the last signed head are nobody's word yet", l.entries-l.signed))
	}
	if l.logTorn > 0 || l.headsTorn > 0 {
		r.Lines = append(r.Lines, "[weak] log: a half-written last line, which a restart discards")
	}
	return r
}
