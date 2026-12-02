package merkle

import (
	"errors"
	"slices"
	"testing"
)

// The witness's log keeps its leaves on disk, not in memory, so its proofs
// are built from a source that hands leaves out in ranges. A proof built that
// way must be the proof built from the leaves in memory, and a source that
// fails must fail the proof, never shorten it.

// counting is a source over leaves that counts what it was asked for and
// can be made to fail on a range that reaches a given leaf.
type counting struct {
	ls     []Hash
	read   int
	failAt int
	seen   map[int]bool
}

func (c *counting) source(start, end int, fn func(Hash)) error {
	if start < 0 || end > len(c.ls) || start > end {
		return errors.New("out of range")
	}
	for i := start; i < end; i++ {
		if i == c.failAt {
			return errors.New("the disk is gone")
		}
		c.read++
		if c.seen != nil {
			c.seen[i] = true
		}
		fn(c.ls[i])
	}
	return nil
}

func TestProofsFromASourceAreTheProofsFromTheLeaves(t *testing.T) {
	for n := 1; n <= 70; n++ {
		ls := leaves(n)
		c := &counting{ls: ls, failAt: -1}
		if r, err := RootFrom(c.source, 0, n); err != nil || r != Root(ls) {
			t.Fatalf("n=%d: RootFrom %x %v, want the root", n, r[:4], err)
		}
		for a := 0; a <= n; a++ {
			if r, err := RootFrom(c.source, a, n); err != nil || r != Root(ls[a:]) {
				t.Fatalf("n=%d: RootFrom(%d, %d) is not the root of that range", n, a, n)
			}
		}
		for i := range n {
			c.read = 0
			got, err := InclusionProofFrom(c.source, n, i)
			want := refPath(i, ls)
			if err != nil || !slices.Equal(got, want) {
				t.Fatalf("n=%d i=%d: the proof from a source is not the proof from the leaves", n, i)
			}
			// Every leaf but the one proved is read once, and no more.
			if c.read != n-1 {
				t.Fatalf("n=%d i=%d: the proof read %d leaves, want %d", n, i, c.read, n-1)
			}
		}
		for m := 1; m <= n; m++ {
			got, err := ConsistencyProofFrom(c.source, n, m)
			if err != nil || !slices.Equal(got, refSubproof(m, ls, true)) {
				t.Fatalf("n=%d m=%d: the consistency proof from a source is not the one from the leaves", n, m)
			}
		}
	}
}

func TestAFailingSourceFailsTheProof(t *testing.T) {
	const n = 37
	for fail := range n {
		c := &counting{ls: leaves(n), failAt: fail}
		if _, err := RootFrom(c.source, 0, n); err == nil {
			t.Fatalf("leaf %d failed and the root was given", fail)
		}
		for i := range n {
			if i == fail {
				continue
			}
			if _, err := InclusionProofFrom(c.source, n, i); err == nil {
				t.Fatalf("leaf %d failed and the proof of %d was given", fail, i)
			}
		}
		// A consistency proof reads only the leaves under the subtrees it
		// hashes; when one of those fails, the proof fails.
		for m := 1; m <= n; m++ {
			probe := &counting{ls: leaves(n), failAt: -1, seen: map[int]bool{}}
			_, _ = ConsistencyProofFrom(probe.source, n, m)
			if _, err := ConsistencyProofFrom(c.source, n, m); probe.seen[fail] && err == nil {
				t.Fatalf("leaf %d failed and the consistency proof from %d was given", fail, m)
			}
		}
	}
	for _, bad := range [][2]int{{0, 0}, {-1, 5}, {5, 5}, {6, 5}} {
		if _, err := InclusionProofFrom((&counting{ls: leaves(5), failAt: -1}).source, bad[1], bad[0]); err == nil {
			t.Fatalf("an inclusion proof of %d in %d was given", bad[0], bad[1])
		}
	}
	for _, bad := range [][2]int{{0, 5}, {6, 5}, {-1, 5}} {
		if _, err := ConsistencyProofFrom((&counting{ls: leaves(5), failAt: -1}).source, bad[1], bad[0]); err == nil {
			t.Fatalf("a consistency proof from %d to %d was given", bad[0], bad[1])
		}
	}
}

// refPath and refSubproof are RFC 9162's recursions over slices, as this
// package wrote them before proofs were built from a source: the reference a
// source's proofs are held to.
func refPath(m int, d []Hash) []Hash {
	if len(d) <= 1 {
		return nil
	}
	k := split(len(d))
	if m < k {
		return append(refPath(m, d[:k]), Root(d[k:]))
	}
	return append(refPath(m-k, d[k:]), Root(d[:k]))
}

func refSubproof(m int, d []Hash, b bool) []Hash {
	n := len(d)
	if m == n {
		if b {
			return nil
		}
		return []Hash{Root(d)}
	}
	k := split(n)
	if m <= k {
		return append(refSubproof(m, d[:k], b), Root(d[k:]))
	}
	return append(refSubproof(m-k, d[k:], false), Root(d[:k]))
}

// A source that hands out fewer leaves than asked, and says nothing, gives
// no root and no proof.
func TestASourceThatGivesTooFewLeavesGivesNoProof(t *testing.T) {
	ls := leaves(9)
	short := func(start, end int, fn func(Hash)) error {
		for i := start; i < end-1; i++ {
			fn(ls[i])
		}
		return nil
	}
	if _, err := RootFrom(short, 0, 9); err == nil {
		t.Fatal("a root was given over a short source")
	}
	if _, err := InclusionProofFrom(short, 9, 4); err == nil {
		t.Fatal("an inclusion proof was given over a short source")
	}
	if _, err := ConsistencyProofFrom(short, 9, 3); err == nil {
		t.Fatal("a consistency proof was given over a short source")
	}
}
