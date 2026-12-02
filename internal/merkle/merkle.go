// Package merkle is RFC 9162's Merkle tree (sections 2.1.1 to 2.1.4) with
// SHA-384 in place of SHA-256, the hash trailryx's own trees and the
// witness's P-384 half use.
//
// A leaf hashes with a 0x00 prefix and a node with 0x01, so a leaf can never
// stand in for a node; the split point of n leaves is the largest power of two
// strictly below n. The proofs and their verification are RFC 9162's
// algorithms step for step: a witness whose log only grew can prove it to
// anyone holding an earlier tree head, and one that rewrote its log cannot.
package merkle

import (
	"crypto/sha512"
	"errors"
)

// Hash is a SHA-384 digest.
type Hash [48]byte

// EmptyRoot is the root of the empty tree: the hash of the empty string.
func EmptyRoot() Hash { return sha512.Sum384(nil) }

// LeafHash hashes one entry as a leaf.
func LeafHash(data []byte) Hash {
	return sha512.Sum384(append([]byte{0}, data...))
}

// NodeHash hashes two children into their parent.
func NodeHash(left, right Hash) Hash {
	b := make([]byte, 0, 1+2*len(left))
	b = append(b, 1)
	b = append(b, left[:]...)
	b = append(b, right[:]...)
	return sha512.Sum384(b)
}

// split is the largest power of two strictly below n, for n > 1.
func split(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

// Root is the tree root over leaves that are already leaf hashes.
func Root(leaves []Hash) Hash {
	switch len(leaves) {
	case 0:
		return EmptyRoot()
	case 1:
		return leaves[0]
	}
	k := split(len(leaves))
	return NodeHash(Root(leaves[:k]), Root(leaves[k:]))
}

// Source hands out the leaf hashes [start, end) of a tree, in order. A log
// that keeps its leaves on disk is a source, so a proof over it holds the
// O(log n) hashes of the proof and never the leaves.
type Source func(start, end int, fn func(Hash)) error

// slice is a source over leaves in memory.
func slice(leaves []Hash) Source {
	return func(start, end int, fn func(Hash)) error {
		for _, l := range leaves[start:end] {
			fn(l)
		}
		return nil
	}
}

// RootFrom is the root of the tree of the leaves [start, end) of src: MTH of
// that range, folded on a frontier as the leaves pass.
func RootFrom(src Source, start, end int) (Hash, error) {
	var f Frontier
	if err := src(start, end, f.Add); err != nil {
		return Hash{}, err
	}
	if f.Size() != end-start {
		return Hash{}, errors.New("merkle: the source gave another number of leaves than asked")
	}
	return f.Root(), nil
}

// InclusionProof is PATH(index, leaves), RFC 9162 section 2.1.3.1.
func InclusionProof(leaves []Hash, index int) ([]Hash, error) {
	return InclusionProofFrom(slice(leaves), len(leaves), index)
}

// InclusionProofFrom is PATH(index, D[0:size]) over the leaves of src. It
// reads every leaf but the one proved, once.
func InclusionProofFrom(src Source, size, index int) ([]Hash, error) {
	if index < 0 || index >= size {
		return nil, errors.New("merkle: the index is not a leaf of the tree")
	}
	b := builder{src: src}
	p := b.path(index, 0, size)
	return p, b.err
}

// builder walks RFC 9162's recursion over ranges of a source, keeping the
// first error the source returned.
type builder struct {
	src Source
	err error
}

func (b *builder) root(lo, hi int) Hash {
	if b.err != nil {
		return Hash{}
	}
	r, err := RootFrom(b.src, lo, hi)
	b.err = err
	return r
}

// path is PATH(m, D[lo:hi]).
func (b *builder) path(m, lo, hi int) []Hash {
	if hi-lo <= 1 {
		return nil
	}
	k := split(hi - lo)
	if m < k {
		return append(b.path(m, lo, lo+k), b.root(lo+k, hi))
	}
	return append(b.path(m-k, lo+k, hi), b.root(lo, lo+k))
}

// VerifyInclusion is RFC 9162 section 2.1.3.2.
func VerifyInclusion(leaf Hash, index, size int, proof []Hash, root Hash) bool {
	if index < 0 || size <= 0 || index >= size {
		return false
	}
	fn, sn := index, size-1
	r := leaf
	for _, p := range proof {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = NodeHash(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && r == root
}

// ConsistencyProof is PROOF(m, leaves), RFC 9162 section 2.1.4.1, from the
// tree of the first m leaves to the tree of all of them.
func ConsistencyProof(leaves []Hash, m int) ([]Hash, error) {
	return ConsistencyProofFrom(slice(leaves), len(leaves), m)
}

// ConsistencyProofFrom is PROOF(m, D[0:size]) over the leaves of src.
func ConsistencyProofFrom(src Source, size, m int) ([]Hash, error) {
	if m <= 0 || m > size {
		return nil, errors.New("merkle: the first size is not between one and the tree's size")
	}
	b := builder{src: src}
	p := b.subproof(m, 0, size, true)
	return p, b.err
}

// subproof is SUBPROOF(m, D[lo:hi], b).
func (b *builder) subproof(m, lo, hi int, whole bool) []Hash {
	n := hi - lo
	if m == n {
		if whole {
			return nil
		}
		return []Hash{b.root(lo, hi)}
	}
	k := split(n)
	if m <= k {
		return append(b.subproof(m, lo, lo+k, whole), b.root(lo+k, hi))
	}
	return append(b.subproof(m-k, lo+k, hi, false), b.root(lo, lo+k))
}

// VerifyConsistency is RFC 9162 section 2.1.4.2: the tree of size n whose
// root is newRoot extends the tree of size m whose root is oldRoot.
func VerifyConsistency(m, n int, proof []Hash, oldRoot, newRoot Hash) bool {
	if m <= 0 || m > n {
		return false
	}
	if m == n {
		return len(proof) == 0 && oldRoot == newRoot
	}
	if m&(m-1) == 0 {
		proof = append([]Hash{oldRoot}, proof...)
	}
	if len(proof) == 0 {
		return false
	}
	fn, sn := m-1, n-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := proof[0], proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			fr = NodeHash(c, fr)
			sr = NodeHash(c, sr)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = NodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	return fr == oldRoot && sr == newRoot && sn == 0
}

// Frontier is a tree's right edge: the roots of its perfect subtrees, largest
// first. It gives the root of a growing tree in O(log n) per leaf, without
// keeping the leaves.
type Frontier struct {
	nodes []Hash
	sizes []int
	n     int
}

// Add appends one leaf hash.
func (f *Frontier) Add(leaf Hash) {
	f.nodes, f.sizes = append(f.nodes, leaf), append(f.sizes, 1)
	f.n++
	for k := len(f.nodes); k >= 2 && f.sizes[k-1] == f.sizes[k-2]; k = len(f.nodes) {
		parent := NodeHash(f.nodes[k-2], f.nodes[k-1])
		f.nodes, f.sizes = append(f.nodes[:k-2], parent), append(f.sizes[:k-2], 2*f.sizes[k-2])
	}
}

// Size is the number of leaves added.
func (f *Frontier) Size() int { return f.n }

// Root is the root of the tree of every leaf added: the perfect subtrees
// folded from the right, which is the left-perfect split RFC 9162 defines.
func (f *Frontier) Root() Hash {
	if len(f.nodes) == 0 {
		return EmptyRoot()
	}
	r := f.nodes[len(f.nodes)-1]
	for i := len(f.nodes) - 2; i >= 0; i-- {
		r = NodeHash(f.nodes[i], r)
	}
	return r
}
