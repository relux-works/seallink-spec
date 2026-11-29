package merkle

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
)

// ---- vector loading ---------------------------------------------------------

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "vectors", "RUNNERS.md")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("repo root with vectors/RUNNERS.md not found")
		}
		dir = parent
	}
}

func loadVector(t *testing.T, name string) map[string]any {
	t.Helper()
	f, err := os.Open(filepath.Join(repoRoot(t), "vectors", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.UseNumber()
	var v map[string]any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func obj(t *testing.T, v any, path string) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s: not an object", path)
	}
	return m
}

func arr(t *testing.T, v any, path string) []any {
	t.Helper()
	a, ok := v.([]any)
	if !ok {
		t.Fatalf("%s: not an array", path)
	}
	return a
}

func str(t *testing.T, m map[string]any, k string) string {
	t.Helper()
	s, ok := m[k].(string)
	if !ok {
		t.Fatalf("member %q: not a string", k)
	}
	return s
}

func num(t *testing.T, m map[string]any, k string) uint64 {
	t.Helper()
	u, err := asUint64(m[k])
	if err != nil {
		t.Fatalf("member %q: %v", k, err)
	}
	return u
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func eqHex(t *testing.T, what string, got []byte, want string) bool {
	t.Helper()
	if hashes.Hex(got) != want {
		t.Errorf("%s: got %s want %s", what, hashes.Hex(got), want)
		return false
	}
	return true
}

func primitives(t *testing.T) map[string]any {
	return obj(t, loadVector(t, "wire-jcs-and-hashes.json")["artifact_and_log_primitives"], "artifact_and_log_primitives")
}

// counter tallies checked assertions per vector group.
type counter struct {
	t      *testing.T
	group  string
	pass   int
	failed int
}

func (c *counter) check(ok bool) {
	if ok {
		c.pass++
	} else {
		c.failed++
	}
}

func (c *counter) done() {
	c.t.Logf("%-40s %d/%d checks passed", c.group, c.pass, c.pass+c.failed)
	if c.pass == 0 {
		c.t.Errorf("%s: no checks executed", c.group)
	}
}

// ---- salted sparse masked Merkle sets ---------------------------------------

func TestSaltedSetMerkleConstruction(t *testing.T) {
	cases := arr(t, primitives(t)["salted_set_merkle_construction"], "salted_set_merkle_construction")
	c := &counter{t: t, group: "salted_set_merkle_construction"}
	if len(cases) == 0 {
		t.Fatal("no cases")
	}
	for _, cv := range cases {
		cs := obj(t, cv, "case")
		id := str(t, cs, "id")
		depth := int(num(t, cs, "depth"))
		seed := unhex(t, str(t, cs, "mask_seed_hex"))
		wantRoot := str(t, cs, "root")
		rawEntries := arr(t, cs["entries"], id+".entries")
		entries := make([]map[string]any, len(rawEntries))
		for i, e := range rawEntries {
			entries[i] = obj(t, e, id+".entries[i]")
		}

		// Root over the entries (PRF slotting, masked empty subtrees).
		root, err := SetRoot(depth, seed, entries...)
		if err != nil {
			t.Fatalf("%s: SetRoot: %v", id, err)
		}
		c.check(eqHex(t, id+" root", root, wantRoot))
		if len(entries) == 0 {
			er, _ := EmptySetRoot(depth, seed)
			c.check(eqHex(t, id+" M(D,0)", er, wantRoot))
		}

		set, _ := NewSparseSet(depth, seed)
		for _, e := range entries {
			if _, err := set.AddEntry(e); err != nil {
				t.Fatalf("%s: AddEntry: %v", id, err)
			}
		}

		proofs := arr(t, cs["proofs"], id+".proofs")
		if len(proofs) != len(entries) {
			t.Errorf("%s: %d proofs for %d entries", id, len(proofs), len(entries))
		}
		kind := ""
		if len(entries) > 0 {
			kind, err = SetKindOfEntryType(str(t, entries[0], "type"))
			if err != nil {
				t.Fatal(err)
			}
			d, _ := SetDepth(kind)
			c.check(d == depth)
		}
		for i, pv := range proofs {
			pm := obj(t, pv, id+".proofs[i]")
			p, err := ParseMerkleProof(pm)
			if err != nil {
				t.Fatalf("%s proof %d: parse: %v", id, i, err)
			}
			// Leaf digest = H_tag(entry.type, JCS(entry)).
			ld, err := EntryLeafDigest(entries[i])
			if err != nil {
				t.Fatal(err)
			}
			c.check(eqHex(t, id+" leaf_digest", ld, str(t, pm, "leaf_digest")))
			// Verify the published proof (exact step count D).
			vr, slot, err := VerifySetProof(depth, p)
			c.check(err == nil)
			if err != nil {
				t.Errorf("%s proof %d: verify: %v", id, i, err)
			}
			c.check(eqHex(t, id+" proof root", vr, wantRoot))
			// Slot authenticated by the path == PRF slot (ctr = 0 for a single entry).
			prf, _ := SlotPRF(depth, seed, ld, 0)
			c.check(slot == prf)
			if slot != prf {
				t.Errorf("%s: path slot %d != PRF slot %d", id, slot, prf)
			}
			if si, ok := cs["slot_index"]; ok {
				want, _ := asUint64(si)
				c.check(slot == want && prf == want)
				if slot != want {
					t.Errorf("%s: slot %d != slot_index %d", id, slot, want)
				}
				if depth == 34 {
					c.check(want > 1<<32)
				}
			}
			// Regenerate the proof and compare byte-for-byte with the vector.
			gp, gslot, err := set.Proof(ld)
			if err != nil {
				t.Fatal(err)
			}
			c.check(gslot == slot)
			gj, _ := jcs.Canonical(gp.JSON())
			wj, _ := jcs.Canonical(pm)
			c.check(bytes.Equal(gj, wj))
			if !bytes.Equal(gj, wj) {
				t.Errorf("%s: regenerated proof differs\n got %s\nwant %s", id, gj, wj)
			}
			// JSON-level verification entry point.
			jr, _, err := VerifySetProofJSON(depth, pm)
			c.check(err == nil && hashes.Hex(jr) == wantRoot)

			// Full {head, entry, proof} Merkle-side verification with a head
			// committing the vector root.
			head := map[string]any{
				"type": SetHeadType, "network": entries[i]["network"], "owner": entries[i]["owner"],
				"set_kind": kind, "seq": json.Number("1"), "merkle_root": wantRoot,
			}
			ep := map[string]any{"head": head, "entry": entries[i], "proof": pm}
			res, err := VerifySetEntryProof(kind, ep)
			c.check(err == nil)
			if err != nil {
				t.Errorf("%s: VerifySetEntryProof: %v", id, err)
			} else {
				c.check(res.Slot == slot && res.Depth == depth)
				ca, _ := ContentAddrUnsigned(head)
				manifest := map[string]any{
					"type": "seallink-manifest/1", "network": head["network"], "owner": head["owner"], "seq": json.Number("1"),
					"sets": map[string]any{kind: map[string]any{"seq": json.Number("1"), "sha256": hashes.Hex(ca)}},
				}
				c.check(CheckSetHeadPin(head, kind, manifest) == nil)
				c.check(bytes.Equal(res.HeadContentAddr, ca))
			}

			// Negative: tamper each class of input.
			for _, wrong := range []string{"auth", "devices", "certs", "members"} {
				if wrong == kind {
					continue
				}
				_, err := VerifySetEntryProof(wrong, ep)
				c.check(err != nil)
			}
			bad := *p
			bad.Steps = append([]Step(nil), p.Steps...)
			bad.Steps[depth/2].Side = map[string]string{"L": "R", "R": "L"}[bad.Steps[depth/2].Side]
			_, _, err = VerifySetProof(depth, &bad)
			c.check(errors.Is(err, ErrRootMismatch))
			_, _, err = VerifySetProof(depth, &MerkleProof{Root: p.Root, LeafDigest: p.LeafDigest, Steps: p.Steps[:depth-1]})
			c.check(errors.Is(err, ErrStepCount))
			tampered := map[string]any{}
			for k, v := range entries[i] {
				tampered[k] = v
			}
			tampered["salt"] = strings.Repeat("0", 64)
			_, err = VerifySetEntryProof(kind, map[string]any{"head": head, "entry": tampered, "proof": pm})
			c.check(errors.Is(err, ErrLeafMismatch))
		}
	}
	c.done()
}

func TestSparseSetMultiEntryRoundTrip(t *testing.T) {
	seed := bytes.Repeat([]byte{0x5a}, 32)
	for _, depth := range []int{16, 20, 34} {
		s, _ := NewSparseSet(depth, seed)
		var leaves [][]byte
		for i := 0; i < 40; i++ {
			d := hashes.SHA256([]byte{byte(depth), byte(i)})
			if _, err := s.Add(d); err != nil {
				t.Fatal(err)
			}
			leaves = append(leaves, d)
		}
		root := s.Root()
		for _, d := range leaves {
			p, slot, err := s.Proof(d)
			if err != nil {
				t.Fatal(err)
			}
			r, ps, err := VerifySetProof(depth, p)
			if err != nil || !bytes.Equal(r, root) || ps != slot {
				t.Fatalf("depth %d: round trip failed: %v", depth, err)
			}
		}
	}
	// Collision skipping: a depth-1 set holds exactly two entries.
	s, _ := NewSparseSet(1, seed)
	a, _ := s.Add(hashes.SHA256([]byte("a")))
	b, _ := s.Add(hashes.SHA256([]byte("b")))
	if a == b {
		t.Fatal("collision not skipped")
	}
	if _, err := s.Add(hashes.SHA256([]byte("c"))); err == nil {
		t.Fatal("expected full-set error")
	}
}

// ---- RFC 9162 checkpoints tree ----------------------------------------------

func TestRFC9162CheckpointsTree(t *testing.T) {
	v := obj(t, primitives(t)["rfc9162_checkpoints_tree"], "rfc9162_checkpoints_tree")
	c := &counter{t: t, group: "rfc9162_checkpoints_tree"}
	var oids [][]byte
	for _, a := range arr(t, v["checkpoint_content_addrs"], "checkpoint_content_addrs") {
		oids = append(oids, unhex(t, a.(string)))
	}
	leaves, err := CheckpointLeaves(oids)
	if err != nil {
		t.Fatal(err)
	}
	c.check(eqHex(t, "empty_root", CkptEmptyRoot(), str(t, v, "empty_root")))
	r0, _ := CheckpointsRoot(nil)
	c.check(eqHex(t, "CheckpointsRoot(seq=1)", r0, str(t, v, "empty_root")))
	for _, n := range []int{3, 4, 5} {
		key := "mth_" + strconv.Itoa(n)
		c.check(eqHex(t, key, MTH(leaves[:n]), str(t, v, key)))
		r, _ := CheckpointsRoot(oids[:n])
		c.check(eqHex(t, key+" via CheckpointsRoot", r, str(t, v, key)))
		c.check(eqHex(t, key+" via peaks", RootFromPeaks(Peaks(leaves[:n])), str(t, v, key)))
	}
	// peaks_3
	wantPeaks := arr(t, v["peaks_3"], "peaks_3")
	peaks := Peaks(leaves[:3])
	c.check(len(peaks) == len(wantPeaks))
	for i := range wantPeaks {
		if i < len(peaks) {
			c.check(eqHex(t, "peaks_3["+strconv.Itoa(i)+"]", peaks[i], wantPeaks[i].(string)))
		}
	}
	// append_rfc9162_leaf(peaks_3, 3, C_3) == mth_4; then C_4 -> mth_5.
	var vp [][]byte
	for _, p := range wantPeaks {
		vp = append(vp, unhex(t, p.(string)))
	}
	p4, r4, err := AppendLeaf(vp, 3, leaves[3])
	c.check(err == nil)
	c.check(eqHex(t, "append(peaks_3, C_3)", r4, str(t, v, "mth_4")))
	_, r5, err := AppendLeaf(p4, 4, leaves[4])
	c.check(err == nil)
	c.check(eqHex(t, "append(peaks_4, C_4)", r5, str(t, v, "mth_5")))
	// Incremental append from empty reproduces every MTH.
	var pk [][]byte
	for i, l := range leaves {
		var r []byte
		pk, r, err = AppendLeaf(pk, uint64(i), l)
		if err != nil {
			t.Fatal(err)
		}
		c.check(bytes.Equal(r, MTH(leaves[:i+1])))
	}
	_, _, err = AppendLeaf(vp[:1], 3, leaves[3])
	c.check(err != nil) // wrong peaks length

	// inclusion_idx2_in_5
	inc := obj(t, v["inclusion_idx2_in_5"], "inclusion_idx2_in_5")
	ip, err := ParseCheckpointsInclusionProof(inc)
	if err != nil {
		t.Fatal(err)
	}
	mth5 := unhex(t, str(t, v, "mth_5"))
	got, err := VerifyCheckpointsInclusion(leaves[ip.LeafIndex], ip, mth5)
	c.check(err == nil)
	c.check(eqHex(t, "inclusion root", got, str(t, v, "mth_5")))
	gpath, _ := InclusionPath(leaves[:ip.TreeSize], ip.LeafIndex)
	c.check(len(gpath) == len(ip.Hashes))
	for i := range ip.Hashes {
		if i < len(gpath) {
			c.check(bytes.Equal(gpath[i], ip.Hashes[i]))
		}
	}
	// Exhaustive self-consistency for all (m, n <= 5).
	for n := 1; n <= 5; n++ {
		root := MTH(leaves[:n])
		for m := 0; m < n; m++ {
			p, _ := InclusionPath(leaves[:n], uint64(m))
			r, err := RootFromInclusion(leaves[m], uint64(m), uint64(n), p)
			c.check(err == nil && bytes.Equal(r, root))
		}
	}
	// Negative: wrong index, truncated path.
	_, err = VerifyCheckpointsInclusion(leaves[3], ip, mth5)
	c.check(errors.Is(err, ErrRootMismatch))
	_, err = RootFromInclusion(leaves[2], 2, 5, ip.Hashes[:2])
	c.check(err != nil)
	c.done()
}

// ---- SMT256 -----------------------------------------------------------------

func kvMap(t *testing.T, v any) map[string][]byte {
	out := map[string][]byte{}
	for k, val := range obj(t, v, "kv") {
		out[k] = unhex(t, val.(string))
	}
	return out
}

func checkSmtProof(t *testing.T, c *counter, tree *SMT, name string, pm map[string]any, wantRoot string) {
	p, root, err := VerifySmtProofJSON(pm)
	c.check(err == nil)
	if err != nil {
		t.Errorf("%s: verify: %v", name, err)
		return
	}
	c.check(eqHex(t, name+" root", root, wantRoot))
	gp, err := tree.Prove(p.KeyStr)
	if err != nil {
		t.Fatal(err)
	}
	gj, _ := jcs.Canonical(gp.JSON())
	wj, _ := jcs.Canonical(pm)
	c.check(bytes.Equal(gj, wj))
	if !bytes.Equal(gj, wj) {
		t.Errorf("%s: regenerated proof differs\n got %s\nwant %s", name, gj, wj)
	}
	if p.State == SmtIncluded {
		v, ok := tree.Get(p.KeyStr)
		c.check(ok && bytes.Equal(v, p.Value))
	} else {
		_, ok := tree.Get(p.KeyStr)
		c.check(!ok)
	}
	// Negative: flip state / value / a sibling.
	bad := *p
	if p.State == SmtIncluded {
		bad.Value = bytes.Repeat([]byte{1}, 32)
	} else {
		bad.State, bad.Value = SmtIncluded, bytes.Repeat([]byte{1}, 32)
	}
	_, err = VerifySmtProof(&bad)
	c.check(errors.Is(err, ErrRootMismatch))
	// Non-canonical: replace a 1-bit sibling with D[h-1].
	if len(p.Siblings) > 0 {
		nc := *p
		nc.Siblings = append([][]byte(nil), p.Siblings...)
		// siblings[0] is the deepest 1-bit; find its depth.
		for d := SmtDepth - 1; d >= 0; d-- {
			if keyBit(p.Bitmap[:], d) == 1 {
				nc.Siblings[0] = SmtDefault(SmtDepth - d - 1)
				break
			}
		}
		_, err = VerifySmtProof(&nc)
		c.check(errors.Is(err, ErrNonCanonical))
		short := *p
		short.Siblings = p.Siblings[1:]
		_, err = VerifySmtProof(&short)
		c.check(errors.Is(err, ErrMalformed))
	}
}

func TestSMT256FixedDepth(t *testing.T) {
	v := obj(t, primitives(t)["smt256_fixed_depth"], "smt256_fixed_depth")
	c := &counter{t: t, group: "smt256_fixed_depth"}
	c.check(eqHex(t, "D0", SmtDefault(0), str(t, v, "D0")))
	c.check(eqHex(t, "D1", SmtDefault(1), str(t, v, "D1")))
	c.check(eqHex(t, "D256_empty_root", SmtEmptyRoot(), str(t, v, "D256_empty_root")))
	c.check(eqHex(t, "NewSMT().Root()", NewSMT().Root(), str(t, v, "D256_empty_root")))
	kv := kvMap(t, v["kv"])
	root, err := SmtRoot(kv)
	if err != nil {
		t.Fatal(err)
	}
	c.check(eqHex(t, "root", root, str(t, v, "root")))
	tree := NewSMT()
	for k, val := range kv {
		_ = tree.Set(k, val)
	}
	for _, name := range []string{"inclusion_proof", "absence_proof"} {
		checkSmtProof(t, c, tree, name, obj(t, v[name], name), str(t, v, "root"))
	}
	c.done()
}

func TestSMT256MultiLeaf(t *testing.T) {
	v := obj(t, primitives(t)["smt256_multi_leaf"], "smt256_multi_leaf")
	c := &counter{t: t, group: "smt256_multi_leaf"}
	kv := kvMap(t, v["kv"])
	root, err := SmtRoot(kv)
	if err != nil {
		t.Fatal(err)
	}
	c.check(eqHex(t, "root", root, str(t, v, "root")))
	tree := NewSMT()
	for k, val := range kv {
		_ = tree.Set(k, val)
	}
	for i, pv := range arr(t, v["proofs"], "proofs") {
		checkSmtProof(t, c, tree, "proofs["+strconv.Itoa(i)+"]", obj(t, pv, "proof"), str(t, v, "root"))
	}
	// Every stored key proves inclusion.
	for k := range kv {
		p, _ := tree.Prove(k)
		r, err := VerifySmtProof(p)
		c.check(err == nil && bytes.Equal(r, root))
	}
	c.done()
}

// ---- fs-verity & artifact target ids ----------------------------------------

var patternRe = regexp.MustCompile(`^\s*(\d+)\*0x([0-9a-fA-F]{2})\s*$`)

// fsverityData materializes a vector's file contents from data_hex, the
// structured data_pattern {byte, length}, or the free-text pattern "N*0xHH || ...".
func fsverityData(t *testing.T, cs map[string]any) []byte {
	if h, ok := cs["data_hex"].(string); ok {
		return unhex(t, h)
	}
	if dp, ok := cs["data_pattern"].(map[string]any); ok {
		return bytes.Repeat([]byte{byte(num(t, dp, "byte"))}, int(num(t, dp, "length")))
	}
	if p, ok := cs["pattern"].(string); ok {
		var out []byte
		for _, part := range strings.Split(p, "||") {
			m := patternRe.FindStringSubmatch(part)
			if m == nil {
				t.Fatalf("unparseable pattern %q", p)
			}
			n, _ := strconv.Atoi(m[1])
			b, _ := strconv.ParseUint(m[2], 16, 8)
			out = append(out, bytes.Repeat([]byte{byte(b)}, n)...)
		}
		return out
	}
	t.Fatalf("no data source in %v", cs["id"])
	return nil
}

func TestFsVeritySHA256Linux(t *testing.T) {
	cases := arr(t, primitives(t)["fsverity_sha256_linux"], "fsverity_sha256_linux")
	c := &counter{t: t, group: "fsverity_sha256_linux"}
	for _, cv := range cases {
		cs := obj(t, cv, "case")
		id := str(t, cs, "id")
		data := fsverityData(t, cs)
		if l, ok := cs["data_len"]; ok {
			want, _ := asUint64(l)
			c.check(uint64(len(data)) == want)
		}
		c.check(eqHex(t, id, FsVeritySHA256(data), str(t, cs, "digest")))
		rd, err := FsVeritySHA256Reader(bytes.NewReader(data))
		c.check(err == nil)
		c.check(eqHex(t, id+" (reader)", rd, str(t, cs, "digest")))
	}
	c.check(hashes.Hex(FsVeritySHA256(nil)) == FsVerityEmptyDigest)
	c.done()
}

func TestArtifactTargetIDs(t *testing.T) {
	cases := arr(t, primitives(t)["artifact_target_ids"], "artifact_target_ids")
	c := &counter{t: t, group: "artifact_target_ids"}
	for _, cv := range cases {
		cs := obj(t, cv, "case")
		id := str(t, cs, "id")
		ai := obj(t, cs["artifact_identity"], id)
		got, err := ArtifactTargetID(ai)
		c.check(err == nil)
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		c.check(eqHex(t, id, got, str(t, cs, "target_id")))
		// params never enter target_id.
		g2, _ := ArtifactTargetIDFrom(str(t, ai, "scheme"), str(t, ai, "digest"))
		c.check(bytes.Equal(got, g2))
		if str(t, ai, "scheme") == SchemeFsVerity {
			// The fs-verity digest of the empty file matches the identity digest.
			if str(t, ai, "digest") == FsVerityEmptyDigest {
				c.check(hashes.Hex(FsVeritySHA256(nil)) == str(t, ai, "digest"))
			}
			// Non-empty salt_hex is refused.
			bad := map[string]any{"scheme": ai["scheme"], "digest": ai["digest"], "params": map[string]any{
				"version": json.Number("1"), "hash_alg": "sha256", "block_size": json.Number("4096"), "salt_hex": "00"}}
			_, err := ArtifactTargetID(bad)
			c.check(errors.Is(err, ErrMalformed))
		}
	}
	c.done()
}

// ---- log ids & entry digests ------------------------------------------------

func logIDInput(t *testing.T, v map[string]any) LogIDInput {
	gso, err := ParseOutpoint(obj(t, v["genesis_seal_outpoint"], "genesis_seal_outpoint"))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := ParseOutpoint(obj(t, v["registration"], "registration"))
	if err != nil {
		t.Fatal(err)
	}
	in := LogIDInput{
		Genesis:             str(t, v, "genesis"),
		GenesisSealOutpoint: gso,
		IssuerName:          str(t, v, "name"),
		IssuerRegistration:  reg,
		Network:             str(t, v, "network"),
		Role:                str(t, v, "role"),
	}
	if p, ok := v["predecessor_log_id"].(string); ok {
		in.PredecessorLogID = p
	}
	if p, ok := v["predecessor_terminal_denials_root"].(string); ok {
		in.PredecessorTerminalDenialsRoot = p
	}
	return in
}

func TestLogIDs(t *testing.T) {
	pr := primitives(t)
	c := &counter{t: t, group: "log_id_golden+log_id_with_predecessor"}
	golden := obj(t, pr["log_id_golden"], "log_id_golden")
	in := logIDInput(t, golden)
	got, err := ComputeLogID(in)
	c.check(err == nil)
	c.check(eqHex(t, "log_id_golden", got, str(t, golden, "log_id")))

	pred := obj(t, pr["log_id_with_predecessor"], "log_id_with_predecessor")
	pin := logIDInput(t, pred)
	got, err = ComputeLogID(pin)
	c.check(err == nil)
	c.check(eqHex(t, "log_id_with_predecessor", got, str(t, pred, "log_id")))
	c.check(pin.PredecessorLogID == str(t, golden, "log_id"))
	// Both predecessor members are required together.
	half := pin
	half.PredecessorTerminalDenialsRoot = ""
	_, err = ComputeLogID(half)
	c.check(errors.Is(err, ErrMalformed))
	c.done()
}

func TestLogEntryDigests(t *testing.T) {
	v := obj(t, primitives(t)["log_entry_digests"], "log_entry_digests")
	c := &counter{t: t, group: "log_entry_digests"}
	ca := unhex(t, str(t, v, "input_content_addr"))
	var digests [][]byte
	for _, k := range []byte{LogEntryIssue, LogEntryRevocation, LogEntryReinstatement} {
		d, err := LogEntryDigest(k, ca)
		c.check(err == nil)
		c.check(eqHex(t, "entry_0x0"+strconv.Itoa(int(k)), d, str(t, v, "entry_0x0"+strconv.Itoa(int(k)))))
		digests = append(digests, d)
	}
	_, err := LogEntryDigest(0x04, ca)
	c.check(err != nil)
	// batch_root plumbing (no vector root published here; self-consistency only).
	er, _ := LogBatchRoot(nil)
	c.check(bytes.Equal(er, BatchEmptyRoot()))
	br, err := LogBatchRoot(digests)
	c.check(err == nil)
	bt, _ := NewBatchTree(digests)
	for _, d := range digests {
		p, _ := bt.Proof(d)
		r, err := VerifyBatchProof(p)
		c.check(err == nil && bytes.Equal(r, br))
	}
	c.done()
}

// ---- journal & clause -------------------------------------------------------

func TestJournalCommitVectors(t *testing.T) {
	v := obj(t, loadVector(t, "wire-jcs-and-hashes.json")["journal_commit_vectors"], "journal_commit_vectors")
	c := &counter{t: t, group: "journal_commit_vectors"}
	jid := unhex(t, str(t, v, "journal_id"))
	cur, err := JournalC0(jid)
	if err != nil {
		t.Fatal(err)
	}
	c.check(eqHex(t, "c0", cur, str(t, v, "c0")))
	var entries []map[string]any
	var want []string
	for _, sv := range arr(t, v["steps"], "steps") {
		st := obj(t, sv, "step")
		e := obj(t, st["entry"], "entry")
		next, err := JournalNext(cur, e)
		if err != nil {
			t.Fatal(err)
		}
		c.check(eqHex(t, str(t, st, "id")+" c_after", next, str(t, st, "c_after")))
		cur = next
		entries = append(entries, e)
		want = append(want, str(t, st, "c_after"))
	}
	chain, err := JournalChain(jid, entries)
	c.check(err == nil && len(chain) == len(entries)+1)
	for i, w := range want {
		c.check(hashes.Hex(chain[i+1]) == w)
	}
	c.done()
}

func TestClauseCommitment(t *testing.T) {
	v := obj(t, loadVector(t, "wire-jcs-and-hashes.json")["clause_commitment"], "clause_commitment")
	c := &counter{t: t, group: "clause_commitment"}
	salt := unhex(t, str(t, v, "salt_hex"))
	co := v["clause_obj"]
	b, err := jcs.Canonical(co)
	if err != nil {
		t.Fatal(err)
	}
	c.check(hex.EncodeToString(b) == str(t, v, "clause_jcs_hex"))
	got, err := ClauseCommit(salt, co)
	c.check(err == nil)
	c.check(eqHex(t, "commitment", got, str(t, v, "commitment_hex")))
	gb, _ := ClauseCommitBytes(salt, b)
	c.check(bytes.Equal(gb, got))
	ok, _ := VerifyClauseDisclosure(salt, co, unhex(t, str(t, v, "commitment_hex")))
	c.check(ok)
	_, err = ClauseCommit(salt[:31], co)
	c.check(err != nil)
	c.done()
}

// ---- SPEC-02 §5.3 batch tree (ledger vector, shared leaf/node tags) --------

func TestMerkleBatch0x02(t *testing.T) {
	v := obj(t, loadVector(t, "ledger-scripts-and-opreturn.json")["merkle_batch_0x02"], "merkle_batch_0x02")
	c := &counter{t: t, group: "ledger merkle_batch_0x02 (extra)"}
	var unsorted, sorted [][]byte
	for _, h := range arr(t, v["unsorted_input_digests"], "unsorted") {
		unsorted = append(unsorted, unhex(t, h.(string)))
	}
	for _, h := range arr(t, v["sorted_digests"], "sorted") {
		sorted = append(sorted, unhex(t, h.(string)))
	}
	bt, err := NewBatchTree(unsorted)
	if err != nil {
		t.Fatal(err)
	}
	c.check(len(bt.Items) == len(sorted))
	for i := range sorted {
		c.check(bytes.Equal(bt.Items[i], sorted[i]))
	}
	c.check(eqHex(t, "merkle_root", bt.Root(), str(t, v, "merkle_root")))
	for i, pv := range arr(t, v["proofs"], "proofs") {
		pm := obj(t, pv, "proof")
		p, err := ParseMerkleProof(pm)
		if err != nil {
			t.Fatal(err)
		}
		r, err := VerifyBatchProof(p)
		c.check(err == nil && hashes.Hex(r) == str(t, v, "merkle_root"))
		gp, _ := bt.Proof(p.LeafDigest)
		gj, _ := jcs.Canonical(gp.JSON())
		wj, _ := jcs.Canonical(pm)
		c.check(bytes.Equal(gj, wj))
		if !bytes.Equal(gj, wj) {
			t.Errorf("proof %d differs", i)
		}
	}
	np, err := ParseMerkleProof(obj(t, v["negative_tampered_proof"], "negative"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyBatchProof(np)
	c.check(errors.Is(err, ErrRootMismatch))
	c.done()
}
