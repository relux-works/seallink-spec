// Package tier2 implements the PROFILE-artifact-v1 Tier-2 SPV name-history
// verifier (`verify_tier2_name_history_page`, SL-ARTF-005 / SL-ARTF-006):
// seallink-tier2-name-history/1 pages carrying a contiguous Namecoin header
// chain (PoW, CAuxPow::check, MTP(11), +2h bound, exact nBits) and a chain
// of consensus-exact SegWitNameUpdateProof records (OP_NAME_FIRSTUPDATE /
// OP_NAME_UPDATE, owner_policy kind key|multisig, BIP-143 + BIP-66 ECDSA
// accepting high-S, cold rotation, SLNK Tier-1 parity).
package tier2

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/slcrypto"
	"seallink-cleanroom/internal/wire"
)

// PageType is the wire type of a Tier-2 page.
const PageType = "seallink-tier2-name-history/1"

// Refusal codes.
const (
	codeTicket     = "TICKET_PROOF_INVALID"
	codeMismatch   = "CHAIN_MISMATCH"
	codeScript     = "CHAIN_SCRIPT_UNSUPPORTED"
	codeIncomplete = "ORIGIN_STATUS_INCOMPLETE"
)

// Options configures one page verification (RUNNERS.md tier2_name_history).
type Options struct {
	Modules             map[string]bool
	PinnedNetwork       string
	PinnedGenesis       string // display hex
	ExpectedOwnerPolicy map[string]any
	// TrustedCheckpoint is the raw operator TrustedHeaderCheckpoint (nil if
	// absent).
	TrustedCheckpoint              map[string]any
	HasTrustedCheckpoint           bool
	CurrentTime                    *int64
	MinimumChainwork               *big.Int
	AllowUnresolvedVoluntaryRebind bool
}

// Result is the verified page outcome.
type Result struct {
	// OwnerAuthored[i] reports whether updates[i] was authored by the owner
	// policy active when it was evaluated (SIGHASH_ALL, no transfer,
	// self-funded for OP_NAME_FIRSTUPDATE).
	OwnerAuthored []bool
	// OwnerPolicies[i] is the signing owner_policy active for updates[i]
	// (before advancing on rotation).
	OwnerPolicies []map[string]any
	// NextCursorOwnerPolicy is the owner policy in effect after the page
	// (nil when a trailing rotation was not revealed).
	NextCursorOwnerPolicy map[string]any
	// FinalOwnerPolicy is set on terminal pages (has_more == false): the
	// verified final_owner_policy, or the current policy when the page does
	// not end on a rotation; nil when a trailing rotation is undisclosed.
	FinalOwnerPolicy     map[string]any
	NextHeaderCheckpoint map[string]any
	VerifiedTipHeight    int64
	ChainWork            *big.Int
}

// failure carries a refusal code plus a diagnostic.
type failure struct {
	code, why string
}

func (f *failure) Error() string { return f.code + ": " + f.why }

func fail(code, format string, a ...any) *failure {
	return &failure{code: code, why: fmt.Sprintf(format, a...)}
}

// VerifyPage verifies a Tier-2 page. It returns the refusal code ("" on
// success) and a diagnostic string.
func VerifyPage(page any, o *Options) (*Result, string, string) {
	res, f := verify(page, o)
	if f != nil {
		return res, f.code, f.why
	}
	return res, "", ""
}

func i64(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	x, err := strconv.ParseInt(string(n), 10, 64)
	return x, err == nil
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func displayToInternal(s string) ([]byte, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, false
	}
	return ledger.ReverseBytes(b), true
}

func samePolicy(a, b any) bool {
	x, e1 := jcs.CanonicalLenient(a)
	y, e2 := jcs.CanonicalLenient(b)
	return e1 == nil && e2 == nil && bytes.Equal(x, y)
}

// compileOwner compiles a Tier-2 owner policy (kind key|multisig only).
func compileOwner(p map[string]any) ([]byte, string) {
	k, _ := p["kind"].(string)
	if k != "key" && k != "multisig" {
		return nil, codeScript
	}
	if err := ledger.ValidateOwnerPolicySemantics(p); err != nil {
		return nil, err.Error()
	}
	spk, _, err := ledger.CompilePolicy(p)
	if err != nil {
		return nil, err.Error()
	}
	return spk, ""
}

type outpoint struct {
	txid []byte // internal order
	vout uint32
}

type state struct {
	o        *Options
	page     map[string]any
	name     string
	expiry   int64
	headers  map[int64][]byte // height -> block hash (internal)
	tipH     int64
	curPol   map[string]any // nil = unknown (after an undisclosed transfer)
	curSpk   []byte
	prev     *outpoint
	prevH    int64
	hasPrevH bool
	prevBH   []byte
	prevIdx  int64
	first    bool // next update is the first of a page without cursor
	pending  string
	res      *Result
}

func verify(pageAny any, o *Options) (*Result, *failure) {
	// SPEC-01 §7 pipeline (Step 7b module gate, Step 8 schema, Step 9b).
	wr := wire.VerifyObject(pageAny, &wire.Options{Modules: o.Modules, ExpectedType: PageType})
	if wr.Code != "" {
		return nil, fail(wr.Code, "wire")
	}
	page := wr.Obj
	network := str(page, "network")
	prof, ok := chain.Profiles[network]
	if !ok || !prof.Tier2 || (network != "main" && network != "regtest") {
		return nil, fail(codeMismatch, "network %q has no Namecoin Tier-2 profile", network)
	}
	if network != o.PinnedNetwork || str(page, "genesis") != o.PinnedGenesis {
		return nil, fail(codeMismatch, "page network/genesis != pinned")
	}
	params, _ := ledger.ParamsForNetwork(network)
	if o.ExpectedOwnerPolicy == nil {
		return nil, fail(codeScript, "missing expected_owner_policy")
	}
	expSpk, code := compileOwner(o.ExpectedOwnerPolicy)
	if code != "" {
		return nil, fail(code, "expected_owner_policy")
	}
	var cp *ledger.TrustedCheckpoint
	if o.HasTrustedCheckpoint {
		var err error
		if cp, err = ledger.CheckpointFromMap(o.TrustedCheckpoint); err != nil {
			return nil, fail(codeTicket, "trusted_checkpoint: %v", err)
		}
	}
	minWork := o.MinimumChainwork
	if minWork == nil {
		minWork = new(big.Int)
	}
	if !prof.IsRegtest {
		if o.CurrentTime == nil {
			return nil, fail(codeTicket, "current_time is mandatory on %s", network)
		}
		if cp == nil && minWork.Sign() == 0 {
			return nil, fail(codeTicket, "trusted_checkpoint or minimum_chainwork is mandatory on %s", network)
		}
	}
	updates, _ := page["updates"].([]any)
	limit, _ := i64(page["limit"])
	if int64(len(updates)) > limit {
		return nil, fail(codeTicket, "len(updates)=%d > limit=%d", len(updates), limit)
	}
	startPol := o.ExpectedOwnerPolicy
	if cop, ok := page["cursor_owner_policy"].(map[string]any); ok {
		if !samePolicy(cop, o.ExpectedOwnerPolicy) {
			return nil, fail(codeTicket, "cursor_owner_policy != expected_owner_policy")
		}
		startPol = cop
	}

	// ---- header chain ----
	hc := ledger.NewHeaderChain(params, o.CurrentTime)
	st := &state{o: o, page: page, name: str(page, "name"), expiry: prof.NameExpiry, headers: map[int64][]byte{},
		curPol: startPol, curSpk: expSpk, res: &Result{}}
	hs, _ := page["headers"].([]any)
	if len(hs) == 0 {
		return nil, fail(codeTicket, "no headers")
	}
	for i, h := range hs {
		hm, _ := h.(map[string]any)
		hp, err := ledger.HeaderProofFromMap(hm)
		if err != nil {
			return nil, fail(codeTicket, "headers[%d]: %v", i, err)
		}
		if i == 0 {
			switch {
			case cp != nil:
				err = hc.StartAtCheckpoint(cp, hp)
			case hp.Height == 0:
				g, ok := displayToInternal(o.PinnedGenesis)
				if !ok {
					return nil, fail(codeTicket, "pinned genesis")
				}
				err = hc.StartAtGenesis(hp, g)
			case !prof.IsRegtest:
				return nil, fail(codeTicket, "untrusted header anchor on %s", network)
			default:
				err = hc.StartUntrusted(hp)
			}
		} else {
			err = hc.Connect(hp)
		}
		if err != nil {
			return nil, fail(codeTicket, "headers[%d] (h=%d): %v", i, hp.Height, err)
		}
		st.headers[hp.Height] = hp.Header.Hash()
	}
	st.tipH, _ = hc.Tip()
	st.res.VerifiedTipHeight = st.tipH
	st.res.ChainWork = hc.ChainWork()
	if cp == nil && minWork.Sign() > 0 && hc.ChainWork().Cmp(minWork) < 0 {
		return nil, fail(codeTicket, "chainwork %s < minimum_chainwork %s", hc.ChainWork(), minWork)
	}

	// ---- name-UTXO chain ----
	if ct, ok := page["cursor_txid"].(string); ok {
		id, _ := displayToInternal(ct)
		cv, _ := i64(page["cursor_vout"])
		ch, _ := i64(page["cursor_height"])
		st.prev = &outpoint{txid: id, vout: uint32(cv)}
		st.prevH, st.hasPrevH = ch, true
	} else {
		st.first = true
	}
	for i, u := range updates {
		um, _ := u.(map[string]any)
		if f := st.verifyUpdate(i, um); f != nil {
			return nil, f
		}
	}

	// Liveness at the verified tip: the last name operation (or the cursor)
	// must not have expired by headers[-1].
	if st.hasPrevH && !(st.tipH < st.prevH+st.expiry) {
		return nil, fail(codeTicket, "name expired: tip %d >= %d + %d", st.tipH, st.prevH, st.expiry)
	}

	hasMore, _ := page["has_more"].(bool)
	if nc, ok := page["next_cursor"].(map[string]any); ok {
		if f := st.checkNextCursor(nc); f != nil {
			return nil, f
		}
	}
	if !hasMore {
		if fp, ok := page["final_owner_policy"].(map[string]any); ok {
			spk, code := compileOwner(fp)
			if code != "" {
				return nil, fail(code, "final_owner_policy")
			}
			if !bytes.Equal(spk, st.curSpk) || (st.curPol != nil && !samePolicy(fp, st.curPol)) {
				return nil, fail(codeTicket, "final_owner_policy does not match the final name output")
			}
			st.curPol = fp
			st.res.FinalOwnerPolicy = fp
		} else {
			st.res.FinalOwnerPolicy = st.curPol
		}
	}
	st.res.NextCursorOwnerPolicy = st.curPol

	got, err := hc.Checkpoint()
	if err == nil {
		st.res.NextHeaderCheckpoint = got.ToMap()
	}
	if nh, ok := page["next_header_checkpoint"].(map[string]any); ok {
		if err != nil {
			return nil, fail(codeTicket, "next_header_checkpoint: %v", err)
		}
		gm := got.ToMap()
		for _, k := range []string{"height", "block_hash", "nbits_hex", "epoch_start_time", "recent_11_times"} {
			wv, present := nh[k]
			if !present {
				continue // see SPEC-GAPS G-5
			}
			a, _ := jcs.CanonicalLenient(gm[k])
			b, _ := jcs.CanonicalLenient(wv)
			if !bytes.Equal(a, b) {
				return nil, fail(codeTicket, "next_header_checkpoint.%s mismatch (%s != %s)", k, b, a)
			}
		}
	}
	if st.pending != "" {
		return st.res, fail(st.pending, "unresolved critical SLNK frame")
	}
	return st.res, nil
}

func (st *state) checkNextCursor(nc map[string]any) *failure {
	if st.prev == nil {
		return fail(codeTicket, "next_cursor without a verified name output")
	}
	id, ok := displayToInternal(str(nc, "txid"))
	h, _ := i64(nc["height"])
	v, _ := i64(nc["vout"])
	if !ok || !bytes.Equal(id, st.prev.txid) || uint32(v) != st.prev.vout || h != st.prevH {
		return fail(codeTicket, "next_cursor does not point at the last verified name output")
	}
	pol, _ := nc["owner_policy"].(map[string]any)
	spk, code := compileOwner(pol)
	if code != "" {
		return fail(code, "next_cursor.owner_policy")
	}
	if !bytes.Equal(spk, st.curSpk) || (st.curPol != nil && !samePolicy(pol, st.curPol)) {
		return fail(codeTicket, "next_cursor.owner_policy does not match the current name output")
	}
	st.curPol = pol
	return nil
}

// ---------- SegWitNameUpdateProof ----------

type branchSet struct {
	coinbase, txid, wtxid, wtxidCoinbase [][]byte
}

func branchOf(v any) ([][]byte, bool) {
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([][]byte, 0, len(arr))
	for _, e := range arr {
		s, _ := e.(string)
		b, ok := displayToInternal(s)
		if !ok {
			return nil, false
		}
		out = append(out, b)
	}
	return out, true
}

func parseTxHex(s string) (*ledger.Tx, bool) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, false
	}
	tx, err := ledger.ParseTx(b)
	return tx, err == nil
}

// nameOutput locates the single name output of tx.
func nameOutput(tx *ledger.Tx) (int, *ledger.NameScript, *failure) {
	idx := -1
	var ns *ledger.NameScript
	for i, o := range tx.Outputs {
		if !ledger.IsNameScriptCandidate(o.ScriptPubKey) {
			continue
		}
		n, err := ledger.ParseNameOutput(o.ScriptPubKey)
		if err != nil {
			return -1, nil, fail(codeTicket, "malformed name output %d", i)
		}
		if idx >= 0 {
			return -1, nil, fail(codeTicket, "multiple name outputs")
		}
		idx, ns = i, n
	}
	if idx < 0 {
		return -1, nil, fail(codeTicket, "no name output")
	}
	return idx, ns, nil
}

func (st *state) verifyUpdate(i int, u map[string]any) *failure {
	bad := func(format string, a ...any) *failure {
		return fail(codeTicket, "updates[%d]: %s", i, fmt.Sprintf(format, a...))
	}
	height, ok1 := i64(u["block_height"])
	txIndex, ok2 := i64(u["tx_index"])
	blockHash, ok3 := displayToInternal(str(u, "block_hash"))
	if !ok1 || !ok2 || !ok3 {
		return bad("malformed fields")
	}
	hdrRaw, err := hex.DecodeString(str(u, "block_header_hex"))
	if err != nil {
		return bad("header hex")
	}
	hdr, err := ledger.ParseHeader80(hdrRaw)
	if err != nil {
		return bad("%v", err)
	}
	if !bytes.Equal(hdr.Hash(), blockHash) {
		return bad("block_hash != hash(block_header_hex)")
	}
	if hh, ok := st.headers[height]; !ok || !bytes.Equal(hh, blockHash) {
		return bad("block at height %d is not the verified header", height)
	}
	tx, ok := parseTxHex(str(u, "tx_hex"))
	if !ok {
		return bad("tx_hex unparseable")
	}
	prevTx, ok := parseTxHex(str(u, "prevout_tx_hex"))
	if !ok {
		return bad("prevout_tx_hex unparseable")
	}
	cb, ok := parseTxHex(str(u, "coinbase_tx_hex"))
	if !ok {
		return bad("coinbase_tx_hex unparseable")
	}
	var br branchSet
	var okb [4]bool
	br.coinbase, okb[0] = branchOf(u["coinbase_merkle_branch"])
	br.txid, okb[1] = branchOf(u["txid_branch"])
	br.wtxid, okb[2] = branchOf(u["wtxid_branch"])
	br.wtxidCoinbase, okb[3] = branchOf(u["wtxid_coinbase_branch"])
	if !okb[0] || !okb[1] || !okb[2] || !okb[3] {
		return bad("malformed branches")
	}
	// Check 1: anti-64-byte leaves, SegWit marker, nVersion.
	if cb.NonWitnessSize() == 64 || tx.NonWitnessSize() == 64 || prevTx.NonWitnessSize() == 64 || len(tx.Raw) == 64 {
		return bad("64-byte transaction")
	}
	if !tx.HasWitness {
		return bad("tx lacks SegWit marker/flag")
	}
	if tx.Version != ledger.NamecoinTxVersion {
		return bad("nVersion %#x != 0x7100", tx.Version)
	}
	// Check 2: coinbase structure and depth.
	if len(cb.Inputs) != 1 || !cb.Inputs[0].IsNullPrevout() {
		return bad("coinbase structure")
	}
	depth := len(br.coinbase)
	if depth < 1 {
		return bad("coinbase branch depth 0")
	}
	if r, err := ledger.FoldTxMerkleBranch(cb.TxID(), br.coinbase, 0); err != nil || !bytes.Equal(r, hdr.MerkleRoot) {
		return bad("coinbase branch does not fold into hashMerkleRoot")
	}
	// Check 3: depth equality, tx_index >= 1, txid inclusion.
	if txIndex < 1 || len(br.txid) != depth || len(br.wtxid) != depth || len(br.wtxidCoinbase) != depth {
		return bad("branch depth mismatch / tx_index")
	}
	if r, err := ledger.FoldTxMerkleBranch(tx.TxID(), br.txid, uint64(txIndex)); err != nil || !bytes.Equal(r, hdr.MerkleRoot) {
		return bad("txid branch does not fold into hashMerkleRoot")
	}
	// Check 4: BIP-141 witness commitment.
	commit, ok := ledger.WitnessCommitment(cb)
	if !ok {
		return bad("no witness commitment")
	}
	reserved, ok := ledger.WitnessReservedValue(cb)
	if !ok {
		return bad("coinbase witness reserved value")
	}
	// Check 5: witness tree binding.
	wroot, err1 := ledger.FoldTxMerkleBranch(tx.WTxID(), br.wtxid, uint64(txIndex))
	wroot0, err2 := ledger.FoldTxMerkleBranch(make([]byte, 32), br.wtxidCoinbase, 0)
	if err1 != nil || err2 != nil || !bytes.Equal(wroot, wroot0) || !bytes.Equal(ledger.WitnessMerkleCommitment(wroot, reserved), commit) {
		return bad("witness commitment binding")
	}

	// Ordering against the previous verified name operation.
	if st.res != nil && len(st.res.OwnerAuthored) > 0 {
		if height < st.prevH || !(height < st.prevH+st.expiry) {
			return bad("height %d outside [%d, %d)", height, st.prevH, st.prevH+st.expiry)
		}
		if height == st.prevH && (!bytes.Equal(blockHash, st.prevBH) || txIndex <= st.prevIdx) {
			return bad("same-height update in a different block or non-increasing tx_index")
		}
	} else if st.hasPrevH {
		if height < st.prevH || !(height < st.prevH+st.expiry) {
			return bad("height %d outside cursor window [%d, %d)", height, st.prevH, st.prevH+st.expiry)
		}
	}

	// Checks 6 / 7: name semantics and signatures.
	nameVout, ns, f := nameOutput(tx)
	if f != nil {
		return bad("%s", f.why)
	}
	if string(ns.Name) != st.name {
		return bad("name output is not %q", st.name)
	}
	prevID := prevTx.TxID()
	var in *ledger.TxIn
	inIdx := -1
	switch ns.Op {
	case ledger.NameFirstUpdate:
		if !st.first {
			return bad("OP_NAME_FIRSTUPDATE only allowed as the registration")
		}
		reg, _ := st.page["registration"].(map[string]any)
		rid, _ := displayToInternal(str(reg, "txid"))
		rv, _ := i64(reg["vout"])
		if !bytes.Equal(tx.TxID(), rid) || int64(nameVout) != rv {
			return bad("OP_NAME_FIRSTUPDATE is not the pinned registration")
		}
		for k := range tx.Inputs {
			ti := &tx.Inputs[k]
			if !bytes.Equal(ti.PrevTxID, prevID) || int(ti.PrevVout) >= len(prevTx.Outputs) {
				continue
			}
			if pn, err := ledger.ParseNameOutput(prevTx.Outputs[ti.PrevVout].ScriptPubKey); err == nil && pn.Op == ledger.NameNew {
				if in != nil {
					return bad("multiple OP_NAME_NEW inputs")
				}
				in, inIdx = ti, k
			}
		}
		if in == nil {
			return bad("OP_NAME_FIRSTUPDATE does not spend prevout_tx's OP_NAME_NEW")
		}
	case ledger.NameUpdate:
		var want *outpoint
		if st.first {
			reg, _ := st.page["registration"].(map[string]any)
			rid, _ := displayToInternal(str(reg, "txid"))
			rv, _ := i64(reg["vout"])
			want = &outpoint{txid: rid, vout: uint32(rv)}
		} else {
			want = st.prev
		}
		if !bytes.Equal(prevID, want.txid) {
			return bad("prevout_tx is not the spent name transaction")
		}
		for k := range tx.Inputs {
			ti := &tx.Inputs[k]
			if bytes.Equal(ti.PrevTxID, want.txid) && ti.PrevVout == want.vout {
				in, inIdx = ti, k
			}
		}
		if in == nil {
			return bad("does not spend the previous name output")
		}
		if int(in.PrevVout) >= len(prevTx.Outputs) {
			return bad("prevout index")
		}
	default:
		return bad("unexpected %s", ns.Op)
	}
	if len(in.ScriptSig) != 0 {
		return bad("non-empty scriptSig on the name input")
	}
	prevOut := prevTx.Outputs[in.PrevVout]
	pn, err := ledger.ParseNameOutput(prevOut.ScriptPubKey)
	if err != nil {
		return bad("spent output is not a name output")
	}

	var signer map[string]any
	authorOK := true
	switch ns.Op {
	case ledger.NameFirstUpdate:
		if !bytes.Equal(ledger.NameNewCommitment(ns.Rand, ns.Name), pn.Hash20) {
			return bad("HASH160(rand || name) != OP_NAME_NEW hash20")
		}
		expSpk, _ := compileOwner(st.o.ExpectedOwnerPolicy)
		if !bytes.Equal(ns.Trailing, expSpk) {
			return bad("FIRSTUPDATE output does not pay compile(expected_owner_policy)")
		}
		if bytes.Equal(pn.Trailing, expSpk) {
			signer = st.o.ExpectedOwnerPolicy
		} else {
			authorOK = false // registrar-funded (SL-LDGR-007 item 3)
		}
	case ledger.NameUpdate:
		if pn.Op != ledger.NameFirstUpdate && pn.Op != ledger.NameUpdate {
			return bad("spent output is %s", pn.Op)
		}
		if string(pn.Name) != st.name {
			return bad("spent name output is for another name")
		}
		if !bytes.Equal(pn.Trailing, st.curSpk) {
			return bad("spent output trailing scriptPubKey != compile(owner_policy)")
		}
		signer = st.curPol
	}
	if signer == nil {
		// Unknown (post-rotation or registrar) policy: derive it from the
		// witness (P2WPKH pubkey or P2WSH m-of-n witnessScript).
		p, f := derivePolicy(in.Witness, pn.Trailing)
		if f != nil {
			return bad("%s", f.why)
		}
		signer = p
	}
	allAll, f := verifyWitness(tx, inIdx, signer, pn.Trailing, prevOut.Value)
	if f != nil {
		return bad("%s", f.why)
	}
	transfer := ns.Op == ledger.NameUpdate && !bytes.Equal(ns.Trailing, st.curSpk)
	ownerAuthored := authorOK && allAll && !transfer
	// SLNK frames are evaluated only when the owner signed with SIGHASH_ALL
	// (Tier-1 parity: completely inert otherwise).
	framesActive := authorOK && allAll

	// Name value: 520-byte Restricted JCS + name-value schema; SL-IDEN-003
	// disjointness when owner-authored.
	val, vc := names.ParseValue(ns.Value)
	if vc != "" {
		return bad("name value invalid (%s)", vc)
	}
	if ownerAuthored {
		if c := names.Disjoint(val, signer, nil, nil); c != "" {
			return bad("SL-IDEN-003 disjointness (%s)", c)
		}
	}
	if framesActive {
		fr, _, err := ledger.ExtractSLNK(tx.TxOutputs())
		if err != nil {
			return bad("SLNK frame: %v", err)
		}
		if fr != nil {
			if err := fr.ValidateAt(uint64(height)); err != nil {
				return bad("0x0b h_c > block_height")
			}
			switch {
			case fr.CriticalScope == ledger.ScopeForwardOnly:
				st.setPending(codeIncomplete)
			case fr.Action == ledger.ActionVoluntaryRebind && !st.o.AllowUnresolvedVoluntaryRebind:
				st.setPending(codeIncomplete)
			}
		}
	}

	st.res.OwnerAuthored = append(st.res.OwnerAuthored, ownerAuthored)
	st.res.OwnerPolicies = append(st.res.OwnerPolicies, signer)
	switch ns.Op {
	case ledger.NameFirstUpdate:
		st.curPol, st.curSpk = st.o.ExpectedOwnerPolicy, ns.Trailing
	case ledger.NameUpdate:
		if transfer {
			st.curPol, st.curSpk = nil, ns.Trailing
		} else {
			st.curPol = signer
		}
	}
	st.prev = &outpoint{txid: tx.TxID(), vout: uint32(nameVout)}
	st.prevH, st.hasPrevH, st.prevBH, st.prevIdx = height, true, blockHash, txIndex
	st.first = false
	return nil
}

func (st *state) setPending(code string) {
	if st.pending == "" {
		st.pending = code
	}
}

// derivePolicy reconstructs a key / multisig owner policy from a witness and
// checks that it compiles to spk.
func derivePolicy(w [][]byte, spk []byte) (map[string]any, *failure) {
	var p map[string]any
	switch {
	case ledger.IsP2WPKH(spk):
		if len(w) != 2 || len(w[1]) != 33 {
			return nil, fail(codeTicket, "P2WPKH witness shape")
		}
		p = map[string]any{"kind": "key", "pk": hex.EncodeToString(w[1])}
	case ledger.IsP2WSH(spk):
		if len(w) < 1 {
			return nil, fail(codeTicket, "empty P2WSH witness")
		}
		m, pks, ok := parseMultisigScript(w[len(w)-1])
		if !ok {
			return nil, fail(codeScript, "witnessScript is not an m-of-n multisig")
		}
		arr := make([]any, len(pks))
		for i, k := range pks {
			arr[i] = hex.EncodeToString(k)
		}
		p = map[string]any{"kind": "multisig", "m": json.Number(strconv.Itoa(m)), "pks": arr}
	default:
		return nil, fail(codeTicket, "name output is not native SegWit v0")
	}
	got, code := compileOwner(p)
	if code != "" {
		return nil, fail(codeTicket, "derived owner policy is not canonical (%s)", code)
	}
	if !bytes.Equal(got, spk) {
		return nil, fail(codeTicket, "witness does not match the spent scriptPubKey")
	}
	return p, nil
}

// parseMultisigScript parses OP_m <33B>... OP_n OP_CHECKMULTISIG.
func parseMultisigScript(ws []byte) (int, [][]byte, bool) {
	if len(ws) < 3 {
		return 0, nil, false
	}
	small := func(b byte) (int, bool) {
		if b >= ledger.OP_1 && b <= ledger.OP_16 {
			return int(b-ledger.OP_1) + 1, true
		}
		return 0, false
	}
	m, ok := small(ws[0])
	if !ok {
		return 0, nil, false
	}
	pc := 1
	var pks [][]byte
	for pc < len(ws) && ws[pc] == 0x21 {
		if pc+34 > len(ws) {
			return 0, nil, false
		}
		pks = append(pks, append([]byte{}, ws[pc+1:pc+34]...))
		pc += 34
	}
	if pc+2 != len(ws) {
		return 0, nil, false
	}
	n, ok := small(ws[pc])
	if !ok || n != len(pks) || ws[pc+1] != ledger.OP_CHECKMULTISIG || m > n {
		return 0, nil, false
	}
	return m, pks, true
}

// verifyWitness verifies the name input's witness against the signing policy
// with consensus-exact BIP-143 + BIP-66 (high-S accepted, any sighash type).
// It returns whether every signature used SIGHASH_ALL (0x01).
func verifyWitness(tx *ledger.Tx, idx int, pol map[string]any, spk []byte, amount int64) (bool, *failure) {
	w := tx.Inputs[idx].Witness
	p, err := ledger.ParsePolicy(pol)
	if err != nil {
		return false, fail(codeScript, "signing policy")
	}
	check := func(item, pub, scriptCode []byte) (bool, uint32) {
		der, ht, ok := ledger.SplitScriptSig(item)
		if !ok {
			return false, 0
		}
		digest, err := ledger.SigHashBIP143(tx, idx, scriptCode, amount, ht)
		if err != nil {
			return false, 0
		}
		return slcrypto.VerifyECDSASecp256k1(pub, digest, der, true), ht
	}
	allAll := true
	switch p.Kind {
	case "key":
		if !ledger.IsP2WPKH(spk) || len(w) != 2 || !bytes.Equal(w[1], p.PK) {
			return false, fail(codeTicket, "P2WPKH witness does not match owner key")
		}
		ok, ht := check(w[0], p.PK, ledger.P2WPKHScriptCode(ledger.Hash160(p.PK)))
		if !ok {
			return false, fail(codeTicket, "P2WPKH signature invalid")
		}
		allAll = ht == ledger.SigHashAll
	case "multisig":
		ws := p.WitnessScript()
		if !ledger.IsP2WSH(spk) || len(w) != p.M+2 || !bytes.Equal(w[len(w)-1], ws) {
			return false, fail(codeTicket, "P2WSH witness shape / witnessScript mismatch")
		}
		if len(w[0]) != 0 {
			return false, fail(codeTicket, "NULLDUMMY violated")
		}
		sigs := w[1 : 1+p.M]
		ik := 0
		for _, s := range sigs {
			matched := false
			for ik < len(p.PKs) {
				ok, ht := check(s, p.PKs[ik], ws)
				ik++
				if ok {
					matched = true
					if ht != ledger.SigHashAll {
						allAll = false
					}
					break
				}
			}
			if !matched {
				return false, fail(codeTicket, "CHECKMULTISIG failed")
			}
		}
	default:
		return false, fail(codeScript, "Tier-2 owner policy kind %s", p.Kind)
	}
	return allAll, nil
}
