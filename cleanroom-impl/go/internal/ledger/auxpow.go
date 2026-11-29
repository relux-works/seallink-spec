package ledger

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// MergedMiningMagic is pchMergedMiningHeader (fa be 'm' 'm').
var MergedMiningMagic = []byte{0xfa, 0xbe, 0x6d, 0x6d}

// MaxChainMerkleBranch is the maximum chain Merkle branch length.
const MaxChainMerkleBranch = 30

// AuxPow is a Namecoin merged-mining proof (nc28.0 CAuxPow). Branch hashes
// are held in internal byte order.
type AuxPow struct {
	ParentCoinbase []byte   // raw serialized parent coinbase transaction
	CoinbaseTx     *Tx      // parsed ParentCoinbase (filled lazily)
	CoinbaseBranch [][]byte // parent block Merkle branch for the coinbase
	CoinbaseIndex  int      // always 0 ("AuxPow is not a generate" otherwise)
	ChainBranch    [][]byte // chain (aux) Merkle branch for the child hash
	// ChainIndex is the child's slot in the chain Merkle tree. A negative
	// value (the SealLink AuxPowProof wire form, which carries no index)
	// derives it as GetExpectedIndex(ChainMerkleNonce, chain_id, h).
	ChainIndex int
	// ChainMerkleSize / ChainMerkleNonce are the AuxPowProof wire values.
	// When HasSizeNonce is set they MUST equal the merkle size / nonce
	// embedded after the chain root in the parent coinbase scriptSig.
	ChainMerkleSize  uint32
	ChainMerkleNonce uint32
	HasSizeNonce     bool
	ParentHeader     *BlockHeader
}

func auxMalformed(format string, a ...any) error {
	return consensusErr("auxpow-malformed", fmt.Sprintf(format, a...))
}

func hex64DisplayToInternal(v any) ([]byte, bool) {
	s, ok := v.(string)
	if !ok || len(s) != 64 {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, false
		}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return ReverseBytes(b), true
}

func lowerHexBytes(v any) ([]byte, bool) {
	s, ok := v.(string)
	if !ok || len(s)%2 != 0 {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, false
		}
	}
	b, err := hex.DecodeString(s)
	return b, err == nil
}

// AuxPowFromMap decodes a PROFILE-artifact-v1 AuxPowProof object
// ({parent_header_hex, parent_coinbase_hex, coinbase_branch[], chain_branch[],
// chain_merkle_nonce, chain_merkle_size}). Branch entries are Hex64 in
// display (RPC, byte-reversed) order, as in the vectors.
func AuxPowFromMap(m map[string]any) (*AuxPow, error) {
	allowed := map[string]bool{"parent_header_hex": true, "parent_coinbase_hex": true, "coinbase_branch": true,
		"chain_branch": true, "chain_merkle_nonce": true, "chain_merkle_size": true}
	for k := range m {
		if !allowed[k] {
			return nil, auxMalformed("unknown member %q", k)
		}
	}
	for k := range allowed {
		if _, ok := m[k]; !ok {
			return nil, auxMalformed("missing member %q", k)
		}
	}
	aux := &AuxPow{ChainIndex: -1, HasSizeNonce: true}
	ph, ok := lowerHexBytes(m["parent_header_hex"])
	if !ok || len(ph) != 80 {
		return nil, auxMalformed("parent_header_hex must be 80 bytes of lowercase hex")
	}
	hdr, err := ParseHeader80(ph)
	if err != nil {
		return nil, auxMalformed("%v", err)
	}
	aux.ParentHeader = hdr
	cb, ok := lowerHexBytes(m["parent_coinbase_hex"])
	if !ok || len(cb) == 0 {
		return nil, auxMalformed("parent_coinbase_hex must be non-empty lowercase hex")
	}
	aux.ParentCoinbase = cb
	branch := func(key string, max int) ([][]byte, error) {
		arr, ok := m[key].([]any)
		if !ok || len(arr) > max {
			return nil, auxMalformed("%s must be an array of <= %d Hex64", key, max)
		}
		out := make([][]byte, 0, len(arr))
		for _, e := range arr {
			b, ok := hex64DisplayToInternal(e)
			if !ok {
				return nil, auxMalformed("%s entry is not Hex64", key)
			}
			out = append(out, b)
		}
		return out, nil
	}
	if aux.CoinbaseBranch, err = branch("coinbase_branch", 32); err != nil {
		return nil, err
	}
	if aux.ChainBranch, err = branch("chain_branch", MaxChainMerkleBranch); err != nil {
		return nil, err
	}
	nonce, ok := intOf(m["chain_merkle_nonce"])
	if !ok || nonce < 0 || nonce > 0xffffffff {
		return nil, auxMalformed("chain_merkle_nonce out of range")
	}
	size, ok := intOf(m["chain_merkle_size"])
	if !ok || size < 1 || size > 1<<30 {
		return nil, auxMalformed("chain_merkle_size out of range")
	}
	aux.ChainMerkleNonce, aux.ChainMerkleSize = uint32(nonce), uint32(size)
	return aux, nil
}

// ExpectedIndex is CAuxPow::getExpectedIndex (uint32 LCG; h = chain Merkle
// branch length, h <= 30).
func ExpectedIndex(nonce uint32, chainID int32, h uint) uint32 {
	r := nonce
	r = r*1103515245 + 12345
	r += uint32(chainID)
	r = r*1103515245 + 12345
	return r % (uint32(1) << h)
}

// parseCoinbase parses the parent coinbase: Bitcoin-faithful witness-aware
// form first, falling back to the strict legacy (TX_NO_WITNESS) form, which
// is the only way an (invalid) empty-vin coinbase can be expressed.
func (aux *AuxPow) parseCoinbase() (*Tx, error) {
	if aux.CoinbaseTx != nil {
		return aux.CoinbaseTx, nil
	}
	tx, err := ParseTx(aux.ParentCoinbase)
	if err != nil {
		tx2, err2 := ParseTxNoWitness(aux.ParentCoinbase)
		if err2 != nil {
			return nil, consensusErr("auxpow-coinbase-unparseable", "parent coinbase transaction is unparseable: "+err.Error())
		}
		tx = tx2
	}
	aux.CoinbaseTx = tx
	return tx, nil
}

// CheckAuxPow is nc28.0 CAuxPow::check for the child block hash
// (internal byte order) and chain ID, preceded by the !parentBlock.IsAuxpow()
// rule (nc28.0 src/validation.cpp:1995-1998). Failures are *ConsensusError
// values (map to TICKET_PROOF_INVALID).
//
// Parent-header PoW is NOT checked here (it needs the child's nBits); use
// CheckHeaderProofOfWork for the complete CheckAuxPowProofOfWork sequence.
func CheckAuxPow(aux *AuxPow, childHash []byte, chainID int32, strictChainID bool) error {
	if aux == nil || aux.ParentHeader == nil {
		return auxMalformed("missing auxpow / parent header")
	}
	if aux.ParentHeader.IsAuxpow() {
		return ErrAuxPowParentIsAuxpow
	}
	if aux.CoinbaseIndex != 0 {
		return consensusErr("auxpow-not-generate", "AuxPow is not a generate (coinbase index != 0)")
	}
	if strictChainID && aux.ParentHeader.ChainID() == chainID {
		return ErrAuxPowParentChainID
	}
	if len(aux.ChainBranch) > MaxChainMerkleBranch {
		return consensusErr("auxpow-chain-branch-too-long", "Aux POW chain merkle branch too long")
	}
	h := uint(len(aux.ChainBranch))
	idx := aux.ChainIndex
	if idx < 0 {
		idx = int(ExpectedIndex(aux.ChainMerkleNonce, chainID, h))
	}
	root := FoldMerkleBranch(childHash, aux.ChainBranch, uint64(idx))
	rootLE := ReverseBytes(root) // "correct endian" as embedded in the coinbase

	cb, err := aux.parseCoinbase()
	if err != nil {
		return err
	}
	if !bytes.Equal(FoldMerkleBranch(cb.TxID(), aux.CoinbaseBranch, uint64(aux.CoinbaseIndex)), aux.ParentHeader.MerkleRoot) {
		return consensusErr("auxpow-merkle-root", "Aux POW merkle root incorrect")
	}
	if len(cb.Inputs) == 0 {
		return consensusErr("auxpow-coinbase-no-inputs", "Aux POW coinbase has no inputs")
	}
	script := cb.Inputs[0].ScriptSig
	pcHead := bytes.Index(script, MergedMiningMagic)
	pc := bytes.Index(script, rootLE)
	if pc < 0 {
		return consensusErr("auxpow-missing-root", "Aux POW missing chain merkle root in parent coinbase")
	}
	if pcHead >= 0 {
		if bytes.Index(script[pcHead+1:], MergedMiningMagic) >= 0 {
			return consensusErr("auxpow-multiple-headers", "Multiple merged mining headers in coinbase")
		}
		if pcHead+len(MergedMiningMagic) != pc {
			return consensusErr("auxpow-header-not-before-root", "Merged mining header is not just before chain merkle root")
		}
	} else if pc > 20 {
		return consensusErr("auxpow-root-too-late", "Aux POW chain merkle root must start in the first 20 bytes of the parent coinbase")
	}
	pc += len(rootLE)
	if len(script)-pc < 8 {
		return consensusErr("auxpow-missing-size-nonce", "Aux POW missing chain merkle tree size and nonce in parent coinbase")
	}
	nSize := binary.LittleEndian.Uint32(script[pc:])
	if nSize != uint32(1)<<h {
		return consensusErr("auxpow-size-mismatch", "Aux POW merkle branch size does not match parent coinbase")
	}
	nNonce := binary.LittleEndian.Uint32(script[pc+4:])
	if aux.HasSizeNonce && (aux.ChainMerkleSize != nSize || aux.ChainMerkleNonce != nNonce) {
		return consensusErr("auxpow-size-nonce-mismatch", "AuxPowProof chain_merkle_size/chain_merkle_nonce differ from the parent coinbase values")
	}
	if uint32(idx) != ExpectedIndex(nNonce, chainID, h) {
		return consensusErr("auxpow-wrong-index", "Aux POW wrong index")
	}
	return nil
}

// CheckHeaderProofOfWork is nc28.0 CheckAuxPowProofOfWork for one header:
// chain-ID rule for non-legacy headers, plain PoW for non-AuxPoW headers,
// and for AuxPoW headers: version-bit consistency, !parentBlock.IsAuxpow(),
// parent PoW against the child's nBits, then CAuxPow::check.
func CheckHeaderProofOfWork(h *BlockHeader, aux *AuxPow, p *ChainParams) error {
	if !h.IsLegacy() && p.StrictChainID && h.ChainID() != p.AuxpowChainID {
		return ErrBadChainID
	}
	if aux == nil {
		if h.IsAuxpow() {
			return consensusErr("auxpow-missing", "no auxpow on block with auxpow version")
		}
		if !CheckPoW(h.Hash(), h.Bits, p.PowLimit) {
			return ErrBadPoW
		}
		return nil
	}
	if !h.IsAuxpow() {
		return consensusErr("auxpow-unexpected", "auxpow on block with non-auxpow version")
	}
	if aux.ParentHeader == nil {
		return auxMalformed("missing parent header")
	}
	if aux.ParentHeader.IsAuxpow() {
		return ErrAuxPowParentIsAuxpow
	}
	if !CheckPoW(aux.ParentHeader.Hash(), h.Bits, p.PowLimit) {
		return ErrAuxPowParentPoW
	}
	return CheckAuxPow(aux, h.Hash(), h.ChainID(), p.StrictChainID)
}
