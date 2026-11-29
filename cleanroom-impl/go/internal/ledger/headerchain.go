package ledger

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
)

// HeaderProof is a PROFILE-artifact-v1 BlockHeaderProof ({height,
// header_hex, auxpow?}).
type HeaderProof struct {
	Height int64
	Header *BlockHeader
	AuxPow *AuxPow
}

const maxUint53 = 1<<53 - 1

func uint53Of(v any) (int64, bool) {
	n, ok := intOf(v)
	return n, ok && n >= 0 && n <= maxUint53
}

// HeaderProofFromMap decodes a BlockHeaderProof object.
func HeaderProofFromMap(m map[string]any) (*HeaderProof, error) {
	for k := range m {
		if k != "height" && k != "header_hex" && k != "auxpow" {
			return nil, consensusErr("header-malformed", fmt.Sprintf("unknown member %q", k))
		}
	}
	h, ok := uint53Of(m["height"])
	if !ok {
		return nil, consensusErr("header-malformed", "height must be uint53")
	}
	raw, ok := lowerHexBytes(m["header_hex"])
	if !ok || len(raw) != 80 {
		return nil, consensusErr("header-malformed", "header_hex must be exactly 80 bytes of lowercase hex")
	}
	hdr, err := ParseHeader80(raw)
	if err != nil {
		return nil, consensusErr("header-malformed", err.Error())
	}
	hp := &HeaderProof{Height: h, Header: hdr}
	if av, present := m["auxpow"]; present {
		am, ok := av.(map[string]any)
		if !ok {
			return nil, auxMalformed("auxpow must be an object")
		}
		if hp.AuxPow, err = AuxPowFromMap(am); err != nil {
			return nil, err
		}
	}
	return hp, nil
}

// TrustedCheckpoint is a TrustedHeaderCheckpoint ({height, block_hash,
// nbits_hex, epoch_start_time, recent_11_times?}). BlockHash is held in
// internal byte order (the wire form is display hex).
//
// EpochStartTime is the timestamp of the retarget ancestor nHeightFirst =
// RetargetFirstHeight(B) for the first retarget boundary B > Height (the
// block at B - 2017 on Namecoin mainnet since 20160).
type TrustedCheckpoint struct {
	Height         int64
	BlockHash      []byte
	Bits           uint32
	EpochStartTime int64
	Recent11       []int64 // nil when absent; 1..11 entries ending at Height
}

// CheckpointFromMap decodes a TrustedHeaderCheckpoint (closed schema).
func CheckpointFromMap(m map[string]any) (*TrustedCheckpoint, error) {
	bad := func(r string) error { return consensusErr("checkpoint-malformed", r) }
	for k := range m {
		switch k {
		case "height", "block_hash", "nbits_hex", "epoch_start_time", "recent_11_times":
		default:
			return nil, bad(fmt.Sprintf("unknown member %q", k))
		}
	}
	cp := &TrustedCheckpoint{}
	var ok bool
	if cp.Height, ok = uint53Of(m["height"]); !ok {
		return nil, bad("height must be uint53")
	}
	if cp.BlockHash, ok = hex64DisplayToInternal(m["block_hash"]); !ok {
		return nil, bad("block_hash must be Hex64")
	}
	nb, ok := lowerHexBytes(m["nbits_hex"])
	if !ok || len(nb) != 4 {
		return nil, bad("nbits_hex must be 8 lowercase hex chars")
	}
	cp.Bits = uint32(nb[0])<<24 | uint32(nb[1])<<16 | uint32(nb[2])<<8 | uint32(nb[3])
	if cp.EpochStartTime, ok = uint53Of(m["epoch_start_time"]); !ok {
		return nil, bad("epoch_start_time must be uint53")
	}
	if rv, present := m["recent_11_times"]; present {
		arr, ok := rv.([]any)
		if !ok || len(arr) < 1 || len(arr) > 11 {
			return nil, bad("recent_11_times must hold 1..11 uint53")
		}
		cp.Recent11 = make([]int64, 0, len(arr))
		for _, e := range arr {
			t, ok := uint53Of(e)
			if !ok {
				return nil, bad("recent_11_times entry must be uint53")
			}
			cp.Recent11 = append(cp.Recent11, t)
		}
	}
	return cp, nil
}

// ToMap returns the TrustedHeaderCheckpoint wire object (recent_11_times
// omitted when nil).
func (c *TrustedCheckpoint) ToMap() map[string]any {
	m := map[string]any{
		"height":           json.Number(strconv.FormatInt(c.Height, 10)),
		"block_hash":       hex.EncodeToString(ReverseBytes(c.BlockHash)),
		"nbits_hex":        fmt.Sprintf("%08x", c.Bits),
		"epoch_start_time": json.Number(strconv.FormatInt(c.EpochStartTime, 10)),
	}
	if c.Recent11 != nil {
		arr := make([]any, len(c.Recent11))
		for i, t := range c.Recent11 {
			arr[i] = json.Number(strconv.FormatInt(t, 10))
		}
		m["recent_11_times"] = arr
	}
	return m
}

// HeaderChain is a contiguous Namecoin SPV header-chain verifier
// (PROFILE-artifact-v1 SL-ARTF-005/006): contiguous heights, prev-hash
// linkage, CheckAuxPowProofOfWork on every header, AuxPoW start height,
// chain-ID / legacy rules, base-version floors, MTP(11), +2h future bound,
// exact nBits (non-retarget equality, H - 2017 retarget on mainnet, no
// retarget on regtest) and cumulative chainwork.
type HeaderChain struct {
	Params *ChainParams
	// CurrentTime, when non-nil, enforces nTime <= CurrentTime + 7200.
	CurrentTime *int64

	started     bool
	fromGenesis bool
	height      int64
	hash        []byte
	bits        uint32
	time        int64
	recent      []int64 // <= 11 timestamps ending at the tip
	epochStart  int64
	epochKnown  bool
	work        *big.Int
}

// NewHeaderChain returns an empty verifier.
func NewHeaderChain(p *ChainParams, currentTime *int64) *HeaderChain {
	return &HeaderChain{Params: p, CurrentTime: currentTime, work: new(big.Int)}
}

// Tip returns the current tip height and hash (internal byte order).
func (c *HeaderChain) Tip() (int64, []byte) { return c.height, c.hash }

// TipBits returns the tip nBits.
func (c *HeaderChain) TipBits() uint32 { return c.bits }

// ChainWork returns the cumulative GetBlockProof work of every accepted
// header (including the first).
func (c *HeaderChain) ChainWork() *big.Int { return new(big.Int).Set(c.work) }

// Started reports whether a first header was accepted.
func (c *HeaderChain) Started() bool { return c.started }

func (c *HeaderChain) checkFuture(t int64) error {
	if c.CurrentTime != nil && t > *c.CurrentTime+c.Params.MaxFutureBlockTime {
		return ErrTimeTooNew
	}
	return nil
}

// checkStandalone runs the context-free consensus checks for a header at
// height >= 1: version / chain-ID / legacy rules, AuxPoW start height, and
// CheckAuxPowProofOfWork.
func (c *HeaderChain) checkStandalone(hp *HeaderProof) error {
	p := c.Params
	h := hp.Header
	if hp.Height >= p.LegacyBlocksBefore && (h.IsLegacy() || h.ChainID() != p.AuxpowChainID) {
		return ErrBadChainID
	}
	if h.BaseVersion() < p.MinBaseVersion(hp.Height) {
		return ErrBadVersion
	}
	if h.IsAuxpow() && hp.Height < p.AuxpowStartHeight {
		return consensusErr("auxpow-too-early", "auxpow before nAuxpowStartHeight")
	}
	if err := CheckHeaderProofOfWork(h, hp.AuxPow, p); err != nil {
		return err
	}
	return c.checkFuture(int64(h.Time))
}

func (c *HeaderChain) accept(hp *HeaderProof) {
	t := int64(hp.Header.Time)
	prevTime := c.time
	wasStarted := c.started
	c.started = true
	c.height = hp.Height
	c.hash = hp.Header.Hash()
	c.bits = hp.Header.Bits
	c.time = t
	c.recent = append(c.recent, t)
	if len(c.recent) > 11 {
		c.recent = c.recent[len(c.recent)-11:]
	}
	c.work.Add(c.work, BlockProof(hp.Header.Bits))
	// Epoch-start bookkeeping for the next retarget boundary B > height.
	iv := c.Params.AdjustmentInterval
	next := (hp.Height/iv + 1) * iv
	first := c.Params.RetargetFirstHeight(next)
	switch {
	case first == hp.Height:
		c.epochStart, c.epochKnown = t, true
	case first == hp.Height-1 && wasStarted:
		c.epochStart, c.epochKnown = prevTime, true
	case first == hp.Height-1:
		c.epochKnown = false
	}
}

// StartAtGenesis accepts headers[0] at height 0 whose hash MUST equal the
// pinned genesis (internal byte order); nBits / AuxPoW checks apply from
// height 1 only.
func (c *HeaderChain) StartAtGenesis(hp *HeaderProof, genesis []byte) error {
	if c.started {
		return consensusErr("chain-started", "header chain already started")
	}
	if hp.Height != 0 {
		return consensusErr("bad-genesis", "genesis anchor must be at height 0")
	}
	if hp.AuxPow != nil || !bytes.Equal(hp.Header.Hash(), genesis) {
		return consensusErr("bad-genesis", "height-0 header does not match pinned genesis")
	}
	if err := c.checkFuture(int64(hp.Header.Time)); err != nil {
		return err
	}
	c.fromGenesis = true
	c.accept(hp)
	return nil
}

// StartAtCheckpoint accepts headers[0], which MUST be the checkpoint block
// itself (same height, block hash and nBits; recent_11_times[-1] MUST equal
// its nTime). recent_11_times seeds the MTP(11) window. The header is also
// fully checked (PoW / AuxPoW / version rules / future bound).
func (c *HeaderChain) StartAtCheckpoint(cp *TrustedCheckpoint, hp *HeaderProof) error {
	if c.started {
		return consensusErr("chain-started", "header chain already started")
	}
	if hp.Height != cp.Height || !bytes.Equal(hp.Header.Hash(), cp.BlockHash) || hp.Header.Bits != cp.Bits {
		return consensusErr("checkpoint-mismatch", "headers[0] does not match trusted_checkpoint (height/hash/nBits)")
	}
	if cp.Recent11 != nil {
		if len(cp.Recent11) < 1 || len(cp.Recent11) > 11 || cp.Recent11[len(cp.Recent11)-1] != int64(hp.Header.Time) {
			return consensusErr("checkpoint-mismatch", "recent_11_times[-1] != headers[0].nTime")
		}
	}
	if hp.Height > 0 {
		if err := c.checkStandalone(hp); err != nil {
			return err
		}
	} else if err := c.checkFuture(int64(hp.Header.Time)); err != nil {
		return err
	}
	c.accept(hp)
	if cp.Recent11 != nil {
		// Seed the sliding MTP(11) window; without it the known suffix is
		// just the checkpoint's own nTime and MTP(11) applies once 11
		// timestamps have been observed.
		c.recent = append([]int64{}, cp.Recent11...)
	}
	c.epochStart, c.epochKnown = cp.EpochStartTime, true
	return nil
}

// StartUntrusted accepts an un-anchored first header at height >= 1 after
// the context-free checks (used for regtest pages without a checkpoint; a
// caller MUST require a trusted checkpoint or minimum chainwork on
// non-regtest networks). MTP(11) applies once 11 timestamps are known and the
// retarget epoch start is unknown until observed.
func (c *HeaderChain) StartUntrusted(hp *HeaderProof) error {
	if c.started {
		return consensusErr("chain-started", "header chain already started")
	}
	if hp.Height < 1 {
		return consensusErr("bad-genesis", "height-0 headers must be anchored with StartAtGenesis")
	}
	if err := c.checkStandalone(hp); err != nil {
		return err
	}
	c.accept(hp)
	return nil
}

// Connect validates and appends the next header (height = tip + 1).
func (c *HeaderChain) Connect(hp *HeaderProof) error {
	if !c.started {
		return consensusErr("chain-not-started", "no anchor header")
	}
	p := c.Params
	h := hp.Header
	if hp.Height != c.height+1 {
		return consensusErr("non-contiguous", fmt.Sprintf("height %d does not follow %d", hp.Height, c.height))
	}
	if !bytes.Equal(h.Prev, c.hash) {
		return consensusErr("bad-prevblk", "prev_block_hash does not link to previous header")
	}
	// nBits: exact GetNextWorkRequired.
	var want uint32
	if p.IsRetargetHeight(hp.Height) && !p.PowNoRetargeting {
		if !c.epochKnown {
			return consensusErr("retarget-unverifiable", "retarget ancestor timestamp unknown (missing trusted checkpoint epoch_start_time)")
		}
		want = NextWorkRequired(p, hp.Height, c.bits, c.time, c.epochStart)
	} else {
		want = c.bits
	}
	if h.Bits != want {
		return ErrBadDiffBits
	}
	// MTP(11): exact window from genesis, else only with a full window.
	if len(c.recent) > 0 && (c.fromGenesis || len(c.recent) >= 11) {
		if int64(h.Time) <= MedianTimePast(c.recent) {
			return ErrTimeTooOld
		}
	}
	if err := c.checkStandalone(hp); err != nil {
		return err
	}
	c.accept(hp)
	return nil
}

// Checkpoint returns the verified TrustedHeaderCheckpoint at the tip
// (next_header_checkpoint), with recent_11_times = the last <= 11 known
// timestamps. It fails when the retarget epoch start is unknown.
func (c *HeaderChain) Checkpoint() (*TrustedCheckpoint, error) {
	if !c.started {
		return nil, consensusErr("chain-not-started", "no headers")
	}
	if !c.epochKnown {
		return nil, consensusErr("epoch-unknown", "retarget epoch start time unknown")
	}
	cp := &TrustedCheckpoint{Height: c.height, BlockHash: append([]byte{}, c.hash...), Bits: c.bits, EpochStartTime: c.epochStart}
	if len(c.recent) > 0 {
		cp.Recent11 = append([]int64{}, c.recent...)
	}
	return cp, nil
}
