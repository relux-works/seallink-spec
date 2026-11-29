package ledger

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"

	"seallink-cleanroom/internal/hashes"
)

// Namecoin block version bits (nc28.0 src/primitives/pureheader.h).
const (
	VersionAuxpow     = 1 << 8
	VersionChainStart = 1 << 16
	// NamecoinChainID is the Namecoin AuxPoW chain ID (PROFILE-artifact-v1
	// SL-ARTF-006: chain_id == 0x0001).
	NamecoinChainID = 1
)

// BlockHeader is an 80-byte (pure) block header. Prev and MerkleRoot are in
// internal (serialized) byte order.
type BlockHeader struct {
	Version    int32
	Prev       []byte
	MerkleRoot []byte
	Time       uint32
	Bits       uint32
	Nonce      uint32
	Raw        []byte
}

// ParseHeader80 parses exactly 80 bytes.
func ParseHeader80(b []byte) (*BlockHeader, error) {
	if len(b) != 80 {
		return nil, fmt.Errorf("header: want 80 bytes, got %d", len(b))
	}
	return &BlockHeader{
		Version:    int32(binary.LittleEndian.Uint32(b[0:4])),
		Prev:       append([]byte{}, b[4:36]...),
		MerkleRoot: append([]byte{}, b[36:68]...),
		Time:       binary.LittleEndian.Uint32(b[68:72]),
		Bits:       binary.LittleEndian.Uint32(b[72:76]),
		Nonce:      binary.LittleEndian.Uint32(b[76:80]),
		Raw:        append([]byte{}, b...),
	}, nil
}

// ParseHeaderHex parses a 160-hex-char header.
func ParseHeaderHex(s string) (*BlockHeader, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("header: bad hex: %v", err)
	}
	return ParseHeader80(b)
}

// Hash returns DSHA256(header80) in internal byte order.
func (h *BlockHeader) Hash() []byte { return hashes.DSHA256(h.Raw) }

// HashHex returns the block hash in display (RPC, byte-reversed) hex.
func (h *BlockHeader) HashHex() string { return hex.EncodeToString(ReverseBytes(h.Hash())) }

// IsAuxpow reports nVersion & VERSION_AUXPOW.
func (h *BlockHeader) IsAuxpow() bool { return h.Version&VersionAuxpow != 0 }

// ChainID returns nVersion >> 16.
func (h *BlockHeader) ChainID() int32 { return h.Version >> 16 }

// BaseVersion returns nVersion & 0xff (SL-ARTF-006 base_ver).
func (h *BlockHeader) BaseVersion() int32 { return h.Version & 0xff }

// IsLegacy reports nVersion == 1 (Namecoin legacy pre-chain-ID block).
func (h *BlockHeader) IsLegacy() bool { return h.Version == 1 }

// CompactToBigFlags decodes nBits (arith_uint256::SetCompact), returning the
// target and the negative / overflow flags.
func CompactToBigFlags(bits uint32) (target *big.Int, negative, overflow bool) {
	size := bits >> 24
	word := bits & 0x007fffff
	t := new(big.Int)
	if size <= 3 {
		t.SetUint64(uint64(word >> (8 * (3 - size))))
	} else {
		t.SetUint64(uint64(word))
		t.Lsh(t, uint(8*(size-3)))
	}
	negative = word != 0 && bits&0x00800000 != 0
	overflow = word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32))
	return t, negative, overflow
}

// CompactToBig decodes nBits to the (unsigned) target.
func CompactToBig(bits uint32) *big.Int {
	t, _, _ := CompactToBigFlags(bits)
	return t
}

// BigToCompact encodes a non-negative target (arith_uint256::GetCompact).
func BigToCompact(t *big.Int) uint32 {
	if t.Sign() <= 0 {
		return 0
	}
	size := uint32((t.BitLen() + 7) / 8)
	var compact uint32
	if size <= 3 {
		compact = uint32(t.Uint64() << (8 * (3 - size)))
	} else {
		compact = uint32(new(big.Int).Rsh(t, uint(8*(size-3))).Uint64())
	}
	if compact&0x00800000 != 0 {
		compact >>= 8
		size++
	}
	return compact | size<<24
}

// HashToBig interprets an internal-byte-order hash as a little-endian
// 256-bit integer (UintToArith256).
func HashToBig(hash []byte) *big.Int { return new(big.Int).SetBytes(ReverseBytes(hash)) }

// CheckPoW is nc28.0 CheckProofOfWork: target from nBits must be positive,
// non-negative, non-overflowing and <= powLimit, and hash <= target.
func CheckPoW(hash []byte, bits uint32, powLimit *big.Int) bool {
	t, neg, ovf := CompactToBigFlags(bits)
	if neg || ovf || t.Sign() == 0 || t.Cmp(powLimit) > 0 {
		return false
	}
	return HashToBig(hash).Cmp(t) <= 0
}

var two256 = new(big.Int).Lsh(big.NewInt(1), 256)

// BlockProof is GetBlockProof: (~target / (target + 1)) + 1 = 2^256 /
// (target + 1); zero for invalid nBits.
func BlockProof(bits uint32) *big.Int {
	t, neg, ovf := CompactToBigFlags(bits)
	if neg || ovf || t.Sign() == 0 {
		return new(big.Int)
	}
	t.Mod(t, two256)
	d := new(big.Int).Add(t, big.NewInt(1))
	return new(big.Int).Div(two256, d)
}

// ChainParams carries the Namecoin nc28.0 consensus parameters needed for
// SPV header validation (PROFILE-artifact-v1 SL-ARTF-006).
type ChainParams struct {
	Name                   string
	IsRegtest              bool
	PowLimit               *big.Int
	AuxpowStartHeight      int64
	LegacyBlocksBefore     int64
	StrictChainID          bool
	AuxpowChainID          int32
	PowNoRetargeting       bool
	AdjustmentInterval     int64 // 2016
	TargetTimespan         int64 // 1209600 (14 days)
	NameExpiryBlocks       int64
	MaxFutureBlockTime     int64 // 7200
	BIP34And66Height       int64 // base_ver >= 3 from here (main 250000)
	BIP65Height            int64 // base_ver >= 4 from here (main 335000)
	GenesisHashDisplayHex  string
}

func mustBigHex(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("bad hex " + s)
	}
	return v
}

// MainnetParams returns Namecoin mainnet nc28.0 parameters.
func MainnetParams() *ChainParams {
	return &ChainParams{
		Name:                  "main",
		PowLimit:              mustBigHex("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
		AuxpowStartHeight:     19200,
		LegacyBlocksBefore:    19200,
		StrictChainID:         true,
		AuxpowChainID:         NamecoinChainID,
		PowNoRetargeting:      false,
		AdjustmentInterval:    2016,
		TargetTimespan:        14 * 24 * 60 * 60,
		NameExpiryBlocks:      36000,
		MaxFutureBlockTime:    2 * 60 * 60,
		BIP34And66Height:      250000,
		BIP65Height:           335000,
		GenesisHashDisplayHex: "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
	}
}

// RegtestParams returns Namecoin regtest nc28.0 parameters (genesis is
// verifier-configured; fPowNoRetargeting: nBits never changes).
func RegtestParams() *ChainParams {
	return &ChainParams{
		Name:               "regtest",
		IsRegtest:          true,
		PowLimit:           mustBigHex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
		AuxpowStartHeight:  0,
		LegacyBlocksBefore: 0,
		StrictChainID:      true,
		AuxpowChainID:      NamecoinChainID,
		PowNoRetargeting:   true,
		AdjustmentInterval: 2016,
		TargetTimespan:     14 * 24 * 60 * 60,
		NameExpiryBlocks:   30,
		MaxFutureBlockTime: 2 * 60 * 60,
		BIP34And66Height:   1,
		BIP65Height:        1,
	}
}

// ParamsForNetwork returns the parameters for "main" / "regtest".
func ParamsForNetwork(network string) (*ChainParams, bool) {
	switch network {
	case "main":
		return MainnetParams(), true
	case "regtest":
		return RegtestParams(), true
	}
	return nil, false
}

// IsRetargetHeight reports H % interval == 0 && H > 0.
func (p *ChainParams) IsRetargetHeight(h int64) bool {
	return h > 0 && h%p.AdjustmentInterval == 0
}

// RetargetFirstHeight returns nHeightFirst for the retarget at height H
// (Namecoin time-warp fix, nc28.0 src/pow.cpp): nBlocksBack = interval when
// (H-1) >= nAuxpowStartHeight and H > interval, else interval - 1;
// nHeightFirst = (H - 1) - nBlocksBack (= H - 2017 on mainnet from 20160).
func (p *ChainParams) RetargetFirstHeight(h int64) int64 {
	last := h - 1
	back := p.AdjustmentInterval - 1
	if last >= p.AuxpowStartHeight && h > p.AdjustmentInterval {
		back = p.AdjustmentInterval
	}
	return last - back
}

// CalculateNextWorkRequired is nc28.0 CalculateNextWorkRequired: clamp
// actual timespan to [T/4, 4T], new = old * actual / T (256-bit arithmetic),
// capped at powLimit. With fPowNoRetargeting it returns prevBits.
func (p *ChainParams) CalculateNextWorkRequired(prevBits uint32, prevBlockTime, firstBlockTime int64) uint32 {
	if p.PowNoRetargeting {
		return prevBits
	}
	actual := prevBlockTime - firstBlockTime
	if actual < p.TargetTimespan/4 {
		actual = p.TargetTimespan / 4
	}
	if actual > p.TargetTimespan*4 {
		actual = p.TargetTimespan * 4
	}
	n := CompactToBig(prevBits)
	n.Mul(n, big.NewInt(actual))
	n.Mod(n, two256) // arith_uint256 wraps
	n.Div(n, big.NewInt(p.TargetTimespan))
	if n.Cmp(p.PowLimit) > 0 {
		n = new(big.Int).Set(p.PowLimit)
	}
	return BigToCompact(n)
}

// NextWorkRequired returns the required nBits for the block at `height`
// whose predecessor (height-1) has prevBits / prevBlockTime.
// firstBlockTime is the timestamp of the ancestor at RetargetFirstHeight
// (height) (= H - 2017 on Namecoin mainnet since 20160) and is only consulted
// at retarget heights. Mainnet never allows min-difficulty blocks; on regtest
// (fPowNoRetargeting) the result is always prevBits, i.e. nBits never
// changes along the chain.
func NextWorkRequired(p *ChainParams, height int64, prevBits uint32, prevBlockTime, firstBlockTime int64) uint32 {
	if !p.IsRetargetHeight(height) {
		return prevBits
	}
	return p.CalculateNextWorkRequired(prevBits, prevBlockTime, firstBlockTime)
}

// MinBaseVersion returns the minimum base_ver (nVersion & 0xff) for a block
// at height (BIP34/66 -> 3, BIP65 -> 4; regtest >= 4 from height 1).
func (p *ChainParams) MinBaseVersion(height int64) int32 {
	switch {
	case height >= p.BIP65Height:
		return 4
	case height >= p.BIP34And66Height:
		return 3
	}
	return 0
}

// MedianTimePast returns the median of the given timestamps (sorted copy,
// element [len/2]), matching CBlockIndex::GetMedianTimePast.
func MedianTimePast(times []int64) int64 {
	s := append([]int64{}, times...)
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
	return s[len(s)/2]
}
