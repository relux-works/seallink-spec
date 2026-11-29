// Package ledger implements the Namecoin/Bitcoin script and consensus
// primitives used by SealLink v1.0.0-draft.16:
//
//   - Namecoin name-output prefix grammars (SPEC-02 §3.2, nc28.0 CNameScript
//     minimal-push strictness, witness-program exclusion);
//   - ScriptPolicy semantic validation and compilation (SPEC-02 §3.1, SPEC-01
//     §7 Step 9b items 3 and 6);
//   - SLNK OP_RETURN framing and action-range criticality (SPEC-02 §5.2,
//     registry/opreturn-actions.json);
//   - the 0x02 Merkle batch construction (SPEC-02 §5.3);
//   - Namecoin header PoW, compact targets, difficulty retarget (H - 2017),
//     CAuxPow::check incl. !parentBlock.IsAuxpow() and an SPV header-chain
//     state machine (PROFILE-artifact-v1 SL-ARTF-006);
//   - minimal transaction (de)serialization and BIP-143 SegWit v0 sighash.
//
// Refusals are returned as RefusalError values whose Error() string is exactly
// the registered refusal code (registry/refusal-codes.json). Consensus-level
// AuxPoW/header failures are returned as *ConsensusError values (descriptive
// reason); callers map those to TICKET_PROOF_INVALID.
package ledger

import "errors"

// RefusalError is a registered SealLink refusal code.
type RefusalError string

// Error returns the bare refusal code.
func (e RefusalError) Error() string { return string(e) }

// Registered refusal codes used by this package.
const (
	ErrScriptUnsupported RefusalError = "CHAIN_SCRIPT_UNSUPPORTED"
	ErrFrameInvalid      RefusalError = "CHAIN_FRAME_INVALID"
	ErrWireKey           RefusalError = "WIRE_KEY"
	ErrTicketProof       RefusalError = "TICKET_PROOF_INVALID"
	ErrOriginIncomplete  RefusalError = "ORIGIN_STATUS_INCOMPLETE"
)

// notNameOutput is returned by ParseNameOutput for scripts that are not
// Namecoin name outputs at all (plain outputs, OP_RETURN, standard witness
// programs such as P2A / Taproot that share opcode bytes 0x51..0x53). Its
// Error() string is the refusal code CHAIN_SCRIPT_UNSUPPORTED (what a history
// walker expecting a name output must refuse with), while output scanners can
// distinguish it with errors.Is(err, ErrNotNameOutput) and skip the output.
type notNameOutput struct{ reason string }

func (e *notNameOutput) Error() string { return string(ErrScriptUnsupported) }

// Is makes errors.Is(err, ErrNotNameOutput) and errors.Is(err,
// ErrScriptUnsupported) both succeed.
func (e *notNameOutput) Is(target error) bool {
	if target == ErrScriptUnsupported {
		return true
	}
	_, ok := target.(*notNameOutput)
	return ok
}

// Reason returns a human-readable classification.
func (e *notNameOutput) Reason() string { return e.reason }

// ErrNotNameOutput is the sentinel for errors.Is classification.
var ErrNotNameOutput error = &notNameOutput{reason: "not a name output"}

// ConsensusError is a descriptive Namecoin consensus failure (header PoW,
// retarget, AuxPoW, SPV header chain). It always maps to TICKET_PROOF_INVALID
// at the SealLink layer; Unwrap exposes ErrTicketProof for errors.Is.
type ConsensusError struct {
	Reason string
	// Kind is a stable machine-readable tag (e.g. "auxpow-parent-is-auxpow").
	Kind string
}

func (e *ConsensusError) Error() string { return e.Kind + ": " + e.Reason }

// Unwrap allows errors.Is(err, ErrTicketProof).
func (e *ConsensusError) Unwrap() error { return ErrTicketProof }

// Is matches another *ConsensusError with the same Kind (so exported sentinels
// such as ErrAuxPowParentIsAuxpow work with errors.Is).
func (e *ConsensusError) Is(target error) bool {
	t, ok := target.(*ConsensusError)
	return ok && t.Kind == e.Kind
}

func consensusErr(kind, reason string) error { return &ConsensusError{Kind: kind, Reason: reason} }

// Exported consensus sentinels (compare with errors.Is).
var (
	ErrAuxPowParentIsAuxpow = &ConsensusError{Kind: "auxpow-parent-is-auxpow", Reason: "auxpow parent block has auxpow version (!parentBlock.IsAuxpow())"}
	ErrAuxPowParentChainID  = &ConsensusError{Kind: "auxpow-parent-chain-id", Reason: "Aux POW parent has our chain ID"}
	ErrAuxPowParentPoW      = &ConsensusError{Kind: "auxpow-parent-pow", Reason: "AUX proof of work failed"}
	ErrBadPoW               = &ConsensusError{Kind: "high-hash", Reason: "proof of work failed"}
	ErrBadDiffBits          = &ConsensusError{Kind: "bad-diffbits", Reason: "incorrect proof of work (nBits)"}
	ErrBadChainID           = &ConsensusError{Kind: "bad-chain-id", Reason: "block does not have our chain ID"}
	ErrTimeTooOld           = &ConsensusError{Kind: "time-too-old", Reason: "block's timestamp is too early (<= MTP(11))"}
	ErrTimeTooNew           = &ConsensusError{Kind: "time-too-new", Reason: "block timestamp too far in the future"}
	ErrBadVersion           = &ConsensusError{Kind: "bad-version", Reason: "rejected nVersion (base version too low)"}
)

// IsRefusal reports whether err carries the given refusal code (either as a
// RefusalError, or wrapped).
func IsRefusal(err error, code RefusalError) bool { return errors.Is(err, code) }
