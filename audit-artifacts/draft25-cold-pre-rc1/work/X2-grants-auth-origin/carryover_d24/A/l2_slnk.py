"""l2 helper: decode SLNK OP_RETURN frames per SPEC-02 §5 layout as observed: OP_RETURN push('SLNK'||action) push(payload)."""
def pushes(b):
    i = 0; out = []
    if not b or b[0] != 0x6a: return None
    i = 1
    while i < len(b):
        op = b[i]; i += 1
        if op <= 0x4b: ln = op
        elif op == 0x4c: ln = b[i]; i += 1
        elif op == 0x4d: ln = int.from_bytes(b[i:i+2], 'little'); i += 2
        else: out.append(('op', op)); continue
        out.append(b[i:i+ln]); i += ln
    return out
def decode(h):
    if not h: return None
    b = bytes.fromhex(h)
    p = pushes(b)
    if not p or not isinstance(p[0], (bytes, bytearray)) or p[0][:4] != b'SLNK': return {'raw': h}
    act = p[0][4]
    pl = p[1] if len(p) > 1 and isinstance(p[1], (bytes, bytearray)) else b''
    r = {'action': f'0x{act:02x}', 'len': len(pl), 'version': pl[0] if pl else None}
    if act == 0x13 and len(pl) == 74:
        r.update(cand_id=pl[1:33].hex(), b2_reg_txid=pl[33:65][::-1].hex(), b2_reg_txid_le=pl[33:65].hex(), b2_reg_vout=int.from_bytes(pl[65:69], 'little'), delay_blocks=int.from_bytes(pl[69:73], 'little'), loc_type=pl[73])
    elif act == 0x0c and len(pl) == 70:
        r.update(binding_id=pl[1:33].hex(), target_reg_txid=pl[33:65].hex(), target_reg_vout=int.from_bytes(pl[65:69], 'little'), loc_type=pl[69])
    elif act in (0x10, 0x0b, 0x09, 0x12, 0x0d, 0x0e, 0x0f, 0x01, 0x02, 0x14):
        r.update(commitment=pl[1:33].hex(), tail=pl[33:].hex())
    return r
