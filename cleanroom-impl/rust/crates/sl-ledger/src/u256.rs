//! Minimal unsigned 256-bit integer for PoW targets, compact `nBits` and chain work.

use std::cmp::Ordering;

/// Unsigned 256-bit integer, little-endian `u64` limbs.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct U256(pub [u64; 4]);

impl std::fmt::Debug for U256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "U256(0x{})", crate::hashes::to_hex(&self.to_be_bytes()))
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                o => return o,
            }
        }
        Ordering::Equal
    }
}

impl U256 {
    /// Zero.
    pub const ZERO: U256 = U256([0; 4]);
    /// One.
    pub const ONE: U256 = U256([1, 0, 0, 0]);
    /// `2^256 - 1`.
    pub const MAX: U256 = U256([u64::MAX; 4]);

    /// From a `u64`.
    pub fn from_u64(v: u64) -> U256 {
        U256([v, 0, 0, 0])
    }
    /// From 32 big-endian bytes.
    pub fn from_be_bytes(b: &[u8; 32]) -> U256 {
        let mut l = [0u64; 4];
        for (i, limb) in l.iter_mut().enumerate() {
            let off = 32 - 8 * (i + 1);
            *limb = u64::from_be_bytes(b[off..off + 8].try_into().unwrap());
        }
        U256(l)
    }
    /// From 32 little-endian bytes (a Bitcoin internal-order hash as a number).
    pub fn from_le_bytes(b: &[u8; 32]) -> U256 {
        let mut be = *b;
        be.reverse();
        Self::from_be_bytes(&be)
    }
    /// To 32 big-endian bytes.
    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut b = [0u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            let off = 32 - 8 * (i + 1);
            b[off..off + 8].copy_from_slice(&limb.to_be_bytes());
        }
        b
    }
    /// Is zero.
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 4]
    }
    /// Number of significant bits.
    pub fn bits(&self) -> u32 {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return 64 * i as u32 + 64 - self.0[i].leading_zeros();
            }
        }
        0
    }
    /// Low 64 bits.
    pub fn low_u64(&self) -> u64 {
        self.0[0]
    }
    /// Left shift (bits shifted out are lost).
    pub fn shl(&self, n: u32) -> U256 {
        if n >= 256 {
            return U256::ZERO;
        }
        let (w, b) = ((n / 64) as usize, n % 64);
        let mut r = [0u64; 4];
        for i in (w..4).rev() {
            r[i] = self.0[i - w] << b;
            if b > 0 && i > w {
                r[i] |= self.0[i - w - 1] >> (64 - b);
            }
        }
        U256(r)
    }
    /// Right shift.
    pub fn shr(&self, n: u32) -> U256 {
        if n >= 256 {
            return U256::ZERO;
        }
        let (w, b) = ((n / 64) as usize, n % 64);
        let mut r = [0u64; 4];
        for i in 0..4 - w {
            r[i] = self.0[i + w] >> b;
            if b > 0 && i + w + 1 < 4 {
                r[i] |= self.0[i + w + 1] << (64 - b);
            }
        }
        U256(r)
    }
    /// Checked addition.
    pub fn checked_add(&self, o: &U256) -> Option<U256> {
        let mut r = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let s = self.0[i] as u128 + o.0[i] as u128 + carry;
            r[i] = s as u64;
            carry = s >> 64;
        }
        (carry == 0).then_some(U256(r))
    }
    /// Saturating addition.
    pub fn saturating_add(&self, o: &U256) -> U256 {
        self.checked_add(o).unwrap_or(U256::MAX)
    }
    /// Wrapping subtraction.
    pub fn wrapping_sub(&self, o: &U256) -> U256 {
        let mut r = [0u64; 4];
        let mut borrow = 0i128;
        for i in 0..4 {
            let d = self.0[i] as i128 - o.0[i] as i128 - borrow;
            if d < 0 {
                r[i] = (d + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                r[i] = d as u64;
                borrow = 0;
            }
        }
        U256(r)
    }
    /// Multiply by a `u64`, returning the 320-bit product as (low 256 bits, overflow limb).
    pub fn mul_u64(&self, m: u64) -> (U256, u64) {
        let mut r = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let p = self.0[i] as u128 * m as u128 + carry;
            r[i] = p as u64;
            carry = p >> 64;
        }
        (U256(r), carry as u64)
    }
    /// Divide a 320-bit value `(self, hi)` by a non-zero `u64`; the quotient must fit 256 bits.
    pub fn div320_u64(lo: &U256, hi: u64, d: u64) -> U256 {
        assert!(d != 0);
        let mut rem = hi as u128 % d as u128;
        let mut q = [0u64; 4];
        for i in (0..4).rev() {
            let cur = (rem << 64) | lo.0[i] as u128;
            q[i] = (cur / d as u128) as u64;
            rem = cur % d as u128;
        }
        U256(q)
    }
    /// Divide by a non-zero `u64`.
    pub fn div_u64(&self, d: u64) -> U256 {
        Self::div320_u64(self, 0, d)
    }
    /// Integer division by a non-zero `U256` (shift-subtract).
    pub fn div(&self, d: &U256) -> U256 {
        assert!(!d.is_zero());
        if self < d {
            return U256::ZERO;
        }
        let mut q = U256::ZERO;
        let mut r = U256::ZERO;
        for i in (0..self.bits()).rev() {
            r = r.shl(1);
            if (self.0[(i / 64) as usize] >> (i % 64)) & 1 == 1 {
                r.0[0] |= 1;
            }
            if r >= *d {
                r = r.wrapping_sub(d);
                q.0[(i / 64) as usize] |= 1 << (i % 64);
            }
        }
        q
    }
    /// Bitwise NOT.
    pub fn not(&self) -> U256 {
        U256([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }
    /// Decimal rendering.
    pub fn to_decimal(&self) -> String {
        if self.is_zero() {
            return "0".into();
        }
        let mut digits = Vec::new();
        let mut v = *self;
        while !v.is_zero() {
            let q = v.div_u64(10);
            let (qm, _) = q.mul_u64(10);
            digits.push(b'0' + v.wrapping_sub(&qm).low_u64() as u8);
            v = q;
        }
        digits.reverse();
        String::from_utf8(digits).unwrap()
    }
    /// Parse a non-negative decimal string (`None` on overflow / bad digits).
    pub fn from_decimal(s: &str) -> Option<U256> {
        if s.is_empty() {
            return None;
        }
        let mut v = U256::ZERO;
        for c in s.bytes() {
            if !c.is_ascii_digit() {
                return None;
            }
            let (m, hi) = v.mul_u64(10);
            if hi != 0 {
                return None;
            }
            v = m.checked_add(&U256::from_u64((c - b'0') as u64))?;
        }
        Some(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic() {
        let a = U256::from_u64(1).shl(200);
        assert_eq!(a.bits(), 201);
        assert_eq!(a.shr(200), U256::ONE);
        assert_eq!(
            a.div(&U256::from_u64(1).shl(100)),
            U256::from_u64(1).shl(100)
        );
        assert_eq!(
            U256::from_decimal("2199090366464").unwrap().to_decimal(),
            "2199090366464"
        );
        let (p, hi) = U256::MAX.mul_u64(2);
        assert_eq!(hi, 1);
        assert_eq!(U256::div320_u64(&p, hi, 2), U256::MAX);
        assert!(U256::from_u64(5) > U256::from_u64(4));
    }
}
