//! Short Weierstrass curves `y² = x³ + b` in affine coordinates over the zkVM's point calls.
//!
//! A call adds two points of different `x` or doubles a point of `y ≠ 0`; the other cases of
//! the group law are decided here.  A coordinate is `L` little-endian 32-bit words below the
//! field modulus and a point is `x || y`, `N = 2·L` words, the layout the calls read.  One
//! call replaces the dozen field multiplications of an addition in projective coordinates.

use revm::precompile::PrecompileError;
use zkm_lib::{
    syscall_bls12381_add, syscall_bls12381_double, syscall_bls12381_fp_mulmod, syscall_bn254_add,
    syscall_bn254_double, syscall_uint256_mulmod,
};

/// A curve with a point addition and a doubling call.
pub trait Curve<const L: usize, const N: usize> {
    /// The field modulus `p`.
    const P: [u32; L];
    /// The constant `b`, one word.
    const B: u32;

    /// `p += q`, for points of different `x`.
    fn add(p: &mut [u32; N], q: &[u32; N]);
    /// `p += p`, for a point of `y ≠ 0`.
    fn double(p: &mut [u32; N]);
    /// `a·b mod p`.
    fn mul(a: &[u32; L], b: &[u32; L]) -> [u32; L];
}

/// The group G1 of bn254.
pub struct Bn254;

impl Curve<8, 16> for Bn254 {
    const P: [u32; 8] = [
        0xd87cfd47, 0x3c208c16, 0x6871ca8d, 0x97816a91, 0x8181585d, 0xb85045b6, 0xe131a029,
        0x30644e72,
    ];
    const B: u32 = 3;

    #[inline]
    fn add(p: &mut [u32; 16], q: &[u32; 16]) {
        unsafe { syscall_bn254_add(p, q) };
    }

    #[inline]
    fn double(p: &mut [u32; 16]) {
        unsafe { syscall_bn254_double(p) };
    }

    #[inline]
    fn mul(a: &[u32; 8], b: &[u32; 8]) -> [u32; 8] {
        let mut out = *a;
        let mut factor_and_modulus = [0u32; 16];
        factor_and_modulus[..8].copy_from_slice(b);
        factor_and_modulus[8..].copy_from_slice(&Self::P);
        unsafe { syscall_uint256_mulmod(&mut out, factor_and_modulus.as_ptr().cast()) };
        out
    }
}

/// The curve of BLS12-381 that holds G1, a subgroup of odd index.
pub struct Bls12381;

impl Curve<12, 24> for Bls12381 {
    const P: [u32; 12] = [
        0xffffaaab, 0xb9feffff, 0xb153ffff, 0x1eabfffe, 0xf6b0f624, 0x6730d2a0, 0xf38512bf,
        0x64774b84, 0x434bacd7, 0x4b1ba7b6, 0x397fe69a, 0x1a0111ea,
    ];
    const B: u32 = 4;

    #[inline]
    fn add(p: &mut [u32; 24], q: &[u32; 24]) {
        unsafe { syscall_bls12381_add(p, q) };
    }

    #[inline]
    fn double(p: &mut [u32; 24]) {
        unsafe { syscall_bls12381_double(p) };
    }

    #[inline]
    fn mul(a: &[u32; 12], b: &[u32; 12]) -> [u32; 12] {
        let mut out = *a;
        unsafe { syscall_bls12381_fp_mulmod(out.as_mut_ptr(), b.as_ptr()) };
        out
    }
}

impl Bls12381 {
    /// A cube root of unity `β` mod `p`: `(β·x, y) = −u²·(x, y)` on G1, `u` the parameter of
    /// the curve.
    const BETA: [u32; 12] = [
        0xfffefffe, 0x2e01ffff, 0x620a0002, 0xde17d813, 0xe6f89688, 0xddb3a93b, 0x6a0f77ea,
        0xba69c607, 0xdf76ce51, 0x5f19672f, 0, 0,
    ];
    /// `|u|`.
    const U: u64 = 0xd201_0000_0001_0000;

    /// Whether a point of the curve is in G1: `(β·x, y) = −u²·P` holds for the points of G1
    /// and no others (Scott, eprint 2021/1130, and El Housni et al., eprint 2022/352).
    pub fn in_subgroup(p: &[u32; 24]) -> bool {
        let mut q = Point::<Self, 12, 24>::from(p);
        for _ in 0..2 {
            let base = q.clone();
            for bit in (0..63).rev() {
                q.double();
                if Self::U >> bit & 1 != 0 {
                    q.add(&base);
                }
            }
        }
        if q.infinity {
            return false;
        }
        q.negate();
        let (x, y) = split::<12, 24>(p);
        let (qx, qy) = split::<12, 24>(&q.xy);
        *qy == *y && *qx == Self::mul(x, &Self::BETA)
    }
}

#[inline]
fn split<const L: usize, const N: usize>(p: &[u32; N]) -> (&[u32; L], &[u32; L]) {
    let (x, y) = p.split_at(L);
    (x.try_into().expect("x"), y.try_into().expect("y"))
}

/// A point or the identity.
pub struct Point<C, const L: usize, const N: usize> {
    pub xy: [u32; N],
    pub infinity: bool,
    curve: core::marker::PhantomData<C>,
}

impl<C, const L: usize, const N: usize> Clone for Point<C, L, N> {
    #[inline]
    fn clone(&self) -> Self {
        Self { xy: self.xy, infinity: self.infinity, curve: self.curve }
    }
}

impl<C, const L: usize, const N: usize> From<&[u32; N]> for Point<C, L, N> {
    #[inline]
    fn from(xy: &[u32; N]) -> Self {
        Self { xy: *xy, infinity: false, curve: core::marker::PhantomData }
    }
}

impl<C: Curve<L, N>, const L: usize, const N: usize> Point<C, L, N> {
    pub const IDENTITY: Self =
        Self { xy: [0; N], infinity: true, curve: core::marker::PhantomData };

    /// The point `(x, y)` of `L` big-endian words each, `(0, 0)` being the identity.
    pub fn decode(
        x: &[u8],
        y: &[u8],
        not_canonical: PrecompileError,
        not_on_curve: PrecompileError,
    ) -> Result<Self, PrecompileError> {
        let mut xy = [0; N];
        words(x, &mut xy[..L]);
        words(y, &mut xy[L..]);
        let (x, y) = split::<L, N>(&xy);
        if !less(x, &C::P) || !less(y, &C::P) {
            return Err(not_canonical);
        }
        if xy == [0; N] {
            return Ok(Self::IDENTITY);
        }
        let x3b = add_word(&C::mul(&C::mul(x, x), x), C::B, &C::P);
        if C::mul(y, y) != x3b {
            return Err(not_on_curve);
        }
        Ok(Self::from(&xy))
    }

    /// Writes `x || y` big-endian, zeros for the identity.
    pub fn encode(&self, out: &mut [u8]) {
        if self.infinity {
            out.fill(0);
            return;
        }
        for (coordinate, bytes) in self.xy.chunks_exact(L).zip(out.chunks_exact_mut(4 * L)) {
            for (word, bytes) in coordinate.iter().rev().zip(bytes.chunks_exact_mut(4)) {
                bytes.copy_from_slice(&word.to_be_bytes());
            }
        }
    }

    pub fn double(&mut self) {
        if !self.infinity {
            C::double(&mut self.xy);
        }
    }

    pub fn add(&mut self, other: &Self) {
        if other.infinity {
            return;
        }
        if self.infinity {
            *self = other.clone();
            return;
        }
        if self.xy[0] == other.xy[0] && self.xy[1..L] == other.xy[1..L] {
            if self.xy[L..] == other.xy[L..] {
                self.double();
            } else {
                self.infinity = true;
            }
            return;
        }
        C::add(&mut self.xy, &other.xy);
    }

    /// Negates; neither curve has a point of `y = 0`.
    pub fn negate(&mut self) {
        let mut borrow = 0;
        for (y, p) in self.xy[L..].iter_mut().zip(&C::P) {
            let (d, b0) = p.overflowing_sub(*y);
            let (d, b1) = d.overflowing_sub(borrow);
            *y = d;
            borrow = (b0 | b1) as u32;
        }
    }

    /// `Σ kᵢ·Pᵢ` for 256-bit `kᵢ` of little-endian words, as one run of doublings.
    ///
    /// A scalar is written in digits that are 0 or odd and of absolute value below 16, at least
    /// four zeros between two others (the width-5 non-adjacent form), and a point goes in as
    /// its odd multiples up to 15.
    pub fn sum_of_products(terms: &[(Self, [u32; 8])]) -> Self {
        let mut digits = vec![[0i8; 257]; terms.len()];
        let mut multiples = Vec::with_capacity(8 * terms.len());
        let mut top = 0;
        for ((point, scalar), digits) in terms.iter().zip(&mut digits) {
            top = top.max(non_adjacent_form(scalar, digits));
            let mut twice = point.clone();
            twice.double();
            let mut multiple = point.clone();
            for _ in 0..7 {
                multiples.push(multiple.clone());
                multiple.add(&twice);
            }
            multiples.push(multiple);
        }

        let mut sum = Self::IDENTITY;
        for i in (0..top).rev() {
            sum.double();
            for (digits, multiples) in digits.iter().zip(multiples.chunks_exact(8)) {
                let digit = digits[i];
                if digit > 0 {
                    sum.add(&multiples[digit as usize / 2]);
                } else if digit < 0 {
                    let mut minus = multiples[digit.unsigned_abs() as usize / 2].clone();
                    minus.negate();
                    sum.add(&minus);
                }
            }
        }
        sum
    }
}

/// Writes the width-5 non-adjacent form of `scalar` into zeroed `digits` and returns its length.
fn non_adjacent_form(scalar: &[u32; 8], digits: &mut [i8; 257]) -> usize {
    let bits = |at: usize| {
        let (word, shift) = (at / 32, at % 32);
        let low = scalar.get(word).map_or(0, |w| *w as u64);
        let high = scalar.get(word + 1).map_or(0, |w| *w as u64);
        ((low | high << 32) >> shift) as u32 & 31
    };
    let (mut at, mut carry, mut top) = (0, 0, 0);
    while at < 257 {
        let window = bits(at) + carry;
        if window & 1 == 0 {
            at += 1;
            continue;
        }
        let window = window & 31;
        carry = (window >= 16) as u32;
        digits[at] = window as i8 - 32 * carry as i8;
        top = at + 1;
        at += 5;
    }
    top
}

/// The little-endian words of a big-endian number.
#[inline]
pub fn words(be: &[u8], out: &mut [u32]) {
    for (bytes, word) in be.rchunks_exact(4).zip(out) {
        *word = u32::from_be_bytes(bytes.try_into().expect("4 bytes"));
    }
}

#[inline]
fn less<const L: usize>(a: &[u32; L], b: &[u32; L]) -> bool {
    for (a, b) in a.iter().zip(b).rev() {
        if a != b {
            return a < b;
        }
    }
    false
}

/// `(a + b) mod p` for `a < p` and a `p` far above `b`.
fn add_word<const L: usize>(a: &[u32; L], b: u32, p: &[u32; L]) -> [u32; L] {
    let mut out = *a;
    let mut carry = b;
    for word in &mut out {
        let (sum, overflow) = word.overflowing_add(carry);
        *word = sum;
        carry = overflow as u32;
    }
    if !less(&out, p) {
        let mut borrow = 0;
        for (word, p) in out.iter_mut().zip(p) {
            let (d, b0) = word.overflowing_sub(*p);
            let (d, b1) = d.overflowing_sub(borrow);
            *word = d;
            borrow = (b0 | b1) as u32;
        }
    }
    out
}
