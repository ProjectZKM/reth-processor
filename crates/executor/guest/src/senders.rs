//! The senders of a block's transactions, checked together, and the `ecrecover` calls the
//! transactions make, checked together at the end.
//!
//! The usual recovery takes every signature on its own: `Q = r⁻¹·(s·R − z·G)`, a two-point
//! scalar multiplication per transaction. Here the public keys `Qᵢ` come in as hints, the last
//! buffer of the input that the host computes ([`crate::sender_hints`]), and the guest checks
//! all of them at once. With `w = s⁻¹ mod n`, a key is
//! the recovered one exactly when
//!
//! ```text
//!   Rᵢ = (zᵢ·wᵢ)·G + (rᵢ·wᵢ)·Qᵢ
//! ```
//!
//! for the point `Rᵢ` of x-coordinate `rᵢ` and y-parity `vᵢ`. The guest takes random 128-bit
//! weights `aᵢ` from a hash of every signature, message hash and hinted key, and checks
//!
//! ```text
//!   Σ aᵢ·Rᵢ − (Σ aᵢ·zᵢ·wᵢ)·G − Σ (aᵢ·rᵢ·wᵢ)·Qᵢ = O
//! ```
//!
//! with one multi-scalar multiplication (Pippenger's buckets, the 256-bit scalars split by the
//! GLV endomorphism). If any one of the equations fails, the sum is the identity with
//! probability at most `2⁻¹²⁸` over the weights. The group has prime order, and every point is
//! checked on the curve and in canonical form before it enters the sum.
//!
//! A transaction whose signature the fast path does not take (no hint, `r` or `s` out of range,
//! a high `s`, a hint that fails its checks) and every transaction of a block whose sum is not
//! the identity go through the usual recovery, so the result, error or address, is always the
//! one it gives, whatever the hints are. A block with transactions needs the hint buffer in
//! the input: the guest reads it, and reading past the end of the input halts the program.
//!
//! The same hints and the same check serve the `ecrecover` precompile ([`ecrecover`]).  A call
//! is answered from its hint at once and the equations of all the calls are checked together
//! when the block has run ([`check_recoveries`]), in reverted frames too: every call that was
//! answered so is in the batch.  The guest halts if the check fails, so it never commits to a
//! block that ran with a wrong answer.

use std::cell::RefCell;

use alloy_primitives::{Address, Signature, B256, U256};
use zkm_lib::{
    keccak256::keccak256, syscall_secp256k1_add, syscall_secp256k1_double, syscall_uint256_mulmod,
};

/// A 256-bit integer as eight little-endian words.
type Words = [u32; 8];

/// The field modulus `p`.
const FIELD: Words = [
    0xfffffc2f, 0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
];
/// The group order `n`.
const ORDER: Words = [
    0xd0364141, 0xbfd25e8c, 0xaf48a03b, 0xbaaedce6, 0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff,
];
/// `⌊n / 2⌋`, the largest `s` that EIP-2 allows.
const HALF_ORDER: Words = [
    0x681b20a0, 0xdfe92f46, 0x57a4501d, 0x5d576e73, 0xffffffff, 0xffffffff, 0xffffffff, 0x7fffffff,
];
/// `β`, a cube root of unity mod `p`: `φ(x, y) = (β·x, y) = λ·(x, y)`.
const BETA: Words = [
    0x719501ee, 0xc1396c28, 0x12f58995, 0x9cf04975, 0xac3434e9, 0x6e64479e, 0x657c0710, 0x7ae96a2b,
];
/// `−λ mod n`.
const MINUS_LAMBDA: Words = [
    0xb51283cf, 0xe0cfc810, 0x8ec739c2, 0xa880b9fc, 0x77ed9ba4, 0x5ad9e3fd, 0x3fa3cf1f, 0xac9c52b3,
];
/// `−b₁ mod n` of the short lattice basis.
const MINUS_B1: Words = [
    0x0abfe4c3, 0x6f547fa9, 0x010e8828, 0xe4437ed6, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
];
/// `−b₂ mod n` of the short lattice basis.
const MINUS_B2: Words = [
    0x3db1562c, 0xd765cda8, 0x0774346d, 0x8a280ac5, 0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff,
];
/// `g₁ = ⌊2³⁸⁴·b₂ / n⌉`.
const G1: Words = [
    0x45dbb031, 0xe893209a, 0x71e8ca7f, 0x3daa8a14, 0x9284eb15, 0xe86c90e4, 0xa7d46bcd, 0x3086d221,
];
/// `g₂ = ⌊2³⁸⁴·(−b₁) / n⌉`.
const G2: Words = [
    0x8ac47f71, 0x1571b4ae, 0x9df506c6, 0x221208ac, 0x0abfe4c4, 0x6f547fa9, 0x010e8828, 0xe4437ed6,
];
/// The generator `G`, `x` then `y`.
const GENERATOR: [u32; 16] = [
    385357720, 1509065051, 768485593, 43777243, 3464956679, 1436574357, 4191992748, 2042521214,
    4212184248, 2621952143, 2793755673, 4246189128, 235997352, 1571093500, 648266853, 1211816567,
];
/// `b = 7` of the curve `y² = x³ + 7`.
const SEVEN: Words = [7, 0, 0, 0, 0, 0, 0, 0];
/// One.
const ONE: Words = [1, 0, 0, 0, 0, 0, 0, 0];

use crate::sender_hints::HINT_WORDS;

/// `a·b mod m` with the uint256 precompile, which reads `b` and then `m`.
fn mulmod(a: &Words, b: &Words, m: &Words) -> Words {
    let mut x = *a;
    let mut bm = [0u32; 16];
    bm[..8].copy_from_slice(b);
    bm[8..].copy_from_slice(m);
    unsafe { syscall_uint256_mulmod(&mut x, bm.as_ptr().cast()) };
    x
}

/// `a < b`.
fn lt(a: &Words, b: &Words) -> bool {
    for i in (0..8).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// `a = b`.
fn eq(a: &Words, b: &Words) -> bool {
    a[0] == b[0] && a[1..] == b[1..]
}

/// `a = 0`.
fn is_zero(a: &Words) -> bool {
    a.iter().fold(0, |acc, &w| acc | w) == 0
}

/// `a − b` (wrapping).
fn sub(a: &Words, b: &Words) -> Words {
    let mut out = [0u32; 8];
    let mut borrow = 0u64;
    for i in 0..8 {
        let d = (a[i] as u64).wrapping_sub(b[i] as u64).wrapping_sub(borrow);
        out[i] = d as u32;
        borrow = (d >> 63) & 1;
    }
    out
}

/// `a + b mod m` for `a, b < m`.
fn add_mod(a: &Words, b: &Words, m: &Words) -> Words {
    let mut out = [0u32; 8];
    let mut carry = 0u64;
    for i in 0..8 {
        let s = a[i] as u64 + b[i] as u64 + carry;
        out[i] = s as u32;
        carry = s >> 32;
    }
    if carry != 0 || !lt(&out, m) {
        out = sub(&out, m);
    }
    out
}

/// `k mod n` for `k < 2²⁵⁶`.
fn reduce(k: &Words) -> Words {
    if lt(k, &ORDER) {
        *k
    } else {
        sub(k, &ORDER)
    }
}

/// `⌊k·g / 2³⁸⁴⌉`.
#[inline(always)]
fn mul_shift_384(k: &Words, g: &Words) -> Words {
    let mut t = [0u32; 16];
    for i in 0..8 {
        let mut carry = 0u64;
        for j in 0..8 {
            let cur = t[i + j] as u64 + k[i] as u64 * g[j] as u64 + carry;
            t[i + j] = cur as u32;
            carry = cur >> 32;
        }
        t[i + 8] = carry as u32;
    }
    let mut out = [0u32; 8];
    let mut carry = (t[11] >> 31) as u64;
    for w in 0..4 {
        let s = t[12 + w] as u64 + carry;
        out[w] = s as u32;
        carry = s >> 32;
    }
    out[4] = carry as u32;
    out
}

/// The half `(|r|, r < 0)` of a scalar `r mod n`.
fn signed(r: Words) -> (Words, bool) {
    if lt(&HALF_ORDER, &r) {
        (sub(&ORDER, &r), true)
    } else {
        (r, false)
    }
}

/// `k ≡ k₁ + λ·k₂ (mod n)` as signed halves `[k₁, k₂]`, as libsecp256k1's
/// `scalar_split_lambda`: the identity holds for any rounding, which only keeps the halves
/// short.
fn split(k: &Words) -> [(Words, bool); 2] {
    let k = reduce(k);
    let c1 = mul_shift_384(&k, &G1);
    let c2 = mul_shift_384(&k, &G2);
    let k2 = add_mod(&mulmod(&c1, &MINUS_B1, &ORDER), &mulmod(&c2, &MINUS_B2, &ORDER), &ORDER);
    let k1 = add_mod(&mulmod(&k2, &MINUS_LAMBDA, &ORDER), &k, &ORDER);
    [signed(k1), signed(k2)]
}

/// Big-endian bytes as little-endian words.
fn words_be(be: &[u8; 32]) -> Words {
    let mut w = [0u32; 8];
    for (i, word) in w.iter_mut().enumerate() {
        *word =
            u32::from_be_bytes([be[28 - 4 * i], be[29 - 4 * i], be[30 - 4 * i], be[31 - 4 * i]]);
    }
    w
}

/// A 256-bit number as little-endian words.
fn words_u256(v: &U256) -> Words {
    let mut w = [0u32; 8];
    for (i, limb) in v.as_limbs().iter().enumerate() {
        w[2 * i] = *limb as u32;
        w[2 * i + 1] = (*limb >> 32) as u32;
    }
    w
}

/// `y² = x³ + 7` for canonical `x, y < p`.
fn on_curve(x: &Words, y: &Words) -> bool {
    if !lt(x, &FIELD) || !lt(y, &FIELD) {
        return false;
    }
    let x3 = mulmod(&mulmod(x, x, &FIELD), x, &FIELD);
    eq(&mulmod(y, y, &FIELD), &add_mod(&reduce_field(&x3), &SEVEN, &FIELD))
}

/// `a mod p` for `a < 2²⁵⁶`.
fn reduce_field(a: &Words) -> Words {
    if lt(a, &FIELD) {
        *a
    } else {
        sub(a, &FIELD)
    }
}

/// A point of the curve, or the identity.
#[derive(Clone, Copy)]
#[repr(C, align(4))]
struct Point {
    xy: [u32; 16],
    infinity: bool,
}

impl Point {
    const IDENTITY: Self = Self { xy: [0; 16], infinity: true };

    fn affine(x: &Words, y: &Words) -> Self {
        let mut xy = [0u32; 16];
        xy[..8].copy_from_slice(x);
        xy[8..].copy_from_slice(y);
        Self { xy, infinity: false }
    }

    /// `−P`, or `φ(P)` then `−φ(P)` when asked, for an affine point.
    fn map(&self, endomorphism: bool, negate: bool) -> Self {
        let mut x = [0u32; 8];
        let mut y = [0u32; 8];
        x.copy_from_slice(&self.xy[..8]);
        y.copy_from_slice(&self.xy[8..]);
        if endomorphism {
            x = reduce_field(&mulmod(&x, &BETA, &FIELD));
        }
        if negate {
            y = sub(&FIELD, &y);
        }
        Self::affine(&x, &y)
    }

    /// `self += other`, complete: the precompile adds two points of different `x` only.
    fn add(&mut self, other: &Self) {
        if other.infinity {
            return;
        }
        if self.infinity {
            *self = *other;
            return;
        }
        if self.xy[0] == other.xy[0] && self.xy[1..8] == other.xy[1..8] {
            if self.xy[8..] == other.xy[8..] {
                self.double();
            } else {
                self.infinity = true;
            }
            return;
        }
        unsafe { syscall_secp256k1_add(&mut self.xy, &other.xy) };
    }

    fn double(&mut self) {
        if !self.infinity {
            unsafe { syscall_secp256k1_double(&mut self.xy) };
        }
    }
}

/// The number of significant bits of `a`.
fn bit_len(a: &Words) -> usize {
    (0..8).rev().find(|&i| a[i] != 0).map_or(0, |i| 32 * i + 32 - a[i].leading_zeros() as usize)
}

/// `c` bits of `k` from bit `at`, zero past the top.
fn bits_at(k: &Words, at: usize, c: usize) -> u32 {
    let (w, b) = (at / 32, at % 32);
    if w >= 8 {
        return 0;
    }
    let mut v = (k[w] >> b) as u64;
    if b + c > 32 && w + 1 < 8 {
        v |= (k[w + 1] as u64) << (32 - b);
    }
    (v & ((1u64 << c) - 1)) as u32
}

/// `Σ kⱼ·Pⱼ = O`, by Pippenger's buckets over signed `c`-bit digits.
fn msm_is_identity(points: &[Point], scalars: &[Words]) -> bool {
    let bits = scalars.iter().map(bit_len).max().unwrap_or(0);
    if bits == 0 {
        return true;
    }
    let n = points.len();
    let cost = |c: usize| (bits + c) / c * (n + (1 << c));
    let c = (2..=12).min_by_key(|&c| cost(c)).expect("a window");
    let windows = (bits + c) / c;
    let half = 1i32 << (c - 1);

    let mut digits = vec![0i16; n * windows];
    for (j, k) in scalars.iter().enumerate() {
        let mut carry = 0i32;
        for w in 0..windows {
            let mut d = bits_at(k, w * c, c) as i32 + carry;
            carry = 0;
            if d > half {
                d -= 1 << c;
                carry = 1;
            }
            digits[w * n + j] = d as i16;
        }
    }

    let negated: Vec<Point> = points.iter().map(|point| point.map(false, true)).collect();
    let mut buckets = vec![Point::IDENTITY; half as usize];
    let mut total = Point::IDENTITY;
    for w in (0..windows).rev() {
        for _ in 0..c {
            total.double();
        }
        buckets.fill(Point::IDENTITY);
        for ((point, minus), &d) in points.iter().zip(&negated).zip(&digits[w * n..(w + 1) * n]) {
            if d > 0 {
                buckets[d as usize - 1].add(point);
            } else if d < 0 {
                buckets[(-d) as usize - 1].add(minus);
            }
        }
        let mut running = Point::IDENTITY;
        let mut sum = Point::IDENTITY;
        for bucket in buckets.iter().rev() {
            running.add(bucket);
            sum.add(&running);
        }
        total.add(&sum);
    }
    total.infinity
}

/// A signature the fast path takes: `r`, `s` and the message hash mod `n` as words.
struct Candidate {
    r: Words,
    s: Words,
    z: Words,
    odd: bool,
}

impl Candidate {
    /// The signature `(r, s)` with y-parity `odd` over `hash`, if `1 ≤ r < n` and `1 ≤ s < n`.
    fn new(r: Words, s: Words, odd: bool, hash: &B256) -> Option<Self> {
        if is_zero(&r) || !lt(&r, &ORDER) || is_zero(&s) || !lt(&s, &ORDER) {
            return None;
        }
        Some(Self { r, s, z: reduce(&words_be(&hash.0)), odd })
    }

    /// The signature of a transaction, whose `s` is at most `⌊n / 2⌋`.
    fn of_transaction(signature: &Signature, hash: &B256) -> Option<Self> {
        let s = words_u256(&signature.s());
        if lt(&HALF_ORDER, &s) {
            return None;
        }
        Self::new(words_u256(&signature.r()), s, signature.v(), hash)
    }
}

/// A signature with its hint, one equation of the batch.
struct Equation {
    signature: Candidate,
    qx: Words,
    qy: Words,
    ry: Words,
    w: Words,
}

impl Equation {
    /// The equation of a signature and its hint, if the hint passes the checks it can be put
    /// to alone: `Q` and `R` canonical and on the curve, the parity of `R`, `s·w = 1`.
    fn new(signature: Candidate, hint: &[u32]) -> Option<Self> {
        if hint[0] != 1 {
            return None;
        }
        let words = |at: usize| -> Words { hint[at..at + 8].try_into().expect("8 words") };
        let (qx, qy, ry, w) = (words(1), words(9), words(17), words(25));
        let sound = on_curve(&qx, &qy) &&
            on_curve(&signature.r, &ry) &&
            (ry[0] & 1 == 1) == signature.odd &&
            lt(&w, &ORDER) &&
            eq(&mulmod(&signature.s, &w, &ORDER), &ONE);
        sound.then_some(Self { signature, qx, qy, ry, w })
    }

    /// The address of the key.
    fn address(&self) -> Address {
        address_of(&self.qx, &self.qy)
    }
}

/// The address of the key `(x, y)`.
fn address_of(x: &Words, y: &Words) -> Address {
    let mut bytes = [0u8; 64];
    for i in 0..8 {
        bytes[28 - 4 * i..32 - 4 * i].copy_from_slice(&x[i].to_be_bytes());
        bytes[60 - 4 * i..64 - 4 * i].copy_from_slice(&y[i].to_be_bytes());
    }
    Address::from_slice(&keccak256(&bytes)[12..])
}

/// Whether every equation holds: the weighted sum over all of them is the identity.
fn all_hold(equations: &[Equation]) -> bool {
    if equations.is_empty() {
        return true;
    }
    let mut transcript: Vec<u32> = Vec::with_capacity(equations.len() * 41);
    for Equation { signature, qx, qy, .. } in equations {
        transcript.extend_from_slice(&signature.z);
        transcript.extend_from_slice(&signature.r);
        transcript.extend_from_slice(&signature.s);
        transcript.push(signature.odd as u32);
        transcript.extend_from_slice(qx);
        transcript.extend_from_slice(qy);
    }
    let transcript: Vec<u8> = transcript.iter().flat_map(|w| w.to_le_bytes()).collect();
    let seed = keccak256(&transcript);
    let mut points = Vec::with_capacity(3 * equations.len() + 2);
    let mut scalars = Vec::with_capacity(3 * equations.len() + 2);
    let mut g_scalar = [0u32; 8];
    let mut weights = [0u32; 8];
    for (j, Equation { signature, qx, qy, ry, w }) in equations.iter().enumerate() {
        if j % 2 == 0 {
            let mut block = [0u8; 36];
            block[..32].copy_from_slice(&seed);
            block[32..].copy_from_slice(&((j / 2) as u32).to_le_bytes());
            weights = words_be(&keccak256(&block));
        }
        let mut a = [0u32; 8];
        a[..4].copy_from_slice(&weights[4 * (j % 2)..4 * (j % 2) + 4]);

        let u1 = mulmod(&signature.z, w, &ORDER);
        let u2 = mulmod(&signature.r, w, &ORDER);
        g_scalar = add_mod(&g_scalar, &reduce(&mulmod(&u1, &a, &ORDER)), &ORDER);

        points.push(Point::affine(&signature.r, ry));
        scalars.push(a);

        let q = Point::affine(qx, qy);
        let [(k1, n1), (k2, n2)] = split(&mulmod(&u2, &a, &ORDER));
        points.push(q.map(false, !n1));
        scalars.push(k1);
        points.push(q.map(true, !n2));
        scalars.push(k2);
    }
    let g = Point { xy: GENERATOR, infinity: false };
    let [(k1, n1), (k2, n2)] = split(&g_scalar);
    points.push(g.map(false, !n1));
    scalars.push(k1);
    points.push(g.map(true, !n2));
    scalars.push(k2);

    msm_is_identity(&points, &scalars)
}

/// The hints of the block's `ecrecover` calls and the calls answered from them so far.
#[derive(Default)]
struct Recoveries {
    hints: Vec<u32>,
    next: usize,
    answered: Vec<Equation>,
}

thread_local! {
    static RECOVERIES: RefCell<Recoveries> = RefCell::default();
}

/// Reads the hint buffer: the words of `signatures` hints for the senders, and the rest, the
/// hints of the `ecrecover` calls, which are kept for [`ecrecover`].
fn read_hints(signatures: usize) -> Option<Vec<u32>> {
    let bytes = zkm_lib::io::read_vec();
    let mut words: Vec<u32> =
        bytes.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
    if words.len() < signatures * HINT_WORDS {
        return None;
    }
    let recoveries = words.split_off(signatures * HINT_WORDS);
    RECOVERIES.with_borrow_mut(|state| state.hints = recoveries);
    Some(words)
}

/// The sender of each `(signature, message hash)`, where the batch check vouches for it; `None`
/// where the usual recovery has to decide.
pub(crate) fn recover(signatures: &[(&Signature, B256)]) -> Vec<Option<Address>> {
    let mut out = vec![None; signatures.len()];
    if signatures.is_empty() {
        return out;
    }

    let Some(hints) = read_hints(signatures.len()) else { return out };

    let mut taken = Vec::with_capacity(signatures.len());
    let mut equations = Vec::with_capacity(signatures.len());
    for (i, ((signature, hash), hint)) in
        signatures.iter().zip(hints.chunks_exact(HINT_WORDS)).enumerate()
    {
        let equation =
            Candidate::of_transaction(signature, hash).and_then(|c| Equation::new(c, hint));
        if let Some(equation) = equation {
            taken.push(i);
            equations.push(equation);
        }
    }
    if all_hold(&equations) {
        for (i, equation) in taken.iter().zip(&equations) {
            out[*i] = Some(equation.address());
        }
    }
    out
}

/// The address that the `ecrecover` precompile gives for `(r, s) = signature`, the y-parity
/// `odd` and the message hash `hash`, from the hint of this call, or `None` where the usual
/// recovery has to decide: there is no hint, or it says that the signature does not recover,
/// or it fails a check of its own.
///
/// The answer is an assumption until [`check_recoveries`] has run.  The hints are in the order
/// of the calls: one for another call has the `y` of another `R`, and fails the check of its own.
pub(crate) fn ecrecover(signature: &[u8; 64], odd: bool, hash: &[u8; 32]) -> Option<Address> {
    RECOVERIES.with_borrow_mut(|state| {
        let hint = state.hints.get(state.next..state.next + HINT_WORDS)?;
        state.next += HINT_WORDS;
        let half = |at: usize| words_be(signature[at..at + 32].try_into().expect("32 bytes"));
        let signature = Candidate::new(half(0), half(32), odd, &B256::from(*hash))?;
        let equation = Equation::new(signature, hint)?;
        let address = equation.address();
        state.answered.push(equation);
        Some(address)
    })
}

/// Checks all the answers of [`ecrecover`] together.  It has to run after the block's last
/// transaction and before anything that depends on the block is committed.
///
/// # Panics
/// Panics if one of them is wrong.  The transactions have run with it, so there is nothing to
/// fall back to, and the guest must not go on: only a host that writes wrong hints for its own
/// proof gets here.
pub(crate) fn check_recoveries() {
    let answered = RECOVERIES.take().answered;
    assert!(all_hold(&answered), "a wrong hint for an ecrecover call");
}
