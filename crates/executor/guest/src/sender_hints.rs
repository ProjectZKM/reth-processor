//! The hints the guest checks the senders of a block and its `ecrecover` calls with
//! ([`crate::senders`]), computed by the host and written as the last buffer of the guest's
//! input.
//!
//! Per transaction, in block order, then per call of the precompile, in the order the block
//! makes them, 33 little-endian words: a flag (1 when the rest holds a
//! hint, 0 when the signature does not recover), then `Qx`, `Qy` of the recovered key, the `y`
//! of the point `R` with x-coordinate `r` and the signature's y-parity, and `s⁻¹ mod n`, each as
//! eight little-endian words. The guest trusts none of it: a wrong hint sends the transaction
//! through the usual recovery, and for a call it halts the guest.

use alloy_primitives::{Signature, B256};
use k256::{
    ecdsa::{RecoveryId, Signature as EcdsaSignature, VerifyingKey},
    elliptic_curve::{
        ff::PrimeField, point::DecompressPoint, sec1::ToEncodedPoint, subtle::Choice,
    },
    AffinePoint, FieldBytes, Scalar,
};

/// The words of a hint per signature.
pub const HINT_WORDS: usize = 33;

/// Big-endian bytes as little-endian words, into `out`.
fn put_be(out: &mut [u32], be: &FieldBytes) {
    for (i, word) in out.iter_mut().enumerate() {
        *word =
            u32::from_be_bytes([be[28 - 4 * i], be[29 - 4 * i], be[30 - 4 * i], be[31 - 4 * i]]);
    }
}

/// The hint of one signature over the message hash `hash`, if it recovers.
///
/// k256 takes only the lower of `s` and `n − s`: `(r, n − s)` with the other parity has the same
/// key.
fn hint(signature: &Signature, hash: &B256) -> Option<[u32; HINT_WORDS]> {
    let r: FieldBytes = signature.r().to_be_bytes::<32>().into();
    let s: FieldBytes = signature.s().to_be_bytes::<32>().into();
    let parity = signature.v();
    let sig = EcdsaSignature::from_scalars(r, s).ok()?;
    let (low, low_parity) = sig.normalize_s().map_or((sig, parity), |low| (low, !parity));
    let id = RecoveryId::new(low_parity, false);
    let key = VerifyingKey::recover_from_prehash(&hash.0, &low, id).ok()?;
    let q = key.as_affine().to_encoded_point(false);
    let big_r =
        Option::<AffinePoint>::from(AffinePoint::decompress(&r, Choice::from(parity as u8)))?;
    let big_r = big_r.to_encoded_point(false);
    let w = Option::<Scalar>::from(Option::<Scalar>::from(Scalar::from_repr(s))?.invert())?;
    let mut words = [0u32; HINT_WORDS];
    words[0] = 1;
    put_be(&mut words[1..9], q.x()?);
    put_be(&mut words[9..17], q.y()?);
    put_be(&mut words[17..25], big_r.y()?);
    put_be(&mut words[25..33], &w.to_bytes());
    Some(words)
}

/// The hints for these signatures and message hashes.
pub fn sender_hints<'a>(signatures: impl IntoIterator<Item = (&'a Signature, B256)>) -> Vec<u8> {
    signatures
        .into_iter()
        .flat_map(|(signature, hash)| hint(signature, &hash).unwrap_or([0; HINT_WORDS]))
        .flat_map(u32::to_le_bytes)
        .collect()
}

#[cfg(not(target_os = "zkvm"))]
thread_local! {
    /// The hints of the calls recorded on this thread, while it records.
    static CALLS: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

/// The result of `run` and the hints of the `ecrecover` calls that it makes on this thread
/// through [`recorded_ecrecover`], in their order.
#[cfg(not(target_os = "zkvm"))]
pub fn recording_calls<T>(run: impl FnOnce() -> T) -> (T, Vec<u8>) {
    CALLS.set(Some(vec![]));
    let result = run();
    (result, CALLS.take().unwrap_or_default())
}

/// The `ecrecover` precompile's recovery on the host, by revm's default provider, with the hint
/// of the call recorded if this thread records.
#[cfg(not(target_os = "zkvm"))]
pub fn recorded_ecrecover(
    signature: &[u8; 64],
    recovery_id: u8,
    hash: &[u8; 32],
) -> Result<[u8; 32], revm::precompile::PrecompileError> {
    use revm::precompile::{Crypto, DefaultCrypto};
    CALLS.with_borrow_mut(|calls| {
        if let Some(calls) = calls {
            let signature = Signature::from_bytes_and_parity(signature, recovery_id == 1);
            calls.extend(sender_hints([(&signature, B256::from(*hash))]));
        }
    });
    DefaultCrypto.secp256k1_ecrecover(signature, recovery_id, hash)
}
