//! The hints the guest checks the senders of a block with ([`crate::senders`]), computed by the
//! host and written as the second buffer of the guest's input.
//!
//! Per transaction, in block order, 33 little-endian words: a flag (1 when the rest holds a
//! hint, 0 when the signature does not recover), then `Qx`, `Qy` of the recovered key, the `y`
//! of the point `R` with x-coordinate `r` and the signature's y-parity, and `s⁻¹ mod n`, each as
//! eight little-endian words. The guest trusts none of it: a wrong hint only sends the
//! transaction through the usual recovery.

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
fn hint(signature: &Signature, hash: &B256) -> Option<[u32; HINT_WORDS]> {
    let r: FieldBytes = signature.r().to_be_bytes::<32>().into();
    let s: FieldBytes = signature.s().to_be_bytes::<32>().into();
    let parity = signature.v();
    let sig = EcdsaSignature::from_scalars(r, s).ok()?;
    let key =
        VerifyingKey::recover_from_prehash(&hash.0, &sig, RecoveryId::new(parity, false)).ok()?;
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

/// The hint buffer for the transactions with these signatures and message hashes.
pub fn sender_hints<'a>(signatures: impl IntoIterator<Item = (&'a Signature, B256)>) -> Vec<u8> {
    signatures
        .into_iter()
        .flat_map(|(signature, hash)| hint(signature, &hash).unwrap_or([0; HINT_WORDS]))
        .flat_map(u32::to_le_bytes)
        .collect()
}
