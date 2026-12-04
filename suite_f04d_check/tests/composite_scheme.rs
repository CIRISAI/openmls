//! Signature scheme 0xFE4D (composite ML-DSA-65 + Ed25519) in the libcrux
//! provider: known answers, tampering with either half, wrong lengths, and
//! cross-scheme refusals. The composite itself is ciris-crypto's; these tests
//! check the provider hands it the right bytes and maps its refusals.

use ciris_crypto::composite::{CompositeSigningKey, MLDSA65_SIG_LEN};
use openmls_libcrux_crypto::CryptoProvider;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    types::{CryptoError, SignatureScheme},
};

const FE4D: SignatureScheme = SignatureScheme::MLDSA65_ED25519;
const PK_LEN: usize = 1984;
const SIG_LEN: usize = 3373;

fn crypto() -> CryptoProvider {
    CryptoProvider::new().unwrap()
}

/// A fixed key for the tamper and length tests: ML-DSA seed `[7; 32]`,
/// Ed25519 seed `[9; 32]` (ciris-crypto's own test seeds).
fn kat_sk() -> Vec<u8> {
    let mut sk = vec![7u8; 32];
    sk.extend_from_slice(&[9u8; 32]);
    sk
}

/// Message for the tamper and length tests (shaped like an MLS label).
const KAT_MSG: &[u8] = b"MLS 1.0 KAT";

/// RFC 10073 Appendix E known answer for id-MLDSA65-Ed25519-SHA512: `pk`,
/// `sk` (`mldsaSeed || ed25519Seed`), `m`, `s` (empty context) and
/// `sWithContext`. The file is the one ciris-crypto v23.13.0 replays
/// (`ciris-crypto/tests/vectors/composite/mldsa65_ed25519_draft_kats.json`,
/// copied byte for byte, SHA-256
/// 7dc03ce5e7da7d54c2e1616593bce53ff4a09b0cb52b787a0a6061a22eb102f3). Its
/// `lamps_19` entry is labelled draft-ietf-lamps-pq-composite-sigs-19
/// Appendix E; those are the same bytes as RFC 10073 Appendix E (checked
/// against the published RFC text by the crate's owner).
const VECTORS: &str = include_str!("vectors/mldsa65_ed25519_draft_kats.json");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Lamps {
    sk: Vec<u8>,
    pk: Vec<u8>,
    m: Vec<u8>,
    s: Vec<u8>,
    s_with_context: Vec<u8>,
}

fn lamps() -> Lamps {
    let v: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let l = &v["lamps_19"];
    let h = |k: &str| unhex(l[k].as_str().unwrap());
    Lamps {
        sk: h("sk_hex"),
        pk: h("pk_hex"),
        m: h("m_hex"),
        s: h("s_hex"),
        s_with_context: h("s_with_context_hex"),
    }
}

#[test]
fn rfc_known_answer() {
    let c = crypto();
    let l = lamps();
    assert_eq!(l.sk.len(), 64);
    assert_eq!(l.pk.len(), PK_LEN);
    assert_eq!(l.s.len(), SIG_LEN);

    // Key: the vector's private key (mldsaSeed || ed25519Seed) derives the
    // vector's public key; the provider's key format is that private key.
    let direct = CompositeSigningKey::from_bytes(&l.sk).unwrap();
    assert_eq!(direct.public_key().as_bytes().as_slice(), l.pk.as_slice());

    // The published signature verifies through the provider.
    c.verify_signature(FE4D, &l.m, &l.pk, &l.s).unwrap();
    // Signed with a non-empty composite context: the provider always uses
    // the empty one, so it is refused.
    assert_eq!(
        c.verify_signature(FE4D, &l.m, &l.pk, &l.s_with_context),
        Err(CryptoError::InvalidSignature)
    );
    // Either half of the published signature altered.
    for i in [0, MLDSA65_SIG_LEN - 1, MLDSA65_SIG_LEN, SIG_LEN - 1] {
        let mut bad = l.s.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            c.verify_signature(FE4D, &l.m, &l.pk, &bad),
            Err(CryptoError::InvalidSignature),
            "byte {i}"
        );
    }

    // Signing from the vector's seed. Ed25519 is deterministic, so our
    // Ed25519 half equals the vector's byte for byte (this also pins M').
    // ML-DSA halves are not compared (the vector's is hedged); the whole
    // signature must verify under the vector's key.
    let ours = c.sign(FE4D, &l.m, &l.sk).unwrap();
    assert_eq!(ours.len(), SIG_LEN);
    assert_eq!(&ours[MLDSA65_SIG_LEN..], &l.s[MLDSA65_SIG_LEN..]);
    c.verify_signature(FE4D, &l.m, &l.pk, &ours).unwrap();
}

/// Second check, separate from the published answer: the provider and
/// ciris-crypto agree, for the vector's key and for a fixed key. No whole
/// signatures are compared: each side's signature verifies under the other,
/// the Ed25519 halves (deterministic) are equal, and the public keys match.
#[test]
fn provider_equals_ciris_crypto() {
    let c = crypto();
    let l = lamps();
    for (sk, msg) in [(l.sk.clone(), l.m.clone()), (kat_sk(), KAT_MSG.to_vec())] {
        let direct = CompositeSigningKey::from_bytes(&sk).unwrap();
        let pk = direct.public_key().as_bytes().to_vec();
        // Public key bytes: the provider's key generation format derives the same key.
        assert_eq!(pk.len(), PK_LEN);
        let ours = c.sign(FE4D, &msg, &sk).unwrap();
        let theirs = direct.sign(&msg).unwrap();
        // The provider's signature verifies under ciris-crypto ...
        direct.public_key().verify(&msg, &ours).unwrap();
        // ... and ciris-crypto's under the provider.
        c.verify_signature(FE4D, &msg, &pk, &theirs).unwrap();
        // Ed25519 halves equal.
        assert_eq!(&ours[MLDSA65_SIG_LEN..], &theirs[MLDSA65_SIG_LEN..]);
    }
    // A key from the provider's own generation: same public key both ways.
    let (sk, pk) = c.signature_key_gen(FE4D).unwrap();
    assert_eq!(
        CompositeSigningKey::from_bytes(&sk)
            .unwrap()
            .public_key()
            .as_bytes()
            .as_slice(),
        pk.as_slice()
    );
}

/// Records a property of Verify's signer at this pin, not of the suite:
/// ciris-crypto v23.13.0 signs ML-DSA-65 deterministically
/// (`sign_deterministic`), so two signatures over the same message are equal.
/// The suite does not rely on it. If Verify moves to hedged signing this test
/// fails by design and is then deleted; nothing else changes.
#[test]
fn verify_signer_is_deterministic_at_this_pin() {
    let c = crypto();
    let sk = kat_sk();
    assert_eq!(
        c.sign(FE4D, KAT_MSG, &sk).unwrap(),
        c.sign(FE4D, KAT_MSG, &sk).unwrap()
    );
    assert_eq!(
        c.sign(FE4D, KAT_MSG, &sk).unwrap(),
        CompositeSigningKey::from_bytes(&sk)
            .unwrap()
            .sign(KAT_MSG)
            .unwrap()
    );
}

#[test]
fn key_gen_sign_verify() {
    let c = crypto();
    let (sk, pk) = c.signature_key_gen(FE4D).unwrap();
    assert_eq!(sk.len(), 64);
    assert_eq!(pk.len(), PK_LEN);
    // The public key is the one the seeds derive.
    assert_eq!(
        CompositeSigningKey::from_bytes(&sk)
            .unwrap()
            .public_key()
            .as_bytes()
            .as_slice(),
        pk.as_slice()
    );
    let sig = c.sign(FE4D, b"payload", &sk).unwrap();
    c.verify_signature(FE4D, b"payload", &pk, &sig).unwrap();
    assert_eq!(
        c.verify_signature(FE4D, b"payloae", &pk, &sig),
        Err(CryptoError::InvalidSignature)
    );
    // Two fresh keys differ.
    let (sk2, _) = c.signature_key_gen(FE4D).unwrap();
    assert_ne!(sk, sk2);
}

#[test]
fn either_half_altered_is_refused() {
    let c = crypto();
    let sk = kat_sk();
    let pk = CompositeSigningKey::from_bytes(&sk)
        .unwrap()
        .public_key()
        .as_bytes()
        .to_vec();
    let sig = c.sign(FE4D, KAT_MSG, &sk).unwrap();
    // ML-DSA half: first and last byte; Ed25519 half: first and last byte.
    for i in [0, MLDSA65_SIG_LEN - 1, MLDSA65_SIG_LEN, SIG_LEN - 1] {
        let mut bad = sig.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            c.verify_signature(FE4D, KAT_MSG, &pk, &bad),
            Err(CryptoError::InvalidSignature),
            "byte {i}"
        );
    }
    // Ed25519 half replaced by a valid Ed25519 signature by the same key over
    // the raw message (not the composite representative).
    let ed = c
        .sign(SignatureScheme::ED25519, KAT_MSG, &[9u8; 32])
        .unwrap();
    let mut spliced = sig[..MLDSA65_SIG_LEN].to_vec();
    spliced.extend_from_slice(&ed);
    assert_eq!(
        c.verify_signature(FE4D, KAT_MSG, &pk, &spliced),
        Err(CryptoError::InvalidSignature)
    );
    // ML-DSA half from another key over the same message.
    let other = c.sign(FE4D, KAT_MSG, &[3u8; 64]).unwrap();
    let mut mixed = other[..MLDSA65_SIG_LEN].to_vec();
    mixed.extend_from_slice(&sig[MLDSA65_SIG_LEN..]);
    assert_eq!(
        c.verify_signature(FE4D, KAT_MSG, &pk, &mixed),
        Err(CryptoError::InvalidSignature)
    );
    // Either half's public key altered.
    for i in [0, PK_LEN - 33, PK_LEN - 32, PK_LEN - 1] {
        let mut bad_pk = pk.clone();
        bad_pk[i] ^= 0x01;
        assert!(
            c.verify_signature(FE4D, KAT_MSG, &bad_pk, &sig).is_err(),
            "pk byte {i}"
        );
    }
}

#[test]
fn wrong_lengths_are_refused() {
    let c = crypto();
    let sk = kat_sk();
    let pk = CompositeSigningKey::from_bytes(&sk)
        .unwrap()
        .public_key()
        .as_bytes()
        .to_vec();
    let sig = c.sign(FE4D, KAT_MSG, &sk).unwrap();

    for n in [SIG_LEN - 1, SIG_LEN + 1, 64, 0] {
        let mut s = sig.clone();
        s.resize(n, 0);
        assert_eq!(
            c.verify_signature(FE4D, KAT_MSG, &pk, &s),
            Err(CryptoError::InvalidLength),
            "signature of {n} bytes"
        );
    }
    for n in [PK_LEN - 1, PK_LEN + 1, 32, 0] {
        let mut k = pk.clone();
        k.resize(n, 0);
        assert_eq!(
            c.verify_signature(FE4D, KAT_MSG, &k, &sig),
            Err(CryptoError::InvalidLength),
            "public key of {n} bytes"
        );
    }
    for n in [32, 63, 65, 0] {
        let mut k = sk.clone();
        k.resize(n, 0);
        assert_eq!(
            c.sign(FE4D, KAT_MSG, &k),
            Err(CryptoError::InvalidLength),
            "private key of {n} bytes"
        );
    }
}

#[test]
fn schemes_do_not_cross() {
    let c = crypto();
    let sk = kat_sk();
    let pk = CompositeSigningKey::from_bytes(&sk)
        .unwrap()
        .public_key()
        .as_bytes()
        .to_vec();
    let sig = c.sign(FE4D, KAT_MSG, &sk).unwrap();
    // A composite signature and key presented as Ed25519.
    assert!(c
        .verify_signature(SignatureScheme::ED25519, KAT_MSG, &pk, &sig)
        .is_err());
    // An Ed25519 key and signature presented as the composite.
    let (ed_sk, ed_pk) = c.signature_key_gen(SignatureScheme::ED25519).unwrap();
    let ed_sig = c.sign(SignatureScheme::ED25519, KAT_MSG, &ed_sk).unwrap();
    assert_eq!(
        c.verify_signature(FE4D, KAT_MSG, &ed_pk, &ed_sig),
        Err(CryptoError::InvalidLength)
    );
    assert_eq!(
        c.sign(FE4D, KAT_MSG, &ed_sk),
        Err(CryptoError::InvalidLength)
    );
    // Ed25519 unchanged by the new arm.
    c.verify_signature(SignatureScheme::ED25519, KAT_MSG, &ed_pk, &ed_sig)
        .unwrap();
    assert_eq!(ed_pk.len(), 32);
    assert_eq!(ed_sig.len(), 64);
    // Other schemes still refused.
    assert_eq!(
        c.signature_key_gen(SignatureScheme::ED448),
        Err(CryptoError::UnsupportedSignatureScheme)
    );
}
