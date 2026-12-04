//! `SignatureKeyPair` under signature scheme 0xFE4D: the 64-byte seed pair and
//! the 1984-byte composite public key, signatures that verify under
//! ciris-crypto, and a storage round trip keyed by (public key, scheme).

use ciris_crypto::composite::CompositePublicKey;
use openmls_basic_credential::SignatureKeyPair;
use openmls_memory_storage::MemoryStorage;
use openmls_traits::{signatures::Signer, types::SignatureScheme};

const FE4D: SignatureScheme = SignatureScheme::MLDSA65_ED25519;

#[test]
fn composite_key_pair_signs_and_round_trips() {
    let kp = SignatureKeyPair::new(FE4D).unwrap();
    assert_eq!(kp.signature_scheme(), FE4D);
    assert_eq!(kp.public().len(), 1984);

    let sig = kp.sign(b"payload").unwrap();
    assert_eq!(sig.len(), 3373);
    let pk = CompositePublicKey::from_bytes(kp.public()).unwrap();
    pk.verify(b"payload", &sig).unwrap();
    assert!(pk.verify(b"payloae", &sig).is_err());

    let store = MemoryStorage::default();
    kp.store(&store).unwrap();
    let back = SignatureKeyPair::read(&store, kp.public(), FE4D).expect("stored under 0xFE4D");
    assert_eq!(back.public(), kp.public());
    // The reloaded key signs for the same public key (no byte equality:
    // the ML-DSA half may be hedged); its Ed25519 half is deterministic.
    let again = back.sign(b"payload").unwrap();
    pk.verify(b"payload", &again).unwrap();
    assert_eq!(&again[3309..], &sig[3309..]);
    // The storage id carries the scheme: the same bytes under Ed25519 are another key.
    assert!(SignatureKeyPair::read(&store, kp.public(), SignatureScheme::ED25519).is_none());
}

#[test]
fn ed25519_unchanged() {
    let kp = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    assert_eq!(kp.public().len(), 32);
    assert_eq!(kp.sign(b"x").unwrap().len(), 64);
}
