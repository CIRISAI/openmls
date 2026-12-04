//! Suite 0xF04D and signature scheme 0xFE4D: code points, wire encoding, and
//! the mapping functions. 0xF04D is 0x004D with only the leaf signature
//! scheme changed; 0x004D's own mappings must not move.

use openmls_traits::types::{
    AeadType, Ciphersuite, HashType, HpkeAeadType, HpkeKdfType, HpkeKemType, SignatureScheme,
};
use tls_codec::{Deserialize, Serialize};

const F04D: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_MLDSA65ED25519;
const X04D: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;

#[test]
fn code_points() {
    assert_eq!(SignatureScheme::MLDSA65_ED25519 as u16, 0xFE4D);
    assert_eq!(u16::from(F04D), 0xF04D);
    assert_eq!(
        SignatureScheme::try_from(0xFE4Du16),
        Ok(SignatureScheme::MLDSA65_ED25519)
    );
    assert_eq!(Ciphersuite::try_from(0xF04Du16).unwrap(), F04D);
    // Neighbours stay refused.
    assert!(SignatureScheme::try_from(0xFE4Cu16).is_err());
    assert!(Ciphersuite::try_from(0xF04Cu16).is_err());
}

#[test]
fn wire_round_trip() {
    let s = SignatureScheme::MLDSA65_ED25519
        .tls_serialize_detached()
        .unwrap();
    assert_eq!(s, vec![0xFE, 0x4D]);
    assert_eq!(
        SignatureScheme::tls_deserialize_exact(&s).unwrap(),
        SignatureScheme::MLDSA65_ED25519
    );
    let c = F04D.tls_serialize_detached().unwrap();
    assert_eq!(c, vec![0xF0, 0x4D]);
    assert_eq!(Ciphersuite::tls_deserialize_exact(&c).unwrap(), F04D);
    // 0x004D encodes as before.
    assert_eq!(X04D.tls_serialize_detached().unwrap(), vec![0x00, 0x4D]);
    assert_eq!(
        SignatureScheme::ED25519.tls_serialize_detached().unwrap(),
        vec![0x08, 0x07]
    );
}

#[test]
fn f04d_is_004d_but_the_signature() {
    assert_eq!(F04D.signature_algorithm(), SignatureScheme::MLDSA65_ED25519);
    assert_eq!(X04D.signature_algorithm(), SignatureScheme::ED25519);

    for cs in [F04D, X04D] {
        assert_eq!(cs.hash_algorithm(), HashType::Sha2_256);
        assert_eq!(cs.aead_algorithm(), AeadType::ChaCha20Poly1305);
        assert_eq!(cs.hpke_kem_algorithm(), HpkeKemType::XWingKemDraft6);
        assert_eq!(cs.hpke_kdf_algorithm(), HpkeKdfType::HkdfSha256);
        assert_eq!(cs.hpke_aead_algorithm(), HpkeAeadType::ChaCha20Poly1305);
    }
    let (f, x) = (F04D.hpke_config(), X04D.hpke_config());
    assert_eq!((f.0, f.1, f.2), (x.0, x.1, x.2));
    assert_eq!(F04D.hash_length(), X04D.hash_length());
    assert_eq!(F04D.mac_length(), X04D.mac_length());
    assert_eq!(F04D.aead_key_length(), X04D.aead_key_length());
    assert_eq!(F04D.aead_nonce_length(), X04D.aead_nonce_length());
}
