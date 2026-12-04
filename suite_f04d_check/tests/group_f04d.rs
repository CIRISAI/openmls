//! Suite 0xF04D end to end: a group of three under the composite leaf
//! signature (0xFE4D) is created, added to, removed from and rejoined; the
//! two suites refuse each other's KeyPackages; a leaf must list 0xF04D in its
//! capabilities (openmls's default list stays 0x004D's, byte for byte).

use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider;
use openmls_traits::{crypto::OpenMlsCrypto, OpenMlsProvider};
use tls_codec::{Deserialize as _, Serialize as _};

const F04D: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_MLDSA65ED25519;
const X04D: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;

const COMPOSITE_PK_LEN: usize = 1984;
const ED25519_PK_LEN: usize = 32;
const COMPOSITE_SIG_LEN: usize = 3373;

/// Capabilities listing the suite: a leaf whose capabilities lack the
/// group's suite is refused (validation.rs, `CiphersuiteNotInCapabilities`).
fn caps(cs: Ciphersuite) -> Capabilities {
    Capabilities::new(None, Some(&[cs]), None, None, None)
}

struct Party {
    name: &'static str,
    provider: Provider,
    signer: SignatureKeyPair,
    cwk: CredentialWithKey,
}

impl Party {
    fn new(name: &'static str, cs: Ciphersuite) -> Self {
        let provider = Provider::default();
        let signer = SignatureKeyPair::new(cs.signature_algorithm())
            .unwrap_or_else(|e| panic!("{name}: signature key for {cs:?}: {e:?}"));
        signer.store(provider.storage()).unwrap();
        let cwk = CredentialWithKey {
            credential: BasicCredential::new(name.as_bytes().to_vec()).into(),
            signature_key: signer.public().into(),
        };
        Self {
            name,
            provider,
            signer,
            cwk,
        }
    }

    fn key_package(&self, cs: Ciphersuite) -> KeyPackage {
        KeyPackage::builder()
            .leaf_node_capabilities(caps(cs))
            .build(cs, &self.provider, &self.signer, self.cwk.clone())
            .unwrap_or_else(|e| panic!("{}: key package under {cs:?}: {e:?}", self.name))
            .key_package()
            .clone()
    }

    fn create_group(&self, cs: Ciphersuite) -> MlsGroup {
        let config = create_config(cs);
        MlsGroup::new(&self.provider, &self.signer, &config, self.cwk.clone())
            .unwrap_or_else(|e| panic!("{}: create under {cs:?}: {e:?}", self.name))
    }

    fn join(&self, cs: Ciphersuite, welcome: &MlsMessageOut) -> MlsGroup {
        let welcome =
            match MlsMessageIn::tls_deserialize_exact(welcome.tls_serialize_detached().unwrap())
                .unwrap()
                .extract()
            {
                MlsMessageBodyIn::Welcome(w) => w,
                other => panic!("not a Welcome: {other:?}"),
            };
        StagedWelcome::new_from_welcome(
            &self.provider,
            create_config(cs).join_config(),
            welcome,
            None,
        )
        .unwrap_or_else(|e| panic!("{}: stage welcome: {e:?}", self.name))
        .into_group(&self.provider)
        .unwrap_or_else(|e| panic!("{}: join: {e:?}", self.name))
    }
}

fn create_config(cs: Ciphersuite) -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(cs)
        .capabilities(caps(cs))
        .use_ratchet_tree_extension(true)
        .build()
}

/// Wire round trip, then process. Commits are merged; application bytes returned.
fn deliver(p: &Party, g: &mut MlsGroup, msg: &MlsMessageOut) -> Result<Option<Vec<u8>>, String> {
    let bytes = msg.tls_serialize_detached().unwrap();
    let pm = MlsMessageIn::tls_deserialize_exact(bytes)
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let processed = g
        .process_message(&p.provider, pm)
        .map_err(|e| format!("{e:?}"))?;
    match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged) => {
            g.merge_staged_commit(&p.provider, *staged)
                .map_err(|e| format!("{e:?}"))?;
            Ok(None)
        }
        ProcessedMessageContent::ApplicationMessage(app) => Ok(Some(app.into_bytes())),
        other => panic!("unexpected content {other:?}"),
    }
}

fn say(p: &Party, g: &mut MlsGroup, text: &[u8]) -> MlsMessageOut {
    g.create_message(&p.provider, &p.signer, text)
        .unwrap_or_else(|e| panic!("{}: create_message: {e:?}", p.name))
}

fn assert_leaves(g: &MlsGroup, n: usize, pk_len: usize) {
    let members: Vec<_> = g.members().collect();
    assert_eq!(members.len(), n);
    for m in members {
        assert_eq!(m.signature_key.len(), pk_len, "leaf {:?}", m.index);
    }
}

fn index_of(g: &MlsGroup, name: &str) -> LeafNodeIndex {
    g.members()
        .find(|m| m.credential.serialized_content() == name.as_bytes())
        .map(|m| m.index)
        .unwrap_or_else(|| panic!("{name} not in group"))
}

#[test]
fn provider_supports_both_suites() {
    let p = Provider::default();
    p.crypto().supports(X04D).expect("0x004D");
    p.crypto().supports(F04D).expect("0xF04D");
    let listed = p.crypto().supported_ciphersuites();
    assert!(listed.contains(&X04D) && listed.contains(&F04D));
}

#[test]
fn three_members_create_add_remove_rejoin() {
    lifecycle(F04D, COMPOSITE_PK_LEN);
}

/// The first suite through the patched traits and basic_credential: the
/// same lifecycle under 0x004D, Ed25519 leaves of 32 bytes.
#[test]
fn x004d_three_members_create_add_remove_rejoin() {
    lifecycle(X04D, ED25519_PK_LEN);
}

fn lifecycle(cs: Ciphersuite, pk_len: usize) {
    let a = Party::new("alice", cs);
    let b = Party::new("bob", cs);
    let c = Party::new("charlie", cs);
    assert_eq!(a.signer.public().len(), pk_len);

    // Create.
    let mut ga = a.create_group(cs);
    assert_eq!(ga.ciphersuite(), cs);
    assert_leaves(&ga, 1, pk_len);

    // A adds B; B joins from the Welcome.
    let kp_b = b.key_package(cs);
    assert_eq!(kp_b.ciphersuite(), cs);
    let (_commit, welcome, _) = ga
        .add_members(&a.provider, &a.signer, &[kp_b])
        .expect("add bob");
    ga.merge_pending_commit(&a.provider).unwrap();
    let mut gb = b.join(cs, &welcome);

    // A adds C; B processes the commit; C joins.
    let kp_c = c.key_package(cs);
    let (commit, welcome, _) = ga
        .add_members(&a.provider, &a.signer, &[kp_c])
        .expect("add charlie");
    if cs == F04D {
        // The commit's FramedContent carries one composite signature.
        assert!(commit.tls_serialize_detached().unwrap().len() > COMPOSITE_SIG_LEN);
    }
    ga.merge_pending_commit(&a.provider).unwrap();
    assert_eq!(deliver(&b, &mut gb, &commit).unwrap(), None);
    let mut gc = c.join(cs, &welcome);

    for g in [&ga, &gb, &gc] {
        assert_leaves(g, 3, pk_len);
        assert_eq!(g.epoch(), ga.epoch());
    }

    // Messages among all three.
    let m = say(&a, &mut ga, b"from alice");
    assert_eq!(deliver(&b, &mut gb, &m).unwrap().unwrap(), b"from alice");
    assert_eq!(deliver(&c, &mut gc, &m).unwrap().unwrap(), b"from alice");
    let m = say(&b, &mut gb, b"from bob");
    assert_eq!(deliver(&a, &mut ga, &m).unwrap().unwrap(), b"from bob");
    assert_eq!(deliver(&c, &mut gc, &m).unwrap().unwrap(), b"from bob");
    let m = say(&c, &mut gc, b"from charlie");
    assert_eq!(deliver(&a, &mut ga, &m).unwrap().unwrap(), b"from charlie");
    assert_eq!(deliver(&b, &mut gb, &m).unwrap().unwrap(), b"from charlie");

    // A removes B (a path commit: A's new LeafNode is composite-signed too).
    let bob_idx = index_of(&ga, "bob");
    let (commit, _welcome, _) = ga
        .remove_members(&a.provider, &a.signer, &[bob_idx])
        .expect("remove bob");
    ga.merge_pending_commit(&a.provider).unwrap();
    deliver(&c, &mut gc, &commit).expect("charlie processes the remove");
    deliver(&b, &mut gb, &commit).expect("bob processes his removal");
    assert!(!gb.is_active(), "bob's group is inactive after removal");
    for g in [&ga, &gc] {
        assert_leaves(g, 2, pk_len);
    }

    // The next epoch excludes B.
    let m = say(&a, &mut ga, b"after bob");
    assert_eq!(deliver(&c, &mut gc, &m).unwrap().unwrap(), b"after bob");
    assert!(
        deliver(&b, &mut gb, &m).is_err(),
        "a removed member must not read the next epoch"
    );

    // B rejoins: drops the old state, offers a fresh KeyPackage, C re-adds.
    gb.delete(b.provider.storage()).unwrap();
    let kp_b2 = b.key_package(cs);
    let (commit, welcome, _) = gc
        .add_members(&c.provider, &c.signer, &[kp_b2])
        .expect("re-add bob");
    gc.merge_pending_commit(&c.provider).unwrap();
    deliver(&a, &mut ga, &commit).expect("alice processes the re-add");
    let mut gb = b.join(cs, &welcome);
    for g in [&ga, &gb, &gc] {
        assert_leaves(g, 3, pk_len);
        assert_eq!(g.epoch(), ga.epoch());
    }
    let m = say(&b, &mut gb, b"bob is back");
    assert_eq!(deliver(&a, &mut ga, &m).unwrap().unwrap(), b"bob is back");
    assert_eq!(deliver(&c, &mut gc, &m).unwrap().unwrap(), b"bob is back");
}

fn add_refused(group_cs: Ciphersuite, kp_cs: Ciphersuite) {
    let a = Party::new("alice", group_cs);
    let b = Party::new("bob", kp_cs);
    let mut ga = a.create_group(group_cs);
    let kp = b.key_package(kp_cs);
    let r = ga.add_members(&a.provider, &a.signer, &[kp]);
    match r {
        Err(e) => {
            let e = format!("{e:?}");
            assert!(
                e.contains("InvalidAddProposalCiphersuiteOrVersion"),
                "{kp_cs:?} KeyPackage into {group_cs:?} group refused for the wrong reason: {e}"
            );
        }
        Ok(_) => panic!("{kp_cs:?} KeyPackage accepted into a {group_cs:?} group"),
    }
}

#[test]
fn x004d_key_package_refused_by_f04d_group() {
    add_refused(F04D, X04D);
}

#[test]
fn f04d_key_package_refused_by_x004d_group() {
    add_refused(X04D, F04D);
}

#[test]
fn ed25519_signer_cannot_mint_f04d_key_package() {
    let p = Party::new("alice", X04D); // Ed25519 signer
    let e = KeyPackage::builder()
        .leaf_node_capabilities(caps(F04D))
        .build(F04D, &p.provider, &p.signer, p.cwk.clone())
        .expect_err("an Ed25519 signer under 0xF04D");
    assert!(
        format!("{e:?}").contains("CiphersuiteSignatureSchemeMismatch"),
        "{e:?}"
    );
}

#[test]
fn f04d_leaf_must_list_f04d_in_capabilities() {
    let a = Party::new("alice", F04D);
    let b = Party::new("bob", F04D);
    let mut ga = a.create_group(F04D);
    // Default capabilities: openmls's list (0x0001, 0x0002, 0x0003, 0x004D).
    let kp = KeyPackage::builder()
        .build(F04D, &b.provider, &b.signer, b.cwk.clone())
        .unwrap()
        .key_package()
        .clone();
    let e = ga
        .add_members(&a.provider, &a.signer, &[kp])
        .expect_err("a 0xF04D leaf without 0xF04D in its capabilities");
    assert!(
        format!("{e:?}").contains("CiphersuiteNotInCapabilities"),
        "{e:?}"
    );
}

#[test]
fn x004d_group_still_runs() {
    // The same lifecycle under 0x004D with explicit capabilities: Ed25519
    // leaves (32-byte keys) are unchanged by the new suite.
    let a = Party::new("alice", X04D);
    let b = Party::new("bob", X04D);
    let mut ga = a.create_group(X04D);
    let (_c, welcome, _) = ga
        .add_members(&a.provider, &a.signer, &[b.key_package(X04D)])
        .unwrap();
    ga.merge_pending_commit(&a.provider).unwrap();
    let mut gb = b.join(X04D, &welcome);
    let m = say(&a, &mut ga, b"classic");
    assert_eq!(deliver(&b, &mut gb, &m).unwrap().unwrap(), b"classic");
    for m in ga.members() {
        assert_eq!(m.signature_key.len(), 32);
    }
}
