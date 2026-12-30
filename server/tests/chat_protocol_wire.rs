use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    time::{SystemTime, UNIX_EPOCH},
};

use catbird_server::chat_protocol::snapshot::{
    decode_public_group_snapshot, encode_public_group_snapshot, public_group_snapshot_binding,
    PublicGroupSnapshotBinding, PublicGroupSnapshotCoordinate, PublicGroupSnapshotLifecycle,
    MAX_PROTOCOL_INTEGER,
};
use catbird_server::chat_protocol::wire::{
    process_public_commit, validate_group_info, validate_key_package,
    validate_partridge_epoch_floor_extension_bytes, validate_private_application,
    validate_public_commit, validate_welcome, GroupInfoValidationPolicy,
    KeyPackageValidationPolicy, PublicCommitValidationPolicy, ValidatedGroupInfo,
    WireValidationError, MAX_GROUP_INFO_WIRE_BYTES, MAX_KEY_PACKAGE_LIFETIME_SECONDS,
    MAX_KEY_PACKAGE_WIRE_BYTES, MAX_PRIVATE_MESSAGE_WIRE_BYTES, MAX_PUBLIC_MESSAGE_WIRE_BYTES,
    MAX_WELCOME_WIRE_BYTES, MIN_KEY_PACKAGE_REMAINING_SECONDS, PARTRIDGE_EPOCH_FLOOR_EXTENSION_LEN,
    PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE, PARTRIDGE_EPOCH_FLOOR_EXTENSION_VERSION,
    XWING_CIPHERSUITE,
};
use openmls::prelude::{tls_codec::Serialize as TlsSerialize, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::{signatures::Signer, OpenMlsProvider};
use rand::{rngs::StdRng, Rng, SeedableRng};
use sha2::{Digest, Sha256};
use tls_codec::{Deserialize as TlsDeserialize, VLBytes};

// Compile the production wire module in this integration-test crate so its
// crate-private trusted-time seam is exercised directly. The two XWing
// helpers are inert support for compiling unrelated wire validators; this
// test calls only the production timestamp conversion below.
#[allow(dead_code)]
const MIN_BASIC_CREDENTIAL_BYTES: usize = 12 + 1 + 36;
#[allow(dead_code)]
const MAX_BASIC_CREDENTIAL_BYTES: usize = (8 + 253) + 1 + 36;

#[allow(dead_code)]
fn xwing_public_key_is_valid(_bytes: &[u8]) -> bool {
    false
}

#[allow(dead_code)]
fn xwing_kem_output_is_valid(_bytes: &[u8]) -> bool {
    false
}

const TEST_ALICE_CREDENTIAL: &[u8] = b"did:web:a.co#00000000-0000-4000-8000-000000000001";
const TEST_BOB_CREDENTIAL: &[u8] = b"did:web:b.co#00000000-0000-4000-8000-000000000002";

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestWelcomeEnvelope {
    version: u16,
    wire_format: u16,
    welcome: TestWelcome,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestWelcome {
    ciphersuite: u16,
    secrets: Vec<TestEncryptedGroupSecrets>,
    encrypted_group_info: VLBytes,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestEncryptedGroupSecrets {
    new_member: VLBytes,
    encrypted_group_secrets: TestHpkeCiphertext,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestHpkeCiphertext {
    kem_output: VLBytes,
    ciphertext: VLBytes,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestWireUpdatePathNode {
    public_key: VLBytes,
    encrypted_path_secrets: Vec<TestHpkeCiphertext>,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestWireUpdatePath {
    leaf_node: TestWireLeafNode,
    nodes: Vec<TestWireUpdatePathNode>,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestGroupInfoEnvelope {
    version: u16,
    wire_format: u16,
    group_info: TestGroupInfo,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestGroupInfo {
    context: TestGroupContext,
    extensions: Vec<TestExtension>,
    confirmation_tag: VLBytes,
    signer: u32,
    signature: VLBytes,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestGroupContext {
    protocol_version: u16,
    ciphersuite: u16,
    group_id: VLBytes,
    epoch: u64,
    tree_hash: VLBytes,
    confirmed_transcript_hash: VLBytes,
    extensions: Vec<TestExtension>,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestExtension {
    extension_type: u16,
    extension_data: VLBytes,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestWireKeyPackage {
    payload: TestWireKeyPackageTbs,
    signature: VLBytes,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestWireKeyPackageTbs {
    protocol_version: u16,
    ciphersuite: u16,
    init_key: VLBytes,
    leaf_node: TestWireLeafNode,
    extensions: Vec<TestExtension>,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestWireLeafNode {
    payload: TestWireLeafNodeTbs,
    signature: VLBytes,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestWireLeafNodeTbs {
    encryption_key: VLBytes,
    signature_key: VLBytes,
    credential: TestWireCredential,
    capabilities: TestWireCapabilities,
    source: TestWireLeafNodeSource,
    extensions: Vec<TestExtension>,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestWireCredential {
    credential_type: u16,
    serialized_content: VLBytes,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestWireCapabilities {
    versions: Vec<u16>,
    ciphersuites: Vec<u16>,
    extensions: Vec<u16>,
    proposals: Vec<u16>,
    credentials: Vec<u16>,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
#[repr(u8)]
enum TestWireLeafNodeSource {
    #[tls_codec(discriminant = 1)]
    KeyPackage(TestWireLifetime),
    #[tls_codec(discriminant = 2)]
    Update,
    #[tls_codec(discriminant = 3)]
    Commit(VLBytes),
}

#[derive(
    Clone, Copy, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize,
)]
struct TestWireLifetime {
    not_before: u64,
    not_after: u64,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
#[repr(u8)]
enum TestWireNode {
    #[tls_codec(discriminant = 1)]
    LeafNode(Box<TestWireLeafNode>),
    #[tls_codec(discriminant = 2)]
    ParentNode(Box<TestWireParentNode>),
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestWireParentNode {
    encryption_key: VLBytes,
    parent_hash: VLBytes,
    unmerged_leaves: Vec<u32>,
}

#[derive(tls_codec::TlsSerialize, tls_codec::TlsSize)]
struct TestGroupInfoTbs<'a> {
    context: &'a TestGroupContext,
    extensions: &'a [TestExtension],
    confirmation_tag: &'a VLBytes,
    signer: u32,
}

#[derive(tls_codec::TlsSerialize, tls_codec::TlsSize)]
struct TestLeafNodeHashInput<'a> {
    leaf_index: u32,
    leaf_node: Option<&'a TestWireLeafNode>,
}

#[derive(tls_codec::TlsSerialize, tls_codec::TlsSize)]
#[repr(u8)]
enum TestTreeHashNode<'a> {
    #[tls_codec(discriminant = 1)]
    Leaf(TestLeafNodeHashInput<'a>),
}

#[derive(tls_codec::TlsSerialize, tls_codec::TlsSize)]
struct TestTreeHashInput<'a> {
    node: TestTreeHashNode<'a>,
}

#[derive(Debug, tls_codec::TlsSerialize, tls_codec::TlsSize)]
struct TestMlsSignContent {
    label: VLBytes,
    content: VLBytes,
}

fn frozen_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after Unix epoch")
        .as_secs()
}

struct KeyPackageFixture {
    wrapped: Vec<u8>,
    inner: Vec<u8>,
    key_package_ref: Vec<u8>,
    signature_key: Vec<u8>,
    signer: SignatureKeyPair,
}

fn key_package_fixture(credential: &[u8], lifetime: Lifetime) -> KeyPackageFixture {
    key_package_fixture_with_profile(credential, lifetime, true, false)
}

fn key_package_fixture_with_profile(
    credential: &[u8],
    lifetime: Lifetime,
    exact_capabilities: bool,
    last_resort: bool,
) -> KeyPackageFixture {
    let provider = openmls_libcrux_crypto::Provider::new().expect("libcrux provider");
    let signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("Ed25519 signer");
    signer.store(provider.storage()).expect("store signer");
    let capabilities = Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[XWING_CIPHERSUITE]),
        Some(&[]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    );
    let mut builder = KeyPackage::builder().key_package_lifetime(lifetime);
    if exact_capabilities {
        builder = builder.leaf_node_capabilities(capabilities);
    } else {
        // OpenMLS 0.10 (#2205) narrowed builder defaults to the active suite only, so
        // supply explicit over-broad capabilities to exercise UnsupportedCapabilities.
        builder = builder.leaf_node_capabilities(Capabilities::new(
            Some(&[ProtocolVersion::Mls10]),
            Some(&[
                XWING_CIPHERSUITE,
                Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            ]),
            Some(&[ExtensionType::ApplicationId]),
            Some(&[]),
            Some(&[CredentialType::Basic]),
        ));
    }
    let bundle = builder
        .build(
            XWING_CIPHERSUITE,
            &provider,
            &signer,
            CredentialWithKey {
                credential: BasicCredential::new(credential.to_vec()).into(),
                signature_key: signer.to_public_vec().into(),
            },
        )
        .expect("build XWing KeyPackage");
    let mut inner = bundle
        .key_package()
        .tls_serialize_detached()
        .expect("serialize inner KeyPackage");
    let mut wrapped = MlsMessageOut::from(bundle.key_package().clone())
        .tls_serialize_detached()
        .expect("serialize wire-format 5 MLSMessage");
    let mut key_package_ref = bundle
        .key_package()
        .hash_ref(provider.crypto())
        .expect("OpenMLS hash_ref")
        .as_slice()
        .to_vec();
    if last_resort {
        // OpenMLS 0.10 (#2205) requires ExtensionType::LastResort in leaf capabilities to call
        // `.mark_as_last_resort()`, which would fail capability validation first. Splice a signed
        // KeyPackage-level LastResort extension directly so the UnsupportedExtensions check runs.
        let mut wire_kp = TestWireKeyPackage::tls_deserialize_exact(&inner)
            .expect("parse KeyPackage into RFC wire mirror");
        wire_kp.payload.extensions.push(TestExtension {
            extension_type: u16::from(ExtensionType::LastResort),
            extension_data: Vec::new().into(),
        });
        resign_test_key_package(&mut wire_kp, &signer);
        inner = wire_kp
            .tls_serialize_detached()
            .expect("serialize resigned LastResort inner KeyPackage");
        wrapped = wrap_test_key_package(&wire_kp);
        key_package_ref = openmls::ciphersuite::hash_ref::make_key_package_ref(
            &inner,
            XWING_CIPHERSUITE,
            provider.crypto(),
        )
        .expect("hash_ref for resigned LastResort KeyPackage")
        .as_slice()
        .to_vec();
    }
    KeyPackageFixture {
        wrapped,
        inner,
        key_package_ref,
        signature_key: signer.to_public_vec(),
        signer,
    }
}

fn key_package_policy<'a>(
    fixture: &'a KeyPackageFixture,
    expected_credential: &'a [u8],
    now_unix_seconds: u64,
) -> KeyPackageValidationPolicy<'a> {
    KeyPackageValidationPolicy {
        expected_basic_credential: expected_credential,
        expected_signature_key: &fixture.signature_key,
        now_unix_seconds,
        max_bytes: MAX_KEY_PACKAGE_WIRE_BYTES,
    }
}

fn wrap_test_key_package(key_package: &TestWireKeyPackage) -> Vec<u8> {
    let inner = key_package
        .tls_serialize_detached()
        .expect("serialize test KeyPackage");
    let mut wrapped = vec![0, 1, 0, 5];
    wrapped.extend_from_slice(&inner);
    wrapped
}

fn resign_test_key_package(key_package: &mut TestWireKeyPackage, signer: &SignatureKeyPair) {
    let payload = key_package
        .payload
        .tls_serialize_detached()
        .expect("serialize mutated KeyPackageTBS");
    let sign_content = TestMlsSignContent {
        label: b"MLS 1.0 KeyPackageTBS".to_vec().into(),
        content: payload.into(),
    }
    .tls_serialize_detached()
    .expect("serialize MLS sign content");
    key_package.signature = signer
        .sign(&sign_content)
        .expect("re-sign mutated KeyPackageTBS")
        .into();
}

fn resign_test_leaf_node(leaf_node: &mut TestWireLeafNode, signer: &SignatureKeyPair) {
    let payload = leaf_node
        .payload
        .tls_serialize_detached()
        .expect("serialize mutated LeafNodeTBS");
    let sign_content = TestMlsSignContent {
        label: b"MLS 1.0 LeafNodeTBS".to_vec().into(),
        content: payload.into(),
    }
    .tls_serialize_detached()
    .expect("serialize leaf MLS sign content");
    leaf_node.signature = signer
        .sign(&sign_content)
        .expect("re-sign mutated LeafNodeTBS")
        .into();
}

fn resign_test_group_info(envelope: &mut TestGroupInfoEnvelope, signer: &SignatureKeyPair) {
    let payload = TestGroupInfoTbs {
        context: &envelope.group_info.context,
        extensions: &envelope.group_info.extensions,
        confirmation_tag: &envelope.group_info.confirmation_tag,
        signer: envelope.group_info.signer,
    }
    .tls_serialize_detached()
    .expect("serialize mutated GroupInfoTBS");
    let sign_content = TestMlsSignContent {
        label: b"MLS 1.0 GroupInfoTBS".to_vec().into(),
        content: payload.into(),
    }
    .tls_serialize_detached()
    .expect("serialize GroupInfo MLS sign content");
    envelope.group_info.signature = signer
        .sign(&sign_content)
        .expect("re-sign mutated GroupInfoTBS")
        .into();
}

fn mutate_singleton_leaf(
    envelope: &mut TestGroupInfoEnvelope,
    signer: &SignatureKeyPair,
    mutate: impl FnOnce(&mut TestWireLeafNode),
) {
    let ratchet_tree = envelope
        .group_info
        .extensions
        .first_mut()
        .expect("ratchet_tree extension");
    assert_eq!(ratchet_tree.extension_type, 2);
    let mut nodes =
        <Vec<Option<TestWireNode>>>::tls_deserialize_exact(ratchet_tree.extension_data.as_slice())
            .expect("parse singleton ratchet tree");
    assert_eq!(nodes.len(), 1, "expected singleton ratchet tree");
    let Some(Some(TestWireNode::LeafNode(leaf_node))) = nodes.first_mut() else {
        panic!("expected singleton leaf node");
    };
    mutate(leaf_node);
    resign_test_leaf_node(leaf_node, signer);
    let tree_hash_input = TestTreeHashInput {
        node: TestTreeHashNode::Leaf(TestLeafNodeHashInput {
            leaf_index: 0,
            leaf_node: Some(leaf_node),
        }),
    }
    .tls_serialize_detached()
    .expect("serialize singleton tree hash input");
    envelope.group_info.context.tree_hash = Sha256::digest(tree_hash_input).to_vec().into();
    ratchet_tree.extension_data = nodes
        .tls_serialize_detached()
        .expect("serialize mutated singleton ratchet tree")
        .into();
    resign_test_group_info(envelope, signer);
}

fn widen_two_byte_varint(bytes: &[u8], offset: usize) -> Vec<u8> {
    assert_eq!(
        bytes[offset] & 0xC0,
        0x40,
        "expected two-byte TLS vector length"
    );
    let value = (u32::from(bytes[offset] & 0x3F) << 8) | u32::from(bytes[offset + 1]);
    let nonminimal = (value | 0x8000_0000).to_be_bytes();
    let mut widened = Vec::with_capacity(bytes.len() + 2);
    widened.extend_from_slice(&bytes[..offset]);
    widened.extend_from_slice(&nonminimal);
    widened.extend_from_slice(&bytes[offset + 2..]);
    widened
}

fn replace_public_commit_proposals(commit: &[u8], proposals: Vec<u8>) -> Vec<u8> {
    let mut inner = &commit[4..];
    let _ = VLBytes::tls_deserialize(&mut inner).expect("commit group id");
    let _ = u64::tls_deserialize(&mut inner).expect("commit epoch");
    let _ = Sender::tls_deserialize(&mut inner).expect("commit sender");
    let _ = VLBytes::tls_deserialize(&mut inner).expect("commit aad");
    let content_type = u8::tls_deserialize(&mut inner).expect("commit content type");
    assert_eq!(content_type, ContentType::Commit as u8);
    let vector_start = commit.len() - inner.len();
    let before = inner.len();
    let _ = VLBytes::tls_deserialize(&mut inner).expect("commit proposals vector");
    let vector_end = vector_start + before - inner.len();
    let encoded_proposals = VLBytes::from(proposals)
        .tls_serialize_detached()
        .expect("serialize replacement proposals vector");
    let mut replaced =
        Vec::with_capacity(commit.len() - (vector_end - vector_start) + encoded_proposals.len());
    replaced.extend_from_slice(&commit[..vector_start]);
    replaced.extend_from_slice(&encoded_proposals);
    replaced.extend_from_slice(&commit[vector_end..]);
    replaced
}

fn public_commit_proposal_bytes(commit: &[u8]) -> Vec<u8> {
    let mut inner = &commit[4..];
    let _ = VLBytes::tls_deserialize(&mut inner).expect("commit group id");
    let _ = u64::tls_deserialize(&mut inner).expect("commit epoch");
    let _ = Sender::tls_deserialize(&mut inner).expect("commit sender");
    let _ = VLBytes::tls_deserialize(&mut inner).expect("commit aad");
    let _ = u8::tls_deserialize(&mut inner).expect("commit content type");
    VLBytes::tls_deserialize(&mut inner)
        .expect("commit proposals vector")
        .as_slice()
        .to_vec()
}

fn mutate_public_commit_update_path(
    commit: &[u8],
    mutate: impl FnOnce(&mut TestWireUpdatePath),
) -> Vec<u8> {
    let mut inner = &commit[4..];
    let _ = VLBytes::tls_deserialize(&mut inner).expect("commit group id");
    let _ = u64::tls_deserialize(&mut inner).expect("commit epoch");
    let _ = Sender::tls_deserialize(&mut inner).expect("commit sender");
    let _ = VLBytes::tls_deserialize(&mut inner).expect("commit aad");
    let _ = u8::tls_deserialize(&mut inner).expect("commit content type");
    let _ = VLBytes::tls_deserialize(&mut inner).expect("commit proposals");
    assert_eq!(u8::tls_deserialize(&mut inner).expect("path presence"), 1);
    let path_start = commit.len() - inner.len();
    let before = inner.len();
    let mut path = TestWireUpdatePath::tls_deserialize(&mut inner).expect("Commit update path");
    let path_end = path_start + before - inner.len();
    mutate(&mut path);
    let replacement = path
        .tls_serialize_detached()
        .expect("serialize mutated Commit update path");
    let mut mutated =
        Vec::with_capacity(commit.len() - (path_end - path_start) + replacement.len());
    mutated.extend_from_slice(&commit[..path_start]);
    mutated.extend_from_slice(&replacement);
    mutated.extend_from_slice(&commit[path_end..]);
    mutated
}

const X25519_P_PLUS_TWO_LE: [u8; 32] = [
    0xEF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F,
];

fn set_x25519_high_bit(bytes: &mut [u8]) {
    assert!(bytes.len() >= 32);
    *bytes.last_mut().expect("X25519 tail") |= 0x80;
}

fn set_x25519_p_plus_two(bytes: &mut [u8]) {
    assert!(bytes.len() >= 32);
    let offset = bytes.len() - 32;
    bytes[offset..].copy_from_slice(&X25519_P_PLUS_TWO_LE);
}

type X25519AliasMutation = (&'static str, fn(&mut [u8]));

fn x25519_noncanonical_aliases() -> [X25519AliasMutation; 2] {
    [
        ("high-bit alias", set_x25519_high_bit),
        ("p+2 alias", set_x25519_p_plus_two),
    ]
}

#[test]
fn wrapped_key_package_exposes_exact_inner_bytes_and_rfc_hash_ref() {
    let now = frozen_now();
    let credential = b"did:plc:alice#phone";
    let fixture = key_package_fixture(credential, Lifetime::init(now - 60, now + 3_600));

    let validated = validate_key_package(
        &fixture.wrapped,
        KeyPackageValidationPolicy {
            expected_basic_credential: credential,
            expected_signature_key: &fixture.signature_key,
            now_unix_seconds: now,
            max_bytes: MAX_KEY_PACKAGE_WIRE_BYTES,
        },
    )
    .expect("strict wrapped KeyPackage validation");

    assert_eq!(validated.inner_bytes(), fixture.inner);
    assert_eq!(
        validated.key_package_ref(),
        fixture.key_package_ref.as_slice()
    );
    assert_eq!(validated.key_package_ref().len(), 32);
    let parsed = TestWireKeyPackage::tls_deserialize_exact(&fixture.inner)
        .expect("parse validated KeyPackage mirror");
    assert_eq!(validated.init_key(), parsed.payload.init_key.as_slice());
    assert_eq!(
        validated.leaf_encryption_key(),
        parsed.payload.leaf_node.payload.encryption_key.as_slice()
    );
}

#[test]
fn key_package_lifetime_uses_only_the_caller_supplied_frozen_time() {
    let credential = b"did:plc:alice#archived-device";
    let fixture = key_package_fixture(credential, Lifetime::init(100, 1_000));

    let validated = validate_key_package(
        &fixture.wrapped,
        KeyPackageValidationPolicy {
            expected_basic_credential: credential,
            expected_signature_key: &fixture.signature_key,
            now_unix_seconds: 150,
            max_bytes: MAX_KEY_PACKAGE_WIRE_BYTES,
        },
    )
    .expect("frozen time inside the signed lifetime is authoritative");

    assert_eq!(
        (validated.not_before(), validated.not_after()),
        (100, 1_000)
    );
}

#[test]
fn key_package_rejects_raw_inner_wrong_wrapper_trailing_truncation_and_nonminimal_tls() {
    let credential = b"did:plc:alice#framing";
    let fixture = key_package_fixture(credential, Lifetime::init(100, 1_000));
    let policy = key_package_policy(&fixture, credential, 150);

    assert!(matches!(
        validate_key_package(&fixture.inner, policy),
        Err(WireValidationError::WrongWireFormat { actual: 0x0010, .. })
    ));

    let mut wrong_version = fixture.wrapped.clone();
    wrong_version[..2].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(
        validate_key_package(&wrong_version, policy),
        Err(WireValidationError::UnsupportedProtocolVersion { actual: 2 })
    );

    let mut wrong_wrapper = fixture.wrapped.clone();
    wrong_wrapper[2..4].copy_from_slice(&(WireFormat::Welcome as u16).to_be_bytes());
    assert!(matches!(
        validate_key_package(&wrong_wrapper, policy),
        Err(WireValidationError::WrongWireFormat { actual, .. })
            if actual == WireFormat::Welcome as u16
    ));

    let mut trailing = fixture.wrapped.clone();
    trailing.push(0);
    assert_eq!(
        validate_key_package(&trailing, policy),
        Err(WireValidationError::TrailingData)
    );

    let mut truncated = fixture.wrapped.clone();
    truncated.pop();
    assert_eq!(
        validate_key_package(&truncated, policy),
        Err(WireValidationError::Truncated)
    );

    // The first KeyPackage VLBytes is init_key at wrapper offset 8. XWing's
    // public key needs a two-byte minimal length; encode that same length in
    // four bytes to exercise the MLS non-minimal-vector rejection.
    let nonminimal = widen_two_byte_varint(&fixture.wrapped, 8);
    assert_eq!(
        validate_key_package(&nonminimal, policy),
        Err(WireValidationError::NonCanonicalEncoding)
    );

    assert_eq!(
        validate_key_package(
            &fixture.wrapped,
            KeyPackageValidationPolicy {
                max_bytes: fixture.wrapped.len() - 1,
                ..policy
            },
        ),
        Err(WireValidationError::InputTooLarge {
            actual: fixture.wrapped.len(),
            maximum: fixture.wrapped.len() - 1,
        })
    );
}

#[test]
fn key_package_suite_identity_signer_and_ref_input_are_strict() {
    let credential = b"did:plc:alice#identity";
    let fixture = key_package_fixture(credential, Lifetime::init(100, 1_000));
    let policy = key_package_policy(&fixture, credential, 150);

    let mut wrong_suite = fixture.wrapped.clone();
    wrong_suite[6..8].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(
        validate_key_package(&wrong_suite, policy),
        Err(WireValidationError::UnsupportedCiphersuite { actual: 1 })
    );
    assert_eq!(
        validate_key_package(
            &fixture.wrapped,
            KeyPackageValidationPolicy {
                expected_basic_credential: b"did:plc:mallory#identity",
                ..policy
            },
        ),
        Err(WireValidationError::WrongBasicCredential)
    );
    assert_eq!(
        validate_key_package(
            &fixture.wrapped,
            KeyPackageValidationPolicy {
                expected_signature_key: &[0xA5; 32],
                ..policy
            },
        ),
        Err(WireValidationError::WrongSignatureKey)
    );

    let provider = openmls_libcrux_crypto::Provider::new().expect("libcrux provider");
    let wrapper_ref = openmls::ciphersuite::hash_ref::make_key_package_ref(
        &fixture.wrapped,
        XWING_CIPHERSUITE,
        provider.crypto(),
    )
    .expect("compute deliberately wrong wrapper-based ref");
    assert_ne!(wrapper_ref.as_slice(), fixture.key_package_ref);
}

#[test]
fn key_package_lifetime_boundaries_are_closed_and_checked() {
    let credential = b"did:plc:alice#lifetime";
    let fixture = key_package_fixture(credential, Lifetime::init(100, 1_000));

    for now in [99, 1_000] {
        assert!(matches!(
            validate_key_package(
                &fixture.wrapped,
                key_package_policy(&fixture, credential, now),
            ),
            Err(WireValidationError::InvalidLifetime { now: actual, .. }) if actual == now
        ));
    }
    validate_key_package(
        &fixture.wrapped,
        key_package_policy(&fixture, credential, 100),
    )
    .expect("inclusive not_before boundary is accepted (not_before <= now < not_after)");
    validate_key_package(
        &fixture.wrapped,
        key_package_policy(
            &fixture,
            credential,
            1_000 - MIN_KEY_PACKAGE_REMAINING_SECONDS,
        ),
    )
    .expect("exactly ten minutes remaining is accepted");
    assert_eq!(
        validate_key_package(
            &fixture.wrapped,
            key_package_policy(
                &fixture,
                credential,
                1_001 - MIN_KEY_PACKAGE_REMAINING_SECONDS,
            ),
        ),
        Err(WireValidationError::InsufficientRemainingLifetime)
    );

    let exact_max = key_package_fixture(
        credential,
        Lifetime::init(100, 100 + MAX_KEY_PACKAGE_LIFETIME_SECONDS),
    );
    validate_key_package(
        &exact_max.wrapped,
        key_package_policy(&exact_max, credential, 101),
    )
    .expect("exact maximum total lifetime is accepted");

    let too_long = key_package_fixture(
        credential,
        Lifetime::init(100, 101 + MAX_KEY_PACKAGE_LIFETIME_SECONDS),
    );
    assert_eq!(
        validate_key_package(
            &too_long.wrapped,
            key_package_policy(&too_long, credential, 101),
        ),
        Err(WireValidationError::LifetimeTooLong)
    );
}

#[test]
fn key_package_rejects_capabilities_last_resort_reused_keys_and_bad_signatures() {
    let credential = b"did:plc:alice#profile";
    let now = 150;

    let default_capabilities =
        key_package_fixture_with_profile(credential, Lifetime::init(100, 1_000), false, false);
    assert_eq!(
        validate_key_package(
            &default_capabilities.wrapped,
            key_package_policy(&default_capabilities, credential, now),
        ),
        Err(WireValidationError::UnsupportedCapabilities)
    );

    let last_resort =
        key_package_fixture_with_profile(credential, Lifetime::init(100, 1_000), true, true);
    assert_eq!(
        validate_key_package(
            &last_resort.wrapped,
            key_package_policy(&last_resort, credential, now),
        ),
        Err(WireValidationError::UnsupportedExtensions)
    );

    let fixture = key_package_fixture(credential, Lifetime::init(100, 1_000));
    let policy = key_package_policy(&fixture, credential, now);
    let mut reused = TestWireKeyPackage::tls_deserialize_exact(&fixture.inner)
        .expect("parse KeyPackage into RFC wire mirror");
    reused.payload.init_key = reused.payload.leaf_node.payload.encryption_key.clone();
    resign_test_key_package(&mut reused, &fixture.signer);
    assert_eq!(
        validate_key_package(&wrap_test_key_package(&reused), policy),
        Err(WireValidationError::ReusedEncryptionKey)
    );

    let mut bad_leaf = TestWireKeyPackage::tls_deserialize_exact(&fixture.inner)
        .expect("parse KeyPackage into RFC wire mirror");
    let mut signature = bad_leaf.payload.leaf_node.signature.as_slice().to_vec();
    *signature.last_mut().expect("nonempty leaf signature") ^= 0x80;
    bad_leaf.payload.leaf_node.signature = signature.into();
    assert_eq!(
        validate_key_package(&wrap_test_key_package(&bad_leaf), policy),
        Err(WireValidationError::InvalidLeafNodeSignature)
    );

    let mut bad_package = TestWireKeyPackage::tls_deserialize_exact(&fixture.inner)
        .expect("parse KeyPackage into RFC wire mirror");
    let mut signature = bad_package.signature.as_slice().to_vec();
    *signature.last_mut().expect("nonempty KeyPackage signature") ^= 0x40;
    bad_package.signature = signature.into();
    assert_eq!(
        validate_key_package(&wrap_test_key_package(&bad_package), policy),
        Err(WireValidationError::InvalidKeyPackageSignature)
    );
}

#[test]
fn clean_client_enrollment_key_package_contract_lock() {
    let credential = b"did:plc:alicefixtureaaaaaaaaaaaa#70707070-7070-4070-b070-707070707070";
    let now = 150;

    // 1. Clean client enrollment key package (empty capability extensions + empty proposals)
    // MUST be accepted by the server validator.
    let clean_package =
        key_package_fixture_with_profile(credential, Lifetime::init(100, 1_000), true, false);
    let validated = validate_key_package(
        &clean_package.wrapped,
        key_package_policy(&clean_package, credential, now),
    )
    .expect("clean client enrollment key package must be accepted");
    assert_eq!(validated.inner_bytes(), clean_package.inner);

    // 2. Negative case: non-empty capability extensions MUST be rejected with UnsupportedCapabilities.
    let with_ext_caps =
        key_package_fixture_with_profile(credential, Lifetime::init(100, 1_000), false, false);
    assert_eq!(
        validate_key_package(
            &with_ext_caps.wrapped,
            key_package_policy(&with_ext_caps, credential, now),
        ),
        Err(WireValidationError::UnsupportedCapabilities)
    );

    // 3. Negative case: non-empty key package extensions MUST be rejected with UnsupportedExtensions.
    let with_kp_ext =
        key_package_fixture_with_profile(credential, Lifetime::init(100, 1_000), true, true);
    assert_eq!(
        validate_key_package(
            &with_kp_ext.wrapped,
            key_package_policy(&with_kp_ext, credential, now),
        ),
        Err(WireValidationError::UnsupportedExtensions)
    );
}

#[test]
fn key_package_rejects_malformed_xwing_public_keys() {
    let credential = b"did:plc:alice#malformed-xwing";
    let fixture = key_package_fixture(credential, Lifetime::init(100, 1_000));
    let policy = key_package_policy(&fixture, credential, 150);

    let mut short_init = TestWireKeyPackage::tls_deserialize_exact(&fixture.inner)
        .expect("parse KeyPackage into RFC wire mirror");
    short_init.payload.init_key = vec![0x01].into();
    resign_test_key_package(&mut short_init, &fixture.signer);
    assert!(
        validate_key_package(&wrap_test_key_package(&short_init), policy).is_err(),
        "a signed short XWing init key must not enter inventory"
    );

    let mut invalid_leaf = TestWireKeyPackage::tls_deserialize_exact(&fixture.inner)
        .expect("parse KeyPackage into RFC wire mirror");
    invalid_leaf.payload.leaf_node.payload.encryption_key = vec![0xFF; 1_216].into();
    resign_test_leaf_node(&mut invalid_leaf.payload.leaf_node, &fixture.signer);
    resign_test_key_package(&mut invalid_leaf, &fixture.signer);
    assert!(
        validate_key_package(&wrap_test_key_package(&invalid_leaf), policy).is_err(),
        "a signed non-canonical ML-KEM public key must not enter inventory"
    );

    let mut unusable_init = TestWireKeyPackage::tls_deserialize_exact(&fixture.inner)
        .expect("parse KeyPackage into RFC wire mirror");
    let mut init_key = unusable_init.payload.init_key.as_slice().to_vec();
    init_key[1_184..].fill(0);
    unusable_init.payload.init_key = init_key.into();
    resign_test_key_package(&mut unusable_init, &fixture.signer);
    assert_eq!(
        validate_key_package(&wrap_test_key_package(&unusable_init), policy),
        Err(WireValidationError::InvalidXwingPublicKey),
        "a signed X-Wing key with an all-zero X25519 component must be rejected"
    );

    let mut unusable_leaf = TestWireKeyPackage::tls_deserialize_exact(&fixture.inner)
        .expect("parse KeyPackage into RFC wire mirror");
    let mut leaf_key = unusable_leaf
        .payload
        .leaf_node
        .payload
        .encryption_key
        .as_slice()
        .to_vec();
    leaf_key[1_184..].fill(0);
    unusable_leaf.payload.leaf_node.payload.encryption_key = leaf_key.into();
    resign_test_leaf_node(&mut unusable_leaf.payload.leaf_node, &fixture.signer);
    resign_test_key_package(&mut unusable_leaf, &fixture.signer);
    assert_eq!(
        validate_key_package(&wrap_test_key_package(&unusable_leaf), policy),
        Err(WireValidationError::InvalidXwingPublicKey),
        "an unusable signed X-Wing leaf encryption key must be rejected"
    );

    for (alias_name, apply_alias) in x25519_noncanonical_aliases() {
        let mut noncanonical_init = TestWireKeyPackage::tls_deserialize_exact(&fixture.inner)
            .expect("parse KeyPackage into RFC wire mirror");
        let mut init_key = noncanonical_init.payload.init_key.as_slice().to_vec();
        apply_alias(&mut init_key);
        noncanonical_init.payload.init_key = init_key.into();
        resign_test_key_package(&mut noncanonical_init, &fixture.signer);
        assert_eq!(
            validate_key_package(&wrap_test_key_package(&noncanonical_init), policy),
            Err(WireValidationError::InvalidXwingPublicKey),
            "signed init-key {alias_name} entered inventory"
        );

        let mut noncanonical_leaf = TestWireKeyPackage::tls_deserialize_exact(&fixture.inner)
            .expect("parse KeyPackage into RFC wire mirror");
        let mut leaf_key = noncanonical_leaf
            .payload
            .leaf_node
            .payload
            .encryption_key
            .as_slice()
            .to_vec();
        apply_alias(&mut leaf_key);
        noncanonical_leaf.payload.leaf_node.payload.encryption_key = leaf_key.into();
        resign_test_leaf_node(&mut noncanonical_leaf.payload.leaf_node, &fixture.signer);
        resign_test_key_package(&mut noncanonical_leaf, &fixture.signer);
        assert_eq!(
            validate_key_package(&wrap_test_key_package(&noncanonical_leaf), policy),
            Err(WireValidationError::InvalidXwingPublicKey),
            "signed leaf-key {alias_name} entered inventory"
        );
    }
}

#[test]
fn caller_limits_cannot_relax_the_protocol_key_package_cap() {
    let mut oversized = vec![0u8; MAX_KEY_PACKAGE_WIRE_BYTES + 1];
    oversized[..4].copy_from_slice(&[0, 1, 0, 5]);
    assert_eq!(
        validate_key_package(
            &oversized,
            KeyPackageValidationPolicy {
                expected_basic_credential: b"did:plc:alice#oversized",
                expected_signature_key: &[0xA5; 32],
                now_unix_seconds: 150,
                max_bytes: usize::MAX,
            },
        ),
        Err(WireValidationError::InputTooLarge {
            actual: MAX_KEY_PACKAGE_WIRE_BYTES + 1,
            maximum: MAX_KEY_PACKAGE_WIRE_BYTES,
        })
    );
}

struct CoherentWireFixture {
    group_id: Vec<u8>,
    alice_signature_key: Vec<u8>,
    alice_signer: SignatureKeyPair,
    now_unix_seconds: u64,
    genesis_group_info: Vec<u8>,
    public_add_commit: Vec<u8>,
    add_group_context_hash: [u8; 32],
    add_confirmation_tag: [u8; 32],
    public_remove_commit: Vec<u8>,
    remove_group_context_hash: [u8; 32],
    remove_confirmation_tag: [u8; 32],
    welcome: Vec<u8>,
    bob_key_package_ref: [u8; 32],
    private_application: Vec<u8>,
}

struct RightmostSenderTransition {
    aad: Vec<u8>,
    commit: Vec<u8>,
    group_context_hash: [u8; 32],
    confirmation_tag: [u8; 32],
    sender_index: u32,
    expected_member_count: usize,
    expected_add_count: usize,
    expected_remove_count: usize,
}

struct RightmostSenderFixture {
    alice_signature_key: Vec<u8>,
    now_unix_seconds: u64,
    genesis_group_info: Vec<u8>,
    transitions: Vec<RightmostSenderTransition>,
}

const TEST_CONVERSATION_ID: [u8; 16] = [
    0xd4, 0xe3, 0xc7, 0x14, 0x41, 0xb5, 0x43, 0xa8, 0xb2, 0xdf, 0x6d, 0x1d, 0x1f, 0x78, 0x99, 0x54,
];

fn exported_group_coordinate(
    group: &MlsGroup,
    provider: &openmls_libcrux_crypto::Provider,
    signer: &SignatureKeyPair,
) -> ([u8; 32], [u8; 32]) {
    let encoded = group
        .export_group_info(provider.crypto(), signer, true)
        .expect("export coordinate GroupInfo")
        .tls_serialize_detached()
        .expect("serialize coordinate GroupInfo");
    let envelope =
        TestGroupInfoEnvelope::tls_deserialize_exact(&encoded).expect("parse coordinate GroupInfo");
    let context_hash = Sha256::digest(
        envelope
            .group_info
            .context
            .tls_serialize_detached()
            .expect("serialize coordinate GroupContext"),
    )
    .into();
    let confirmation_tag = envelope
        .group_info
        .confirmation_tag
        .as_slice()
        .try_into()
        .expect("32-byte confirmation tag");
    (context_hash, confirmation_tag)
}

struct GenesisGroupInfoFixture {
    bytes: Vec<u8>,
    signature_key: Vec<u8>,
    now_unix_seconds: u64,
}

#[derive(Clone, Copy)]
enum StatefulCommitVariant {
    EmptySelfUpdate,
    EmptyWithExtraPathCapabilities,
    EmptyWithChangedPathCredential,
    AddWithExtraPathCapabilities,
    AddWithChangedPathCredential,
}

struct StatefulCommitFixture {
    group_info: Vec<u8>,
    commit: Vec<u8>,
    signature_key: Vec<u8>,
    now_unix_seconds: u64,
    next_group_context_hash: [u8; 32],
    next_confirmation_tag: [u8; 32],
}

fn stateful_commit_fixture(variant: StatefulCommitVariant) -> StatefulCommitFixture {
    let provider = openmls_libcrux_crypto::Provider::new().expect("libcrux provider");
    let signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("Alice signer");
    signer
        .store(provider.storage())
        .expect("store Alice signer");
    let signature_key = signer.to_public_vec();
    let now_unix_seconds = frozen_now();
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(XWING_CIPHERSUITE)
        .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .capabilities(exact_capabilities())
        .lifetime(Lifetime::init(
            now_unix_seconds - 60,
            now_unix_seconds + 3_600,
        ))
        .build();
    let mut group = MlsGroup::new_with_group_id(
        &provider,
        &signer,
        &config,
        GroupId::from_slice(&[0xC7; 32]),
        CredentialWithKey {
            credential: BasicCredential::new(TEST_ALICE_CREDENTIAL.to_vec()).into(),
            signature_key: signature_key.clone().into(),
        },
    )
    .expect("create variant group");
    let group_info = group
        .export_group_info(provider.crypto(), &signer, true)
        .expect("export variant GroupInfo")
        .tls_serialize_detached()
        .expect("serialize variant GroupInfo");
    group.set_aad(b"variant-aad".to_vec());

    let commit = match variant {
        StatefulCommitVariant::EmptySelfUpdate => group
            .self_update(&provider, &signer, LeafNodeParameters::default())
            .expect("create empty self-update")
            .commit()
            .tls_serialize_detached()
            .expect("serialize empty self-update"),
        StatefulCommitVariant::EmptyWithExtraPathCapabilities => group
            .self_update(
                &provider,
                &signer,
                LeafNodeParameters::builder()
                    .with_capabilities(capabilities_with_extra_suite())
                    .build(),
            )
            .expect("create extra-capabilities self-update")
            .commit()
            .tls_serialize_detached()
            .expect("serialize extra-capabilities self-update"),
        StatefulCommitVariant::EmptyWithChangedPathCredential => group
            .self_update(
                &provider,
                &signer,
                LeafNodeParameters::builder()
                    .with_credential_with_key(CredentialWithKey {
                        credential: BasicCredential::new(b"did:plc:mallory#same-key".to_vec())
                            .into(),
                        signature_key: signature_key.clone().into(),
                    })
                    .build(),
            )
            .expect("create changed-credential self-update")
            .commit()
            .tls_serialize_detached()
            .expect("serialize changed-credential self-update"),
        StatefulCommitVariant::AddWithExtraPathCapabilities
        | StatefulCommitVariant::AddWithChangedPathCredential => {
            let bob_signer =
                SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("Bob signer");
            bob_signer
                .store(provider.storage())
                .expect("store Bob signer");
            let bob = KeyPackage::builder()
                .leaf_node_capabilities(exact_capabilities())
                .key_package_lifetime(Lifetime::init(
                    now_unix_seconds - 60,
                    now_unix_seconds + 3_600,
                ))
                .build(
                    XWING_CIPHERSUITE,
                    &provider,
                    &bob_signer,
                    CredentialWithKey {
                        credential: BasicCredential::new(TEST_BOB_CREDENTIAL.to_vec()).into(),
                        signature_key: bob_signer.to_public_vec().into(),
                    },
                )
                .expect("build Bob package")
                .key_package()
                .clone();
            let leaf_parameters = match variant {
                StatefulCommitVariant::AddWithExtraPathCapabilities => {
                    LeafNodeParameters::builder()
                        .with_capabilities(capabilities_with_extra_suite())
                        .build()
                }
                StatefulCommitVariant::AddWithChangedPathCredential => {
                    LeafNodeParameters::builder()
                        .with_credential_with_key(CredentialWithKey {
                            credential: BasicCredential::new(b"did:plc:mallory#same-key".to_vec())
                                .into(),
                            signature_key: signature_key.clone().into(),
                        })
                        .build()
                }
                StatefulCommitVariant::EmptySelfUpdate
                | StatefulCommitVariant::EmptyWithExtraPathCapabilities
                | StatefulCommitVariant::EmptyWithChangedPathCredential => unreachable!(),
            };
            group
                .commit_builder()
                .propose_adds([bob])
                .leaf_node_parameters(leaf_parameters)
                .load_psks(provider.storage())
                .expect("load no PSKs")
                .build(provider.rand(), provider.crypto(), &signer, |_| true)
                .expect("build variant Commit")
                .stage_commit(&provider)
                .expect("stage variant Commit")
                .commit()
                .tls_serialize_detached()
                .expect("serialize variant Commit")
        }
    };
    group
        .merge_pending_commit(&provider)
        .expect("merge variant Commit for exact successor coordinate");
    let (next_group_context_hash, next_confirmation_tag) =
        exported_group_coordinate(&group, &provider, &signer);

    StatefulCommitFixture {
        group_info,
        commit,
        signature_key,
        now_unix_seconds,
        next_group_context_hash,
        next_confirmation_tag,
    }
}

fn stateful_fixture_group_info(
    fixture: &StatefulCommitFixture,
) -> catbird_server::chat_protocol::wire::ValidatedGroupInfo {
    validate_group_info(
        &fixture.group_info,
        GroupInfoValidationPolicy {
            expected_basic_credential: TEST_ALICE_CREDENTIAL,
            expected_signature_key: &fixture.signature_key,
            now_unix_seconds: fixture.now_unix_seconds,
            max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
            max_ratchet_tree_bytes: 786_432,
            max_members: 1,
        },
    )
    .expect("validate variant prior GroupInfo")
}

fn genesis_group_info_fixture(
    capabilities: Option<Capabilities>,
    lifetime: Option<Lifetime>,
) -> GenesisGroupInfoFixture {
    genesis_group_info_fixture_with_credential(capabilities, lifetime, b"did:plc:alice#genesis")
}

fn genesis_group_info_fixture_with_credential(
    capabilities: Option<Capabilities>,
    lifetime: Option<Lifetime>,
    credential: &[u8],
) -> GenesisGroupInfoFixture {
    let provider = openmls_libcrux_crypto::Provider::new().expect("libcrux provider");
    let signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("genesis signer");
    signer
        .store(provider.storage())
        .expect("store genesis signer");
    let now_unix_seconds = frozen_now();
    let mut builder = MlsGroupCreateConfig::builder()
        .ciphersuite(XWING_CIPHERSUITE)
        .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true);
    if let Some(capabilities) = capabilities {
        builder = builder.capabilities(capabilities);
    }
    if let Some(lifetime) = lifetime {
        builder = builder.lifetime(lifetime);
    }
    let group = MlsGroup::new_with_group_id(
        &provider,
        &signer,
        &builder.build(),
        GroupId::from_slice(&[0xD0; 32]),
        CredentialWithKey {
            credential: BasicCredential::new(credential.to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        },
    )
    .expect("create genesis fixture group");
    let bytes = group
        .export_group_info(provider.crypto(), &signer, true)
        .expect("export genesis fixture GroupInfo")
        .tls_serialize_detached()
        .expect("serialize genesis fixture GroupInfo");
    GenesisGroupInfoFixture {
        bytes,
        signature_key: signer.to_public_vec(),
        now_unix_seconds,
    }
}

fn exact_capabilities() -> Capabilities {
    Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[XWING_CIPHERSUITE]),
        Some(&[]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    )
}

fn capabilities_with_extra_suite() -> Capabilities {
    Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[
            XWING_CIPHERSUITE,
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        ]),
        Some(&[]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    )
}
fn rightmost_sender_fixture(member_count: usize) -> RightmostSenderFixture {
    assert!((3..=100).contains(&member_count));
    let alice_provider = openmls_libcrux_crypto::Provider::new().expect("Alice libcrux provider");
    let alice_signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("Alice signer");
    alice_signer
        .store(alice_provider.storage())
        .expect("store Alice signer");
    let alice_signature_key = alice_signer.to_public_vec();
    let now_unix_seconds = frozen_now();
    let group_config = MlsGroupCreateConfig::builder()
        .ciphersuite(XWING_CIPHERSUITE)
        .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .capabilities(exact_capabilities())
        .lifetime(Lifetime::init(
            now_unix_seconds - 60,
            now_unix_seconds + 3_600,
        ))
        .build();
    let mut alice_group = MlsGroup::new_with_group_id(
        &alice_provider,
        &alice_signer,
        &group_config,
        GroupId::from_slice(&[0xC8; 32]),
        CredentialWithKey {
            credential: BasicCredential::new(TEST_ALICE_CREDENTIAL.to_vec()).into(),
            signature_key: alice_signature_key.clone().into(),
        },
    )
    .expect("create rightmost-sender group");
    let genesis_group_info = alice_group
        .export_group_info(alice_provider.crypto(), &alice_signer, true)
        .expect("export rightmost-sender genesis GroupInfo")
        .tls_serialize_detached()
        .expect("serialize rightmost-sender genesis GroupInfo");

    let member_provider = openmls_libcrux_crypto::Provider::new().expect("member libcrux provider");
    let mut member_signers = Vec::with_capacity(member_count - 1);
    let mut member_key_packages = Vec::with_capacity(member_count - 1);
    for leaf_index in 1..member_count {
        let signer =
            SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("member signer");
        signer
            .store(member_provider.storage())
            .expect("store member signer");
        let credential =
            format!("did:web:m{leaf_index}.co#00000000-0000-4000-8000-{leaf_index:012}")
                .into_bytes();
        let key_package = KeyPackage::builder()
            .leaf_node_capabilities(exact_capabilities())
            .key_package_lifetime(Lifetime::init(
                now_unix_seconds - 60,
                now_unix_seconds + 3_600,
            ))
            .build(
                XWING_CIPHERSUITE,
                &member_provider,
                &signer,
                CredentialWithKey {
                    credential: BasicCredential::new(credential).into(),
                    signature_key: signer.to_public_vec().into(),
                },
            )
            .expect("build member KeyPackage")
            .key_package()
            .clone();
        member_signers.push(signer);
        member_key_packages.push(key_package);
    }

    let mut transitions = Vec::with_capacity(member_count);
    let mut final_welcome = None;
    for (offset, key_package) in member_key_packages.into_iter().enumerate() {
        let next_member_count = offset + 2;
        let aad = format!("grow-to-{next_member_count}").into_bytes();
        alice_group.set_aad(aad.clone());
        let (commit, welcome, _) = alice_group
            .add_members(&alice_provider, &alice_signer, &[key_package])
            .expect("create sequential Add Commit");
        let commit = commit
            .tls_serialize_detached()
            .expect("serialize sequential Add Commit");
        let welcome = welcome
            .tls_serialize_detached()
            .expect("serialize sequential Welcome");
        alice_group
            .merge_pending_commit(&alice_provider)
            .expect("merge sequential Add Commit");
        let (group_context_hash, confirmation_tag) =
            exported_group_coordinate(&alice_group, &alice_provider, &alice_signer);
        transitions.push(RightmostSenderTransition {
            aad,
            commit,
            group_context_hash,
            confirmation_tag,
            sender_index: 0,
            expected_member_count: next_member_count,
            expected_add_count: 1,
            expected_remove_count: 0,
        });
        final_welcome = Some(welcome);
    }

    let welcome_message =
        MlsMessageIn::tls_deserialize_exact(final_welcome.expect("rightmost member Welcome"))
            .expect("parse rightmost member Welcome");
    let MlsMessageBodyIn::Welcome(welcome) = welcome_message.extract() else {
        panic!("rightmost member fixture must contain Welcome");
    };
    let mut rightmost_group = StagedWelcome::new_from_welcome(
        &member_provider,
        group_config.join_config(),
        welcome,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("stage rightmost member Welcome")
    .into_group(&member_provider)
    .expect("join rightmost member");
    let rightmost_signer = member_signers.pop().expect("rightmost signer");
    let remove_aad = b"rightmost-remove".to_vec();
    rightmost_group.set_aad(remove_aad.clone());
    let (remove, _, _) = rightmost_group
        .remove_members(
            &member_provider,
            &rightmost_signer,
            &[LeafNodeIndex::new(1)],
        )
        .expect("rightmost member creates Remove Commit");
    let remove = remove
        .tls_serialize_detached()
        .expect("serialize rightmost-member Remove Commit");
    rightmost_group
        .merge_pending_commit(&member_provider)
        .expect("merge rightmost-member Remove Commit");
    let (group_context_hash, confirmation_tag) =
        exported_group_coordinate(&rightmost_group, &member_provider, &rightmost_signer);
    transitions.push(RightmostSenderTransition {
        aad: remove_aad,
        commit: remove,
        group_context_hash,
        confirmation_tag,
        sender_index: u32::try_from(member_count - 1).expect("bounded leaf index"),
        expected_member_count: member_count - 1,
        expected_add_count: 0,
        expected_remove_count: 1,
    });

    let replacement_signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("replacement signer");
    replacement_signer
        .store(member_provider.storage())
        .expect("store replacement signer");
    let replacement_key_package = KeyPackage::builder()
        .leaf_node_capabilities(exact_capabilities())
        .key_package_lifetime(Lifetime::init(
            now_unix_seconds - 60,
            now_unix_seconds + 3_600,
        ))
        .build(
            XWING_CIPHERSUITE,
            &member_provider,
            &replacement_signer,
            CredentialWithKey {
                credential: BasicCredential::new(
                    format!(
                        "did:web:r{member_count}.co#00000000-0000-4000-8000-{:012}",
                        member_count + 100
                    )
                    .into_bytes(),
                )
                .into(),
                signature_key: replacement_signer.to_public_vec().into(),
            },
        )
        .expect("build replacement KeyPackage")
        .key_package()
        .clone();
    let add_aad = b"rightmost-add".to_vec();
    rightmost_group.set_aad(add_aad.clone());
    let (add, _, _) = rightmost_group
        .add_members(
            &member_provider,
            &rightmost_signer,
            &[replacement_key_package],
        )
        .expect("rightmost member creates Add Commit");
    let add = add
        .tls_serialize_detached()
        .expect("serialize rightmost-member Add Commit");
    rightmost_group
        .merge_pending_commit(&member_provider)
        .expect("merge rightmost-member Add Commit");
    let (group_context_hash, confirmation_tag) =
        exported_group_coordinate(&rightmost_group, &member_provider, &rightmost_signer);
    transitions.push(RightmostSenderTransition {
        aad: add_aad,
        commit: add,
        group_context_hash,
        confirmation_tag,
        sender_index: u32::try_from(member_count - 1).expect("bounded leaf index"),
        expected_member_count: member_count,
        expected_add_count: 1,
        expected_remove_count: 0,
    });

    RightmostSenderFixture {
        alice_signature_key,
        now_unix_seconds,
        genesis_group_info,
        transitions,
    }
}

fn coherent_wire_fixture_with_group_id(group_id: &[u8]) -> CoherentWireFixture {
    let provider = openmls_libcrux_crypto::Provider::new().expect("libcrux provider");
    let alice_signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("Alice signer");
    alice_signer
        .store(provider.storage())
        .expect("store Alice signer");
    let alice_signature_key = alice_signer.to_public_vec();
    let now_unix_seconds = frozen_now();
    let exact_capabilities = || {
        Capabilities::new(
            Some(&[ProtocolVersion::Mls10]),
            Some(&[XWING_CIPHERSUITE]),
            Some(&[]),
            Some(&[]),
            Some(&[CredentialType::Basic]),
        )
    };
    let group_id = group_id.to_vec();
    let group_config = MlsGroupCreateConfig::builder()
        .ciphersuite(XWING_CIPHERSUITE)
        .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .capabilities(exact_capabilities())
        .lifetime(Lifetime::init(
            now_unix_seconds - 60,
            now_unix_seconds + 3_600,
        ))
        .build();
    let mut alice_group = MlsGroup::new_with_group_id(
        &provider,
        &alice_signer,
        &group_config,
        GroupId::from_slice(&group_id),
        CredentialWithKey {
            credential: BasicCredential::new(TEST_ALICE_CREDENTIAL.to_vec()).into(),
            signature_key: alice_signature_key.clone().into(),
        },
    )
    .expect("create singleton XWing group");
    let genesis_group_info = alice_group
        .export_group_info(provider.crypto(), &alice_signer, true)
        .expect("export singleton GroupInfo")
        .tls_serialize_detached()
        .expect("serialize wire-format 4 GroupInfo");

    let bob_signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("Bob signer");
    bob_signer
        .store(provider.storage())
        .expect("store Bob signer");
    let bob_key_package = KeyPackage::builder()
        .leaf_node_capabilities(exact_capabilities())
        .key_package_lifetime(Lifetime::init(
            now_unix_seconds - 60,
            now_unix_seconds + 3_600,
        ))
        .build(
            XWING_CIPHERSUITE,
            &provider,
            &bob_signer,
            CredentialWithKey {
                credential: BasicCredential::new(TEST_BOB_CREDENTIAL.to_vec()).into(),
                signature_key: bob_signer.to_public_vec().into(),
            },
        )
        .expect("build Bob KeyPackage")
        .key_package()
        .clone();
    let bob_key_package_ref = bob_key_package
        .hash_ref(provider.crypto())
        .expect("Bob KeyPackageRef")
        .as_slice()
        .try_into()
        .expect("SHA-256 KeyPackageRef");
    alice_group.set_aad(b"commit-aad".to_vec());
    let (public_add_commit, welcome, _) = alice_group
        .add_members(&provider, &alice_signer, &[bob_key_package])
        .expect("create public Add commit and Welcome");
    let public_add_commit = public_add_commit
        .tls_serialize_detached()
        .expect("serialize wire-format 1 commit");
    let welcome = welcome
        .tls_serialize_detached()
        .expect("serialize wire-format 3 Welcome");
    alice_group
        .merge_pending_commit(&provider)
        .expect("advance Alice to epoch 1");
    let (add_group_context_hash, add_confirmation_tag) =
        exported_group_coordinate(&alice_group, &provider, &alice_signer);
    alice_group.set_aad(b"application-aad".to_vec());
    let private_application = alice_group
        .create_message(&provider, &alice_signer, b"ciphertext-blind payload")
        .expect("create epoch-1 private application")
        .tls_serialize_detached()
        .expect("serialize wire-format 2 private application");
    alice_group.set_aad(b"remove-aad".to_vec());
    let (public_remove_commit, _, _) = alice_group
        .remove_members(&provider, &alice_signer, &[LeafNodeIndex::new(1)])
        .expect("create public Remove commit");
    let public_remove_commit = public_remove_commit
        .tls_serialize_detached()
        .expect("serialize public Remove commit");
    alice_group
        .merge_pending_commit(&provider)
        .expect("advance Alice to epoch 2");
    let (remove_group_context_hash, remove_confirmation_tag) =
        exported_group_coordinate(&alice_group, &provider, &alice_signer);

    CoherentWireFixture {
        group_id,
        alice_signature_key,
        alice_signer,
        now_unix_seconds,
        genesis_group_info,
        public_add_commit,
        add_group_context_hash,
        add_confirmation_tag,
        public_remove_commit,
        remove_group_context_hash,
        remove_confirmation_tag,
        welcome,
        bob_key_package_ref,
        private_application,
    }
}

fn coherent_wire_fixture() -> CoherentWireFixture {
    coherent_wire_fixture_with_group_id(b"0123456789abcdef0123456789abcdef")
}

fn group_info_policy(fixture: &CoherentWireFixture) -> GroupInfoValidationPolicy<'_> {
    GroupInfoValidationPolicy {
        expected_basic_credential: TEST_ALICE_CREDENTIAL,
        expected_signature_key: &fixture.alice_signature_key,
        now_unix_seconds: fixture.now_unix_seconds,
        max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
        max_ratchet_tree_bytes: 786_432,
        max_members: 1,
    }
}

fn standalone_group_info_policy(
    fixture: &GenesisGroupInfoFixture,
) -> GroupInfoValidationPolicy<'_> {
    GroupInfoValidationPolicy {
        expected_basic_credential: b"did:plc:alice#genesis",
        expected_signature_key: &fixture.signature_key,
        now_unix_seconds: fixture.now_unix_seconds,
        max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
        max_ratchet_tree_bytes: 786_432,
        max_members: 1,
    }
}

fn coordinate_for_validated_group(
    group_info: &ValidatedGroupInfo,
    generation: u64,
    state_version: u64,
) -> PublicGroupSnapshotCoordinate {
    PublicGroupSnapshotCoordinate::new(
        TEST_CONVERSATION_ID,
        generation,
        state_version,
        group_info.group_id().try_into().expect("32-byte group id"),
        group_info.epoch(),
        *group_info.group_context_hash(),
        *group_info.confirmation_tag(),
        PublicGroupSnapshotLifecycle::Active,
    )
}

fn binding_for_validated_group(
    group_info: &ValidatedGroupInfo,
    generation: u64,
    state_version: u64,
) -> PublicGroupSnapshotBinding {
    let encoded = encode_public_group_snapshot(group_info.public_state())
        .expect("encode exact validated public state");
    public_group_snapshot_binding(
        group_info.public_state(),
        &encoded,
        &coordinate_for_validated_group(group_info, generation, state_version),
    )
    .expect("bind validated state to trusted test coordinate")
}

fn successor_coordinate(
    prior: &PublicGroupSnapshotBinding,
    group_context_hash: [u8; 32],
    confirmation_tag: [u8; 32],
) -> PublicGroupSnapshotCoordinate {
    PublicGroupSnapshotCoordinate::new(
        *prior.conversation_id(),
        prior.generation(),
        prior.state_version().checked_add(1).expect("state version"),
        *prior.group_id(),
        prior.epoch().checked_add(1).expect("epoch"),
        group_context_hash,
        confirmation_tag,
        PublicGroupSnapshotLifecycle::Active,
    )
}

fn commit_policy<'a>(
    expected_aad: &'a [u8],
    trusted_prior_binding: &'a PublicGroupSnapshotBinding,
    expected_next_coordinate: &'a PublicGroupSnapshotCoordinate,
    now_unix_seconds: u64,
    max_members: usize,
) -> PublicCommitValidationPolicy<'a> {
    PublicCommitValidationPolicy {
        expected_aad,
        trusted_prior_binding,
        expected_next_coordinate,
        now_unix_seconds,
        max_members,
    }
}

fn wrong_content_type_artifacts() -> (Vec<u8>, Vec<u8>) {
    fn new_group(
        provider: &openmls_libcrux_crypto::Provider,
        signer: &SignatureKeyPair,
        policy: WireFormatPolicy,
        group_byte: u8,
    ) -> MlsGroup {
        MlsGroup::new_with_group_id(
            provider,
            signer,
            &MlsGroupCreateConfig::builder()
                .ciphersuite(XWING_CIPHERSUITE)
                .wire_format_policy(policy)
                .capabilities(exact_capabilities())
                .build(),
            GroupId::from_slice(&[group_byte; 32]),
            CredentialWithKey {
                credential: BasicCredential::new(b"did:plc:alice#content".to_vec()).into(),
                signature_key: signer.to_public_vec().into(),
            },
        )
        .expect("create content-type test group")
    }

    fn bob_key_package(provider: &openmls_libcrux_crypto::Provider, group_byte: u8) -> KeyPackage {
        let signer =
            SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("Bob signer");
        signer.store(provider.storage()).expect("store Bob signer");
        KeyPackage::builder()
            .leaf_node_capabilities(exact_capabilities())
            .build(
                XWING_CIPHERSUITE,
                provider,
                &signer,
                CredentialWithKey {
                    credential: BasicCredential::new(vec![group_byte; 16]).into(),
                    signature_key: signer.to_public_vec().into(),
                },
            )
            .expect("build Bob KeyPackage")
            .key_package()
            .clone()
    }

    let public_provider = openmls_libcrux_crypto::Provider::new().expect("public libcrux provider");
    let public_signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("public signer");
    public_signer
        .store(public_provider.storage())
        .expect("store public signer");
    let mut public_group = new_group(
        &public_provider,
        &public_signer,
        openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY,
        0x51,
    );
    let (public_proposal, _) = public_group
        .propose_add_member(
            &public_provider,
            &public_signer,
            &bob_key_package(&public_provider, 0x51),
        )
        .expect("create public Add proposal");

    let private_provider =
        openmls_libcrux_crypto::Provider::new().expect("private libcrux provider");
    let private_signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("private signer");
    private_signer
        .store(private_provider.storage())
        .expect("store private signer");
    let mut private_group = new_group(
        &private_provider,
        &private_signer,
        openmls::group::PURE_CIPHERTEXT_WIRE_FORMAT_POLICY,
        0x52,
    );
    let (private_commit, _, _) = private_group
        .add_members(
            &private_provider,
            &private_signer,
            &[bob_key_package(&private_provider, 0x52)],
        )
        .expect("create private Add commit");

    (
        public_proposal
            .tls_serialize_detached()
            .expect("serialize public Proposal"),
        private_commit
            .tls_serialize_detached()
            .expect("serialize private Commit"),
    )
}

fn external_commit_wire() -> Vec<u8> {
    let alice_provider = openmls_libcrux_crypto::Provider::new().expect("Alice libcrux provider");
    let alice_signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("Alice signer");
    alice_signer
        .store(alice_provider.storage())
        .expect("store Alice signer");
    let alice_group = MlsGroup::new_with_group_id(
        &alice_provider,
        &alice_signer,
        &MlsGroupCreateConfig::builder()
            .ciphersuite(XWING_CIPHERSUITE)
            .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .capabilities(exact_capabilities())
            .build(),
        GroupId::from_slice(&[0xEC; 32]),
        CredentialWithKey {
            credential: BasicCredential::new(b"did:plc:alice#external-source".to_vec()).into(),
            signature_key: alice_signer.to_public_vec().into(),
        },
    )
    .expect("create external-commit source group");
    let group_info_bytes = alice_group
        .export_group_info(alice_provider.crypto(), &alice_signer, true)
        .expect("export external-commit GroupInfo")
        .tls_serialize_detached()
        .expect("serialize external-commit GroupInfo");
    let group_info = match MlsMessageIn::tls_deserialize_exact(&group_info_bytes)
        .expect("parse external-commit GroupInfo")
        .extract()
    {
        MlsMessageBodyIn::GroupInfo(group_info) => group_info,
        _ => panic!("exported GroupInfo must use the GroupInfo wrapper"),
    };

    let joiner_provider = openmls_libcrux_crypto::Provider::new().expect("joiner libcrux provider");
    let joiner_signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("joiner signer");
    joiner_signer
        .store(joiner_provider.storage())
        .expect("store joiner signer");
    let (_, bundle) = MlsGroup::external_commit_builder()
        .build_group(
            &joiner_provider,
            group_info,
            CredentialWithKey {
                credential: BasicCredential::new(b"did:plc:mallory#external-joiner".to_vec())
                    .into(),
                signature_key: joiner_signer.to_public_vec().into(),
            },
        )
        .expect("build external-commit group")
        .leaf_node_parameters(
            LeafNodeParameters::builder()
                .with_capabilities(exact_capabilities())
                .build(),
        )
        .load_psks(joiner_provider.storage())
        .expect("load external-commit PSKs")
        .build(
            joiner_provider.rand(),
            joiner_provider.crypto(),
            &joiner_signer,
            |_| true,
        )
        .expect("build external Commit")
        .finalize(&joiner_provider)
        .expect("finalize external Commit");

    bundle
        .commit()
        .tls_serialize_detached()
        .expect("serialize external Commit")
}

#[test]
fn coherent_xwing_artifacts_validate_with_visible_metadata_and_public_group_seam() {
    let fixture = coherent_wire_fixture();

    let group_info = validate_group_info(&fixture.genesis_group_info, group_info_policy(&fixture))
        .expect("strict singleton GroupInfo");
    assert_eq!(group_info.group_id(), fixture.group_id);
    assert_eq!(group_info.epoch(), 0);
    assert_eq!(group_info.public_group().ciphersuite(), XWING_CIPHERSUITE);
    let encoded_group_info =
        TestGroupInfoEnvelope::tls_deserialize_exact(&fixture.genesis_group_info)
            .expect("parse generated GroupInfo into RFC wire mirror");
    let context_bytes = encoded_group_info
        .group_info
        .context
        .tls_serialize_detached()
        .expect("serialize exact GroupContext");
    let expected_context_hash: [u8; 32] = Sha256::digest(context_bytes).into();
    assert_eq!(group_info.group_context_hash(), &expected_context_hash);
    assert_eq!(
        group_info.confirmation_tag().as_slice(),
        encoded_group_info.group_info.confirmation_tag.as_slice()
    );
    let public_snapshot = encode_public_group_snapshot(group_info.public_state())
        .expect("snapshot validated GroupInfo state with its original provider");
    let trusted_coordinate = coordinate_for_validated_group(&group_info, 0, 0);
    let snapshot_binding = public_group_snapshot_binding(
        group_info.public_state(),
        &public_snapshot,
        &trusted_coordinate,
    )
    .expect("bind exact GroupInfo state to trusted outer coordinate");
    let restored = decode_public_group_snapshot(&public_snapshot, &snapshot_binding)
        .expect("restore validated GroupInfo state into a fresh provider");
    assert_eq!(
        restored.public_group().group_id().as_slice(),
        fixture.group_id
    );
    assert_eq!(restored.public_group().group_context().epoch().as_u64(), 0);

    let commit = validate_public_commit(&fixture.public_add_commit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("strict public Add commit");
    assert_eq!(commit.group_id(), fixture.group_id);
    assert_eq!(commit.epoch(), 0);
    assert_eq!(commit.aad(), b"commit-aad");
    assert!(matches!(commit.sender(), Sender::Member(index) if index.u32() == 0));
    let expected_next_coordinate = successor_coordinate(
        &snapshot_binding,
        fixture.add_group_context_hash,
        fixture.add_confirmation_tag,
    );
    let processed = process_public_commit(
        group_info.public_state(),
        commit,
        commit_policy(
            b"commit-aad",
            &snapshot_binding,
            &expected_next_coordinate,
            fixture.now_unix_seconds,
            100,
        ),
    )
    .expect("signature-check, policy-check, and merge Add Commit in disposable state");
    assert_eq!(
        group_info.public_group().group_context().epoch().as_u64(),
        0,
        "processing must not mutate the authoritative prior state"
    );
    assert_eq!(processed.next_binding().epoch(), 1);
    assert_eq!(processed.next_state().public_group().members().count(), 2);
    assert_eq!(processed.adds().len(), 1);
    assert!(processed.removes().is_empty());
    assert_eq!(processed.adds()[0].basic_credential(), TEST_BOB_CREDENTIAL);
    assert_eq!(
        processed.adds()[0].key_package().key_package_ref(),
        &fixture.bob_key_package_ref
    );
    assert_eq!(processed.sender_update().leaf_index(), 0);
    assert_ne!(
        processed.sender_update().prior_encryption_key(),
        processed.sender_update().next_encryption_key()
    );
    let reloaded =
        decode_public_group_snapshot(processed.next_snapshot(), processed.next_binding())
            .expect("returned merged snapshot must be self-consistent and exactly bound");
    assert_eq!(reloaded.public_group().group_context().epoch().as_u64(), 1);

    let welcome =
        validate_welcome(&fixture.welcome, MAX_WELCOME_WIRE_BYTES).expect("strict XWing Welcome");
    assert_eq!(welcome.inner_bytes(), &fixture.welcome[4..]);
    assert_eq!(welcome.key_package_refs(), &[fixture.bob_key_package_ref]);

    let private =
        validate_private_application(&fixture.private_application, MAX_PRIVATE_MESSAGE_WIRE_BYTES)
            .expect("strict private application");
    assert_eq!(private.group_id(), fixture.group_id);
    assert_eq!(private.epoch(), 1);
    assert_eq!(private.aad(), b"application-aad");
}

#[test]
fn snapshot_binding_and_load_accept_exact_basic_credential_boundaries() {
    let maximum_hostname = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    let maximum_bare_did = format!("did:web:{maximum_hostname}");
    for credential in [
        b"did:web:a.co#00000000-0000-4000-8000-000000000000".to_vec(),
        format!("{maximum_bare_did}#00000000-0000-4000-8000-000000000000").into_bytes(),
    ] {
        assert!(matches!(credential.len(), 49 | 298));
        let fixture = genesis_group_info_fixture_with_credential(
            Some(exact_capabilities()),
            Some(Lifetime::init(frozen_now() - 60, frozen_now() + 3_600)),
            &credential,
        );
        let validated = validate_group_info(
            &fixture.bytes,
            GroupInfoValidationPolicy {
                expected_basic_credential: &credential,
                expected_signature_key: &fixture.signature_key,
                now_unix_seconds: fixture.now_unix_seconds,
                max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
                max_ratchet_tree_bytes: 786_432,
                max_members: 1,
            },
        )
        .expect("validate boundary-credential GroupInfo");
        let snapshot = encode_public_group_snapshot(validated.public_state())
            .expect("encode boundary-credential public state");
        let coordinate = coordinate_for_validated_group(&validated, 0, 0);
        let binding =
            public_group_snapshot_binding(validated.public_state(), &snapshot, &coordinate)
                .expect("bind boundary-credential public state");
        let restored = decode_public_group_snapshot(&snapshot, &binding)
            .expect("reload boundary-credential public state");
        assert_eq!(
            restored
                .public_group()
                .members()
                .next()
                .expect("singleton member")
                .credential
                .serialized_content(),
            credential
        );
    }
}

#[test]
fn stateful_commit_rejects_wrong_aad_coordinate_signature_lifetime_and_member_bound_atomically() {
    let fixture = coherent_wire_fixture();
    let group_info = validate_group_info(&fixture.genesis_group_info, group_info_policy(&fixture))
        .expect("strict prior state");
    let prior_binding = binding_for_validated_group(&group_info, 0, 0);
    let expected_add_coordinate = successor_coordinate(
        &prior_binding,
        fixture.add_group_context_hash,
        fixture.add_confirmation_tag,
    );

    let commit = validate_public_commit(&fixture.public_add_commit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("structural Commit");
    assert_eq!(
        process_public_commit(
            group_info.public_state(),
            commit,
            commit_policy(
                b"wrong-aad",
                &prior_binding,
                &expected_add_coordinate,
                fixture.now_unix_seconds,
                100,
            ),
        )
        .expect_err("AAD mismatch"),
        WireValidationError::CommitAadMismatch
    );
    assert_eq!(group_info.epoch(), 0);

    let foreign = coherent_wire_fixture_with_group_id(b"fedcba9876543210fedcba9876543210");
    let commit = validate_public_commit(&foreign.public_add_commit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("foreign structurally valid Commit");
    assert_eq!(
        process_public_commit(
            group_info.public_state(),
            commit,
            commit_policy(
                b"commit-aad",
                &prior_binding,
                &expected_add_coordinate,
                fixture.now_unix_seconds,
                100,
            ),
        )
        .expect_err("wrong group coordinate"),
        WireValidationError::CommitCoordinateMismatch
    );
    assert_eq!(group_info.epoch(), 0);

    let mut bad_signature = fixture.public_add_commit.clone();
    let signature_byte = bad_signature.len() - 67;
    bad_signature[signature_byte] ^= 0x80;
    let commit = validate_public_commit(&bad_signature, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("signature mutation remains canonical TLS");
    assert_eq!(
        process_public_commit(
            group_info.public_state(),
            commit,
            commit_policy(
                b"commit-aad",
                &prior_binding,
                &expected_add_coordinate,
                fixture.now_unix_seconds,
                100,
            ),
        )
        .expect_err("invalid member signature"),
        WireValidationError::InvalidPublicCommit
    );
    assert_eq!(group_info.epoch(), 0);

    let commit = validate_public_commit(&fixture.public_add_commit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("structural Commit");
    assert_eq!(
        process_public_commit(
            group_info.public_state(),
            commit,
            commit_policy(
                b"commit-aad",
                &prior_binding,
                &expected_add_coordinate,
                fixture.now_unix_seconds + 3_600,
                100,
            ),
        )
        .expect_err("Add lifetime is closed at not_after"),
        WireValidationError::InvalidCommitAdd
    );
    assert_eq!(group_info.epoch(), 0);

    let commit = validate_public_commit(&fixture.public_add_commit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("structural Commit");
    assert_eq!(
        process_public_commit(
            group_info.public_state(),
            commit,
            commit_policy(
                b"commit-aad",
                &prior_binding,
                &expected_add_coordinate,
                fixture.now_unix_seconds,
                1,
            ),
        )
        .expect_err("post-state member bound"),
        WireValidationError::TooManyMembers {
            actual: 2,
            maximum: 1,
        }
    );
    assert_eq!(group_info.epoch(), 0);

    let commit = validate_public_commit(&fixture.public_add_commit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("structural Commit");
    let applied = process_public_commit(
        group_info.public_state(),
        commit,
        commit_policy(
            b"commit-aad",
            &prior_binding,
            &expected_add_coordinate,
            fixture.now_unix_seconds,
            100,
        ),
    )
    .expect("first application");
    let replay = validate_public_commit(&fixture.public_add_commit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("structural replay");
    let replay_next_coordinate =
        successor_coordinate(applied.next_binding(), [0x33; 32], [0x44; 32]);
    assert_eq!(
        process_public_commit(
            applied.next_state(),
            replay,
            commit_policy(
                b"commit-aad",
                applied.next_binding(),
                &replay_next_coordinate,
                fixture.now_unix_seconds,
                100,
            ),
        )
        .expect_err("epoch-zero replay against epoch one"),
        WireValidationError::CommitCoordinateMismatch
    );
    assert_eq!(applied.next_binding().epoch(), 1);
}

#[test]
fn stateful_commit_requires_every_signed_successor_outer_coordinate_field() {
    let fixture = coherent_wire_fixture();
    let prior = validate_group_info(&fixture.genesis_group_info, group_info_policy(&fixture))
        .expect("strict prior state");
    let prior_binding = binding_for_validated_group(&prior, 0, 0);
    let correct = successor_coordinate(
        &prior_binding,
        fixture.add_group_context_hash,
        fixture.add_confirmation_tag,
    );
    let coordinate = |conversation_id,
                      generation,
                      state_version,
                      group_id,
                      epoch,
                      group_context_hash,
                      confirmation_tag,
                      lifecycle| {
        PublicGroupSnapshotCoordinate::new(
            conversation_id,
            generation,
            state_version,
            group_id,
            epoch,
            group_context_hash,
            confirmation_tag,
            lifecycle,
        )
    };
    let mut wrong_conversation_id = *correct.conversation_id();
    wrong_conversation_id[15] ^= 1;
    let mut wrong_group_id = *correct.group_id();
    wrong_group_id[0] ^= 1;
    let mut wrong_context_hash = *correct.group_context_hash();
    wrong_context_hash[0] ^= 1;
    let mut wrong_confirmation_tag = *correct.confirmation_tag();
    wrong_confirmation_tag[0] ^= 1;
    let bad_coordinates = [
        (
            "conversationId",
            coordinate(
                wrong_conversation_id,
                correct.generation(),
                correct.state_version(),
                *correct.group_id(),
                correct.epoch(),
                *correct.group_context_hash(),
                *correct.confirmation_tag(),
                correct.lifecycle(),
            ),
        ),
        (
            "generation",
            coordinate(
                *correct.conversation_id(),
                correct.generation() + 1,
                correct.state_version(),
                *correct.group_id(),
                correct.epoch(),
                *correct.group_context_hash(),
                *correct.confirmation_tag(),
                correct.lifecycle(),
            ),
        ),
        (
            "stateVersion",
            coordinate(
                *correct.conversation_id(),
                correct.generation(),
                correct.state_version() + 1,
                *correct.group_id(),
                correct.epoch(),
                *correct.group_context_hash(),
                *correct.confirmation_tag(),
                correct.lifecycle(),
            ),
        ),
        (
            "groupId",
            coordinate(
                *correct.conversation_id(),
                correct.generation(),
                correct.state_version(),
                wrong_group_id,
                correct.epoch(),
                *correct.group_context_hash(),
                *correct.confirmation_tag(),
                correct.lifecycle(),
            ),
        ),
        (
            "epoch",
            coordinate(
                *correct.conversation_id(),
                correct.generation(),
                correct.state_version(),
                *correct.group_id(),
                correct.epoch() + 1,
                *correct.group_context_hash(),
                *correct.confirmation_tag(),
                correct.lifecycle(),
            ),
        ),
        (
            "groupContextHash",
            coordinate(
                *correct.conversation_id(),
                correct.generation(),
                correct.state_version(),
                *correct.group_id(),
                correct.epoch(),
                wrong_context_hash,
                *correct.confirmation_tag(),
                correct.lifecycle(),
            ),
        ),
        (
            "confirmationTag",
            coordinate(
                *correct.conversation_id(),
                correct.generation(),
                correct.state_version(),
                *correct.group_id(),
                correct.epoch(),
                *correct.group_context_hash(),
                wrong_confirmation_tag,
                correct.lifecycle(),
            ),
        ),
        (
            "lifecycle",
            coordinate(
                *correct.conversation_id(),
                correct.generation(),
                correct.state_version(),
                *correct.group_id(),
                correct.epoch(),
                *correct.group_context_hash(),
                *correct.confirmation_tag(),
                PublicGroupSnapshotLifecycle::Superseded,
            ),
        ),
    ];

    for (field, bad_coordinate) in bad_coordinates {
        let commit =
            validate_public_commit(&fixture.public_add_commit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
                .expect("structural Add Commit");
        assert_eq!(
            process_public_commit(
                prior.public_state(),
                commit,
                commit_policy(
                    b"commit-aad",
                    &prior_binding,
                    &bad_coordinate,
                    fixture.now_unix_seconds,
                    100,
                ),
            )
            .expect_err("mismatched signed successor coordinate"),
            WireValidationError::CommitCoordinateMismatch,
            "successor {field} mismatch escaped validation"
        );
        assert_eq!(prior.epoch(), 0, "{field} mismatch mutated prior state");
    }
}

#[test]
fn public_commit_raw_profile_rejects_duplicate_reference_and_overflow_before_deduplication() {
    let fixture = coherent_wire_fixture();
    let one_add = public_commit_proposal_bytes(&fixture.public_add_commit);
    assert!(!one_add.is_empty());

    let duplicate_add = replace_public_commit_proposals(
        &fixture.public_add_commit,
        [one_add.as_slice(), one_add.as_slice()].concat(),
    );
    assert_eq!(
        validate_public_commit(&duplicate_add, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
            .expect_err("duplicate Add"),
        WireValidationError::DuplicateCommitProposal
    );

    let remove = [
        vec![ProposalOrRefType::Proposal as u8, 0, 3],
        7_u32.to_be_bytes().to_vec(),
    ]
    .concat();
    let duplicate_remove = replace_public_commit_proposals(
        &fixture.public_add_commit,
        [remove.as_slice(), remove.as_slice()].concat(),
    );
    assert_eq!(
        validate_public_commit(&duplicate_remove, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
            .expect_err("duplicate Remove"),
        WireValidationError::DuplicateCommitProposal
    );

    let mut reference = vec![ProposalOrRefType::Reference as u8];
    reference.extend_from_slice(
        &VLBytes::from(vec![0xA5; 32])
            .tls_serialize_detached()
            .expect("serialize ProposalRef"),
    );
    let by_reference = replace_public_commit_proposals(&fixture.public_add_commit, reference);
    assert_eq!(
        validate_public_commit(&by_reference, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
            .expect_err("proposal reference"),
        WireValidationError::ReferencedCommitProposal
    );

    let mut too_many = Vec::new();
    for leaf_index in 0_u32..101 {
        too_many.push(ProposalOrRefType::Proposal as u8);
        too_many.extend_from_slice(&3_u16.to_be_bytes());
        too_many.extend_from_slice(&leaf_index.to_be_bytes());
    }
    let over_limit = replace_public_commit_proposals(&fixture.public_add_commit, too_many);
    assert_eq!(
        validate_public_commit(&over_limit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
            .expect_err("more than 100 proposals"),
        WireValidationError::TooManyCommitProposals
    );
}

#[test]
fn public_commit_raw_profile_rejects_every_unsupported_proposal_family() {
    let fixture = coherent_wire_fixture();
    let one_add = public_commit_proposal_bytes(&fixture.public_add_commit);
    let mut encoded_key_package = &one_add[3..];
    let key_package = TestWireKeyPackage::tls_deserialize(&mut encoded_key_package)
        .expect("parse Add KeyPackage");
    assert!(encoded_key_package.is_empty());
    let update_leaf = key_package
        .payload
        .leaf_node
        .tls_serialize_detached()
        .expect("serialize Update leaf");

    // Each body is syntactically valid for OpenMLS' structural preflight. The
    // clean profile rejects the proposal type itself before state processing.
    let unsupported = [
        ("Update", 2_u16, update_leaf),
        ("PreSharedKey", 4, vec![1, 0, 0]),
        ("ReInit", 5, vec![0, 0, 1, 0, 77, 0]),
        ("ExternalInit", 6, vec![0]),
        ("GroupContextExtensions", 7, vec![0]),
        ("draft proposal", 8, vec![0]),
        ("SelfRemove", 10, vec![]),
        ("GREASE", 0x0A0A, vec![0]),
        ("private-use Custom", 0xF000, vec![0]),
    ];
    for (name, proposal_type, body) in unsupported {
        let mut proposal = vec![ProposalOrRefType::Proposal as u8];
        proposal.extend_from_slice(&proposal_type.to_be_bytes());
        proposal.extend_from_slice(&body);
        let mutated = replace_public_commit_proposals(&fixture.public_add_commit, proposal);
        let expected_err = if name == "GREASE" {
            // OpenMLS 0.10 rejects GREASE proposal payloads during TLS wire decode (RFC 9420 §13.5).
            WireValidationError::Malformed
        } else {
            WireValidationError::UnsupportedCommitProposal
        };
        assert_eq!(
            validate_public_commit(&mutated, MAX_PUBLIC_MESSAGE_WIRE_BYTES).expect_err(name),
            expected_err,
            "{name} escaped the closed Add/Remove profile"
        );
    }
}

#[test]
fn public_commit_rejects_noncanonical_xwing_path_keys_and_kem_outputs() {
    let fixture = coherent_wire_fixture();
    let welcome = TestWelcomeEnvelope::tls_deserialize_exact(&fixture.welcome)
        .expect("parse Welcome KEM output fixture");
    let canonical_kem_output = welcome.welcome.secrets[0]
        .encrypted_group_secrets
        .kem_output
        .clone();

    for (alias_name, apply_alias) in x25519_noncanonical_aliases() {
        let bad_leaf = mutate_public_commit_update_path(&fixture.public_add_commit, |path| {
            let mut key = path.leaf_node.payload.encryption_key.as_slice().to_vec();
            apply_alias(&mut key);
            path.leaf_node.payload.encryption_key = key.into();
        });
        assert_eq!(
            validate_public_commit(&bad_leaf, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
                .expect_err("noncanonical update-path leaf"),
            WireValidationError::InvalidXwingPublicKey,
            "Commit update-path leaf {alias_name} escaped validation"
        );

        let bad_parent = mutate_public_commit_update_path(&fixture.public_add_commit, |path| {
            let node = path.nodes.first_mut().expect("nonempty direct path");
            let mut key = node.public_key.as_slice().to_vec();
            apply_alias(&mut key);
            node.public_key = key.into();
        });
        assert_eq!(
            validate_public_commit(&bad_parent, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
                .expect_err("noncanonical update-path parent"),
            WireValidationError::InvalidXwingPublicKey,
            "Commit update-path parent {alias_name} escaped validation"
        );

        let bad_kem_output = mutate_public_commit_update_path(&fixture.public_add_commit, |path| {
            let node = path.nodes.first_mut().expect("nonempty direct path");
            let mut kem_output = canonical_kem_output.as_slice().to_vec();
            apply_alias(&mut kem_output);
            node.encrypted_path_secrets.push(TestHpkeCiphertext {
                kem_output: kem_output.into(),
                ciphertext: vec![0xA5; 48].into(),
            });
        });
        assert_eq!(
            validate_public_commit(&bad_kem_output, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
                .expect_err("noncanonical path KEM output"),
            WireValidationError::InvalidXwingKemOutput,
            "Commit update-path KEM output {alias_name} escaped validation"
        );
    }

    for ciphertext_length in [0, 16, 47, 49] {
        let wrong_ciphertext =
            mutate_public_commit_update_path(&fixture.public_add_commit, |path| {
                path.nodes
                    .first_mut()
                    .expect("nonempty direct path")
                    .encrypted_path_secrets
                    .push(TestHpkeCiphertext {
                        kem_output: canonical_kem_output.clone(),
                        ciphertext: vec![0xA5; ciphertext_length].into(),
                    });
            });
        assert_eq!(
            validate_public_commit(&wrong_ciphertext, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
                .expect_err("wrong path ciphertext length"),
            WireValidationError::InvalidHpkeCiphertext
        );
    }
}

#[test]
fn stateful_commit_accepts_a_clean_sender_refresh_and_rejects_sender_path_mutation() {
    let empty = stateful_commit_fixture(StatefulCommitVariant::EmptySelfUpdate);
    let prior = stateful_fixture_group_info(&empty);
    let prior_binding = binding_for_validated_group(&prior, 0, 0);
    let expected_next_coordinate = successor_coordinate(
        &prior_binding,
        empty.next_group_context_hash,
        empty.next_confirmation_tag,
    );
    let commit = validate_public_commit(&empty.commit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("structural self-update Commit");
    let refreshed = process_public_commit(
        prior.public_state(),
        commit,
        commit_policy(
            b"variant-aad",
            &prior_binding,
            &expected_next_coordinate,
            empty.now_unix_seconds,
            100,
        ),
    )
    .expect("proposal-free member refresh is a sender-key effect");
    assert!(refreshed.adds().is_empty());
    assert!(refreshed.removes().is_empty());
    assert_ne!(
        refreshed.sender_update().prior_encryption_key(),
        refreshed.sender_update().next_encryption_key(),
        "the authenticated update path must rotate the sender encryption key"
    );
    assert_eq!(refreshed.next_binding().epoch(), 1);
    assert_eq!(prior.epoch(), 0);

    for (variant, reason) in [
        (
            StatefulCommitVariant::EmptyWithExtraPathCapabilities,
            "proposal-free refresh path capabilities outside the exact singleton profile",
        ),
        (
            StatefulCommitVariant::EmptyWithChangedPathCredential,
            "proposal-free refresh path changes the sender identity",
        ),
        (
            StatefulCommitVariant::AddWithExtraPathCapabilities,
            "path capabilities outside the exact singleton profile",
        ),
        (
            StatefulCommitVariant::AddWithChangedPathCredential,
            "path changes the sender identity",
        ),
    ] {
        let fixture = stateful_commit_fixture(variant);
        let prior = stateful_fixture_group_info(&fixture);
        let prior_binding = binding_for_validated_group(&prior, 0, 0);
        let expected_next_coordinate = successor_coordinate(&prior_binding, [0x33; 32], [0x44; 32]);
        let commit = validate_public_commit(&fixture.commit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
            .expect("structural Add Commit");
        assert_eq!(
            process_public_commit(
                prior.public_state(),
                commit,
                commit_policy(
                    b"variant-aad",
                    &prior_binding,
                    &expected_next_coordinate,
                    fixture.now_unix_seconds,
                    100,
                ),
            )
            .expect_err(reason),
            WireValidationError::InvalidCommitUpdatePath,
            "{reason}"
        );
        assert_eq!(prior.epoch(), 0, "failure mutated prior state: {reason}");
    }
}

#[test]
fn stateful_remove_commit_derives_exact_removed_identity_and_next_snapshot() {
    let fixture = coherent_wire_fixture();
    let prior = validate_group_info(&fixture.genesis_group_info, group_info_policy(&fixture))
        .expect("genesis prior");
    let prior_binding = binding_for_validated_group(&prior, 0, 0);
    let expected_add_coordinate = successor_coordinate(
        &prior_binding,
        fixture.add_group_context_hash,
        fixture.add_confirmation_tag,
    );
    let add = validate_public_commit(&fixture.public_add_commit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("Add Commit");
    let epoch_one = process_public_commit(
        prior.public_state(),
        add,
        commit_policy(
            b"commit-aad",
            &prior_binding,
            &expected_add_coordinate,
            fixture.now_unix_seconds,
            100,
        ),
    )
    .expect("apply Add");

    let remove =
        validate_public_commit(&fixture.public_remove_commit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
            .expect("Remove Commit");
    let expected_remove_coordinate = successor_coordinate(
        epoch_one.next_binding(),
        fixture.remove_group_context_hash,
        fixture.remove_confirmation_tag,
    );
    let epoch_two = process_public_commit(
        epoch_one.next_state(),
        remove,
        commit_policy(
            b"remove-aad",
            epoch_one.next_binding(),
            &expected_remove_coordinate,
            fixture.now_unix_seconds,
            100,
        ),
    )
    .expect("apply Remove");
    assert_eq!(epoch_one.next_binding().epoch(), 1);
    assert_eq!(epoch_two.next_binding().epoch(), 2);
    assert!(epoch_two.adds().is_empty());
    assert_eq!(epoch_two.removes().len(), 1);
    assert_eq!(epoch_two.removes()[0].leaf_index(), 1);
    assert_eq!(
        epoch_two.removes()[0].basic_credential(),
        TEST_BOB_CREDENTIAL
    );
    assert_eq!(epoch_two.next_state().public_group().members().count(), 1);
    decode_public_group_snapshot(epoch_two.next_snapshot(), epoch_two.next_binding())
        .expect("Remove snapshot is exact and coherent");
}

#[test]
fn rightmost_member_commits_round_trip_across_trimmed_non_power_of_two_trees() {
    for member_count in [3_usize, 5, 6, 7] {
        let fixture = rightmost_sender_fixture(member_count);
        let genesis = validate_group_info(
            &fixture.genesis_group_info,
            GroupInfoValidationPolicy {
                expected_basic_credential: TEST_ALICE_CREDENTIAL,
                expected_signature_key: &fixture.alice_signature_key,
                now_unix_seconds: fixture.now_unix_seconds,
                max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
                max_ratchet_tree_bytes: 786_432,
                max_members: 1,
            },
        )
        .expect("validate rightmost-sender genesis state");
        let mut binding = binding_for_validated_group(&genesis, 0, 0);
        let mut state = genesis.into_public_state();

        for transition in fixture.transitions {
            let commit = validate_public_commit(&transition.commit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
                .expect("validate rightmost-sender Commit wire profile");
            let expected_coordinate = successor_coordinate(
                &binding,
                transition.group_context_hash,
                transition.confirmation_tag,
            );
            let processed = process_public_commit(
                &state,
                commit,
                commit_policy(
                    &transition.aad,
                    &binding,
                    &expected_coordinate,
                    fixture.now_unix_seconds,
                    100,
                ),
            )
            .unwrap_or_else(|error| {
                panic!(
                    "{member_count}-leaf tree rejected sender leaf {}: {error:?}",
                    transition.sender_index
                )
            });
            assert_eq!(
                processed.sender_update().leaf_index(),
                transition.sender_index
            );
            assert_eq!(
                processed.next_state().public_group().members().count(),
                transition.expected_member_count
            );
            assert_eq!(processed.adds().len(), transition.expected_add_count);
            assert_eq!(processed.removes().len(), transition.expected_remove_count);
            decode_public_group_snapshot(processed.next_snapshot(), processed.next_binding())
                .expect("round-trip non-power-of-two public snapshot");
            binding = processed.next_binding().clone();
            state = processed.into_next_state();
        }
    }
}

#[test]
fn group_info_rejects_openmls_default_creator_capabilities() {
    let now = frozen_now();
    // OpenMLS 0.10 (#2205) narrowed builder default capabilities to the single active suite;
    // explicitly construct broad multi-suite capabilities to verify closed-profile rejection.
    let broad_capabilities = Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[
            XWING_CIPHERSUITE,
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        ]),
        Some(&[]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    );
    let broad_fixture = genesis_group_info_fixture(
        Some(broad_capabilities),
        Some(Lifetime::init(now - 60, now + 3_600)),
    );
    assert_eq!(
        validate_group_info(
            &broad_fixture.bytes,
            standalone_group_info_policy(&broad_fixture),
        )
        .expect_err("multi-suite creator capabilities must not pass the closed profile"),
        WireValidationError::UnsupportedCapabilities
    );
    // And verify OpenMLS 0.10's minimal default matches the closed single-suite profile.
    let minimal_default =
        genesis_group_info_fixture(None, Some(Lifetime::init(now - 60, now + 3_600)));
    assert!(
        validate_group_info(
            &minimal_default.bytes,
            standalone_group_info_policy(&minimal_default),
        )
        .is_ok(),
        "OpenMLS 0.10 minimal default capabilities must satisfy the closed single-suite profile"
    );
}

#[test]
fn group_info_uses_repository_signed_time_floor_instead_of_os_time() {
    const LIFETIME_NOT_BEFORE: u64 = 100;
    const LIFETIME_NOT_AFTER: u64 = 750;
    const REPOSITORY_SIGNED_TIME_MILLIS: i64 = 150_999;

    assert_eq!(
        catbird_server::chat_protocol::wire::trusted_unix_millis_to_seconds(-1),
        None,
        "pre-epoch sealed instants are outside the protocol time domain"
    );
    assert_eq!(
        catbird_server::chat_protocol::wire::trusted_unix_millis_to_seconds(999),
        Some(0),
        "the production seam is total and floors nonnegative subseconds"
    );

    let fixture = genesis_group_info_fixture(
        Some(exact_capabilities()),
        Some(Lifetime::init(LIFETIME_NOT_BEFORE, LIFETIME_NOT_AFTER)),
    );
    let os_time = frozen_now();
    assert!(
        os_time > LIFETIME_NOT_AFTER,
        "fixture must make operating-system time diverge from sealed repository time"
    );
    let wall_clock_group_info = match MlsMessageIn::tls_deserialize_exact(&fixture.bytes)
        .expect("parse historical GroupInfo")
        .extract()
    {
        MlsMessageBodyIn::GroupInfo(group_info) => group_info,
        _ => panic!("exported GroupInfo must use the GroupInfo wrapper"),
    };
    let wall_clock_tree = wall_clock_group_info
        .extensions()
        .ratchet_tree()
        .expect("fixture carries ratchet tree")
        .ratchet_tree()
        .clone();
    let wall_clock_provider =
        openmls_libcrux_crypto::Provider::new().expect("wall-clock import provider");
    assert!(
        PublicGroup::from_external(
            wall_clock_provider.crypto(),
            wall_clock_provider.storage(),
            wall_clock_tree,
            wall_clock_group_info,
            ProposalStore::new(),
        )
        .is_err(),
        "the same signed leaf must fail if the operating-system clock is consulted"
    );

    let repository_time_seconds =
        catbird_server::chat_protocol::wire::trusted_unix_millis_to_seconds(
            REPOSITORY_SIGNED_TIME_MILLIS,
        )
        .expect("sealed repository time is nonnegative");
    assert_eq!(
        repository_time_seconds, 150,
        "production conversion floors the sealed millisecond instant"
    );

    let validated = validate_group_info(
        &fixture.bytes,
        GroupInfoValidationPolicy {
            expected_basic_credential: b"did:plc:alice#genesis",
            expected_signature_key: &fixture.signature_key,
            now_unix_seconds: repository_time_seconds,
            max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
            max_ratchet_tree_bytes: 786_432,
            max_members: 1,
        },
    )
    .expect("repository-signed trusted instant is authoritative despite divergent OS time");
    assert_eq!(validated.public_group().members().count(), 1);

    assert!(
        validate_group_info(
            &fixture.bytes,
            GroupInfoValidationPolicy {
                expected_basic_credential: b"did:plc:alice#genesis",
                expected_signature_key: &fixture.signature_key,
                now_unix_seconds: repository_time_seconds + 1,
                max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
                max_ratchet_tree_bytes: 786_432,
                max_members: 1,
            },
        )
        .is_err(),
        "rounding 150.999s to 151 would leave only 599s and must fail"
    );
}

#[test]
fn group_info_rejects_short_remaining_and_excessive_creator_lifetimes() {
    let now = frozen_now();
    let short = genesis_group_info_fixture(
        Some(exact_capabilities()),
        Some(Lifetime::init(now - 60, now + 599)),
    );
    assert!(
        validate_group_info(&short.bytes, standalone_group_info_policy(&short)).is_err(),
        "genesis leaf must retain at least ten minutes at frozen validation time"
    );

    let long = genesis_group_info_fixture(
        Some(exact_capabilities()),
        Some(Lifetime::init(
            now - 60,
            now - 60 + MAX_KEY_PACKAGE_LIFETIME_SECONDS + 1,
        )),
    );
    assert!(
        validate_group_info(&long.bytes, standalone_group_info_policy(&long)).is_err(),
        "genesis leaf lifetime span must obey the clean maximum"
    );
}

#[test]
fn group_info_rejects_nested_trailing_bytes_in_known_extensions() {
    let fixture = coherent_wire_fixture();
    let envelope = TestGroupInfoEnvelope::tls_deserialize_exact(&fixture.genesis_group_info)
        .expect("parse generated GroupInfo into RFC wire mirror");

    for extension_index in 0..2 {
        let mut padded = envelope.clone();
        let mut data = padded.group_info.extensions[extension_index]
            .extension_data
            .as_slice()
            .to_vec();
        data.push(0xA5);
        padded.group_info.extensions[extension_index].extension_data = data.into();
        let bytes = padded
            .tls_serialize_detached()
            .expect("serialize internally padded GroupInfo");
        assert!(
            validate_group_info(&bytes, group_info_policy(&fixture)).is_err(),
            "known extension {} accepted unsigned nested trailing data",
            padded.group_info.extensions[extension_index].extension_type
        );
    }
}

#[test]
fn group_info_rejects_nonempty_epoch_zero_confirmed_transcript_hash() {
    let fixture = coherent_wire_fixture();
    let mut malformed = TestGroupInfoEnvelope::tls_deserialize_exact(&fixture.genesis_group_info)
        .expect("parse generated GroupInfo into RFC wire mirror");
    malformed.group_info.context.confirmed_transcript_hash = vec![0xCC; 32].into();
    resign_test_group_info(&mut malformed, &fixture.alice_signer);
    let bytes = malformed
        .tls_serialize_detached()
        .expect("serialize signed nonempty genesis transcript hash");
    assert!(
        validate_group_info(&bytes, group_info_policy(&fixture)).is_err(),
        "epoch-zero confirmed transcript hash must be empty"
    );
}

#[test]
fn group_info_binds_but_does_not_verify_a_well_shaped_confirmation_tag_mac() {
    let fixture = coherent_wire_fixture();
    let original = validate_group_info(&fixture.genesis_group_info, group_info_policy(&fixture))
        .expect("validate original GroupInfo");
    let mut forged = TestGroupInfoEnvelope::tls_deserialize_exact(&fixture.genesis_group_info)
        .expect("parse generated GroupInfo into RFC wire mirror");
    let forged_tag = [0xA7; 32];
    assert_ne!(forged.group_info.confirmation_tag.as_slice(), forged_tag);
    forged.group_info.confirmation_tag = forged_tag.to_vec().into();
    resign_test_group_info(&mut forged, &fixture.alice_signer);
    let forged_bytes = forged
        .tls_serialize_detached()
        .expect("serialize signature-valid GroupInfo with forged confirmation tag");

    // A PublicGroup has no epoch secrets. It can verify the GroupInfo
    // signature and bind the exact received tag into transcript/snapshot
    // state, but only a client can verify the confirmation MAC. A client MAC
    // failure must therefore reject this transition and enter recovery.
    let structurally_valid = validate_group_info(&forged_bytes, group_info_policy(&fixture))
        .expect("public service accepts signature-valid, well-shaped opaque tag");
    assert_eq!(structurally_valid.confirmation_tag(), &forged_tag);
    assert_eq!(
        structurally_valid.group_context_hash(),
        original.group_context_hash(),
        "changing only the confirmation tag must not alter GroupContext"
    );

    let snapshot = encode_public_group_snapshot(structurally_valid.public_state())
        .expect("encode public state carrying the exact received tag");
    let forged_coordinate = coordinate_for_validated_group(&structurally_valid, 0, 0);
    public_group_snapshot_binding(
        structurally_valid.public_state(),
        &snapshot,
        &forged_coordinate,
    )
    .expect("snapshot binding preserves the exact opaque tag");

    let original_tag_coordinate = PublicGroupSnapshotCoordinate::new(
        *forged_coordinate.conversation_id(),
        forged_coordinate.generation(),
        forged_coordinate.state_version(),
        *forged_coordinate.group_id(),
        forged_coordinate.epoch(),
        *forged_coordinate.group_context_hash(),
        *original.confirmation_tag(),
        forged_coordinate.lifecycle(),
    );
    assert!(
        public_group_snapshot_binding(
            structurally_valid.public_state(),
            &snapshot,
            &original_tag_coordinate,
        )
        .is_err(),
        "the service must never substitute a different tag while persisting"
    );
}

#[test]
fn group_info_rejects_malformed_creator_xwing_encryption_key() {
    let fixture = coherent_wire_fixture();
    let mut malformed = TestGroupInfoEnvelope::tls_deserialize_exact(&fixture.genesis_group_info)
        .expect("parse generated GroupInfo into RFC wire mirror");
    mutate_singleton_leaf(&mut malformed, &fixture.alice_signer, |leaf| {
        leaf.payload.encryption_key = vec![0xFF; 1_216].into();
    });
    let bytes = malformed
        .tls_serialize_detached()
        .expect("serialize signed GroupInfo with invalid XWing leaf key");
    assert!(
        validate_group_info(&bytes, group_info_policy(&fixture)).is_err(),
        "invalid ML-KEM bytes must not enter genesis public state"
    );

    for (alias_name, apply_alias) in x25519_noncanonical_aliases() {
        let mut noncanonical_leaf =
            TestGroupInfoEnvelope::tls_deserialize_exact(&fixture.genesis_group_info)
                .expect("parse generated GroupInfo into RFC wire mirror");
        mutate_singleton_leaf(&mut noncanonical_leaf, &fixture.alice_signer, |leaf| {
            let mut key = leaf.payload.encryption_key.as_slice().to_vec();
            apply_alias(&mut key);
            leaf.payload.encryption_key = key.into();
        });
        assert_eq!(
            validate_group_info(
                &noncanonical_leaf
                    .tls_serialize_detached()
                    .expect("serialize noncanonical creator leaf"),
                group_info_policy(&fixture),
            )
            .expect_err("noncanonical creator leaf"),
            WireValidationError::InvalidXwingPublicKey,
            "GroupInfo creator {alias_name} entered public state"
        );

        let mut noncanonical_external =
            TestGroupInfoEnvelope::tls_deserialize_exact(&fixture.genesis_group_info)
                .expect("parse generated GroupInfo into RFC wire mirror");
        let external_extension = &mut noncanonical_external.group_info.extensions[1];
        assert_eq!(external_extension.extension_type, 4);
        let mut external_key =
            VLBytes::tls_deserialize_exact(external_extension.extension_data.as_slice())
                .expect("parse ExternalPub HPKE key")
                .as_slice()
                .to_vec();
        apply_alias(&mut external_key);
        external_extension.extension_data = VLBytes::from(external_key)
            .tls_serialize_detached()
            .expect("serialize noncanonical ExternalPub")
            .into();
        resign_test_group_info(&mut noncanonical_external, &fixture.alice_signer);
        assert_eq!(
            validate_group_info(
                &noncanonical_external
                    .tls_serialize_detached()
                    .expect("serialize noncanonical ExternalPub GroupInfo"),
                group_info_policy(&fixture),
            )
            .expect_err("noncanonical ExternalPub"),
            WireValidationError::InvalidXwingPublicKey,
            "GroupInfo ExternalPub {alias_name} entered public state"
        );
    }
}

#[test]
fn group_info_rejects_non_key_package_creator_leaf_source() {
    let fixture = coherent_wire_fixture();
    let mut malformed = TestGroupInfoEnvelope::tls_deserialize_exact(&fixture.genesis_group_info)
        .expect("parse generated GroupInfo into RFC wire mirror");
    mutate_singleton_leaf(&mut malformed, &fixture.alice_signer, |leaf| {
        leaf.payload.source = TestWireLeafNodeSource::Update;
    });
    let bytes = malformed
        .tls_serialize_detached()
        .expect("serialize GroupInfo with Update-source creator leaf");
    assert_eq!(
        validate_group_info(&bytes, group_info_policy(&fixture))
            .expect_err("Update-source creator leaf must be rejected"),
        WireValidationError::UnsupportedLeafSource
    );
}

#[test]
fn group_info_rejects_creator_leaf_extensions() {
    let fixture = coherent_wire_fixture();
    let mut malformed = TestGroupInfoEnvelope::tls_deserialize_exact(&fixture.genesis_group_info)
        .expect("parse generated GroupInfo into RFC wire mirror");
    mutate_singleton_leaf(&mut malformed, &fixture.alice_signer, |leaf| {
        leaf.payload.extensions.push(TestExtension {
            extension_type: 0xF001,
            extension_data: vec![0x01].into(),
        });
    });
    let bytes = malformed
        .tls_serialize_detached()
        .expect("serialize GroupInfo with creator leaf extension");
    assert_eq!(
        validate_group_info(&bytes, group_info_policy(&fixture))
            .expect_err("creator leaf extensions must be rejected"),
        WireValidationError::UnsupportedExtensions
    );
}

#[test]
fn welcome_rejects_more_than_one_hundred_encrypted_recipients() {
    let fixture = coherent_wire_fixture();
    let mut envelope = TestWelcomeEnvelope::tls_deserialize_exact(&fixture.welcome)
        .expect("parse generated Welcome into RFC wire mirror");
    let secret = envelope.welcome.secrets[0].clone();
    envelope.welcome.secrets = vec![secret; 101];
    let bytes = envelope
        .tls_serialize_detached()
        .expect("serialize oversized-recipient Welcome");
    assert_eq!(
        validate_welcome(&bytes, MAX_WELCOME_WIRE_BYTES),
        Err(WireValidationError::TooManyWelcomeRecipients {
            actual: 101,
            maximum: 100,
        })
    );
}

#[test]
fn welcome_rejects_non_sha256_and_duplicate_new_member_refs() {
    let fixture = coherent_wire_fixture();
    let mut envelope = TestWelcomeEnvelope::tls_deserialize_exact(&fixture.welcome)
        .expect("parse generated Welcome into the RFC wire mirror");

    let mut empty = envelope.clone();
    empty.welcome.secrets.clear();
    assert_eq!(
        validate_welcome(
            &empty
                .tls_serialize_detached()
                .expect("serialize empty Welcome"),
            MAX_WELCOME_WIRE_BYTES,
        ),
        Err(WireValidationError::EmptyWelcome)
    );

    envelope.welcome.secrets[0].new_member = vec![0xA5; 31].into();
    let wrong_length = envelope
        .tls_serialize_detached()
        .expect("serialize wrong-length Welcome");
    assert_eq!(
        validate_welcome(&wrong_length, MAX_WELCOME_WIRE_BYTES),
        Err(WireValidationError::WrongWelcomeKeyPackageRefLength { actual: 31 })
    );

    let mut envelope = TestWelcomeEnvelope::tls_deserialize_exact(&fixture.welcome)
        .expect("parse generated Welcome into the RFC wire mirror");
    envelope
        .welcome
        .secrets
        .push(envelope.welcome.secrets[0].clone());
    let duplicate = envelope
        .tls_serialize_detached()
        .expect("serialize duplicate-ref Welcome");
    assert_eq!(
        validate_welcome(&duplicate, MAX_WELCOME_WIRE_BYTES),
        Err(WireValidationError::DuplicateWelcomeKeyPackageRef)
    );
}

#[test]
fn welcome_rejects_noncanonical_or_unusable_xwing_kem_outputs() {
    let fixture = coherent_wire_fixture();
    for (alias_name, apply_alias) in x25519_noncanonical_aliases() {
        let mut envelope = TestWelcomeEnvelope::tls_deserialize_exact(&fixture.welcome)
            .expect("parse generated Welcome into RFC wire mirror");
        let mut kem_output = envelope.welcome.secrets[0]
            .encrypted_group_secrets
            .kem_output
            .as_slice()
            .to_vec();
        apply_alias(&mut kem_output);
        envelope.welcome.secrets[0]
            .encrypted_group_secrets
            .kem_output = kem_output.into();
        assert_eq!(
            validate_welcome(
                &envelope
                    .tls_serialize_detached()
                    .expect("serialize noncanonical Welcome KEM output"),
                MAX_WELCOME_WIRE_BYTES,
            ),
            Err(WireValidationError::InvalidXwingKemOutput),
            "Welcome KEM output {alias_name} escaped validation"
        );
    }

    for kem_output in [vec![0xA5; 1_119], vec![0xA5; 1_121], {
        let mut output = TestWelcomeEnvelope::tls_deserialize_exact(&fixture.welcome)
            .expect("parse Welcome")
            .welcome
            .secrets[0]
            .encrypted_group_secrets
            .kem_output
            .as_slice()
            .to_vec();
        output[1_088..].fill(0);
        output
    }] {
        let mut envelope = TestWelcomeEnvelope::tls_deserialize_exact(&fixture.welcome)
            .expect("parse generated Welcome into RFC wire mirror");
        envelope.welcome.secrets[0]
            .encrypted_group_secrets
            .kem_output = kem_output.into();
        assert_eq!(
            validate_welcome(
                &envelope
                    .tls_serialize_detached()
                    .expect("serialize unusable Welcome KEM output"),
                MAX_WELCOME_WIRE_BYTES,
            ),
            Err(WireValidationError::InvalidXwingKemOutput)
        );
    }

    for ciphertext_length in [0, 15] {
        let mut envelope = TestWelcomeEnvelope::tls_deserialize_exact(&fixture.welcome)
            .expect("parse generated Welcome into RFC wire mirror");
        envelope.welcome.secrets[0]
            .encrypted_group_secrets
            .ciphertext = vec![0xA5; ciphertext_length].into();
        assert_eq!(
            validate_welcome(
                &envelope
                    .tls_serialize_detached()
                    .expect("serialize short Welcome ciphertext"),
                MAX_WELCOME_WIRE_BYTES,
            ),
            Err(WireValidationError::InvalidHpkeCiphertext)
        );
    }
}

#[test]
fn malformed_wire_decoders_never_let_dependency_panics_escape() {
    let mut rng = StdRng::seed_from_u64(0x4341_5442_4952_4457);
    let expected_signature_key = [0_u8; 32];
    for wire_format in [
        WireFormat::PublicMessage,
        WireFormat::PrivateMessage,
        WireFormat::Welcome,
        WireFormat::GroupInfo,
        WireFormat::KeyPackage,
    ] {
        for case in 0..512 {
            let mut encoded = vec![0_u8; 4 + usize::try_from(rng.next_u32() % 2_048).unwrap()];
            rng.fill_bytes(&mut encoded);
            encoded[..2].copy_from_slice(&1_u16.to_be_bytes());
            encoded[2..4].copy_from_slice(&(wire_format as u16).to_be_bytes());
            let outcome = catch_unwind(AssertUnwindSafe(|| match wire_format {
                WireFormat::PublicMessage => {
                    let _ = validate_public_commit(&encoded, MAX_PUBLIC_MESSAGE_WIRE_BYTES);
                }
                WireFormat::PrivateMessage => {
                    let _ = validate_private_application(&encoded, MAX_PRIVATE_MESSAGE_WIRE_BYTES);
                }
                WireFormat::Welcome => {
                    let _ = validate_welcome(&encoded, MAX_WELCOME_WIRE_BYTES);
                }
                WireFormat::GroupInfo => {
                    let _ = validate_group_info(
                        &encoded,
                        GroupInfoValidationPolicy {
                            expected_basic_credential: b"did:plc:fuzz#device",
                            expected_signature_key: &expected_signature_key,
                            now_unix_seconds: 1_000,
                            max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
                            max_ratchet_tree_bytes: MAX_GROUP_INFO_WIRE_BYTES,
                            max_members: 100,
                        },
                    );
                }
                WireFormat::KeyPackage => {
                    let _ = validate_key_package(
                        &encoded,
                        KeyPackageValidationPolicy {
                            expected_basic_credential: b"did:plc:fuzz#device",
                            expected_signature_key: &expected_signature_key,
                            now_unix_seconds: 1_000,
                            max_bytes: MAX_KEY_PACKAGE_WIRE_BYTES,
                        },
                    );
                }
            }));
            assert!(
                outcome.is_ok(),
                "wire format {} case {case} escaped as a panic",
                wire_format as u16
            );
        }
    }
}

#[test]
fn all_visible_group_ids_must_be_exactly_32_bytes() {
    let fixture = coherent_wire_fixture_with_group_id(&[0x42; 31]);

    assert_eq!(
        validate_group_info(&fixture.genesis_group_info, group_info_policy(&fixture))
            .expect_err("short GroupInfo group ID must fail"),
        WireValidationError::WrongGroupIdLength { actual: 31 }
    );
    assert_eq!(
        validate_public_commit(&fixture.public_add_commit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
            .expect_err("short public Commit group ID must fail"),
        WireValidationError::WrongGroupIdLength { actual: 31 }
    );
    assert_eq!(
        validate_private_application(&fixture.private_application, MAX_PRIVATE_MESSAGE_WIRE_BYTES,)
            .expect_err("short private Application group ID must fail"),
        WireValidationError::WrongGroupIdLength { actual: 31 }
    );
}

#[test]
fn group_info_hashes_and_confirmation_tag_must_match_sha256_length() {
    let fixture = coherent_wire_fixture();
    let envelope = TestGroupInfoEnvelope::tls_deserialize_exact(&fixture.genesis_group_info)
        .expect("parse generated GroupInfo into RFC wire mirror");

    let mut malformed = envelope.clone();
    malformed.group_info.context.tree_hash = vec![0x11; 31].into();
    let bytes = malformed
        .tls_serialize_detached()
        .expect("serialize short tree hash");
    assert_eq!(
        validate_group_info(&bytes, group_info_policy(&fixture))
            .expect_err("short tree hash must fail"),
        WireValidationError::WrongTreeHashLength { actual: 31 }
    );

    let mut malformed = envelope;
    malformed.group_info.confirmation_tag = vec![0x33; 31].into();
    let bytes = malformed
        .tls_serialize_detached()
        .expect("serialize short confirmation tag");
    assert_eq!(
        validate_group_info(&bytes, group_info_policy(&fixture))
            .expect_err("short GroupInfo confirmation tag must fail"),
        WireValidationError::WrongConfirmationTagLength { actual: 31 }
    );
}

#[test]
fn group_info_rejects_wrong_suite_extensions_signer_identity_and_limits() {
    let fixture = coherent_wire_fixture();

    let mut wrong_suite = TestGroupInfoEnvelope::tls_deserialize_exact(&fixture.genesis_group_info)
        .expect("parse generated GroupInfo into RFC wire mirror");
    wrong_suite.group_info.context.ciphersuite = 1;
    assert_eq!(
        validate_group_info(
            &wrong_suite
                .tls_serialize_detached()
                .expect("serialize wrong-suite GroupInfo"),
            group_info_policy(&fixture),
        )
        .expect_err("wrong suite must fail before signature use"),
        WireValidationError::UnsupportedCiphersuite { actual: 1 }
    );

    let mut missing_external_pub =
        TestGroupInfoEnvelope::tls_deserialize_exact(&fixture.genesis_group_info)
            .expect("parse generated GroupInfo into RFC wire mirror");
    assert_eq!(
        missing_external_pub.group_info.extensions[1].extension_type,
        4
    );
    missing_external_pub.group_info.extensions.pop();
    assert_eq!(
        validate_group_info(
            &missing_external_pub
                .tls_serialize_detached()
                .expect("serialize missing-extension GroupInfo"),
            group_info_policy(&fixture),
        )
        .expect_err("missing ExternalPub must fail"),
        WireValidationError::UnsupportedGroupInfoExtensions
    );

    let wrong_signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("wrong signer");
    assert_eq!(
        validate_group_info(
            &fixture.genesis_group_info,
            GroupInfoValidationPolicy {
                expected_signature_key: &wrong_signer.to_public_vec(),
                ..group_info_policy(&fixture)
            },
        )
        .expect_err("foreign GroupInfo signer must fail"),
        WireValidationError::WrongGroupInfoSigner
    );
    assert_eq!(
        validate_group_info(
            &fixture.genesis_group_info,
            GroupInfoValidationPolicy {
                expected_basic_credential: b"did:plc:mallory#phone",
                ..group_info_policy(&fixture)
            },
        )
        .expect_err("foreign GroupInfo credential must fail"),
        WireValidationError::WrongGroupInfoCredential
    );

    assert!(matches!(
        validate_group_info(
            &fixture.genesis_group_info,
            GroupInfoValidationPolicy {
                max_ratchet_tree_bytes: 1,
                ..group_info_policy(&fixture)
            },
        ),
        Err(WireValidationError::RatchetTreeTooLarge { maximum: 1, .. })
    ));
    assert_eq!(
        validate_group_info(
            &fixture.genesis_group_info,
            GroupInfoValidationPolicy {
                max_members: 0,
                ..group_info_policy(&fixture)
            },
        )
        .expect_err("zero member budget must fail"),
        WireValidationError::InvalidLimit
    );
}

#[test]
fn all_artifacts_reject_alternate_wrappers_trailing_bytes_and_truncation() {
    let fixture = coherent_wire_fixture();

    assert!(matches!(
        validate_group_info(&fixture.welcome, group_info_policy(&fixture)),
        Err(WireValidationError::WrongWireFormat { actual, .. })
            if actual == WireFormat::Welcome as u16
    ));
    assert!(matches!(
        validate_welcome(&fixture.genesis_group_info, MAX_WELCOME_WIRE_BYTES),
        Err(WireValidationError::WrongWireFormat { actual, .. })
            if actual == WireFormat::GroupInfo as u16
    ));
    assert!(matches!(
        validate_public_commit(
            &fixture.private_application,
            MAX_PUBLIC_MESSAGE_WIRE_BYTES,
        ),
        Err(WireValidationError::WrongWireFormat { actual, .. })
            if actual == WireFormat::PrivateMessage as u16
    ));
    assert!(matches!(
        validate_private_application(
            &fixture.public_add_commit,
            MAX_PRIVATE_MESSAGE_WIRE_BYTES,
        ),
        Err(WireValidationError::WrongWireFormat { actual, .. })
            if actual == WireFormat::PublicMessage as u16
    ));

    let mut group_info_trailing = fixture.genesis_group_info.clone();
    group_info_trailing.push(0);
    assert_eq!(
        validate_group_info(&group_info_trailing, group_info_policy(&fixture))
            .expect_err("GroupInfo trailing byte must fail"),
        WireValidationError::TrailingData
    );
    let mut commit_truncated = fixture.public_add_commit.clone();
    commit_truncated.pop();
    assert_eq!(
        validate_public_commit(&commit_truncated, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
            .expect_err("Commit truncation must fail"),
        WireValidationError::Truncated
    );
    let mut welcome_trailing = fixture.welcome.clone();
    welcome_trailing.push(0);
    assert_eq!(
        validate_welcome(&welcome_trailing, MAX_WELCOME_WIRE_BYTES),
        Err(WireValidationError::TrailingData)
    );
    let mut private_truncated = fixture.private_application.clone();
    private_truncated.pop();
    assert_eq!(
        validate_private_application(&private_truncated, MAX_PRIVATE_MESSAGE_WIRE_BYTES),
        Err(WireValidationError::Truncated)
    );
}

#[test]
fn welcome_rejects_wrong_ciphersuite() {
    let fixture = coherent_wire_fixture();
    let mut wrong_suite = fixture.welcome;
    wrong_suite[4..6].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(
        validate_welcome(&wrong_suite, MAX_WELCOME_WIRE_BYTES),
        Err(WireValidationError::UnsupportedCiphersuite { actual: 1 })
    );
}

#[test]
fn public_commit_and_private_application_reject_wrong_content_types() {
    let (public_proposal, private_commit) = wrong_content_type_artifacts();

    assert!(matches!(
        validate_public_commit(&public_proposal, MAX_PUBLIC_MESSAGE_WIRE_BYTES),
        Err(WireValidationError::WrongContentType {
            expected: ContentType::Commit,
            actual: ContentType::Proposal,
        })
    ));
    assert!(matches!(
        validate_private_application(&private_commit, MAX_PRIVATE_MESSAGE_WIRE_BYTES),
        Err(WireValidationError::WrongContentType {
            expected: ContentType::Application,
            actual: ContentType::Commit,
        })
    ));
}

#[test]
fn public_commit_rejects_out_of_range_member_sender_index() {
    let fixture = coherent_wire_fixture();
    let prior = validate_group_info(&fixture.genesis_group_info, group_info_policy(&fixture))
        .expect("valid GroupInfo");
    let prior_binding = binding_for_validated_group(&prior, 0, 0);
    let expected_add_coordinate = successor_coordinate(
        &prior_binding,
        fixture.add_group_context_hash,
        fixture.add_confirmation_tag,
    );
    let prior_state = prior.public_state();
    let member_count = prior_state.public_group().members().count();
    assert_eq!(member_count, 1);

    let member_0_bytes = [0x01_u8, 0x00, 0x00, 0x00, 0x00];
    let offset = fixture
        .public_add_commit
        .windows(5)
        .position(|w| w == member_0_bytes)
        .expect("find sender offset");

    for bad_index in [member_count as u32, u32::MAX] {
        let mut mutated_commit_bytes = fixture.public_add_commit.clone();
        mutated_commit_bytes[offset + 1..offset + 5].copy_from_slice(&bad_index.to_be_bytes());

        let commit = validate_public_commit(&mutated_commit_bytes, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
            .expect("canonical wrapping and Sender::Member structure are preserved");
        assert_eq!(
            commit.sender(),
            &Sender::Member(openmls::prelude::LeafNodeIndex::new(bad_index))
        );

        let res = process_public_commit(
            prior_state,
            commit,
            commit_policy(
                b"commit-aad",
                &prior_binding,
                &expected_add_coordinate,
                fixture.now_unix_seconds,
                100,
            ),
        );
        assert_eq!(
            res.expect_err("out of range sender index must be rejected"),
            WireValidationError::NonMemberCommitSender
        );
        assert_eq!(prior_state.public_group().members().count(), member_count);
        assert_eq!(
            prior_state.public_group().group_context().epoch().as_u64(),
            0
        );
    }
}

#[test]
fn public_commit_rejects_real_new_member_external_commit_sender() {
    let external_commit = external_commit_wire();
    let parsed = MlsMessageIn::tls_deserialize_exact(&external_commit)
        .expect("parse generated external Commit");
    let MlsMessageBodyIn::PublicMessage(message) = parsed.extract() else {
        panic!("external Commit must be a PublicMessage");
    };
    assert_eq!(message.content_type(), ContentType::Commit);
    assert_eq!(message.sender(), &Sender::NewMemberCommit);

    assert_eq!(
        validate_public_commit(&external_commit, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
            .expect_err("clean protocol must reject a structurally valid signed external Commit"),
        WireValidationError::NonMemberCommitSender
    );
}

#[test]
fn strict_trusted_time_boundaries_99_100_150_200_201() {
    let fixture =
        genesis_group_info_fixture(Some(exact_capabilities()), Some(Lifetime::init(100, 200)));
    let parsed = MlsMessageIn::tls_deserialize_exact(&fixture.bytes).expect("parse GroupInfo");
    let MlsMessageBodyIn::GroupInfo(group_info) = parsed.extract() else {
        panic!("expected GroupInfo");
    };
    let tree = group_info
        .extensions()
        .ratchet_tree()
        .expect("tree extension")
        .ratchet_tree()
        .clone();

    let check_at = |seconds: u64| {
        let provider = openmls_libcrux_crypto::Provider::new().expect("provider");
        PublicGroup::from_external_with_lifetime_policy(
            provider.crypto(),
            provider.storage(),
            tree.clone(),
            group_info.clone(),
            ProposalStore::new(),
            LeafNodeLifetimePolicy::VerifyAt(seconds),
        )
    };

    // 99 is before not_before (100) -> Err
    assert!(check_at(99).is_err(), "99 must be rejected");

    // 100 is equal to not_before (inclusive lower bound: not_before <= now < not_after) -> Ok
    assert!(check_at(100).is_ok(), "100 must be accepted");

    // 150 is strictly within [100, 200) -> Ok
    assert!(check_at(150).is_ok(), "150 must be accepted");

    // 200 is equal to not_after (exclusive upper bound: now < 200) -> Err
    assert!(check_at(200).is_err(), "200 must be rejected");

    // 201 is after not_after (200) -> Err
    assert!(check_at(201).is_err(), "201 must be rejected");
}

#[test]
fn test_server_timestamp_millisecond_floor_vectors() {
    assert_eq!(
        catbird_server::chat_protocol::wire::trusted_unix_millis_to_seconds(-1),
        None
    );
    assert_eq!(
        catbird_server::chat_protocol::wire::trusted_unix_millis_to_seconds(0),
        Some(0)
    );
    assert_eq!(
        catbird_server::chat_protocol::wire::trusted_unix_millis_to_seconds(999),
        Some(0)
    );
    assert_eq!(
        catbird_server::chat_protocol::wire::trusted_unix_millis_to_seconds(1_000),
        Some(1)
    );
    assert_eq!(
        catbird_server::chat_protocol::wire::trusted_unix_millis_to_seconds(1_999),
        Some(1)
    );
    assert_eq!(
        catbird_server::chat_protocol::wire::trusted_unix_millis_to_seconds(150_000),
        Some(150)
    );
    assert_eq!(
        catbird_server::chat_protocol::wire::trusted_unix_millis_to_seconds(150_999),
        Some(150)
    );
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone)]
#[error("injected storage write failure")]
struct MockStorageError;

struct RecordingStorage {
    values: std::sync::Arc<parking_lot::RwLock<std::collections::HashMap<Vec<u8>, Vec<u8>>>>,
    write_attempts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    fail_writes: bool,
}

impl RecordingStorage {
    fn new(fail_writes: bool) -> Self {
        Self {
            values: std::sync::Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new())),
            write_attempts: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            fail_writes,
        }
    }
}

impl openmls_traits::public_storage::PublicStorageProvider<1> for RecordingStorage {
    type PublicError = MockStorageError;

    fn write_tree<
        GroupId: openmls_traits::storage::traits::GroupId<1>,
        TreeSync: openmls_traits::storage::traits::TreeSync<1>,
    >(
        &self,
        group_id: &GroupId,
        tree: &TreeSync,
    ) -> Result<(), Self::PublicError> {
        self.write_attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.fail_writes {
            return Err(MockStorageError);
        }
        let key = serde_json::to_vec(&group_id).unwrap();
        let value = serde_json::to_vec(&tree).unwrap();
        self.values.write().insert(key, value);
        Ok(())
    }

    fn write_interim_transcript_hash<
        GroupId: openmls_traits::storage::traits::GroupId<1>,
        InterimTranscriptHash: openmls_traits::storage::traits::InterimTranscriptHash<1>,
    >(
        &self,
        group_id: &GroupId,
        hash: &InterimTranscriptHash,
    ) -> Result<(), Self::PublicError> {
        self.write_attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.fail_writes {
            return Err(MockStorageError);
        }
        let key = serde_json::to_vec(&group_id).unwrap();
        let value = serde_json::to_vec(&hash).unwrap();
        self.values.write().insert(key, value);
        Ok(())
    }

    fn write_context<
        GroupId: openmls_traits::storage::traits::GroupId<1>,
        GroupContext: openmls_traits::storage::traits::GroupContext<1>,
    >(
        &self,
        group_id: &GroupId,
        context: &GroupContext,
    ) -> Result<(), Self::PublicError> {
        self.write_attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.fail_writes {
            return Err(MockStorageError);
        }
        let key = serde_json::to_vec(&group_id).unwrap();
        let value = serde_json::to_vec(&context).unwrap();
        self.values.write().insert(key, value);
        Ok(())
    }

    fn write_confirmation_tag<
        GroupId: openmls_traits::storage::traits::GroupId<1>,
        ConfirmationTag: openmls_traits::storage::traits::ConfirmationTag<1>,
    >(
        &self,
        group_id: &GroupId,
        tag: &ConfirmationTag,
    ) -> Result<(), Self::PublicError> {
        self.write_attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.fail_writes {
            return Err(MockStorageError);
        }
        let key = serde_json::to_vec(&group_id).unwrap();
        let value = serde_json::to_vec(&tag).unwrap();
        self.values.write().insert(key, value);
        Ok(())
    }

    fn queue_proposal<
        GroupId: openmls_traits::storage::traits::GroupId<1>,
        ProposalRef: openmls_traits::storage::traits::ProposalRef<1>,
        QueuedProposal: openmls_traits::storage::traits::QueuedProposal<1>,
    >(
        &self,
        _group_id: &GroupId,
        _proposal_ref: &ProposalRef,
        _proposal: &QueuedProposal,
    ) -> Result<(), Self::PublicError> {
        self.write_attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.fail_writes {
            return Err(MockStorageError);
        }
        Ok(())
    }

    fn queued_proposals<
        GroupId: openmls_traits::storage::traits::GroupId<1>,
        ProposalRef: openmls_traits::storage::traits::ProposalRef<1>,
        QueuedProposal: openmls_traits::storage::traits::QueuedProposal<1>,
    >(
        &self,
        _group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, Self::PublicError> {
        Ok(Vec::new())
    }

    fn tree<
        GroupId: openmls_traits::storage::traits::GroupId<1>,
        TreeSync: openmls_traits::storage::traits::TreeSync<1>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<TreeSync>, Self::PublicError> {
        let key = serde_json::to_vec(&group_id).unwrap();
        let values = self.values.read();
        Ok(values
            .get(&key)
            .and_then(|v| serde_json::from_slice(v).ok()))
    }

    fn group_context<
        GroupId: openmls_traits::storage::traits::GroupId<1>,
        GroupContext: openmls_traits::storage::traits::GroupContext<1>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupContext>, Self::PublicError> {
        let key = serde_json::to_vec(&group_id).unwrap();
        let values = self.values.read();
        Ok(values
            .get(&key)
            .and_then(|v| serde_json::from_slice(v).ok()))
    }

    fn interim_transcript_hash<
        GroupId: openmls_traits::storage::traits::GroupId<1>,
        InterimTranscriptHash: openmls_traits::storage::traits::InterimTranscriptHash<1>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<InterimTranscriptHash>, Self::PublicError> {
        let key = serde_json::to_vec(&group_id).unwrap();
        let values = self.values.read();
        Ok(values
            .get(&key)
            .and_then(|v| serde_json::from_slice(v).ok()))
    }

    fn confirmation_tag<
        GroupId: openmls_traits::storage::traits::GroupId<1>,
        ConfirmationTag: openmls_traits::storage::traits::ConfirmationTag<1>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ConfirmationTag>, Self::PublicError> {
        let key = serde_json::to_vec(&group_id).unwrap();
        let values = self.values.read();
        Ok(values
            .get(&key)
            .and_then(|v| serde_json::from_slice(v).ok()))
    }

    fn delete_tree<GroupId: openmls_traits::storage::traits::GroupId<1>>(
        &self,
        _group_id: &GroupId,
    ) -> Result<(), Self::PublicError> {
        Ok(())
    }

    fn delete_confirmation_tag<GroupId: openmls_traits::storage::traits::GroupId<1>>(
        &self,
        _group_id: &GroupId,
    ) -> Result<(), Self::PublicError> {
        Ok(())
    }

    fn delete_context<GroupId: openmls_traits::storage::traits::GroupId<1>>(
        &self,
        _group_id: &GroupId,
    ) -> Result<(), Self::PublicError> {
        Ok(())
    }

    fn delete_interim_transcript_hash<GroupId: openmls_traits::storage::traits::GroupId<1>>(
        &self,
        _group_id: &GroupId,
    ) -> Result<(), Self::PublicError> {
        Ok(())
    }

    fn remove_proposal<
        GroupId: openmls_traits::storage::traits::GroupId<1>,
        ProposalRef: openmls_traits::storage::traits::ProposalRef<1>,
    >(
        &self,
        _group_id: &GroupId,
        _proposal_ref: &ProposalRef,
    ) -> Result<(), Self::PublicError> {
        Ok(())
    }

    fn clear_proposal_queue<
        GroupId: openmls_traits::storage::traits::GroupId<1>,
        ProposalRef: openmls_traits::storage::traits::ProposalRef<1>,
    >(
        &self,
        _group_id: &GroupId,
    ) -> Result<(), Self::PublicError> {
        Ok(())
    }
}

#[test]
fn test_current_at_identical_injected_storage_failure_no_write() {
    let now = frozen_now();
    let fixture = genesis_group_info_fixture(
        Some(exact_capabilities()),
        Some(Lifetime::init(now - 60, now + 3600)),
    );
    let parsed = MlsMessageIn::tls_deserialize_exact(&fixture.bytes).expect("parse GroupInfo");
    let MlsMessageBodyIn::GroupInfo(group_info) = parsed.extract() else {
        panic!("expected GroupInfo");
    };

    let provider_current = openmls_libcrux_crypto::Provider::new().expect("provider");
    let provider_at = openmls_libcrux_crypto::Provider::new().expect("provider");
    let storage_current = RecordingStorage::new(true);
    let storage_at = RecordingStorage::new(true);
    let tree = group_info
        .extensions()
        .ratchet_tree()
        .expect("ratchet tree extension")
        .ratchet_tree()
        .clone();
    let res_current = PublicGroup::from_external(
        provider_current.crypto(),
        &storage_current,
        tree.clone(),
        group_info.clone(),
        ProposalStore::new(),
    );
    let res_at = PublicGroup::from_external_with_lifetime_policy(
        provider_at.crypto(),
        &storage_at,
        tree,
        group_info.clone(),
        ProposalStore::new(),
        LeafNodeLifetimePolicy::VerifyAt(now + 10),
    );

    assert_eq!(
        res_current.as_ref().unwrap_err(),
        &CreationFromExternalError::WriteToStorageError(MockStorageError)
    );
    assert_eq!(
        res_at.as_ref().unwrap_err(),
        &CreationFromExternalError::WriteToStorageError(MockStorageError)
    );
    assert_eq!(res_current.unwrap_err(), res_at.unwrap_err());
    assert!(
        storage_current.values.read().is_empty(),
        "zero retained records after injected storage failure"
    );
    assert!(
        storage_at.values.read().is_empty(),
        "zero retained records after injected storage failure"
    );

    // Separately verify that tree validation errors make ZERO storage write attempts and retain zero records
    let val_current_storage = RecordingStorage::new(false);
    let val_at_storage = RecordingStorage::new(false);
    let empty_tree =
        openmls::treesync::RatchetTreeIn::tls_deserialize_exact(&[0x00]).expect("empty tree");
    let val_res_current = PublicGroup::from_external(
        provider_current.crypto(),
        &val_current_storage,
        empty_tree.clone(),
        group_info.clone(),
        ProposalStore::new(),
    );
    let val_res_at = PublicGroup::from_external_with_lifetime_policy(
        provider_at.crypto(),
        &val_at_storage,
        empty_tree,
        group_info,
        ProposalStore::new(),
        LeafNodeLifetimePolicy::VerifyAt(150),
    );
    assert!(val_res_current.is_err());
    assert!(val_res_at.is_err());
    assert_eq!(
        val_current_storage
            .write_attempts
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "validation errors must make zero storage write attempts"
    );
    assert_eq!(
        val_at_storage
            .write_attempts
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "validation errors must make zero storage write attempts"
    );
    assert!(val_current_storage.values.read().is_empty());
    assert!(val_at_storage.values.read().is_empty());
}

#[test]
fn test_absence_of_catbird_skip_callsites() {
    let src_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    fn visit_dirs(
        dir: &std::path::Path,
        files: &mut Vec<std::path::PathBuf>,
    ) -> std::io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                visit_dirs(&path, files)?;
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push(path);
            }
        }
        Ok(())
    }
    visit_dirs(&src_dir, &mut files).expect("traverse src dir");
    assert!(!files.is_empty(), "expected production files in src");
    assert!(
        files.len() >= 30,
        "expected at least 30 rust source files scanned, got {}",
        files.len()
    );
    for file in files {
        let content = std::fs::read_to_string(&file).expect("read source file");
        assert!(
            !content.contains("LeafNodeLifetimeValidation::Skip")
                && !content.contains("LifetimeValidation::Skip")
                && !content.contains("skip_lifetime_validation"),
            "Catbird production source {} must not contain Skip lifetime callsites",
            file.display()
        );
        for (line_no, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*') {
                continue;
            }
            assert!(
                !(trimmed.contains("use ")
                    && trimmed.contains("LeafNodeLifetimeValidation")
                    && trimmed.contains("Skip")),
                "Catbird production source {}:{} must not import Skip: {}",
                file.display(),
                line_no + 1,
                line
            );
            assert!(
                !trimmed.contains("skip_lifetime_validation"),
                "Catbird production source {}:{} must not call skip_lifetime_validation: {}",
                file.display(),
                line_no + 1,
                line
            );
        }
    }
}

#[test]
fn sealed_crypto_wire_v09_corpus_consumer_validation() {
    use std::fs;
    let fixture_dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crypto-wire-v09");
    assert!(
        fixture_dir.is_dir(),
        "missing v09 fixture dir: {}",
        fixture_dir.display()
    );
    let manifest_bytes = fs::read(fixture_dir.join("manifest.json")).expect("read v09 manifest");
    let manifest: serde_json::Value =
        serde_json::from_slice(&manifest_bytes).expect("parse manifest");

    let eval_seconds = manifest["evaluationUnixSeconds"].as_u64().unwrap();
    let alice_cred = manifest["identity"]["alice"]["credentialIdentity"]
        .as_str()
        .unwrap()
        .as_bytes();
    let alice_pub = hex::decode(
        manifest["identity"]["alice"]["signaturePublicKeyHex"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let bob_cred = manifest["identity"]["bob"]["credentialIdentity"]
        .as_str()
        .unwrap()
        .as_bytes();
    let bob_pub = hex::decode(
        manifest["identity"]["bob"]["signaturePublicKeyHex"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    // 1. KeyPackage validation
    let kp_bytes = fs::read(fixture_dir.join("key-package.mls")).unwrap();
    let _ = validate_key_package(
        &kp_bytes,
        KeyPackageValidationPolicy {
            expected_basic_credential: bob_cred,
            expected_signature_key: &bob_pub,
            now_unix_seconds: eval_seconds,
            max_bytes: MAX_KEY_PACKAGE_WIRE_BYTES,
        },
    )
    .expect("validate_key_package failed");

    // 2. GroupInfo validation
    let gi_bytes = fs::read(fixture_dir.join("group-info.mls")).unwrap();
    let _ = validate_group_info(
        &gi_bytes,
        GroupInfoValidationPolicy {
            expected_basic_credential: alice_cred,
            expected_signature_key: &alice_pub,
            now_unix_seconds: eval_seconds,
            max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
            max_ratchet_tree_bytes: 786_432,
            max_members: 1,
        },
    )
    .expect("validate_group_info failed");

    // 3. Welcome validation
    let welcome_bytes = fs::read(fixture_dir.join("welcome.mls")).unwrap();
    let validated_welcome =
        validate_welcome(&welcome_bytes, MAX_WELCOME_WIRE_BYTES).expect("validate_welcome failed");
    assert_eq!(validated_welcome.key_package_refs().len(), 1);

    // 4. Private application validation
    let app_bytes = fs::read(fixture_dir.join("application-private.mls")).unwrap();
    let validated_app = validate_private_application(&app_bytes, MAX_PRIVATE_MESSAGE_WIRE_BYTES)
        .expect("validate_private_application failed");
    assert_eq!(validated_app.epoch(), 1);

    // 5. Public Add commit validation
    let add_commit_bytes = fs::read(fixture_dir.join("commit-public.mls")).unwrap();
    let validated_add = validate_public_commit(&add_commit_bytes, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("validate_public_commit Add failed");
    assert_eq!(validated_add.epoch(), 0);

    // 6. Server rejection of metadata AppData commit
    let appdata_commit_bytes =
        fs::read(fixture_dir.join("commit-metadata-appdata-public.mls")).unwrap();
    let appdata_err = validate_public_commit(&appdata_commit_bytes, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect_err("metadata AppData commit must be rejected by server");
    assert!(matches!(
        appdata_err,
        WireValidationError::Truncated
            | WireValidationError::Malformed
            | WireValidationError::UnsupportedCommitProposal
    ));

    // 7. Remove commit validation
    let remove_commit_bytes = fs::read(fixture_dir.join("commit-remove-public.mls")).unwrap();
    let validated_remove =
        validate_public_commit(&remove_commit_bytes, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
            .expect("validate_public_commit Remove failed");
    assert_eq!(validated_remove.epoch(), 2);

    // 8. Rejoin KeyPackage and Welcome validation
    let rejoin_kp_bytes = fs::read(fixture_dir.join("rejoin-key-package.mls")).unwrap();
    let _ = validate_key_package(
        &rejoin_kp_bytes,
        KeyPackageValidationPolicy {
            expected_basic_credential: bob_cred,
            expected_signature_key: &bob_pub,
            now_unix_seconds: eval_seconds,
            max_bytes: MAX_KEY_PACKAGE_WIRE_BYTES,
        },
    )
    .expect("validate rejoin key package failed");

    let rejoin_welcome_bytes = fs::read(fixture_dir.join("rejoin-welcome.mls")).unwrap();
    let _ = validate_welcome(&rejoin_welcome_bytes, MAX_WELCOME_WIRE_BYTES)
        .expect("validate rejoin welcome failed");

    // 9. State-only metadata and policy transitions decoding, verification, and state-version progression
    #[cfg(feature = "test-support")]
    {
        use base64::Engine as _;
        use catbird_server::chat_protocol::transcript::{
            decode_and_verify_signed_mutation, CanonicalValueRef, SignedMutationKind,
            VerifiedMutationProjection,
        };

        fn decode_json_from_cbor_bytes(cbor_bytes: &[u8]) -> Vec<u8> {
            #[derive(Debug, serde::Deserialize)]
            enum CborNode {
                Text(String),
                Bytes(Vec<u8>),
                Integer(u64),
                Bool(bool),
                Array(Vec<CborNode>),
                Map(std::collections::BTreeMap<String, CborNode>),
            }
            impl<'de> serde::Deserialize<'de> for CborNodeVisitor {
                fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
                where
                    D: serde::Deserializer<'de>,
                {
                    deserializer.deserialize_any(CborNodeVisitorHelper)
                }
            }
            struct CborNodeVisitor(CborNode);
            struct CborNodeVisitorHelper;
            impl<'de> serde::de::Visitor<'de> for CborNodeVisitorHelper {
                type Value = CborNodeVisitor;
                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("any CBOR value")
                }
                fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                    Ok(CborNodeVisitor(CborNode::Bool(v)))
                }
                fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                    Ok(CborNodeVisitor(CborNode::Integer(v)))
                }
                fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    u64::try_from(v)
                        .map(|u| CborNodeVisitor(CborNode::Integer(u)))
                        .map_err(|_| E::custom("negative integer"))
                }
                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(CborNodeVisitor(CborNode::Text(v.to_owned())))
                }
                fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                    Ok(CborNodeVisitor(CborNode::Text(v)))
                }
                fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E> {
                    Ok(CborNodeVisitor(CborNode::Bytes(v.to_vec())))
                }
                fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                    Ok(CborNodeVisitor(CborNode::Bytes(v)))
                }
                fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
                where
                    A: serde::de::SeqAccess<'de>,
                {
                    let mut values = Vec::new();
                    while let Some(CborNodeVisitor(elem)) = seq.next_element()? {
                        values.push(elem);
                    }
                    Ok(CborNodeVisitor(CborNode::Array(values)))
                }
                fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                where
                    A: serde::de::MapAccess<'de>,
                {
                    let mut values = std::collections::BTreeMap::new();
                    while let Some(key) = map.next_key::<String>()? {
                        let CborNodeVisitor(val) = map.next_value()?;
                        values.insert(key, val);
                    }
                    Ok(CborNodeVisitor(CborNode::Map(values)))
                }
            }

            const UUID_KEYS: &[&str] = &[
                "conversationId",
                "transitionId",
                "actorDeviceId",
                "authorDeviceId",
                "deviceId",
                "messageId",
                "typingId",
                "blobId",
                "idempotencyKey",
                "originTransitionId",
            ];

            fn node_to_json(
                node: &CborNode,
                parent: Option<&str>,
                key: Option<&str>,
            ) -> serde_json::Value {
                match node {
                    CborNode::Text(s) => serde_json::Value::String(s.clone()),
                    CborNode::Integer(i) => serde_json::json!(i),
                    CborNode::Bool(b) => serde_json::Value::Bool(*b),
                    CborNode::Bytes(b) => {
                        let is_id_bytes =
                            parent == Some("coordinate") && key == Some("conversationId");
                        if b.len() == 16
                            && !is_id_bytes
                            && key.is_some_and(|k| UUID_KEYS.contains(&k))
                        {
                            if let Ok(u) = uuid::Uuid::from_slice(b) {
                                serde_json::Value::String(u.to_string())
                            } else {
                                serde_json::Value::String(
                                    base64::engine::general_purpose::STANDARD.encode(b),
                                )
                            }
                        } else {
                            serde_json::Value::String(
                                base64::engine::general_purpose::STANDARD.encode(b),
                            )
                        }
                    }
                    CborNode::Array(arr) => serde_json::Value::Array(
                        arr.iter()
                            .map(|item| node_to_json(item, key, None))
                            .collect(),
                    ),
                    CborNode::Map(m) => {
                        let mut map = serde_json::Map::new();
                        for (k, v) in m {
                            map.insert(k.clone(), node_to_json(v, key, Some(k)));
                        }
                        serde_json::Value::Object(map)
                    }
                }
            }

            let CborNodeVisitor(root) =
                serde_ipld_dagcbor::from_slice(cbor_bytes).expect("deserialize DAG-CBOR");
            let json_val = node_to_json(&root, None, None);
            serde_json::to_vec(&json_val).expect("serialize JSON bytes")
        }

        // Creation
        let creation_raw_json = decode_json_from_cbor_bytes(
            &fs::read(fixture_dir.join("creation-signed-request.cbor")).unwrap(),
        );
        let verified_creation = decode_and_verify_signed_mutation(&creation_raw_json, &alice_pub)
            .expect("verify creation");
        assert_eq!(verified_creation.kind(), SignedMutationKind::Creation);
        let VerifiedMutationProjection::Creation(creation_proj) = verified_creation.projection()
        else {
            panic!("expected Creation projection");
        };
        let creation_next = creation_proj.next();
        let CanonicalValueRef::Integer(creation_sv) = creation_next.get("stateVersion").unwrap()
        else {
            panic!("stateVersion");
        };
        let CanonicalValueRef::Integer(creation_epoch) = creation_next.get("epoch").unwrap() else {
            panic!("epoch");
        };
        assert_eq!(creation_sv, 0);
        assert_eq!(creation_epoch, 0);

        // Metadata transition sv1: 0 -> 1
        let sv1_raw_json = decode_json_from_cbor_bytes(
            &fs::read(fixture_dir.join("transition-metadata-sv1.cbor")).unwrap(),
        );
        let verified_sv1 =
            decode_and_verify_signed_mutation(&sv1_raw_json, &alice_pub).expect("verify sv1");
        assert_eq!(verified_sv1.kind(), SignedMutationKind::MetadataTransition);
        let VerifiedMutationProjection::MetadataTransition(sv1_proj) = verified_sv1.projection()
        else {
            panic!("expected MetadataTransition projection");
        };
        let CanonicalValueRef::Integer(sv1_prior_sv) =
            sv1_proj.prior().get("stateVersion").unwrap()
        else {
            panic!("stateVersion");
        };
        let CanonicalValueRef::Integer(sv1_next_sv) = sv1_proj.next().get("stateVersion").unwrap()
        else {
            panic!("stateVersion");
        };
        let CanonicalValueRef::Integer(sv1_epoch) = sv1_proj.next().get("epoch").unwrap() else {
            panic!("epoch");
        };
        assert_eq!(sv1_prior_sv, 0);
        assert_eq!(sv1_next_sv, 1);
        assert_eq!(sv1_epoch, 0);

        // Policy transition sv2: 1 -> 2
        let sv2_raw_json = decode_json_from_cbor_bytes(
            &fs::read(fixture_dir.join("transition-policy-sv2.cbor")).unwrap(),
        );
        let verified_sv2 =
            decode_and_verify_signed_mutation(&sv2_raw_json, &alice_pub).expect("verify sv2");
        assert_eq!(verified_sv2.kind(), SignedMutationKind::PolicyTransition);
        let VerifiedMutationProjection::PolicyTransition(sv2_proj) = verified_sv2.projection()
        else {
            panic!("expected PolicyTransition projection");
        };
        let CanonicalValueRef::Integer(sv2_prior_sv) =
            sv2_proj.prior().get("stateVersion").unwrap()
        else {
            panic!("stateVersion");
        };
        let CanonicalValueRef::Integer(sv2_next_sv) = sv2_proj.next().get("stateVersion").unwrap()
        else {
            panic!("stateVersion");
        };
        let CanonicalValueRef::Integer(sv2_epoch) = sv2_proj.next().get("epoch").unwrap() else {
            panic!("epoch");
        };
        assert_eq!(sv2_prior_sv, 1);
        assert_eq!(sv2_next_sv, 2);
        assert_eq!(sv2_epoch, 0);

        // Metadata transition sv6: 5 -> 6
        let sv6_raw_json = decode_json_from_cbor_bytes(
            &fs::read(fixture_dir.join("transition-metadata-sv6.cbor")).unwrap(),
        );
        let verified_sv6 =
            decode_and_verify_signed_mutation(&sv6_raw_json, &alice_pub).expect("verify sv6");
        assert_eq!(verified_sv6.kind(), SignedMutationKind::MetadataTransition);
        let VerifiedMutationProjection::MetadataTransition(sv6_proj) = verified_sv6.projection()
        else {
            panic!("expected MetadataTransition projection");
        };
        let CanonicalValueRef::Integer(sv6_prior_sv) =
            sv6_proj.prior().get("stateVersion").unwrap()
        else {
            panic!("stateVersion");
        };
        let CanonicalValueRef::Integer(sv6_next_sv) = sv6_proj.next().get("stateVersion").unwrap()
        else {
            panic!("stateVersion");
        };
        let CanonicalValueRef::Integer(sv6_epoch) = sv6_proj.next().get("epoch").unwrap() else {
            panic!("epoch");
        };
        assert_eq!(sv6_prior_sv, 5);
        assert_eq!(sv6_next_sv, 6);
        assert_eq!(sv6_epoch, 3);

        // Policy transition sv7: 6 -> 7
        let sv7_raw_json = decode_json_from_cbor_bytes(
            &fs::read(fixture_dir.join("transition-policy-sv7.cbor")).unwrap(),
        );
        let verified_sv7 =
            decode_and_verify_signed_mutation(&sv7_raw_json, &alice_pub).expect("verify sv7");
        assert_eq!(verified_sv7.kind(), SignedMutationKind::PolicyTransition);
        let VerifiedMutationProjection::PolicyTransition(sv7_proj) = verified_sv7.projection()
        else {
            panic!("expected PolicyTransition projection");
        };
        let CanonicalValueRef::Integer(sv7_prior_sv) =
            sv7_proj.prior().get("stateVersion").unwrap()
        else {
            panic!("stateVersion");
        };
        let CanonicalValueRef::Integer(sv7_next_sv) = sv7_proj.next().get("stateVersion").unwrap()
        else {
            panic!("stateVersion");
        };
        let CanonicalValueRef::Integer(_sv7_epoch) = sv7_proj.next().get("epoch").unwrap() else {
            panic!("epoch");
        };
        assert_eq!(sv7_prior_sv, 6);
        assert_eq!(sv7_next_sv, 7);
        let mut corrupted_json: serde_json::Value = serde_json::from_slice(&sv1_raw_json).unwrap();
        let sig_b64 = corrupted_json["signature"].as_str().unwrap();
        let mut sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(sig_b64)
            .unwrap();
        sig_bytes[0] ^= 0xff;
        corrupted_json["signature"] =
            serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(&sig_bytes));
        let corrupted_raw = serde_json::to_vec(&corrupted_json).unwrap();
        let corrupt_err = decode_and_verify_signed_mutation(&corrupted_raw, &alice_pub)
            .expect_err("corrupted signature must fail verification");
        assert_eq!(
            corrupt_err.to_string(),
            "invalid clean-chat authentication input: invalid Ed25519 signature"
        );
        // Verifying with wrong public key (Bob's key) must fail keyId thumbprint validation
        let wrong_key_err = decode_and_verify_signed_mutation(&sv1_raw_json, &bob_pub)
            .expect_err("Bob public key must not verify Alice's transition");
        assert_eq!(
            wrong_key_err.to_string(),
            "invalid clean-chat authentication input: signed body key ID mismatch"
        );
    }
}

fn build_partridge_epoch_floor_payload(
    version: u16,
    genesis_id: [u8; 16],
    epoch_floor: u64,
    epoch_pk_hash: [u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PARTRIDGE_EPOCH_FLOOR_EXTENSION_LEN);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&genesis_id);
    out.extend_from_slice(&epoch_floor.to_be_bytes());
    out.extend_from_slice(&epoch_pk_hash);
    out
}

fn capabilities_with_partridge_epoch_floor() -> Capabilities {
    Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[XWING_CIPHERSUITE]),
        Some(&[ExtensionType::Unknown(PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE)]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    )
}

fn leaf_extensions_for_type(extension_type: u16, payload: Vec<u8>) -> Extensions<LeafNode> {
    Extensions::single(Extension::Unknown(
        extension_type,
        UnknownExtension(payload),
    ))
    .expect("valid leaf extension")
}

#[test]
fn partridge_epoch_floor_extension_bytes_strict_validation() {
    assert_eq!(PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE, 0xFF02);
    assert_eq!(PARTRIDGE_EPOCH_FLOOR_EXTENSION_VERSION, 1);
    assert_eq!(PARTRIDGE_EPOCH_FLOOR_EXTENSION_LEN, 58);

    // Valid payloads: floor 0, mid value, exact MAX_PROTOCOL_INTEGER, and zero digest bytes.
    for (genesis, floor, pk_hash) in [
        ([0x00; 16], 0_u64, [0x00; 32]),
        ([0x11; 16], 42_u64, [0x22; 32]),
        ([0xAB; 16], MAX_PROTOCOL_INTEGER, [0xCD; 32]),
    ] {
        let payload = build_partridge_epoch_floor_payload(1, genesis, floor, pk_hash);
        assert_eq!(payload.len(), 58);
        validate_partridge_epoch_floor_extension_bytes(&payload)
            .expect("valid 58-byte 0xFF02 payload must pass");
    }

    // Wrong lengths: 0, 57, 59 bytes.
    let valid = build_partridge_epoch_floor_payload(1, [0x11; 16], 7, [0x22; 32]);
    assert_eq!(
        validate_partridge_epoch_floor_extension_bytes(&[]),
        Err(WireValidationError::InvalidPartridgeEpochFloorExtension)
    );
    assert_eq!(
        validate_partridge_epoch_floor_extension_bytes(&valid[..57]),
        Err(WireValidationError::InvalidPartridgeEpochFloorExtension)
    );
    let mut too_long = valid.clone();
    too_long.push(0x00);
    assert_eq!(
        validate_partridge_epoch_floor_extension_bytes(&too_long),
        Err(WireValidationError::InvalidPartridgeEpochFloorExtension)
    );

    // Wrong versions: 0x0000, 0x0002, 0x0100 (little-endian).
    for bad_version in [0x0000_u16, 0x0002, 0x0100, 0xFFFF] {
        let payload = build_partridge_epoch_floor_payload(bad_version, [0x11; 16], 7, [0x22; 32]);
        assert_eq!(
            validate_partridge_epoch_floor_extension_bytes(&payload),
            Err(WireValidationError::InvalidPartridgeEpochFloorExtension)
        );
    }

    // Out-of-range epoch_floor (> MAX_PROTOCOL_INTEGER).
    for bad_floor in [MAX_PROTOCOL_INTEGER + 1, u64::MAX] {
        let payload = build_partridge_epoch_floor_payload(1, [0x11; 16], bad_floor, [0x22; 32]);
        assert_eq!(
            validate_partridge_epoch_floor_extension_bytes(&payload),
            Err(WireValidationError::InvalidPartridgeEpochFloorExtension)
        );
    }
}

#[test]
fn partridge_epoch_floor_key_package_and_group_info_acceptance_and_rejections() {
    let now = frozen_now();
    let lifetime = Lifetime::init(now - 60, now + 3_600);
    let valid_payload = build_partridge_epoch_floor_payload(1, [0xA1; 16], 9, [0xB2; 32]);

    // 1. KeyPackage with capabilities=[0xFF02] and leaf.extensions=[0xFF02(valid)] -> ACCEPTED.
    let provider = openmls_libcrux_crypto::Provider::new().expect("libcrux provider");
    let signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("Ed25519 signer");
    signer.store(provider.storage()).expect("store signer");
    let kp_with_ext = KeyPackage::builder()
        .key_package_lifetime(lifetime)
        .leaf_node_capabilities(capabilities_with_partridge_epoch_floor())
        .leaf_node_extensions(leaf_extensions_for_type(
            PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
            valid_payload.clone(),
        ))
        .build(
            XWING_CIPHERSUITE,
            &provider,
            &signer,
            CredentialWithKey {
                credential: BasicCredential::new(TEST_ALICE_CREDENTIAL.to_vec()).into(),
                signature_key: signer.to_public_vec().into(),
            },
        )
        .expect("build KeyPackage with 0xFF02 leaf extension");
    let kp_wrapped = MlsMessageOut::from(kp_with_ext.key_package().clone())
        .tls_serialize_detached()
        .expect("serialize wrapped 0xFF02 KeyPackage");
    let kp_policy = KeyPackageValidationPolicy {
        expected_basic_credential: TEST_ALICE_CREDENTIAL,
        expected_signature_key: &signer.to_public_vec(),
        now_unix_seconds: now,
        max_bytes: MAX_KEY_PACKAGE_WIRE_BYTES,
    };
    validate_key_package(&kp_wrapped, kp_policy)
        .expect("KeyPackage with valid 0xFF02 leaf extension must be accepted");

    // 2. KeyPackage advertising capabilities=[0xFF02] with empty leaf.extensions -> ACCEPTED.
    let kp_cap_only = KeyPackage::builder()
        .key_package_lifetime(lifetime)
        .leaf_node_capabilities(capabilities_with_partridge_epoch_floor())
        .build(
            XWING_CIPHERSUITE,
            &provider,
            &signer,
            CredentialWithKey {
                credential: BasicCredential::new(TEST_ALICE_CREDENTIAL.to_vec()).into(),
                signature_key: signer.to_public_vec().into(),
            },
        )
        .expect("build capability-only 0xFF02 KeyPackage");
    let kp_cap_only_wrapped = MlsMessageOut::from(kp_cap_only.key_package().clone())
        .tls_serialize_detached()
        .expect("serialize capability-only KeyPackage");
    validate_key_package(&kp_cap_only_wrapped, kp_policy)
        .expect("KeyPackage declaring 0xFF02 capability with empty leaf extensions must pass");

    // 3. Rejections via mutated+resigned KeyPackage wire payloads.
    let base_inner = kp_with_ext
        .key_package()
        .tls_serialize_detached()
        .expect("serialize base KeyPackage inner");

    // 3a. Unknown leaf extension types (0xFF03, 0xFF00), even when declared in capabilities.
    for unknown_ext in [0xFF03_u16, 0xFF00] {
        let mut wire_kp =
            TestWireKeyPackage::tls_deserialize_exact(&base_inner).expect("parse KeyPackage");
        wire_kp.payload.leaf_node.payload.capabilities.extensions = vec![unknown_ext];
        wire_kp.payload.leaf_node.payload.extensions = vec![TestExtension {
            extension_type: unknown_ext,
            extension_data: valid_payload.clone().into(),
        }];
        resign_test_leaf_node(&mut wire_kp.payload.leaf_node, &signer);
        resign_test_key_package(&mut wire_kp, &signer);
        assert_eq!(
            validate_key_package(&wrap_test_key_package(&wire_kp), kp_policy),
            Err(WireValidationError::UnsupportedCapabilities),
            "unknown capability extension 0x{unknown_ext:04X} must be rejected"
        );

        let mut undeclared_unknown =
            TestWireKeyPackage::tls_deserialize_exact(&base_inner).expect("parse KeyPackage");
        undeclared_unknown
            .payload
            .leaf_node
            .payload
            .capabilities
            .extensions = vec![PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE];
        undeclared_unknown.payload.leaf_node.payload.extensions = vec![TestExtension {
            extension_type: unknown_ext,
            extension_data: valid_payload.clone().into(),
        }];
        resign_test_leaf_node(&mut undeclared_unknown.payload.leaf_node, &signer);
        resign_test_key_package(&mut undeclared_unknown, &signer);
        assert_eq!(
            validate_key_package(&wrap_test_key_package(&undeclared_unknown), kp_policy),
            Err(WireValidationError::UnsupportedExtensions),
            "unknown leaf extension 0x{unknown_ext:04X} must be rejected"
        );
    }

    // 3b. Duplicate 0xFF02 in capabilities.extensions.
    {
        let mut wire_kp =
            TestWireKeyPackage::tls_deserialize_exact(&base_inner).expect("parse KeyPackage");
        wire_kp.payload.leaf_node.payload.capabilities.extensions = vec![
            PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
            PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
        ];
        resign_test_leaf_node(&mut wire_kp.payload.leaf_node, &signer);
        resign_test_key_package(&mut wire_kp, &signer);
        assert_eq!(
            validate_key_package(&wrap_test_key_package(&wire_kp), kp_policy),
            Err(WireValidationError::UnsupportedCapabilities)
        );
    }

    // 3c. Duplicate 0xFF02 in leaf.payload.extensions (rejected by OpenMLS or wire check).
    {
        let mut wire_kp =
            TestWireKeyPackage::tls_deserialize_exact(&base_inner).expect("parse KeyPackage");
        wire_kp.payload.leaf_node.payload.extensions = vec![
            TestExtension {
                extension_type: PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
                extension_data: valid_payload.clone().into(),
            },
            TestExtension {
                extension_type: PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
                extension_data: valid_payload.clone().into(),
            },
        ];
        resign_test_leaf_node(&mut wire_kp.payload.leaf_node, &signer);
        resign_test_key_package(&mut wire_kp, &signer);
        assert!(
            validate_key_package(&wrap_test_key_package(&wire_kp), kp_policy).is_err(),
            "duplicate 0xFF02 in leaf.payload.extensions must be rejected"
        );
    }

    // 3d. Wrong length (0, 57, 59 bytes), wrong version (0, 2), epoch_floor > MAX_PROTOCOL_INTEGER.
    let bad_payloads: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("57 bytes", valid_payload[..57].to_vec()),
        ("59 bytes", {
            let mut v = valid_payload.clone();
            v.push(0x00);
            v
        }),
        (
            "version 0",
            build_partridge_epoch_floor_payload(0, [0xA1; 16], 9, [0xB2; 32]),
        ),
        (
            "version 2",
            build_partridge_epoch_floor_payload(2, [0xA1; 16], 9, [0xB2; 32]),
        ),
        (
            "epoch_floor > MAX_PROTOCOL_INTEGER",
            build_partridge_epoch_floor_payload(
                1,
                [0xA1; 16],
                MAX_PROTOCOL_INTEGER + 1,
                [0xB2; 32],
            ),
        ),
    ];
    for (label, bad_bytes) in &bad_payloads {
        let mut wire_kp =
            TestWireKeyPackage::tls_deserialize_exact(&base_inner).expect("parse KeyPackage");
        wire_kp.payload.leaf_node.payload.extensions = vec![TestExtension {
            extension_type: PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
            extension_data: bad_bytes.clone().into(),
        }];
        resign_test_leaf_node(&mut wire_kp.payload.leaf_node, &signer);
        resign_test_key_package(&mut wire_kp, &signer);
        assert_eq!(
            validate_key_package(&wrap_test_key_package(&wire_kp), kp_policy),
            Err(WireValidationError::InvalidPartridgeEpochFloorExtension),
            "KeyPackage with bad 0xFF02 payload ({label}) must be rejected"
        );
    }

    // 3e. leaf.payload.extensions has 0xFF02 WITHOUT 0xFF02 in capabilities.extensions (RFC 9420 §7.2).
    {
        let mut wire_kp =
            TestWireKeyPackage::tls_deserialize_exact(&base_inner).expect("parse KeyPackage");
        wire_kp
            .payload
            .leaf_node
            .payload
            .capabilities
            .extensions
            .clear();
        resign_test_leaf_node(&mut wire_kp.payload.leaf_node, &signer);
        resign_test_key_package(&mut wire_kp, &signer);
        assert_eq!(
            validate_key_package(&wrap_test_key_package(&wire_kp), kp_policy),
            Err(WireValidationError::UnsupportedCapabilities),
            "0xFF02 leaf extension without 0xFF02 capability must be rejected"
        );
    }

    // 3f. Outer KeyPackage.payload.extensions carrying 0xFF02 MUST remain rejected.
    {
        let mut wire_kp =
            TestWireKeyPackage::tls_deserialize_exact(&base_inner).expect("parse KeyPackage");
        wire_kp.payload.extensions.push(TestExtension {
            extension_type: PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
            extension_data: valid_payload.clone().into(),
        });
        resign_test_key_package(&mut wire_kp, &signer);
        assert_eq!(
            validate_key_package(&wrap_test_key_package(&wire_kp), kp_policy),
            Err(WireValidationError::UnsupportedExtensions),
            "outer KeyPackage extensions must remain closed even for 0xFF02"
        );
    }

    // 4. Genesis GroupInfo with 0xFF02 on creator leaf -> ACCEPTED, and malformed/GroupContext 0xFF02 -> REJECTED.
    let group_config = MlsGroupCreateConfig::builder()
        .ciphersuite(XWING_CIPHERSUITE)
        .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .capabilities(capabilities_with_partridge_epoch_floor())
        .with_leaf_node_extensions(leaf_extensions_for_type(
            PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
            valid_payload.clone(),
        ))
        .expect("leaf node extensions")
        .lifetime(lifetime)
        .build();
    let group = MlsGroup::new_with_group_id(
        &provider,
        &signer,
        &group_config,
        GroupId::from_slice(&[0xD2; 32]),
        CredentialWithKey {
            credential: BasicCredential::new(TEST_ALICE_CREDENTIAL.to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        },
    )
    .expect("create 0x0010 group with 0xFF02 creator leaf");
    let gi_bytes = group
        .export_group_info(provider.crypto(), &signer, true)
        .expect("export 0xFF02 GroupInfo")
        .tls_serialize_detached()
        .expect("serialize 0xFF02 GroupInfo");
    let gi_policy = GroupInfoValidationPolicy {
        expected_basic_credential: TEST_ALICE_CREDENTIAL,
        expected_signature_key: &signer.to_public_vec(),
        now_unix_seconds: now,
        max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
        max_ratchet_tree_bytes: 786_432,
        max_members: 1,
    };
    validate_group_info(&gi_bytes, gi_policy)
        .expect("genesis GroupInfo with valid 0xFF02 creator leaf must be accepted");

    // 4a. GroupInfo with undeclared 0xFF02 on creator leaf -> REJECTED.
    {
        let mut env =
            TestGroupInfoEnvelope::tls_deserialize_exact(&gi_bytes).expect("parse GroupInfo");
        mutate_singleton_leaf(&mut env, &signer, |leaf| {
            leaf.payload.capabilities.extensions.clear();
        });
        let mutated = env.tls_serialize_detached().expect("serialize GroupInfo");
        assert_eq!(
            validate_group_info(&mutated, gi_policy)
                .expect_err("undeclared 0xFF02 on creator leaf must fail"),
            WireValidationError::UnsupportedCapabilities
        );
    }

    // 4b. GroupInfo with malformed 0xFF02 on creator leaf -> REJECTED.
    for (label, bad_bytes) in &bad_payloads {
        let mut env =
            TestGroupInfoEnvelope::tls_deserialize_exact(&gi_bytes).expect("parse GroupInfo");
        mutate_singleton_leaf(&mut env, &signer, |leaf| {
            leaf.payload.extensions = vec![TestExtension {
                extension_type: PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
                extension_data: bad_bytes.clone().into(),
            }];
        });
        let mutated = env.tls_serialize_detached().expect("serialize GroupInfo");
        assert_eq!(
            validate_group_info(&mutated, gi_policy)
                .expect_err("bad 0xFF02 on creator leaf must fail"),
            WireValidationError::InvalidPartridgeEpochFloorExtension,
            "GroupInfo with bad 0xFF02 payload ({label}) must be rejected"
        );
    }

    // 4c. GroupContext.extensions carrying 0xFF02 MUST remain rejected.
    {
        let mut env =
            TestGroupInfoEnvelope::tls_deserialize_exact(&gi_bytes).expect("parse GroupInfo");
        env.group_info.context.extensions.push(TestExtension {
            extension_type: PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
            extension_data: valid_payload.into(),
        });
        resign_test_group_info(&mut env, &signer);
        let mutated = env.tls_serialize_detached().expect("serialize GroupInfo");
        assert_eq!(
            validate_group_info(&mutated, gi_policy)
                .expect_err("GroupContext 0xFF02 extension must fail"),
            WireValidationError::UnsupportedGroupInfoExtensions
        );
    }
}

#[test]
fn partridge_epoch_floor_openmls_public_group_lifecycle_mixed_legacy_and_upgraded() {
    let now = frozen_now();
    let lifetime = Lifetime::init(now - 60, now + 3_600);
    let genesis_id = [0x42; 16];
    let pk_hash_v1 = [0x10; 32];
    let pk_hash_v2 = [0x20; 32];
    let carol_credential: &[u8] = b"did:web:c.co#00000000-0000-4000-8000-000000000003";

    // --- Scenario A: Upgraded Alice (0xFF02) adds Legacy Bob (no 0xFF02) + Upgraded Carol (0xFF02),
    //     then Alice self_updates her 0xFF02 floor, then Legacy Bob upgrades via self_update! ---
    let alice_provider = openmls_libcrux_crypto::Provider::new().expect("Alice provider");
    let alice_signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("Alice signer");
    alice_signer
        .store(alice_provider.storage())
        .expect("store Alice signer");
    let alice_config = MlsGroupCreateConfig::builder()
        .ciphersuite(XWING_CIPHERSUITE)
        .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .capabilities(capabilities_with_partridge_epoch_floor())
        .with_leaf_node_extensions(leaf_extensions_for_type(
            PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
            build_partridge_epoch_floor_payload(1, genesis_id, 0, pk_hash_v1),
        ))
        .expect("Alice 0xFF02 leaf ext")
        .lifetime(lifetime)
        .build();
    let mut alice_group = MlsGroup::new_with_group_id(
        &alice_provider,
        &alice_signer,
        &alice_config,
        GroupId::from_slice(&[0xD3; 32]),
        CredentialWithKey {
            credential: BasicCredential::new(TEST_ALICE_CREDENTIAL.to_vec()).into(),
            signature_key: alice_signer.to_public_vec().into(),
        },
    )
    .expect("create Alice upgraded group");

    let genesis_gi = alice_group
        .export_group_info(alice_provider.crypto(), &alice_signer, true)
        .expect("export genesis GroupInfo")
        .tls_serialize_detached()
        .expect("serialize genesis GroupInfo");
    let validated_genesis = validate_group_info(
        &genesis_gi,
        GroupInfoValidationPolicy {
            expected_basic_credential: TEST_ALICE_CREDENTIAL,
            expected_signature_key: &alice_signer.to_public_vec(),
            now_unix_seconds: now,
            max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
            max_ratchet_tree_bytes: 786_432,
            max_members: 100,
        },
    )
    .expect("validate upgraded genesis GroupInfo");
    let mut server_state = validated_genesis.into_public_state();
    let genesis_snapshot =
        encode_public_group_snapshot(&server_state).expect("encode genesis snapshot");
    let (g0_ctx, g0_tag) = exported_group_coordinate(&alice_group, &alice_provider, &alice_signer);
    let mut server_binding = public_group_snapshot_binding(
        &server_state,
        &genesis_snapshot,
        &PublicGroupSnapshotCoordinate::new(
            TEST_CONVERSATION_ID,
            0,
            0,
            [0xD3; 32],
            0,
            g0_ctx,
            g0_tag,
            PublicGroupSnapshotLifecycle::Active,
        ),
    )
    .expect("bind genesis snapshot");

    // Step 1: Add Legacy Bob (empty capabilities.extensions, empty leaf.extensions).
    let bob_provider = openmls_libcrux_crypto::Provider::new().expect("Bob provider");
    let bob_signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("Bob signer");
    bob_signer
        .store(bob_provider.storage())
        .expect("store Bob signer");
    let bob_legacy_kp = KeyPackage::builder()
        .leaf_node_capabilities(exact_capabilities())
        .key_package_lifetime(lifetime)
        .build(
            XWING_CIPHERSUITE,
            &bob_provider,
            &bob_signer,
            CredentialWithKey {
                credential: BasicCredential::new(TEST_BOB_CREDENTIAL.to_vec()).into(),
                signature_key: bob_signer.to_public_vec().into(),
            },
        )
        .expect("build legacy Bob KeyPackage");
    alice_group.set_aad(b"add-legacy-bob".to_vec());
    let (add_bob_commit, bob_welcome, _) = alice_group
        .add_members(
            &alice_provider,
            &alice_signer,
            &[bob_legacy_kp.key_package().clone()],
        )
        .expect("Alice adds legacy Bob");
    let add_bob_bytes = add_bob_commit
        .tls_serialize_detached()
        .expect("serialize Add Bob commit");
    let bob_welcome_bytes = bob_welcome
        .tls_serialize_detached()
        .expect("serialize Bob Welcome");
    alice_group
        .merge_pending_commit(&alice_provider)
        .expect("Alice merges Add Bob");

    let (e1_ctx, e1_tag) = exported_group_coordinate(&alice_group, &alice_provider, &alice_signer);
    let next_coord_1 = successor_coordinate(&server_binding, e1_ctx, e1_tag);
    let parsed_1 = validate_public_commit(&add_bob_bytes, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("validate Add Bob commit framing");
    let processed_1 = process_public_commit(
        &server_state,
        parsed_1,
        commit_policy(b"add-legacy-bob", &server_binding, &next_coord_1, now, 100),
    )
    .expect("PublicGroup + wire.rs must accept adding legacy Bob to upgraded Alice group");
    assert_eq!(processed_1.adds().len(), 1);
    server_binding = processed_1.next_binding().clone();
    server_state = processed_1.into_next_state();

    // Legacy Bob joins from Welcome cleanly.
    let bob_welcome_in =
        MlsMessageIn::tls_deserialize_exact(&bob_welcome_bytes).expect("decode Bob Welcome");
    let MlsMessageBodyIn::Welcome(bob_welcome_inner) = bob_welcome_in.extract() else {
        panic!("expected Welcome");
    };
    let mut bob_group = StagedWelcome::new_from_welcome(
        &bob_provider,
        alice_config.join_config(),
        bob_welcome_inner,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("legacy Bob stages Welcome from upgraded group")
    .into_group(&bob_provider)
    .expect("legacy Bob joins upgraded group");

    // Step 2: Add Upgraded Carol (0xFF02 with epoch_floor = 7) to the mixed group.
    let carol_provider = openmls_libcrux_crypto::Provider::new().expect("Carol provider");
    let carol_signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("Carol signer");
    carol_signer
        .store(carol_provider.storage())
        .expect("store Carol signer");
    let carol_kp = KeyPackage::builder()
        .leaf_node_capabilities(capabilities_with_partridge_epoch_floor())
        .leaf_node_extensions(leaf_extensions_for_type(
            PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
            build_partridge_epoch_floor_payload(1, genesis_id, 7, pk_hash_v1),
        ))
        .key_package_lifetime(lifetime)
        .build(
            XWING_CIPHERSUITE,
            &carol_provider,
            &carol_signer,
            CredentialWithKey {
                credential: BasicCredential::new(carol_credential.to_vec()).into(),
                signature_key: carol_signer.to_public_vec().into(),
            },
        )
        .expect("build upgraded Carol KeyPackage");
    alice_group.set_aad(b"add-upgraded-carol".to_vec());
    let (add_carol_commit, carol_welcome, _) = alice_group
        .add_members(
            &alice_provider,
            &alice_signer,
            &[carol_kp.key_package().clone()],
        )
        .expect("Alice adds upgraded Carol");
    let add_carol_bytes = add_carol_commit
        .tls_serialize_detached()
        .expect("serialize Add Carol commit");
    let carol_welcome_bytes = carol_welcome
        .tls_serialize_detached()
        .expect("serialize Carol Welcome");
    alice_group
        .merge_pending_commit(&alice_provider)
        .expect("Alice merges Add Carol");

    // Legacy Bob processes Add Carol commit cleanly.
    let bob_proc_carol = bob_group
        .process_message(
            &bob_provider,
            ProtocolMessage::from(
                MlsMessageIn::tls_deserialize_exact(&add_carol_bytes)
                    .expect("decode Add Carol for Bob")
                    .try_into_protocol_message()
                    .expect("protocol msg"),
            ),
        )
        .expect("legacy Bob processes Add Carol commit");
    if let ProcessedMessageContent::StagedCommitMessage(staged) = bob_proc_carol.into_content() {
        bob_group
            .merge_staged_commit(&bob_provider, *staged)
            .expect("legacy Bob merges Add Carol");
    } else {
        panic!("expected staged commit");
    }

    // Upgraded Carol joins mixed group from Welcome cleanly.
    let carol_welcome_in =
        MlsMessageIn::tls_deserialize_exact(&carol_welcome_bytes).expect("decode Carol Welcome");
    let MlsMessageBodyIn::Welcome(carol_welcome_inner) = carol_welcome_in.extract() else {
        panic!("expected Welcome");
    };
    let mut carol_group = StagedWelcome::new_from_welcome(
        &carol_provider,
        alice_config.join_config(),
        carol_welcome_inner,
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("Carol stages Welcome")
    .into_group(&carol_provider)
    .expect("Carol joins mixed group");

    let (e2_ctx, e2_tag) = exported_group_coordinate(&alice_group, &alice_provider, &alice_signer);
    let next_coord_2 = successor_coordinate(&server_binding, e2_ctx, e2_tag);
    let parsed_2 = validate_public_commit(&add_carol_bytes, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("validate Add Carol commit framing");
    let processed_2 = process_public_commit(
        &server_state,
        parsed_2,
        commit_policy(
            b"add-upgraded-carol",
            &server_binding,
            &next_coord_2,
            now,
            100,
        ),
    )
    .expect("PublicGroup + wire.rs must accept adding upgraded Carol to mixed group");
    assert_eq!(processed_2.adds().len(), 1);
    server_binding = processed_2.next_binding().clone();
    server_state = processed_2.into_next_state();

    // Step 3: Alice commits a self_update advancing her 0xFF02 epoch_floor to 12.
    alice_group.set_aad(b"alice-floor-bump-12".to_vec());
    let alice_update_bundle = alice_group
        .self_update(
            &alice_provider,
            &alice_signer,
            LeafNodeParameters::builder()
                .with_capabilities(capabilities_with_partridge_epoch_floor())
                .with_extensions(leaf_extensions_for_type(
                    PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
                    build_partridge_epoch_floor_payload(1, genesis_id, 12, pk_hash_v2),
                ))
                .build(),
        )
        .expect("Alice self_update with bumped 0xFF02 floor");
    let alice_update_bytes = alice_update_bundle
        .commit()
        .tls_serialize_detached()
        .expect("serialize Alice self_update");
    alice_group
        .merge_pending_commit(&alice_provider)
        .expect("Alice merges self_update");

    // Both Legacy Bob and Upgraded Carol process Alice's 0xFF02 self_update cleanly!
    for (label, peer_group, peer_provider) in [
        ("legacy Bob", &mut bob_group, &bob_provider),
        ("upgraded Carol", &mut carol_group, &carol_provider),
    ] {
        let proc = peer_group
            .process_message(
                peer_provider,
                ProtocolMessage::from(
                    MlsMessageIn::tls_deserialize_exact(&alice_update_bytes)
                        .expect("decode self_update")
                        .try_into_protocol_message()
                        .expect("protocol msg"),
                ),
            )
            .unwrap_or_else(|e| {
                panic!("{label} failed to process Alice 0xFF02 self_update: {e:?}")
            });
        if let ProcessedMessageContent::StagedCommitMessage(staged) = proc.into_content() {
            peer_group
                .merge_staged_commit(peer_provider, *staged)
                .unwrap_or_else(|e| panic!("{label} failed to merge Alice self_update: {e:?}"));
        } else {
            panic!("{label} expected staged commit");
        }
    }

    let (e3_ctx, e3_tag) = exported_group_coordinate(&alice_group, &alice_provider, &alice_signer);
    let next_coord_3 = successor_coordinate(&server_binding, e3_ctx, e3_tag);
    let parsed_3 = validate_public_commit(&alice_update_bytes, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("validate Alice self_update framing");
    let processed_3 = process_public_commit(
        &server_state,
        parsed_3,
        commit_policy(
            b"alice-floor-bump-12",
            &server_binding,
            &next_coord_3,
            now,
            100,
        ),
    )
    .expect("PublicGroup + wire.rs must accept Alice 0xFF02 self_update");
    let snapshot_3 = processed_3.next_snapshot().to_vec();
    server_binding = processed_3.next_binding().clone();
    server_state = processed_3.into_next_state();

    // Verify snapshot round-trip preserves Alice's updated 0xFF02 leaf + Bob's legacy leaf + Carol's 0xFF02 leaf.
    let reloaded_state = decode_public_group_snapshot(&snapshot_3, &server_binding)
        .expect("reload snapshot containing mixed legacy and 0xFF02 leaves");
    let alice_leaf = reloaded_state
        .public_group()
        .leaf(LeafNodeIndex::new(0))
        .expect("Alice leaf");
    assert_eq!(
        alice_leaf
            .extensions()
            .unknown(PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE)
            .map(|ext| ext.0.as_slice()),
        Some(build_partridge_epoch_floor_payload(1, genesis_id, 12, pk_hash_v2).as_slice())
    );
    let bob_leaf = reloaded_state
        .public_group()
        .leaf(LeafNodeIndex::new(1))
        .expect("Bob legacy leaf");
    assert!(bob_leaf.extensions().iter().next().is_none());
    assert!(bob_leaf.capabilities().extensions().is_empty());

    // Step 4: Legacy Bob self_updates WITHOUT 0xFF02 (staying legacy alongside upgraded peers).
    bob_group.set_aad(b"bob-legacy-refresh".to_vec());
    let bob_refresh = bob_group
        .self_update(
            &bob_provider,
            &bob_signer,
            LeafNodeParameters::builder()
                .with_capabilities(exact_capabilities())
                .build(),
        )
        .expect("legacy Bob self_update");
    let bob_refresh_bytes = bob_refresh
        .commit()
        .tls_serialize_detached()
        .expect("serialize legacy Bob self_update");
    bob_group
        .merge_pending_commit(&bob_provider)
        .expect("legacy Bob merges refresh");
    let (e4_ctx, e4_tag) = exported_group_coordinate(&bob_group, &bob_provider, &bob_signer);
    let next_coord_4 = successor_coordinate(&server_binding, e4_ctx, e4_tag);
    let parsed_4 = validate_public_commit(&bob_refresh_bytes, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("validate legacy Bob refresh");
    let processed_4 = process_public_commit(
        &server_state,
        parsed_4,
        commit_policy(
            b"bob-legacy-refresh",
            &server_binding,
            &next_coord_4,
            now,
            100,
        ),
    )
    .expect("PublicGroup + wire.rs must accept legacy Bob self_update in mixed group");
    server_binding = processed_4.next_binding().clone();
    server_state = processed_4.into_next_state();

    // Step 5: Legacy Bob upgrades in-place to 0xFF02 via self_update.
    bob_group.set_aad(b"bob-upgrade-0xff02".to_vec());
    let bob_upgrade = bob_group
        .self_update(
            &bob_provider,
            &bob_signer,
            LeafNodeParameters::builder()
                .with_capabilities(capabilities_with_partridge_epoch_floor())
                .with_extensions(leaf_extensions_for_type(
                    PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
                    build_partridge_epoch_floor_payload(1, genesis_id, 1, pk_hash_v1),
                ))
                .build(),
        )
        .expect("Bob upgrade self_update");
    let bob_upgrade_bytes = bob_upgrade
        .commit()
        .tls_serialize_detached()
        .expect("serialize Bob upgrade");
    bob_group
        .merge_pending_commit(&bob_provider)
        .expect("Bob merges upgrade");
    let (e5_ctx, e5_tag) = exported_group_coordinate(&bob_group, &bob_provider, &bob_signer);
    let next_coord_5 = successor_coordinate(&server_binding, e5_ctx, e5_tag);
    let parsed_5 = validate_public_commit(&bob_upgrade_bytes, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("validate Bob upgrade framing");
    let processed_5 = process_public_commit(
        &server_state,
        parsed_5,
        commit_policy(
            b"bob-upgrade-0xff02",
            &server_binding,
            &next_coord_5,
            now,
            100,
        ),
    )
    .expect("PublicGroup + wire.rs must accept legacy Bob upgrading to 0xFF02");
    assert_eq!(processed_5.next_binding().epoch(), 5);

    // --- Scenario B: Legacy Alice (no 0xFF02) creates group, adds Upgraded Bob (0xFF02),
    //     then Legacy Alice performs a legacy self_update while Bob's 0xFF02 leaf persists. ---
    let legacy_provider = openmls_libcrux_crypto::Provider::new().expect("legacy provider");
    let legacy_signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("legacy signer");
    legacy_signer
        .store(legacy_provider.storage())
        .expect("store legacy signer");
    let legacy_config = MlsGroupCreateConfig::builder()
        .ciphersuite(XWING_CIPHERSUITE)
        .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .capabilities(exact_capabilities())
        .lifetime(lifetime)
        .build();
    let mut legacy_group = MlsGroup::new_with_group_id(
        &legacy_provider,
        &legacy_signer,
        &legacy_config,
        GroupId::from_slice(&[0xD5; 32]),
        CredentialWithKey {
            credential: BasicCredential::new(TEST_ALICE_CREDENTIAL.to_vec()).into(),
            signature_key: legacy_signer.to_public_vec().into(),
        },
    )
    .expect("create legacy group");
    let legacy_gi = legacy_group
        .export_group_info(legacy_provider.crypto(), &legacy_signer, true)
        .expect("export legacy GroupInfo")
        .tls_serialize_detached()
        .expect("serialize legacy GroupInfo");
    let legacy_validated = validate_group_info(
        &legacy_gi,
        GroupInfoValidationPolicy {
            expected_basic_credential: TEST_ALICE_CREDENTIAL,
            expected_signature_key: &legacy_signer.to_public_vec(),
            now_unix_seconds: now,
            max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
            max_ratchet_tree_bytes: 786_432,
            max_members: 100,
        },
    )
    .expect("validate legacy genesis GroupInfo");
    let mut legacy_server_binding = binding_for_validated_group(&legacy_validated, 0, 0);
    let mut legacy_server_state = legacy_validated.into_public_state();

    let upg_provider = openmls_libcrux_crypto::Provider::new().expect("upgraded Bob provider");
    let upg_signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("upgraded Bob");
    upg_signer
        .store(upg_provider.storage())
        .expect("store upgraded Bob");
    let upg_kp = KeyPackage::builder()
        .leaf_node_capabilities(capabilities_with_partridge_epoch_floor())
        .leaf_node_extensions(leaf_extensions_for_type(
            PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
            build_partridge_epoch_floor_payload(1, genesis_id, 3, pk_hash_v1),
        ))
        .key_package_lifetime(lifetime)
        .build(
            XWING_CIPHERSUITE,
            &upg_provider,
            &upg_signer,
            CredentialWithKey {
                credential: BasicCredential::new(TEST_BOB_CREDENTIAL.to_vec()).into(),
                signature_key: upg_signer.to_public_vec().into(),
            },
        )
        .expect("build upgraded Bob KeyPackage");
    legacy_group.set_aad(b"legacy-adds-upgraded-bob".to_vec());
    let (legacy_add_commit, upg_welcome, _) = legacy_group
        .add_members(
            &legacy_provider,
            &legacy_signer,
            &[upg_kp.key_package().clone()],
        )
        .expect("legacy Alice adds upgraded Bob");
    let legacy_add_bytes = legacy_add_commit
        .tls_serialize_detached()
        .expect("serialize legacy Add commit");
    let upg_welcome_bytes = upg_welcome
        .tls_serialize_detached()
        .expect("serialize upgraded Bob Welcome");
    legacy_group
        .merge_pending_commit(&legacy_provider)
        .expect("legacy Alice merges Add");
    let (b1_ctx, b1_tag) =
        exported_group_coordinate(&legacy_group, &legacy_provider, &legacy_signer);
    let b1_coord = successor_coordinate(&legacy_server_binding, b1_ctx, b1_tag);
    let b1_parsed = validate_public_commit(&legacy_add_bytes, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("validate legacy Add framing");
    let b1_processed = process_public_commit(
        &legacy_server_state,
        b1_parsed,
        commit_policy(
            b"legacy-adds-upgraded-bob",
            &legacy_server_binding,
            &b1_coord,
            now,
            100,
        ),
    )
    .expect("PublicGroup + wire.rs must accept legacy creator adding upgraded 0xFF02 Bob");
    legacy_server_binding = b1_processed.next_binding().clone();
    legacy_server_state = b1_processed.into_next_state();

    // Upgraded Bob joins legacy Alice's group via Welcome cleanly.
    let upg_welcome_in =
        MlsMessageIn::tls_deserialize_exact(&upg_welcome_bytes).expect("decode Welcome");
    let MlsMessageBodyIn::Welcome(upg_welcome_inner) = upg_welcome_in.extract() else {
        panic!("expected Welcome");
    };
    let mut upg_bob_group = StagedWelcome::new_from_welcome(
        &upg_provider,
        legacy_config.join_config(),
        upg_welcome_inner,
        Some(legacy_group.export_ratchet_tree().into()),
    )
    .expect("upgraded Bob stages Welcome from legacy Alice")
    .into_group(&upg_provider)
    .expect("upgraded Bob joins legacy Alice group");

    // Legacy Alice commits a legacy self_update while upgraded Bob's 0xFF02 leaf persists in tree.
    legacy_group.set_aad(b"legacy-alice-refresh".to_vec());
    let legacy_refresh = legacy_group
        .self_update(
            &legacy_provider,
            &legacy_signer,
            LeafNodeParameters::builder()
                .with_capabilities(exact_capabilities())
                .build(),
        )
        .expect("legacy Alice self_update");
    let legacy_refresh_bytes = legacy_refresh
        .commit()
        .tls_serialize_detached()
        .expect("serialize legacy Alice refresh");
    legacy_group
        .merge_pending_commit(&legacy_provider)
        .expect("legacy Alice merges refresh");
    let upg_proc = upg_bob_group
        .process_message(
            &upg_provider,
            ProtocolMessage::from(
                MlsMessageIn::tls_deserialize_exact(&legacy_refresh_bytes)
                    .expect("decode refresh")
                    .try_into_protocol_message()
                    .expect("protocol msg"),
            ),
        )
        .expect("upgraded Bob processes legacy Alice self_update");
    if let ProcessedMessageContent::StagedCommitMessage(staged) = upg_proc.into_content() {
        upg_bob_group
            .merge_staged_commit(&upg_provider, *staged)
            .expect("upgraded Bob merges legacy Alice self_update");
    } else {
        panic!("expected staged commit");
    }
    let (b2_ctx, b2_tag) =
        exported_group_coordinate(&legacy_group, &legacy_provider, &legacy_signer);
    let b2_coord = successor_coordinate(&legacy_server_binding, b2_ctx, b2_tag);
    let b2_parsed = validate_public_commit(&legacy_refresh_bytes, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
        .expect("validate legacy refresh framing");
    let b2_processed = process_public_commit(
        &legacy_server_state,
        b2_parsed,
        commit_policy(
            b"legacy-alice-refresh",
            &legacy_server_binding,
            &b2_coord,
            now,
            100,
        ),
    )
    .expect("PublicGroup + wire.rs must accept legacy self_update alongside persisted 0xFF02 leaf");
    assert_eq!(b2_processed.next_binding().epoch(), 2);
}

#[test]
fn partridge_epoch_floor_commit_rejects_malformed_update_path_and_add_key_packages() {
    let now = frozen_now();
    let lifetime = Lifetime::init(now - 60, now + 3_600);
    let genesis_id = [0x55; 16];
    let pk_hash = [0x66; 32];
    let valid_payload = build_partridge_epoch_floor_payload(1, genesis_id, 3, pk_hash);

    // Helper: create fresh legacy Alice group + server state at epoch 0.
    let setup = || {
        let provider = openmls_libcrux_crypto::Provider::new().expect("provider");
        let signer =
            SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("signer");
        signer.store(provider.storage()).expect("store signer");
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(XWING_CIPHERSUITE)
            .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .capabilities(exact_capabilities())
            .lifetime(lifetime)
            .build();
        let group = MlsGroup::new_with_group_id(
            &provider,
            &signer,
            &config,
            GroupId::from_slice(&[0xD4; 32]),
            CredentialWithKey {
                credential: BasicCredential::new(TEST_ALICE_CREDENTIAL.to_vec()).into(),
                signature_key: signer.to_public_vec().into(),
            },
        )
        .expect("create group");
        let gi = group
            .export_group_info(provider.crypto(), &signer, true)
            .expect("export GroupInfo")
            .tls_serialize_detached()
            .expect("serialize GroupInfo");
        let validated = validate_group_info(
            &gi,
            GroupInfoValidationPolicy {
                expected_basic_credential: TEST_ALICE_CREDENTIAL,
                expected_signature_key: &signer.to_public_vec(),
                now_unix_seconds: now,
                max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
                max_ratchet_tree_bytes: 786_432,
                max_members: 100,
            },
        )
        .expect("validate genesis GroupInfo");
        let binding = binding_for_validated_group(&validated, 0, 0);
        (
            provider,
            signer,
            group,
            validated.into_public_state(),
            binding,
        )
    };

    let bad_commit_cases: Vec<(&str, u16, Vec<u8>)> = vec![
        ("unknown ext 0xFF03", 0xFF03, valid_payload.clone()),
        ("retired ext 0xFF00", 0xFF00, valid_payload.clone()),
        ("wrong len 0", PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE, vec![]),
        (
            "wrong len 57",
            PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
            valid_payload[..57].to_vec(),
        ),
        ("wrong len 59", PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE, {
            let mut v = valid_payload.clone();
            v.push(0x99);
            v
        }),
        (
            "wrong version 0",
            PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
            build_partridge_epoch_floor_payload(0, genesis_id, 3, pk_hash),
        ),
        (
            "wrong version 2",
            PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
            build_partridge_epoch_floor_payload(2, genesis_id, 3, pk_hash),
        ),
        (
            "epoch_floor > MAX_PROTOCOL_INTEGER",
            PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
            build_partridge_epoch_floor_payload(1, genesis_id, MAX_PROTOCOL_INTEGER + 1, pk_hash),
        ),
    ];

    // 1. Every bad extension in a self_update UpdatePath MUST fail with InvalidCommitUpdatePath.
    for (label, ext_type, payload) in &bad_commit_cases {
        let (provider, signer, mut group, state, binding) = setup();
        let caps = Capabilities::new(
            Some(&[ProtocolVersion::Mls10]),
            Some(&[XWING_CIPHERSUITE]),
            Some(&[ExtensionType::Unknown(*ext_type)]),
            Some(&[]),
            Some(&[CredentialType::Basic]),
        );
        group.set_aad(b"bad-update-path".to_vec());
        let bundle = group
            .self_update(
                &provider,
                &signer,
                LeafNodeParameters::builder()
                    .with_capabilities(caps)
                    .with_extensions(leaf_extensions_for_type(*ext_type, payload.clone()))
                    .build(),
            )
            .expect("OpenMLS builds opaque unknown extension self_update");
        let commit_bytes = bundle
            .commit()
            .tls_serialize_detached()
            .expect("serialize bad self_update");
        group
            .merge_pending_commit(&provider)
            .expect("merge locally");
        let (ctx, tag) = exported_group_coordinate(&group, &provider, &signer);
        let next_coord = successor_coordinate(&binding, ctx, tag);
        let parsed = validate_public_commit(&commit_bytes, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
            .expect("structural framing passes");
        assert_eq!(
            process_public_commit(
                &state,
                parsed,
                commit_policy(b"bad-update-path", &binding, &next_coord, now, 100),
            )
            .expect_err("bad UpdatePath extension must fail"),
            WireValidationError::InvalidCommitUpdatePath,
            "self_update with {label} must fail with InvalidCommitUpdatePath"
        );
    }

    // 2. Duplicate 0xFF02 in UpdatePath capabilities.extensions MUST fail with InvalidCommitUpdatePath.
    {
        let (provider, signer, mut group, state, binding) = setup();
        let dup_caps = Capabilities::new(
            Some(&[ProtocolVersion::Mls10]),
            Some(&[XWING_CIPHERSUITE]),
            Some(&[
                ExtensionType::Unknown(PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE),
                ExtensionType::Unknown(PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE),
            ]),
            Some(&[]),
            Some(&[CredentialType::Basic]),
        );
        group.set_aad(b"dup-cap-update".to_vec());
        let bundle = group
            .self_update(
                &provider,
                &signer,
                LeafNodeParameters::builder()
                    .with_capabilities(dup_caps)
                    .with_extensions(leaf_extensions_for_type(
                        PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE,
                        valid_payload.clone(),
                    ))
                    .build(),
            )
            .expect("OpenMLS builds duplicate-capability self_update");
        let commit_bytes = bundle
            .commit()
            .tls_serialize_detached()
            .expect("serialize duplicate-capability self_update");
        group
            .merge_pending_commit(&provider)
            .expect("merge locally");
        let (ctx, tag) = exported_group_coordinate(&group, &provider, &signer);
        let next_coord = successor_coordinate(&binding, ctx, tag);
        let parsed = validate_public_commit(&commit_bytes, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
            .expect("structural framing passes");
        assert_eq!(
            process_public_commit(
                &state,
                parsed,
                commit_policy(b"dup-cap-update", &binding, &next_coord, now, 100),
            )
            .expect_err("duplicate 0xFF02 in UpdatePath capabilities must fail"),
            WireValidationError::InvalidCommitUpdatePath
        );
    }

    // 3. Every bad extension in an Add proposal KeyPackage MUST fail with InvalidCommitAdd.
    for (label, ext_type, payload) in &bad_commit_cases {
        let (provider, signer, mut group, state, binding) = setup();
        let bob_provider = openmls_libcrux_crypto::Provider::new().expect("Bob provider");
        let bob_signer =
            SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("Bob signer");
        bob_signer
            .store(bob_provider.storage())
            .expect("store Bob signer");
        let bad_caps = Capabilities::new(
            Some(&[ProtocolVersion::Mls10]),
            Some(&[XWING_CIPHERSUITE]),
            Some(&[ExtensionType::Unknown(*ext_type)]),
            Some(&[]),
            Some(&[CredentialType::Basic]),
        );
        let bob_kp = KeyPackage::builder()
            .leaf_node_capabilities(bad_caps)
            .leaf_node_extensions(leaf_extensions_for_type(*ext_type, payload.clone()))
            .key_package_lifetime(lifetime)
            .build(
                XWING_CIPHERSUITE,
                &bob_provider,
                &bob_signer,
                CredentialWithKey {
                    credential: BasicCredential::new(TEST_BOB_CREDENTIAL.to_vec()).into(),
                    signature_key: bob_signer.to_public_vec().into(),
                },
            )
            .expect("OpenMLS builds opaque unknown extension KeyPackage");
        group.set_aad(b"bad-add-kp".to_vec());
        let (commit, _, _) = group
            .add_members(&provider, &signer, &[bob_kp.key_package().clone()])
            .expect("OpenMLS adds opaque unknown extension KeyPackage");
        let commit_bytes = commit
            .tls_serialize_detached()
            .expect("serialize bad Add commit");
        group
            .merge_pending_commit(&provider)
            .expect("merge locally");
        let (ctx, tag) = exported_group_coordinate(&group, &provider, &signer);
        let next_coord = successor_coordinate(&binding, ctx, tag);
        let parsed = validate_public_commit(&commit_bytes, MAX_PUBLIC_MESSAGE_WIRE_BYTES)
            .expect("structural framing passes");
        assert_eq!(
            process_public_commit(
                &state,
                parsed,
                commit_policy(b"bad-add-kp", &binding, &next_coord, now, 100),
            )
            .expect_err("bad Add KeyPackage extension must fail"),
            WireValidationError::InvalidCommitAdd,
            "Add Commit with {label} must fail with InvalidCommitAdd"
        );
    }
}
