//! Real MLS engine backed by `catbird_mls::storage::MlsAccountDb` and `OpenMlsKvProvider`.
//!
//! Each [`MlsEngine`] wraps a per-user encrypted SQLite `MlsAccountDb` and OpenMLS
//! `0x0010` (`CLEAN_CHAT_CIPHERSUITE`) state. Produces real OpenMLS key packages,
//! creates real MLS groups, and encrypts/decrypts real ciphertexts without relying
//! on the retired `MLSContext` / `legacy-orchestrator` runtime.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use base64::Engine as _;
use catbird_mls::direct_request_bootstrap::{
    self, DirectRequestBootstrap, DirectRequestBootstrapInput, DirectRequestIntroductionResult,
    DirectRequestWelcomeInput,
};
use catbird_mls::direct_request_shared_crypto;
use catbird_mls::storage::{derive_db_key_32_from_str, MlsAccountDb, OpenMode};
use catbird_mls::{
    CredentialData, DecryptContentType, DecryptResult, GroupConfig, ProcessedContent,
    CLEAN_CHAT_CIPHERSUITE,
};
use openmls::prelude::{
    BasicCredential, Capabilities, CredentialType, CredentialWithKey, GroupId, KeyPackage,
    KeyPackageIn, Lifetime, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn,
    MlsMessageIn, MlsMessageOut, ProcessedMessageContent, ProtocolMessage, ProtocolVersion, Sender,
    StagedCommit, StagedWelcome, PURE_PLAINTEXT_WIRE_FORMAT_POLICY,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::signatures::Signer as _;
use openmls_traits::OpenMlsProvider as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tls_codec::{Deserialize as _, Serialize as _};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DirectRequestJournalPhase {
    PreparedCrypto,
    OutcomeUnknown,
    PublishedAwaitingProjection,
    RequestSent,
    RetiredPublished,
    TerminalNotPublished,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DirectRequestJournal {
    pub request_id: String,
    pub draft_id: String,
    pub actor_did: String,
    pub actor_device_id: String,
    pub first_message_id: String,
    pub conversation_id: String,
    pub input_sha256: [u8; 32],
    pub preparation_request_digest: [u8; 32],
    pub receipt_authority_key: Vec<u8>,
    pub sequencer_did: String,
    pub sequencer_receipt_authority_key: Vec<u8>,
    pub bootstrap: DirectRequestBootstrap,
    pub phase: DirectRequestJournalPhase,
    pub publish_request: Option<Vec<u8>>,
    pub publish_request_sha256: Option<[u8; 32]>,
    pub publication_digest: Option<[u8; 32]>,
    pub terminal_receipt: Option<Vec<u8>>,
    pub terminal_authority_key: Option<Vec<u8>>,
}

impl DirectRequestJournal {
    pub fn from_prepared(
        input: &DirectRequestBootstrapInput,
        bootstrap: DirectRequestBootstrap,
    ) -> std::result::Result<Self, catbird_mls::MLSError> {
        let (ctx, _) = direct_request_bootstrap::context(&input.context_json)?;
        let req_str = |key: &str| -> std::result::Result<String, catbird_mls::MLSError> {
            ctx[key]
                .as_str()
                .map(str::to_owned)
                .ok_or(catbird_mls::MLSError::SerializationError)
        };
        let input_sha256: [u8; 32] = Sha256::digest(
            serde_json::to_vec(input).map_err(|_| catbird_mls::MLSError::SerializationError)?,
        )
        .into();
        Ok(Self {
            request_id: req_str("requestId")?,
            draft_id: input.draft_id.clone(),
            actor_did: req_str("actorDid")?,
            actor_device_id: req_str("actorDeviceId")?,
            first_message_id: req_str("firstMessageId")?,
            conversation_id: req_str("conversationId")?,
            input_sha256,
            preparation_request_digest: input.preparation_request_digest,
            receipt_authority_key: input.receipt_authority_key.clone(),
            sequencer_did: input.sequencer_did.clone(),
            sequencer_receipt_authority_key: input.sequencer_receipt_authority_key.clone(),
            bootstrap,
            phase: DirectRequestJournalPhase::PreparedCrypto,
            publish_request: None,
            publish_request_sha256: None,
            publication_digest: None,
            terminal_receipt: None,
            terminal_authority_key: None,
        })
    }

    pub fn validate(&self) -> std::result::Result<(), catbird_mls::MLSError> {
        let (ctx, hash) = direct_request_bootstrap::context(&self.bootstrap.context_json)?;
        if hash != self.bootstrap.context_hash
            || ctx["requestId"] != self.request_id
            || ctx["actorDid"] != self.actor_did
            || ctx["actorDeviceId"] != self.actor_device_id
            || ctx["firstMessageId"] != self.first_message_id
            || ctx["conversationId"] != self.conversation_id
            || uuid::Uuid::parse_str(&self.draft_id).is_err()
        {
            return Err(catbird_mls::MLSError::StorageFailed);
        }
        self.bootstrap
            .opening
            .as_ref()
            .ok_or(catbird_mls::MLSError::StorageFailed)?
            .verify(&self.bootstrap.archive_commitment)
            .map_err(|_| catbird_mls::MLSError::StorageFailed)?;
        if self
            .publish_request
            .as_ref()
            .map(|b| <[u8; 32]>::from(Sha256::digest(b)))
            != self.publish_request_sha256
        {
            return Err(catbird_mls::MLSError::StorageFailed);
        }
        if self.publish_request.is_some() != self.publication_digest.is_some()
            || (self.phase == DirectRequestJournalPhase::PreparedCrypto
                && self.publish_request.is_some())
        {
            return Err(catbird_mls::MLSError::StorageFailed);
        }
        let terminal = matches!(
            self.phase,
            DirectRequestJournalPhase::PublishedAwaitingProjection
                | DirectRequestJournalPhase::RequestSent
                | DirectRequestJournalPhase::RetiredPublished
                | DirectRequestJournalPhase::TerminalNotPublished
        );
        if terminal != self.terminal_receipt.is_some()
            || terminal != self.terminal_authority_key.is_some()
            || (matches!(
                self.phase,
                DirectRequestJournalPhase::OutcomeUnknown
                    | DirectRequestJournalPhase::PublishedAwaitingProjection
                    | DirectRequestJournalPhase::RequestSent
                    | DirectRequestJournalPhase::RetiredPublished
            ) && self.publish_request.is_none())
        {
            return Err(catbird_mls::MLSError::StorageFailed);
        }
        if let (Some(receipt), Some(key)) = (&self.terminal_receipt, &self.terminal_authority_key) {
            let wrapper: serde_json::Value = serde_json::from_slice(receipt)
                .map_err(|_| catbird_mls::MLSError::StorageFailed)?;
            let authority_did = wrapper["body"]["authorityDid"]
                .as_str()
                .ok_or(catbird_mls::MLSError::StorageFailed)?;
            let verified = catbird_mls::chat_v2::transcript::direct_request::verify_received_signed_request_for_authority(
                authority_did,
                catbird_mls::chat_v2::transcript::direct_request::DirectRequestKind::Outcome,
                receipt,
                key,
            )
            .map_err(|_| catbird_mls::MLSError::StorageFailed)?;
            let proof = &verified.body()["receipt"];
            let published = matches!(
                self.phase,
                DirectRequestJournalPhase::PublishedAwaitingProjection
                    | DirectRequestJournalPhase::RequestSent
                    | DirectRequestJournalPhase::RetiredPublished
            );
            if proof["requestId"] != self.request_id
                || verified.body()["authorityDid"] != self.sequencer_did
                || proof["preparationRequestDigest"].as_str()
                    != Some(
                        base64::engine::general_purpose::STANDARD
                            .encode(self.preparation_request_digest)
                            .as_str(),
                    )
                || published
                    != (proof["$type"] == "blue.catbird.chat.defs#directRequestPublishedReceipt")
                || (published
                    && (proof["coordinates"] != self.bootstrap.coordinates
                        || proof["requestDigest"].as_str()
                            != self
                                .publication_digest
                                .map(|d| base64::engine::general_purpose::STANDARD.encode(d))
                                .as_deref()))
            {
                return Err(catbird_mls::MLSError::StorageFailed);
            }
            if published {
                direct_request_bootstrap::verify_opening_receipt(
                    &self.bootstrap,
                    &proof["sequencerReceipt"],
                    &self.sequencer_did,
                    &self.sequencer_receipt_authority_key,
                )
                .map_err(|_| catbird_mls::MLSError::StorageFailed)?;
            }
        }
        Ok(())
    }
}

const SIGNER_META_PREFIX: &str = "e2e_signer:";
const DR_JOURNAL_PREFIX: &str = "direct_request_v2:";
const DR_PROJECTION_PREFIX: &str = "direct_request_projection_v2:";

/// Per-user MLS engine backed by a real encrypted `MlsAccountDb` + `OpenMlsKvProvider`.
pub struct MlsEngine {
    db: Arc<MlsAccountDb>,
    root_dir: PathBuf,
    owned_temp_dir: bool,
    db_key: String,
    staged_commits: Mutex<HashMap<Vec<u8>, StagedCommit>>,
}

impl Drop for MlsEngine {
    fn drop(&mut self) {
        let _ = self.db.prepare_for_background();
        if self.owned_temp_dir && !self.root_dir.as_os_str().is_empty() {
            let _ = std::fs::remove_dir_all(&self.root_dir);
        }
    }
}

fn signer_meta_key(identity: &str) -> String {
    format!("{SIGNER_META_PREFIX}{identity}")
}

fn journal_meta_key(request_id: &str) -> String {
    format!("{DR_JOURNAL_PREFIX}{request_id}")
}

fn projection_meta_key(cid: &str) -> String {
    format!("{DR_PROJECTION_PREFIX}{cid}")
}

fn clean_chat_capabilities() -> Capabilities {
    Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[CLEAN_CHAT_CIPHERSUITE]),
        Some(&[]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    )
}

fn default_group_create_config() -> MlsGroupCreateConfig {
    let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
    MlsGroupCreateConfig::builder()
        .ciphersuite(CLEAN_CHAT_CIPHERSUITE)
        .capabilities(clean_chat_capabilities())
        .lifetime(Lifetime::init(
            now_secs.saturating_sub(60),
            now_secs + 29 * 86_400,
        ))
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .padding_size(catbird_mls::messaging::receive::LIVE_MLS_PADDING_SIZE)
        .max_past_epochs(5)
        .sender_ratchet_configuration(GroupConfig::default().sender_ratchet_configuration())
        .build()
}

fn default_group_join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .padding_size(catbird_mls::messaging::receive::LIVE_MLS_PADDING_SIZE)
        .max_past_epochs(5)
        .sender_ratchet_configuration(GroupConfig::default().sender_ratchet_configuration())
        .build()
}

impl MlsEngine {
    /// Create a new engine with a temporary encrypted SQLite database.
    pub fn new(user_label: &str) -> Result<Self> {
        let temp_dir = std::env::temp_dir().join(format!(
            "mls-e2e-{}-{}-{}",
            user_label,
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let db_key = format!("test-key-{}", user_label);
        Self::open_internal(temp_dir, db_key, true)
    }

    /// Open or create a durable engine at a caller-owned directory (survives process exit).
    pub fn open_at_dir(dir: &Path, db_key: &str) -> Result<Self> {
        Self::open_internal(dir.to_path_buf(), db_key.to_owned(), false)
    }

    fn open_internal(root_dir: PathBuf, db_key: String, owned_temp_dir: bool) -> Result<Self> {
        std::fs::create_dir_all(&root_dir)
            .with_context(|| format!("create engine dir {:?}", root_dir))?;
        let db_path = root_dir.join("mls.db");
        let db_key_32 = derive_db_key_32_from_str(&db_key);
        let db = MlsAccountDb::open_native(&db_path, &db_key_32, OpenMode::App)
            .map_err(|e| anyhow::anyhow!("MlsAccountDb::open_native failed: {e}"))?;
        Ok(Self {
            db: Arc::new(db),
            root_dir,
            owned_temp_dir,
            db_key,
            staged_commits: Mutex::new(HashMap::new()),
        })
    }

    /// Access the underlying encrypted `MlsAccountDb`.
    pub fn db(&self) -> &Arc<MlsAccountDb> {
        &self.db
    }

    /// Flush and drop the native database handle while retaining its exact store on disk.
    pub fn close_for_offline(mut self) -> Result<ClosedMlsEngine> {
        self.db
            .prepare_for_background()
            .map_err(|e| anyhow::anyhow!("close native db: {e}"))?;
        let retained = ClosedMlsEngine {
            path: std::mem::take(&mut self.root_dir),
            db_key: self.db_key.clone(),
            owned_temp_dir: self.owned_temp_dir,
        };
        self.owned_temp_dir = false;
        drop(self);
        Ok(retained)
    }

    fn get_or_create_signer_in_tx(
        tx: &catbird_mls::storage::SqlTx<'_>,
        identity: &str,
    ) -> Result<SignatureKeyPair> {
        let key = signer_meta_key(identity);
        if let Some(raw) = tx
            .get_account_meta(&key)
            .map_err(|e| anyhow::anyhow!("read signer meta: {e}"))?
        {
            let signer: SignatureKeyPair =
                serde_json::from_str(&raw).context("deserialize stored SignatureKeyPair")?;
            return Ok(signer);
        }
        let signer = SignatureKeyPair::new(CLEAN_CHAT_CIPHERSUITE.signature_algorithm())
            .map_err(|e| anyhow::anyhow!("generate SignatureKeyPair: {e}"))?;
        let provider = tx.openmls_provider();
        signer
            .store(provider.storage())
            .map_err(|e| anyhow::anyhow!("store SignatureKeyPair in openmls_kv: {e}"))?;
        let raw = serde_json::to_string(&signer).context("serialize SignatureKeyPair")?;
        tx.put_account_meta(&key, &raw, chrono::Utc::now().timestamp_millis())
            .map_err(|e| anyhow::anyhow!("persist signer meta: {e}"))?;
        Ok(signer)
    }

    fn load_signer(&self, identity: &str) -> Result<SignatureKeyPair> {
        let key = signer_meta_key(identity);
        let raw = self
            .db
            .read_tx(|tx| tx.get_account_meta(&key))
            .map_err(|e| anyhow::anyhow!("read signer meta: {e}"))?
            .with_context(|| format!("signer not found for identity {identity}"))?;
        serde_json::from_str(&raw).context("deserialize SignatureKeyPair")
    }

    fn load_group_signer(
        tx: &catbird_mls::storage::SqlTx<'_>,
        group: &MlsGroup,
    ) -> Result<SignatureKeyPair> {
        let own_leaf = group
            .own_leaf_node()
            .context("group missing own leaf node")?;
        let identity = std::str::from_utf8(own_leaf.credential().serialized_content())
            .context("own leaf credential is not UTF-8")?;
        let key = signer_meta_key(identity);
        let raw = tx
            .get_account_meta(&key)
            .map_err(|e| anyhow::anyhow!("read group signer meta: {e}"))?
            .with_context(|| format!("signer not found for group identity {identity}"))?;
        serde_json::from_str(&raw).context("deserialize group SignatureKeyPair")
    }

    /// Export serialized `SignatureKeyPair` JSON bytes for `identity`.
    pub fn export_identity_key(&self, identity: &str) -> Result<Vec<u8>> {
        let signer = self.load_signer(identity)?;
        serde_json::to_vec(&signer).context("serialize SignatureKeyPair")
    }

    pub fn persist_request_publication(&self, request_id: &str, exact: &[u8]) -> Result<()> {
        let key = journal_meta_key(request_id);
        let exact_vec = exact.to_vec();
        self.db
            .write_tx(|tx| {
                let raw = tx
                    .get_account_meta(&key)?
                    .ok_or_else(|| catbird_mls::MLSError::invalid_input("journal not found"))?;
                let mut journal: DirectRequestJournal = serde_json::from_str(&raw)
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                use sha2::Digest as _;
                let req_sha: [u8; 32] = sha2::Sha256::digest(&exact_vec).into();
                journal.publish_request = Some(exact_vec);
                journal.publish_request_sha256 = Some(req_sha);
                journal.phase = DirectRequestJournalPhase::OutcomeUnknown;
                let updated = serde_json::to_string(&journal)
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                tx.put_account_meta(&key, &updated, chrono::Utc::now().timestamp_millis())
            })
            .map_err(|e| anyhow::anyhow!("persist request publication: {e}"))
    }

    pub fn confirm_request_publication(
        &self,
        request_id: &str,
        receipt: &[u8],
        authority_key: &[u8],
    ) -> Result<()> {
        let key = journal_meta_key(request_id);
        let receipt_vec = receipt.to_vec();
        let auth_key_vec = authority_key.to_vec();
        self.db
            .write_tx(|tx| {
                let raw = tx
                    .get_account_meta(&key)?
                    .ok_or_else(|| catbird_mls::MLSError::invalid_input("journal not found"))?;
                let mut journal: DirectRequestJournal = serde_json::from_str(&raw)
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                if let Some(old) = &journal.terminal_receipt {
                    if old != &receipt_vec {
                        return Err(catbird_mls::MLSError::invalid_input(
                            "Terminal receipt is immutable",
                        ));
                    }
                    return Ok(());
                }
                journal.terminal_receipt = Some(receipt_vec);
                journal.terminal_authority_key = Some(auth_key_vec);
                journal.phase = DirectRequestJournalPhase::PublishedAwaitingProjection;
                journal.validate()?;
                let updated = serde_json::to_string(&journal)
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                tx.put_account_meta(&key, &updated, chrono::Utc::now().timestamp_millis())
            })
            .map_err(|e| anyhow::anyhow!("confirm published request: {e}"))
    }

    pub fn mark_request_sent(&self, request_id: &str) -> Result<()> {
        let key = journal_meta_key(request_id);
        self.db
            .write_tx(|tx| {
                let raw = tx
                    .get_account_meta(&key)?
                    .ok_or_else(|| catbird_mls::MLSError::invalid_input("journal not found"))?;
                let mut journal: DirectRequestJournal = serde_json::from_str(&raw)
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                journal.phase = DirectRequestJournalPhase::RequestSent;
                let json = serde_json::to_string(&journal)
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                tx.put_account_meta(&key, &json, chrono::Utc::now().timestamp_millis())
            })
            .map_err(|e| anyhow::anyhow!("mark_request_sent: {e}"))
    }

    pub fn list_direct_request_journal(&self) -> Result<Vec<DirectRequestJournal>> {
        self.db
            .read_tx(|tx| {
                let mut stmt = tx
                    .conn()
                    .prepare("SELECT value_json FROM account_meta WHERE key LIKE ?1 ORDER BY key")
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                let rows = stmt
                    .query_map([format!("{DR_JOURNAL_PREFIX}%")], |r| r.get::<_, String>(0))
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                let mut out = Vec::new();
                for row in rows {
                    let raw = row.map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                    let j: DirectRequestJournal = serde_json::from_str(&raw)
                        .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                    out.push(j);
                }
                Ok(out)
            })
            .map_err(|e| anyhow::anyhow!("list_direct_request_journal: {e}"))
    }

    pub fn flush_and_prepare_close(&self) -> Result<()> {
        self.db
            .prepare_for_background()
            .map(|_| ())
            .map_err(|e| anyhow::anyhow!("flush_and_prepare_close: {e}"))
    }

    pub fn compare_exchange_direct_request_intent(
        &self,
        draft_id: &str,
        expected: Option<&[u8]>,
        next: &[u8],
    ) -> Result<()> {
        let key = format!("dr_intent:{draft_id}");
        let expected_str = expected.map(|b| String::from_utf8_lossy(b).into_owned());
        let next_str = String::from_utf8_lossy(next).into_owned();
        self.db
            .write_tx(|tx| {
                let current = tx.get_account_meta(&key)?;
                if current != expected_str {
                    return Err(catbird_mls::MLSError::invalid_input(
                        "direct request intent CAS mismatch",
                    ));
                }
                tx.put_account_meta(&key, &next_str, chrono::Utc::now().timestamp_millis())
            })
            .map_err(|e| anyhow::anyhow!("compare_exchange_direct_request_intent: {e}"))
    }

    pub fn write_direct_request_projection(&self, cid: &str, bytes: &[u8]) -> Result<()> {
        let key = projection_meta_key(cid);
        let value = String::from_utf8_lossy(bytes).into_owned();
        self.db
            .write_tx(|tx| tx.put_account_meta(&key, &value, chrono::Utc::now().timestamp_millis()))
            .map_err(|e| anyhow::anyhow!("write_direct_request_projection: {e}"))
    }

    pub fn read_direct_request_projection(&self, cid: &str) -> Result<Option<Vec<u8>>> {
        let key = projection_meta_key(cid);
        self.db
            .read_tx(|tx| tx.get_account_meta(&key))
            .map(|opt| opt.map(String::into_bytes))
            .map_err(|e| anyhow::anyhow!("read_direct_request_projection: {e}"))
    }

    pub fn list_direct_request_projections(&self) -> Result<Vec<Vec<u8>>> {
        self.db
            .read_tx(|tx| {
                let mut stmt = tx
                    .conn()
                    .prepare("SELECT value_json FROM account_meta WHERE key LIKE ?1 ORDER BY key")
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                let rows = stmt
                    .query_map([format!("{DR_PROJECTION_PREFIX}%")], |r| {
                        r.get::<_, String>(0)
                    })
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                let mut out = Vec::new();
                for row in rows {
                    let raw = row.map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                    out.push(raw.into_bytes());
                }
                Ok(out)
            })
            .map_err(|e| anyhow::anyhow!("list_direct_request_projections: {e}"))
    }

    /// Generate a real MLS key package for the given identity.
    /// Returns `(key_package_bytes, hash_ref_bytes)`.
    pub fn create_key_package(&self, identity: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let identity = identity.to_owned();
        let mut out: Option<(Vec<u8>, Vec<u8>)> = None;
        self.db
            .write_tx(|tx| {
                let signer = Self::get_or_create_signer_in_tx(tx, &identity)
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                let provider = tx.openmls_provider();
                let cred = CredentialWithKey {
                    credential: BasicCredential::new(identity.as_bytes().to_vec()).into(),
                    signature_key: signer.public().into(),
                };
                let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
                let kp_bundle = KeyPackage::builder()
                    .leaf_node_capabilities(clean_chat_capabilities())
                    .key_package_lifetime(Lifetime::init(
                        now_secs.saturating_sub(60),
                        now_secs + 30 * 86_400,
                    ))
                    .build(CLEAN_CHAT_CIPHERSUITE, &provider, &signer, cred)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("build KP: {e}")))?;
                let kp_bytes = MlsMessageOut::from(kp_bundle.key_package().clone())
                    .tls_serialize_detached()
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("serialize KP: {e}")))?;
                let hash_ref = kp_bundle
                    .key_package()
                    .hash_ref(provider.crypto())
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("KP hash_ref: {e}")))?
                    .as_slice()
                    .to_vec();
                out = Some((kp_bytes, hash_ref));
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("create_key_package: {e}"))?;
        out.context("create_key_package produced no output")
    }

    pub fn identity_public_key(&self, identity: &str) -> Result<Vec<u8>> {
        let signer = self.load_signer(identity)?;
        Ok(signer.public().to_vec())
    }

    pub fn sign_identity(&self, identity: &str, transcript: Vec<u8>) -> Result<Vec<u8>> {
        self.sign_with_identity_key(identity, &transcript)
    }

    pub fn sign_with_identity_key(&self, identity: &str, payload: &[u8]) -> Result<Vec<u8>> {
        let signer = self.load_signer(identity)?;
        signer
            .sign(payload)
            .map_err(|e| anyhow::anyhow!("sign_with_identity_key: {e:?}"))
    }

    pub fn import_identity_key(&self, identity: &str, raw: Vec<u8>) -> Result<()> {
        let signer: SignatureKeyPair =
            serde_json::from_slice(&raw).context("deserialize imported SignatureKeyPair")?;
        let key = signer_meta_key(identity);
        let serialized = serde_json::to_string(&signer).context("serialize SignatureKeyPair")?;
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                signer
                    .store(provider.storage())
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("store signer: {e}")))?;
                tx.put_account_meta(&key, &serialized, chrono::Utc::now().timestamp_millis())
            })
            .map_err(|e| anyhow::anyhow!("import_identity_key: {e}"))
    }

    pub fn prepare_direct_request(
        &self,
        input: &DirectRequestBootstrapInput,
    ) -> Result<DirectRequestJournal> {
        let mut out: Option<DirectRequestJournal> = None;
        let now = chrono::Utc::now().timestamp().max(0) as u64;
        self.db
            .write_tx(|tx| {
                let (ctx, _) = direct_request_bootstrap::context(&input.context_json)?;
                let actor_did = ctx["actorDid"]
                    .as_str()
                    .ok_or_else(|| catbird_mls::MLSError::invalid_input("missing actorDid"))?;
                let actor_device_id = ctx["actorDeviceId"]
                    .as_str()
                    .ok_or_else(|| catbird_mls::MLSError::invalid_input("missing actorDeviceId"))?;
                let local_identity = format!("{actor_did}#{actor_device_id}");
                let signer = Self::get_or_create_signer_in_tx(tx, &local_identity)
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                let provider = tx.openmls_provider();
                let (_group, bootstrap) = direct_request_bootstrap::prepare_with_provider(
                    &provider, &signer, input, now,
                )?;
                let journal = DirectRequestJournal::from_prepared(input, bootstrap)?;
                let key = journal_meta_key(&journal.request_id);
                let raw = serde_json::to_string(&journal)
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                tx.put_account_meta(&key, &raw, chrono::Utc::now().timestamp_millis())?;
                out = Some(journal);
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("prepare_direct_request: {e}"))?;
        out.context("prepare_direct_request produced no journal")
    }

    pub fn process_direct_request(&self, input: &DirectRequestWelcomeInput) -> Result<Vec<u8>> {
        direct_request_shared_crypto::validate_request_welcome_receipt(input)
            .map_err(|e| anyhow::anyhow!("validate_request_welcome_receipt: {e}"))?;
        let mut group_id_out: Option<Vec<u8>> = None;
        let now = chrono::Utc::now().timestamp().max(0) as u64;
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let group = direct_request_bootstrap::import_with_provider(
                    &provider,
                    &input.bootstrap,
                    &input.local_identity,
                    &input.local_package_ref,
                    now,
                )?;
                group_id_out = Some(group.group_id().as_slice().to_vec());
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("process_direct_request: {e}"))?;
        group_id_out.context("process_direct_request produced no group_id")
    }

    pub fn decrypt_direct_request(
        &self,
        input: &DirectRequestWelcomeInput,
    ) -> Result<DirectRequestIntroductionResult> {
        let mut out: Option<DirectRequestIntroductionResult> = None;
        let group_id_bytes = base64::engine::general_purpose::STANDARD
            .decode(
                input.bootstrap.coordinates["groupId"]
                    .as_str()
                    .context("bootstrap coordinates missing groupId")?,
            )
            .context("decode bootstrap groupId")?;
        let gid = GroupId::from_slice(&group_id_bytes);
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let mut group = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("load group: {e}")))?
                    .ok_or_else(|| catbird_mls::MLSError::GroupNotFound {
                        message: hex::encode(&group_id_bytes),
                    })?;
                let res = direct_request_shared_crypto::decrypt_introduction_with_provider(
                    &provider, &mut group, input,
                )?;
                out = Some(res);
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("decrypt_direct_request: {e}"))?;
        out.context("decrypt_direct_request produced no result")
    }

    /// Create a real MLS group with a 32-byte random group ID. Returns binary group_id.
    pub fn create_group(&self, identity: &str) -> Result<Vec<u8>> {
        let identity = identity.to_owned();
        let mut group_id_out: Option<Vec<u8>> = None;
        self.db
            .write_tx(|tx| {
                let signer = Self::get_or_create_signer_in_tx(tx, &identity)
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                let provider = tx.openmls_provider();
                let cred = CredentialWithKey {
                    credential: BasicCredential::new(identity.as_bytes().to_vec()).into(),
                    signature_key: signer.public().into(),
                };
                use openmls_traits::random::OpenMlsRand;
                let group_id_bytes = provider.rand().random_vec(32).map_err(|e| {
                    catbird_mls::MLSError::Internal(format!("generate 32-byte group_id: {e}"))
                })?;
                let group_id = GroupId::from_slice(&group_id_bytes);
                let group = MlsGroup::new_with_group_id(
                    &provider,
                    &signer,
                    &default_group_create_config(),
                    group_id,
                    cred,
                )
                .map_err(|e| {
                    catbird_mls::MLSError::Internal(format!("MlsGroup::new_with_group_id: {e}"))
                })?;
                group_id_out = Some(group.group_id().as_slice().to_vec());
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("create_group: {e}"))?;
        group_id_out.context("create_group produced no group_id")
    }

    /// Add members to a group. Returns `(commit_data, welcome_data)`.
    pub fn add_members(
        &self,
        group_id: &[u8],
        key_packages: Vec<Vec<u8>>,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let (commit, welcome, _, _) = self.add_members_inner(group_id, key_packages, None)?;
        Ok((commit, welcome))
    }

    #[allow(clippy::type_complexity)]
    pub fn add_members_with_aad(
        &self,
        group_id: &[u8],
        key_packages: Vec<Vec<u8>>,
        aad: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> {
        self.add_members_inner(group_id, key_packages, Some(aad))
    }

    #[allow(clippy::type_complexity)]
    fn add_members_inner(
        &self,
        group_id: &[u8],
        key_packages: Vec<Vec<u8>>,
        aad: Option<&[u8]>,
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> {
        let gid = GroupId::from_slice(group_id);
        let mut out: Option<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> = None;
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let mut group = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("load group: {e}")))?
                    .ok_or_else(|| catbird_mls::MLSError::GroupNotFound {
                        message: hex::encode(group_id),
                    })?;
                let signer = Self::load_group_signer(tx, &group)
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                if let Some(aad_bytes) = aad {
                    group.set_aad(aad_bytes.to_vec());
                } else {
                    group.set_aad(Vec::new());
                }
                let mut parsed_kps = Vec::with_capacity(key_packages.len());
                for raw in &key_packages {
                    let msg_in = MlsMessageIn::tls_deserialize(&mut raw.as_slice())
                        .map_err(|e| catbird_mls::MLSError::Internal(format!("parse KP: {e}")))?;
                    let kp_in = match msg_in.extract() {
                        MlsMessageBodyIn::KeyPackage(kp) => kp,
                        _ => {
                            return Err(catbird_mls::MLSError::invalid_input("expected KeyPackage"))
                        }
                    };
                    let kp = kp_in
                        .validate(provider.crypto(), ProtocolVersion::Mls10)
                        .map_err(|e| {
                            catbird_mls::MLSError::Internal(format!("validate KP: {e}"))
                        })?;
                    parsed_kps.push(kp);
                }
                let (commit_out, welcome_out, _group_info) = group
                    .add_members(&provider, &signer, &parsed_kps)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("add_members: {e}")))?;
                let next_ctx_hash = group
                    .pending_commit()
                    .map(|pc| pc.group_context().tls_serialize_detached())
                    .transpose()
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("ctx serialize: {e}")))?
                    .map(|bytes| {
                        use sha2::Digest as _;
                        sha2::Sha256::digest(&bytes).to_vec()
                    })
                    .unwrap_or_default();
                let commit_bytes = commit_out.tls_serialize_detached().map_err(|e| {
                    catbird_mls::MLSError::Internal(format!("serialize commit: {e}"))
                })?;
                let welcome_bytes = welcome_out.tls_serialize_detached().map_err(|e| {
                    catbird_mls::MLSError::Internal(format!("serialize welcome: {e}"))
                })?;
                let next_conf_tag = MlsMessageIn::tls_deserialize(&mut commit_bytes.as_slice())
                    .ok()
                    .and_then(|msg_in| match msg_in.extract() {
                        MlsMessageBodyIn::PublicMessage(pm) => pm.confirmation_tag().cloned(),
                        _ => None,
                    })
                    .and_then(|t| t.tls_serialize_detached().ok())
                    .map(|raw| {
                        if raw.len() > 32 {
                            raw[raw.len() - 32..].to_vec()
                        } else {
                            raw
                        }
                    })
                    .unwrap_or_default();
                out = Some((commit_bytes, welcome_bytes, next_ctx_hash, next_conf_tag));
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("add_members: {e}"))?;
        out.context("add_members produced no output")
    }

    /// Process a welcome message to join a group. Returns binary group_id.
    pub fn process_welcome(&self, welcome_bytes: &[u8], _identity: &str) -> Result<Vec<u8>> {
        let mut group_id_out: Option<Vec<u8>> = None;
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let mut reader = welcome_bytes;
                let msg_in = MlsMessageIn::tls_deserialize(&mut reader)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("parse welcome: {e}")))?;
                let welcome = match msg_in.extract() {
                    MlsMessageBodyIn::Welcome(w) => w,
                    _ => {
                        return Err(catbird_mls::MLSError::invalid_input(
                            "expected Welcome message",
                        ))
                    }
                };
                let staged = StagedWelcome::new_from_welcome(
                    &provider,
                    &default_group_join_config(),
                    welcome,
                    None,
                )
                .map_err(|e| catbird_mls::MLSError::Internal(format!("stage welcome: {e}")))?;
                let group = staged
                    .into_group(&provider)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("into_group: {e}")))?;
                group_id_out = Some(group.group_id().as_slice().to_vec());
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("process_welcome: {e}"))?;
        group_id_out.context("process_welcome produced no group_id")
    }

    /// Delegate to canonical-AAD encryption with epoch guard.
    pub fn encrypt_canonical(
        &self,
        group_id: &[u8],
        plaintext: &[u8],
        aad: Vec<u8>,
        expected_epoch: u64,
    ) -> Result<Vec<u8>> {
        let current = self.epoch(group_id)?;
        anyhow::ensure!(
            current == expected_epoch,
            "epoch mismatch: local={current}, expected={expected_epoch}"
        );
        let (ct, _) = self.encrypt_with_aad(group_id, plaintext, &aad)?;
        Ok(ct)
    }

    pub fn encrypt_with_aad(
        &self,
        group_id: &[u8],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, u32)> {
        let gid = GroupId::from_slice(group_id);
        let mut out: Option<(Vec<u8>, u32)> = None;
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let mut group = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("load group: {e}")))?
                    .ok_or_else(|| catbird_mls::MLSError::GroupNotFound {
                        message: hex::encode(group_id),
                    })?;
                let signer = Self::load_group_signer(tx, &group)
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                group.set_aad(aad.to_vec());
                let msg = group
                    .create_message(&provider, &signer, plaintext)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("create_message: {e}")))?;
                let ct = msg
                    .tls_serialize_detached()
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("serialize msg: {e}")))?;
                let len = ct.len() as u32;
                out = Some((ct, len));
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("encrypt_with_aad: {e}"))?;
        out.context("encrypt_with_aad produced no ciphertext")
    }

    /// Encrypt a plaintext message. Returns `(padded_ciphertext, padded_size)`.
    pub fn encrypt(&self, group_id: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, u32)> {
        self.encrypt_with_aad(group_id, plaintext, &[])
    }

    pub fn decrypt_authenticated(
        &self,
        group_id: &[u8],
        ciphertext: &[u8],
    ) -> Result<DecryptResult> {
        let gid = GroupId::from_slice(group_id);
        let mut out: Option<DecryptResult> = None;
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let mut group = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("load group: {e}")))?
                    .ok_or_else(|| catbird_mls::MLSError::GroupNotFound {
                        message: hex::encode(group_id),
                    })?;
                let mut reader = ciphertext;
                let msg_in = MlsMessageIn::tls_deserialize(&mut reader)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("parse msg: {e}")))?;
                let proto: ProtocolMessage = msg_in
                    .try_into_protocol_message()
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("protocol msg: {e}")))?;
                let processed = group
                    .process_message(&provider, proto)
                    .map_err(|e| catbird_mls::MLSError::Cryptography(format!("{e}")))?;
                let epoch = processed.epoch().as_u64();
                let sender_cred = match processed.sender() {
                    Sender::Member(leaf_index) => group
                        .member(*leaf_index)
                        .map(|c| c.serialized_content().to_vec())
                        .unwrap_or_default(),
                    _ => Vec::new(),
                };
                match processed.into_content() {
                    ProcessedMessageContent::ApplicationMessage(app) => {
                        out = Some(DecryptResult {
                            plaintext: app.into_bytes(),
                            epoch,
                            sequence_number: 0,
                            sender_credential: CredentialData {
                                credential_type: "basic".to_owned(),
                                identity: sender_cred,
                            },
                            content_type: DecryptContentType::Application,
                            proposal_ref: None,
                        });
                    }
                    ProcessedMessageContent::StagedCommitMessage(staged) => {
                        group.merge_staged_commit(&provider, *staged).map_err(|e| {
                            catbird_mls::MLSError::Internal(format!("merge staged commit: {e}"))
                        })?;
                        out = Some(DecryptResult {
                            plaintext: Vec::new(),
                            epoch: group.epoch().as_u64(),
                            sequence_number: 0,
                            sender_credential: CredentialData {
                                credential_type: "basic".to_owned(),
                                identity: sender_cred,
                            },
                            content_type: DecryptContentType::Commit,
                            proposal_ref: None,
                        });
                    }
                    ProcessedMessageContent::ProposalMessage(queued) => {
                        group
                            .store_pending_proposal(provider.storage(), *queued)
                            .map_err(|e| {
                                catbird_mls::MLSError::Internal(format!("store proposal: {e}"))
                            })?;
                        out = Some(DecryptResult {
                            plaintext: Vec::new(),
                            epoch,
                            sequence_number: 0,
                            sender_credential: CredentialData {
                                credential_type: "basic".to_owned(),
                                identity: sender_cred,
                            },
                            content_type: DecryptContentType::Proposal,
                            proposal_ref: None,
                        });
                    }
                    ProcessedMessageContent::ExternalJoinProposalMessage(queued) => {
                        group
                            .store_pending_proposal(provider.storage(), *queued)
                            .map_err(|e| {
                                catbird_mls::MLSError::Internal(format!("store ext proposal: {e}"))
                            })?;
                        out = Some(DecryptResult {
                            plaintext: Vec::new(),
                            epoch,
                            sequence_number: 0,
                            sender_credential: CredentialData {
                                credential_type: "basic".to_owned(),
                                identity: sender_cred,
                            },
                            content_type: DecryptContentType::Proposal,
                            proposal_ref: None,
                        });
                    }
                    ProcessedMessageContent::OwnPendingCommit
                    | ProcessedMessageContent::OwnPrivateMessage
                    | ProcessedMessageContent::UnresolvedAppDataCommit(_) => {
                        out = Some(DecryptResult {
                            plaintext: Vec::new(),
                            epoch,
                            sequence_number: 0,
                            sender_credential: CredentialData {
                                credential_type: "basic".to_owned(),
                                identity: sender_cred,
                            },
                            content_type: DecryptContentType::Commit,
                            proposal_ref: None,
                        });
                    }
                }
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("authenticated decryption: {e}"))?;
        out.context("decrypt_authenticated produced no result")
    }

    /// Decrypt a ciphertext. Returns plaintext bytes.
    pub fn decrypt(&self, group_id: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        Ok(self.decrypt_authenticated(group_id, ciphertext)?.plaintext)
    }

    /// Process an incoming MLS message (commit, proposal, application message).
    pub fn process_message(
        &self,
        group_id: &[u8],
        message_data: &[u8],
    ) -> Result<ProcessedContent> {
        let gid = GroupId::from_slice(group_id);
        let mut out: Option<ProcessedContent> = None;
        let mut staged_commit_to_hold: Option<StagedCommit> = None;
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let mut group = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("load group: {e}")))?
                    .ok_or_else(|| catbird_mls::MLSError::GroupNotFound {
                        message: hex::encode(group_id),
                    })?;
                let mut reader = message_data;
                let msg_in = MlsMessageIn::tls_deserialize(&mut reader)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("parse msg: {e}")))?;
                let proto: ProtocolMessage = msg_in
                    .try_into_protocol_message()
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("protocol msg: {e}")))?;
                let processed = group
                    .process_message(&provider, proto)
                    .map_err(|e| catbird_mls::MLSError::Cryptography(format!("{e}")))?;
                let sender_cred = match processed.sender() {
                    Sender::Member(leaf_index) => group
                        .member(*leaf_index)
                        .map(|c| c.serialized_content().to_vec())
                        .unwrap_or_default(),
                    _ => Vec::new(),
                };
                match processed.into_content() {
                    ProcessedMessageContent::ApplicationMessage(app) => {
                        out = Some(ProcessedContent::ApplicationMessage {
                            plaintext: app.into_bytes(),
                            sender: CredentialData {
                                credential_type: "basic".to_owned(),
                                identity: sender_cred,
                            },
                        });
                    }
                    ProcessedMessageContent::StagedCommitMessage(staged) => {
                        let new_epoch = staged.group_context().epoch().as_u64();
                        staged_commit_to_hold = Some(*staged);
                        out = Some(ProcessedContent::StagedCommit {
                            new_epoch,
                            commit_metadata: None,
                        });
                    }
                    ProcessedMessageContent::ProposalMessage(queued)
                    | ProcessedMessageContent::ExternalJoinProposalMessage(queued) => {
                        group
                            .store_pending_proposal(provider.storage(), *queued)
                            .map_err(|e| {
                                catbird_mls::MLSError::Internal(format!("store proposal: {e}"))
                            })?;
                        out = Some(ProcessedContent::ApplicationMessage {
                            plaintext: Vec::new(),
                            sender: CredentialData {
                                credential_type: "basic".to_owned(),
                                identity: sender_cred,
                            },
                        });
                    }
                    ProcessedMessageContent::OwnPendingCommit
                    | ProcessedMessageContent::OwnPrivateMessage
                    | ProcessedMessageContent::UnresolvedAppDataCommit(_) => {
                        out = Some(ProcessedContent::ApplicationMessage {
                            plaintext: Vec::new(),
                            sender: CredentialData {
                                credential_type: "basic".to_owned(),
                                identity: sender_cred,
                            },
                        });
                    }
                }
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("process_message: {e}"))?;
        if let Some(sc) = staged_commit_to_hold {
            self.staged_commits
                .lock()
                .unwrap()
                .insert(group_id.to_vec(), sc);
        }
        out.context("process_message produced no content")
    }

    pub fn epoch(&self, group_id: &[u8]) -> Result<u64> {
        let gid = GroupId::from_slice(group_id);
        let mut epoch_out: Option<u64> = None;
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let group = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("load group: {e}")))?
                    .ok_or_else(|| catbird_mls::MLSError::GroupNotFound {
                        message: hex::encode(group_id),
                    })?;
                epoch_out = Some(group.epoch().as_u64());
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("epoch: {e}"))?;
        epoch_out.context("epoch missing")
    }

    pub fn group_is_active(&self, group_id: &[u8]) -> Result<bool> {
        let gid = GroupId::from_slice(group_id);
        let mut active_out = false;
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                if let Some(group) = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("load group: {e}")))?
                {
                    active_out = group.is_active();
                }
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("group_is_active: {e}"))?;
        Ok(active_out)
    }

    pub fn group_member_identities(&self, group_id: &[u8]) -> Result<Vec<Vec<u8>>> {
        let gid = GroupId::from_slice(group_id);
        let mut out = Vec::new();
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let group = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("load group: {e}")))?
                    .ok_or_else(|| catbird_mls::MLSError::GroupNotFound {
                        message: hex::encode(group_id),
                    })?;
                out = group
                    .members()
                    .map(|m| m.credential.serialized_content().to_vec())
                    .collect();
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("group_member_identities: {e}"))?;
        Ok(out)
    }

    /// Extract the identity (DID) from a key package.
    pub fn extract_key_package_identity(kp_bytes: &[u8]) -> Result<String> {
        let mut slice = kp_bytes;
        let msg_in = MlsMessageIn::tls_deserialize(&mut slice)
            .map_err(|e| anyhow::anyhow!("parse key package: {e}"))?;
        let kp_in: KeyPackageIn = match msg_in.extract() {
            MlsMessageBodyIn::KeyPackage(kp) => kp,
            _ => anyhow::bail!("expected KeyPackage message"),
        };
        let kp = kp_in.unverified_credential();
        let ident = std::str::from_utf8(kp.credential.serialized_content())
            .context("key package credential is not UTF-8")?;
        Ok(ident.to_owned())
    }

    /// Extract the signature public key from a key package.
    pub fn extract_key_package_sig_key(kp_bytes: &[u8]) -> Result<Vec<u8>> {
        let mut slice = kp_bytes;
        let msg_in = MlsMessageIn::tls_deserialize(&mut slice)
            .map_err(|e| anyhow::anyhow!("parse key package: {e}"))?;
        let kp_in: KeyPackageIn = match msg_in.extract() {
            MlsMessageBodyIn::KeyPackage(kp) => kp,
            _ => anyhow::bail!("expected KeyPackage message"),
        };
        Ok(kp_in
            .unverified_credential()
            .signature_key
            .as_slice()
            .to_vec())
    }

    /// Export a real ratchet-tree GroupInfo for the current group state.
    pub fn export_group_info(&self, group_id: &[u8], identity: &str) -> Result<Vec<u8>> {
        let gid = GroupId::from_slice(group_id);
        let identity = identity.to_owned();
        let mut out: Option<Vec<u8>> = None;
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let group = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("load group: {e}")))?
                    .ok_or_else(|| catbird_mls::MLSError::GroupNotFound {
                        message: hex::encode(group_id),
                    })?;
                let signer = Self::get_or_create_signer_in_tx(tx, &identity)
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                let gi = group
                    .export_group_info(provider.crypto(), &signer, true)
                    .map_err(|e| {
                        catbird_mls::MLSError::Internal(format!("export_group_info: {e}"))
                    })?;
                let bytes = gi
                    .tls_serialize_detached()
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("serialize GI: {e}")))?;
                out = Some(bytes);
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("export_group_info: {e}"))?;
        out.context("export_group_info produced no bytes")
    }

    pub fn group_context_hash(&self, group_id: &[u8]) -> Result<Vec<u8>> {
        let gid = GroupId::from_slice(group_id);
        let mut out: Option<Vec<u8>> = None;
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let group = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("load group: {e}")))?
                    .ok_or_else(|| catbird_mls::MLSError::GroupNotFound {
                        message: hex::encode(group_id),
                    })?;
                let bytes = group
                    .public_group()
                    .group_context()
                    .tls_serialize_detached()
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("serialize ctx: {e}")))?;
                use sha2::Digest as _;
                out = Some(sha2::Sha256::digest(&bytes).to_vec());
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("group_context_hash: {e}"))?;
        out.context("group_context_hash missing")
    }

    pub fn confirmation_tag(&self, group_id: &[u8]) -> Result<Vec<u8>> {
        let gid = GroupId::from_slice(group_id);
        let mut out: Option<Vec<u8>> = None;
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let group = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("load group: {e}")))?
                    .ok_or_else(|| catbird_mls::MLSError::GroupNotFound {
                        message: hex::encode(group_id),
                    })?;
                let raw = group
                    .confirmation_tag()
                    .tls_serialize_detached()
                    .map_err(|e| {
                        catbird_mls::MLSError::Internal(format!("conf tag serialize: {e}"))
                    })?;
                let tag = if raw.len() == 33 && raw[0] == 32 {
                    raw[1..].to_vec()
                } else {
                    raw
                };
                out = Some(tag);
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("confirmation_tag: {e}"))?;
        out.context("confirmation_tag missing")
    }

    /// Stage a real MLS self-update commit.
    pub fn self_update(&self, group_id: &[u8]) -> Result<Vec<u8>> {
        self.self_update_with_aad(group_id, &[])
    }

    pub fn self_update_with_aad(&self, group_id: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let gid = GroupId::from_slice(group_id);
        let mut out: Option<Vec<u8>> = None;
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let mut group = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("load group: {e}")))?
                    .ok_or_else(|| catbird_mls::MLSError::GroupNotFound {
                        message: hex::encode(group_id),
                    })?;
                let signer = Self::load_group_signer(tx, &group)
                    .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
                group.set_aad(aad.to_vec());
                let bundle = group
                    .self_update(
                        &provider,
                        &signer,
                        openmls::prelude::LeafNodeParameters::default(),
                    )
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("self_update: {e}")))?;
                let bytes = bundle.into_commit().tls_serialize_detached().map_err(|e| {
                    catbird_mls::MLSError::Internal(format!("serialize commit: {e}"))
                })?;
                out = Some(bytes);
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("self_update_with_aad: {e}"))?;
        out.context("self_update_with_aad produced no commit")
    }

    /// Merge pending commit locally to advance epoch after server ACK.
    pub fn merge_pending_commit(&self, group_id: &[u8]) -> Result<u64> {
        let gid = GroupId::from_slice(group_id);
        let mut epoch_out: Option<u64> = None;
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let mut group = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("load group: {e}")))?
                    .ok_or_else(|| catbird_mls::MLSError::GroupNotFound {
                        message: hex::encode(group_id),
                    })?;
                group.merge_pending_commit(&provider).map_err(|e| {
                    catbird_mls::MLSError::Internal(format!("merge_pending_commit: {e}"))
                })?;
                epoch_out = Some(group.epoch().as_u64());
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("merge_pending_commit: {e}"))?;
        epoch_out.context("merge_pending_commit epoch missing")
    }

    /// Merge an incoming commit staged by [`Self::process_message`].
    pub fn merge_incoming_commit(&self, group_id: &[u8], target_epoch: u64) -> Result<u64> {
        let staged = self
            .staged_commits
            .lock()
            .unwrap()
            .remove(group_id)
            .context("no staged incoming commit for group")?;
        let gid = GroupId::from_slice(group_id);
        let mut epoch_out: Option<u64> = None;
        self.db
            .write_tx(|tx| {
                let provider = tx.openmls_provider();
                let mut group = MlsGroup::load(provider.storage(), &gid)
                    .map_err(|e| catbird_mls::MLSError::Internal(format!("load group: {e}")))?
                    .ok_or_else(|| catbird_mls::MLSError::GroupNotFound {
                        message: hex::encode(group_id),
                    })?;
                group.merge_staged_commit(&provider, staged).map_err(|e| {
                    catbird_mls::MLSError::Internal(format!("merge_staged_commit: {e}"))
                })?;
                epoch_out = Some(group.epoch().as_u64());
                Ok(())
            })
            .map_err(|e| anyhow::anyhow!("merge_incoming_commit: {e}"))?;
        let epoch = epoch_out.context("merge_incoming_commit epoch missing")?;
        anyhow::ensure!(
            epoch == target_epoch,
            "merged epoch {epoch} != target {target_epoch}"
        );
        Ok(epoch)
    }
}

/// Offline state contains custody, not a running MLS context or network client.
pub struct ClosedMlsEngine {
    path: PathBuf,
    db_key: String,
    owned_temp_dir: bool,
}

impl Drop for ClosedMlsEngine {
    fn drop(&mut self) {
        if self.owned_temp_dir && !self.path.as_os_str().is_empty() {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

impl ClosedMlsEngine {
    pub fn reopen(mut self) -> Result<MlsEngine> {
        let path = std::mem::take(&mut self.path);
        let db_key = self.db_key.clone();
        let owned = self.owned_temp_dir;
        self.owned_temp_dir = false;
        MlsEngine::open_internal(path, db_key, owned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_group_returns_32_byte_group_id() {
        let engine = MlsEngine::new("group-id-len").expect("create engine");
        let group_id = engine
            .create_group("did:web:alice.example#device-1")
            .expect("create_group");
        assert_eq!(group_id.len(), 32);
    }
}
