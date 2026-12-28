//! A real `CatbirdMlsClient` over the live shipping fixture, used by the
//! direct-request and live-messaging e2e suites.
//!
//! Real: the device's native encrypted `MlsAccountDb` + `OpenMlsKvStorage`,
//! `CatbirdMlsClient`, and every HTTP exchange (client-produced XRPC forwarded
//! through the normal scoped service-auth verifier).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::Context as _;
use catbird_mls::client::{
    CatbirdMlsClient, CatbirdMlsClientConfig, PlatformHttpHeader, PlatformHttpRequest,
    PlatformHttpResponse, PlatformKeyStore, PlatformTransport,
};
use catbird_mls::storage::{ConversationRow, MessageRow, RequestRow};
use catbird_mls::MLSError;
use serde_json::Value;

/// One forwarded exchange: (NSID, request body, status, response body).
pub type Exchange = (String, Option<Vec<u8>>, u16, Vec<u8>);

/// In-memory `PlatformKeyStore` for e2e tests. Optionally persists the 32-byte
/// database key and signer keypair on disk when constructed with a directory so
/// multi-process tests (C11) can reopen the exact same encrypted store.
pub struct LiveKeyStore {
    persist_dir: Option<PathBuf>,
    db_keys: Mutex<HashMap<String, Vec<u8>>>,
    signers: Mutex<HashMap<String, Vec<u8>>>,
    tokens: Mutex<HashMap<String, String>>,
}

impl Default for LiveKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveKeyStore {
    pub fn new() -> Self {
        Self {
            persist_dir: None,
            db_keys: Mutex::new(HashMap::new()),
            signers: Mutex::new(HashMap::new()),
            tokens: Mutex::new(HashMap::new()),
        }
    }

    pub fn persistent(dir: PathBuf) -> Self {
        let _ = std::fs::create_dir_all(&dir);
        Self {
            persist_dir: Some(dir),
            db_keys: Mutex::new(HashMap::new()),
            signers: Mutex::new(HashMap::new()),
            tokens: Mutex::new(HashMap::new()),
        }
    }

    fn key_file(&self, prefix: &str, id: &str) -> Option<PathBuf> {
        self.persist_dir
            .as_ref()
            .map(|dir| dir.join(format!("{prefix}-{}", hex::encode(id.as_bytes()))))
    }
}

impl PlatformKeyStore for LiveKeyStore {
    fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        if let Some(path) = self.key_file("dbkey", &account_did_hash) {
            if let Ok(bytes) = std::fs::read(&path) {
                if bytes.len() == 32 {
                    return Ok(bytes);
                }
            }
            let key: [u8; 32] = rand::random();
            std::fs::write(&path, key).map_err(|_| MLSError::StorageFailed)?;
            return Ok(key.to_vec());
        }
        let mut guard = self.db_keys.lock().unwrap();
        Ok(guard
            .entry(account_did_hash)
            .or_insert_with(|| rand::random::<[u8; 32]>().to_vec())
            .clone())
    }

    fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
        if let Some(path) = self.key_file("signer", &key_id) {
            match std::fs::read(&path) {
                Ok(bytes) => return Ok(Some(bytes)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(_) => return Err(MLSError::StorageFailed),
            }
        }
        Ok(self.signers.lock().unwrap().get(&key_id).cloned())
    }

    fn store_signature_keypair(
        &self,
        key_id: String,
        keypair_bytes: Vec<u8>,
    ) -> Result<(), MLSError> {
        if let Some(path) = self.key_file("signer", &key_id) {
            std::fs::write(&path, &keypair_bytes).map_err(|_| MLSError::StorageFailed)?;
            return Ok(());
        }
        self.signers.lock().unwrap().insert(key_id, keypair_bytes);
        Ok(())
    }

    fn delete_account_keys(&self, account_did_hash: String) -> Result<(), MLSError> {
        self.db_keys.lock().unwrap().remove(&account_did_hash);
        self.tokens.lock().unwrap().remove(&account_did_hash);
        Ok(())
    }

    fn load_cached_chat_dpop_token(
        &self,
        account_did_hash: String,
    ) -> Result<Option<String>, MLSError> {
        Ok(self.tokens.lock().unwrap().get(&account_did_hash).cloned())
    }

    fn store_cached_chat_dpop_token(
        &self,
        account_did_hash: String,
        token: String,
        _expires_at_ms: i64,
    ) -> Result<(), MLSError> {
        self.tokens.lock().unwrap().insert(account_did_hash, token);
        Ok(())
    }
}

type ResponseOverride = Box<dyn Fn(&str, Option<&str>) -> Option<(u16, Vec<u8>)> + Send + Sync>;

/// `PlatformTransport` forwarding `CatbirdMlsClient` HTTP requests to the live
/// shipping fixture with scoped service-auth JWTs, recording every exchange.
pub struct LivePlatformTransport {
    service: crate::encrypted_requests::ServiceIdentity,
    client: reqwest::Client,
    base_url: String,
    receipt_authority_document: Option<Vec<u8>>,
    did_documents: Mutex<HashMap<String, Vec<u8>>>,
    override_fn: Mutex<Option<ResponseOverride>>,
    exchanges: Mutex<Vec<Exchange>>,
    paths: Mutex<Vec<String>>,
    v1_only: bool,
}

impl LivePlatformTransport {
    pub fn new(
        service: &crate::encrypted_requests::ServiceIdentity,
        client: &reqwest::Client,
        base_url: &str,
    ) -> Self {
        Self {
            service: service.clone(),
            client: client.clone(),
            base_url: base_url.to_owned(),
            receipt_authority_document: None,
            did_documents: Mutex::new(HashMap::new()),
            override_fn: Mutex::new(None),
            exchanges: Mutex::new(Vec::new()),
            paths: Mutex::new(Vec::new()),
            v1_only: false,
        }
    }

    pub fn with_receipt_authority_document(mut self, doc: Vec<u8>) -> Self {
        self.receipt_authority_document = Some(doc);
        self
    }

    pub fn with_v1_only(mut self, v1_only: bool) -> Self {
        self.v1_only = v1_only;
        self
    }

    pub fn register_did_document(&self, did: &str, doc: Vec<u8>) {
        self.did_documents
            .lock()
            .unwrap()
            .insert(did.to_owned(), doc);
    }

    pub fn set_response_override(&self, f: Option<ResponseOverride>) {
        *self.override_fn.lock().unwrap() = f;
    }

    /// The recorded responses to `nsid`, oldest first.
    pub fn responses(&self, nsid: &str) -> Vec<(u16, Vec<u8>)> {
        self.exchanges
            .lock()
            .unwrap()
            .iter()
            .filter(|(recorded, _, _, _)| recorded == nsid)
            .map(|(_, _, status, body)| (*status, body.clone()))
            .collect()
    }

    /// Every recorded exchange whose NSID starts with `prefix` and whose
    /// status is not 2xx: (NSID, status, response body as text), in order.
    pub fn failures(&self, prefix: &str) -> Vec<(String, u16, String)> {
        self.exchanges
            .lock()
            .unwrap()
            .iter()
            .filter(|(nsid, _, status, _)| nsid.starts_with(prefix) && !(200..300).contains(status))
            .map(|(nsid, _, status, body)| {
                (
                    nsid.clone(),
                    *status,
                    String::from_utf8_lossy(body).into_owned(),
                )
            })
            .collect()
    }

    /// The most recent request body submitted to `nsid`.
    pub fn last_request_body(&self, nsid: &str) -> Option<Vec<u8>> {
        self.exchanges
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(recorded, _, _, _)| recorded == nsid)
            .and_then(|(_, req, _, _)| req.clone())
    }

    /// Every recorded `/xrpc/...` path (with query if present), in order.
    pub fn paths(&self) -> Vec<String> {
        self.paths.lock().unwrap().clone()
    }
}

impl PlatformTransport for LivePlatformTransport {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        // Serve registered DID documents and the receipt authority document in memory.
        if request.method == "GET" && request.url.ends_with("/.well-known/did.json") {
            let host = request
                .url
                .strip_prefix("https://")
                .or_else(|| request.url.strip_prefix("http://"))
                .and_then(|rest| rest.strip_suffix("/.well-known/did.json"))
                .unwrap_or_default();
            let did = format!("did:web:{host}");
            if let Some(doc) = self.did_documents.lock().unwrap().get(&did).cloned() {
                return Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![PlatformHttpHeader {
                        name: "content-type".into(),
                        value: "application/json".into(),
                    }],
                    body: doc,
                });
            }
            if host == "chat.catbird.blue" {
                if let Some(doc) = &self.receipt_authority_document {
                    return Ok(PlatformHttpResponse {
                        status: 200,
                        headers: vec![PlatformHttpHeader {
                            name: "content-type".into(),
                            value: "application/json".into(),
                        }],
                        body: doc.clone(),
                    });
                }
            }
        }

        let Some(xrpc_idx) = request.url.find("/xrpc/") else {
            return Err(MLSError::Internal(format!(
                "LivePlatformTransport: unexpected non-XRPC URL {}",
                request.url
            )));
        };
        let path_and_query = &request.url[xrpc_idx..];
        let (path, raw_query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        let nsid = path
            .strip_prefix("/xrpc/")
            .ok_or_else(|| MLSError::Internal(format!("unexpected path {path}")))?;

        let query_owned = if self.v1_only && nsid == "blue.catbird.chat.getConversations" {
            raw_query.map(|q| {
                q.replace("&supportedProtocolVersions=2", "")
                    .replace("supportedProtocolVersions=2&", "")
            })
        } else {
            raw_query.map(str::to_owned)
        };
        let query = query_owned.as_deref();

        self.paths.lock().unwrap().push(match query {
            Some(q) if !q.is_empty() => format!("{path}?{q}"),
            _ => path.to_owned(),
        });

        if let Some(override_resp) = self
            .override_fn
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|f| f(nsid, query))
        {
            self.exchanges.lock().unwrap().push((
                nsid.to_owned(),
                request.body.clone(),
                override_resp.0,
                override_resp.1.clone(),
            ));
            return Ok(PlatformHttpResponse {
                status: override_resp.0,
                headers: vec![PlatformHttpHeader {
                    name: "content-type".into(),
                    value: "application/json".into(),
                }],
                body: override_resp.1,
            });
        }

        let method = match request.method.as_str() {
            "GET" => reqwest::Method::GET,
            "POST" => reqwest::Method::POST,
            other => {
                return Err(MLSError::Internal(format!(
                    "LivePlatformTransport: unsupported method {other}"
                )))
            }
        };

        let (status, body) = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(self.service.forward_exact_service_request(
                &self.client,
                &self.base_url,
                method,
                nsid,
                query,
                request.body.as_deref(),
            ))
        })
        .map_err(|e| MLSError::Internal(format!("LivePlatformTransport {nsid}: {e:#}")))?;

        self.exchanges.lock().unwrap().push((
            nsid.to_owned(),
            request.body.clone(),
            status.as_u16(),
            body.clone(),
        ));
        Ok(PlatformHttpResponse {
            status: status.as_u16(),
            headers: vec![PlatformHttpHeader {
                name: "content-type".into(),
                value: "application/json".into(),
            }],
            body,
        })
    }

    fn connect_realtime_stream(
        &self,
        _home_ds_endpoint: String,
        _cursor_seq: Option<i64>,
    ) -> Result<(), MLSError> {
        Ok(())
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        Ok(())
    }
}

/// Live `CatbirdMlsClient` wrapper over the shipping fixture.
pub struct LiveClient {
    pub client: Arc<CatbirdMlsClient>,
    pub transport: Arc<LivePlatformTransport>,
    pub keystore: Arc<LiveKeyStore>,
    temp_dir: Option<PathBuf>,
}

impl Drop for LiveClient {
    fn drop(&mut self) {
        if let Some(dir) = self.temp_dir.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl LiveClient {
    pub async fn open_temp(
        label: &str,
        service: &crate::encrypted_requests::ServiceIdentity,
        http: &reqwest::Client,
        base_url: &str,
        receipt_authority_document: Option<Vec<u8>>,
    ) -> anyhow::Result<Self> {
        let dir = std::env::temp_dir().join(format!(
            "catbird-live-client-{label}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir)?;
        let mut transport = LivePlatformTransport::new(service, http, base_url);
        if let Some(doc) = receipt_authority_document {
            transport = transport.with_receipt_authority_document(doc);
        }
        let mut live = Self::open_at_dir(
            &dir,
            service,
            Arc::new(transport),
            Arc::new(LiveKeyStore::new()),
        )
        .await?;
        live.temp_dir = Some(dir);
        Ok(live)
    }

    pub async fn open_at_dir(
        dir: &Path,
        service: &crate::encrypted_requests::ServiceIdentity,
        transport: Arc<LivePlatformTransport>,
        keystore: Arc<LiveKeyStore>,
    ) -> anyhow::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let config = CatbirdMlsClientConfig {
            storage_root: dir.to_string_lossy().into_owned(),
            account_did: service.did.clone(),
            device_id: service.device_id.to_string(),
            home_ds_did: "did:web:chat.catbird.blue".into(),
            home_ds_endpoint: transport.base_url.clone(),
            pds_endpoint: transport.base_url.clone(),
        };
        let ks = keystore.clone();
        let tp = transport.clone();
        let client =
            tokio::task::spawn_blocking(move || CatbirdMlsClient::open(config, ks, tp, None))
                .await?
                .context("CatbirdMlsClient::open")?;
        Ok(Self {
            client,
            transport,
            keystore,
            temp_dir: None,
        })
    }

    pub async fn run<T: Send + 'static>(
        &self,
        call: impl FnOnce(&CatbirdMlsClient) -> Result<T, MLSError> + Send + 'static,
    ) -> Result<T, MLSError> {
        let client = self.client.clone();
        tokio::task::spawn_blocking(move || call(&client))
            .await
            .map_err(|e| MLSError::Internal(format!("spawn_blocking: {e}")))?
    }

    pub async fn enroll(&self, _device_name: &str) -> anyhow::Result<()> {
        self.run(move |c| c.enroll_device(&[]))
            .await
            .context("enroll_device")?;
        Ok(())
    }

    pub async fn sync(&self) -> Result<u32, MLSError> {
        self.run(|c| c.sync()).await
    }

    pub async fn sync_conversation(&self, cid: &str) -> Result<u32, MLSError> {
        let cid = cid.to_owned();
        self.run(move |c| c.sync_conversation(&cid)).await
    }

    pub async fn create_group(
        &self,
        conversation_id: &str,
        member_dids: Vec<String>,
        title: Option<String>,
        description: Option<String>,
    ) -> Result<ConversationRow, MLSError> {
        let cid = conversation_id.to_owned();
        self.run(move |c| {
            c.create_group(
                &cid,
                "did:web:chat.catbird.blue",
                member_dids,
                title,
                description,
            )
        })
        .await
    }

    pub async fn add_group_members(
        &self,
        conversation_id: &str,
        member_dids: Vec<String>,
    ) -> Result<(), MLSError> {
        let cid = conversation_id.to_owned();
        self.run(move |c| c.add_group_members(&cid, member_dids).map(|_| ()))
            .await
    }

    pub async fn send_message(
        &self,
        conversation_id: &str,
        text: &str,
    ) -> Result<MessageRow, MLSError> {
        let cid = conversation_id.to_owned();
        let text = text.to_owned();
        let msg_id = uuid::Uuid::new_v4().to_string();
        self.run(move |c| c.send_message(&cid, &msg_id, &text))
            .await
    }

    pub async fn list_conversations(&self) -> Result<Vec<ConversationRow>, MLSError> {
        self.run(|c| c.list_conversations(None, 200)).await
    }

    pub async fn list_requests(&self) -> Result<Vec<RequestRow>, MLSError> {
        self.run(|c| c.list_requests(None)).await
    }

    pub async fn accept_direct_request(&self, request_id: &str) -> Result<(), MLSError> {
        let id = request_id.to_owned();
        self.run(move |c| c.accept_direct_request(&id)).await
    }

    pub async fn replenish_key_packages(&self, count: u32) -> Result<u32, MLSError> {
        self.run(move |c| c.replenish_key_packages(count)).await
    }

    pub async fn prepare_subscription_ticket(&self) -> Result<String, MLSError> {
        self.run(|c| c.prepare_subscription_ticket()).await
    }

    pub fn transport(&self) -> &Arc<LivePlatformTransport> {
        &self.transport
    }
}

/// Fetch raw `getConversations` JSON page for `service` directly from the fixture.
pub async fn fetch_conversations_page(
    service: &crate::encrypted_requests::ServiceIdentity,
    client: &reqwest::Client,
    base_url: &str,
) -> anyhow::Result<Value> {
    let query = format!(
        "actorDeviceId={}&limit=100&supportedProtocolVersions=1&supportedProtocolVersions=2",
        service.device_id
    );
    let (status, body) = service
        .forward_exact_service_request(
            client,
            base_url,
            reqwest::Method::GET,
            "blue.catbird.chat.getConversations",
            Some(&query),
            None,
        )
        .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK,
        "getConversations failed {status}: {}",
        String::from_utf8_lossy(&body)
    );
    Ok(serde_json::from_slice(&body)?)
}

/// Fetch raw `getEntries` JSON page for `service` directly from the fixture.
pub async fn fetch_entries_page(
    service: &crate::encrypted_requests::ServiceIdentity,
    client: &reqwest::Client,
    base_url: &str,
    convo_id: &str,
    after_seq: u64,
    limit: u32,
) -> anyhow::Result<Value> {
    let query = format!(
        "actorDeviceId={}&conversationId={convo_id}&afterSeq={after_seq}&limit={}",
        service.device_id,
        limit.clamp(1, 100)
    );
    let (status, body) = service
        .forward_exact_service_request(
            client,
            base_url,
            reqwest::Method::GET,
            "blue.catbird.chat.getEntries",
            Some(&query),
            None,
        )
        .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK,
        "getEntries failed {status}: {}",
        String::from_utf8_lossy(&body)
    );
    Ok(serde_json::from_slice(&body)?)
}
