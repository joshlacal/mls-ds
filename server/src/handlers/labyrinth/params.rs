//! Request plumbing shared by the Labyrinth handlers: admission, strict query
//! parameters, and the read/write transaction shapes.

use std::collections::BTreeMap;

use axum::http::HeaderMap;

use crate::handlers::chat::ChatRuntime;
use crate::labyrinth::auth::{self, Admission};
use crate::labyrinth::error::{LabyrinthError, LabyrinthResult};
use crate::labyrinth::repo::PageReq;
use crate::storage::DbPool;

use super::NSID_PREFIX;

/// Array parameters: repeated keys (`messageIds=a&messageIds=b`).
const ARRAY_PARAMS: &[&str] = &["messageIds"];

/// Strict query parameters: only the declared names (plus `actorDeviceId`,
/// consumed by admission), each at most once unless it is an array.
pub struct Params(BTreeMap<String, Vec<String>>);

impl Params {
    pub fn parse(query: Option<&str>, allowed: &[&str]) -> LabyrinthResult<Self> {
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (k, v) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            if k != "actorDeviceId" && !allowed.contains(&k.as_ref()) {
                return Err(LabyrinthError::invalid(format!("unknown parameter {k}")));
            }
            let values = map.entry(k.clone().into_owned()).or_default();
            if !values.is_empty() && !ARRAY_PARAMS.contains(&k.as_ref()) {
                return Err(LabyrinthError::invalid("a parameter is repeated"));
            }
            values.push(v.into_owned());
        }
        Ok(Self(map))
    }

    pub fn parse_exact(query: Option<&str>, allowed: &[&str]) -> LabyrinthResult<Self> {
        let params = Self::parse(query, allowed)?;
        if params.0.contains_key("actorDeviceId") {
            return Err(LabyrinthError::invalid(
                "actorDeviceId is not accepted by this query",
            ));
        }
        Ok(params)
    }

    pub fn opt(&self, k: &str) -> Option<&str> {
        self.0.get(k).and_then(|v| v.first()).map(String::as_str)
    }

    /// A boolean parameter (`true` / `false`).
    pub fn flag(&self, k: &str) -> LabyrinthResult<bool> {
        match self.opt(k) {
            None | Some("false") => Ok(false),
            Some("true") => Ok(true),
            Some(_) => Err(LabyrinthError::invalid(format!("{k} is not a boolean"))),
        }
    }

    pub fn req(&self, k: &str) -> LabyrinthResult<&str> {
        self.opt(k)
            .ok_or_else(|| LabyrinthError::invalid(format!("missing parameter {k}")))
    }

    /// A non-negative integer parameter at most `max`.
    pub fn int(&self, k: &str, max: u64) -> LabyrinthResult<Option<u64>> {
        self.opt(k)
            .map(|v| {
                v.parse::<u64>()
                    .ok()
                    .filter(|n| *n <= max)
                    .ok_or_else(|| LabyrinthError::invalid(format!("{k} is not a valid integer")))
            })
            .transpose()
    }

    pub fn page(&self) -> LabyrinthResult<PageReq> {
        let cursor = self.opt("cursor").map(str::to_owned);
        if cursor
            .as_ref()
            .is_some_and(|c| c.is_empty() || c.len() > 64)
        {
            return Err(LabyrinthError::invalid("cursor is not valid"));
        }
        let limit = self.int("limit", 100)?;
        if limit == Some(0) {
            return Err(LabyrinthError::invalid("limit must be 1..=100"));
        }
        Ok(PageReq {
            cursor,
            limit: limit.map(|l| l as i64),
            reverse: self.flag("reverse")?,
        })
    }
}

/// Admit a query for `name` and parse its parameters.
pub async fn admit_query(
    pool: &DbPool,
    runtime: &ChatRuntime,
    name: &str,
    headers: &HeaderMap,
    query: Option<&str>,
    allowed: &[&str],
) -> LabyrinthResult<(Admission, Params)> {
    let nsid = format!("{NSID_PREFIX}{name}");
    let admission =
        auth::admit_query(pool, runtime.cutover_enabled(), &nsid, headers, query).await?;
    let params = Params::parse(query, allowed)?;
    Ok((admission, params))
}

/// Admit a query for `name` allowing `pending_approval` callers (caller-DID self-check enforced by handler).
pub async fn admit_query_allowing_pending(
    pool: &DbPool,
    runtime: &ChatRuntime,
    name: &str,
    headers: &HeaderMap,
    query: Option<&str>,
    allowed: &[&str],
) -> LabyrinthResult<(Admission, Params)> {
    let nsid = format!("{NSID_PREFIX}{name}");
    let admission =
        auth::admit_query_allowing_pending(pool, runtime.cutover_enabled(), &nsid, headers, query)
            .await?;
    let params = Params::parse(query, allowed)?;
    Ok((admission, params))
}

/// Admit a fixed-shape query allowing `pending_approval` callers (caller-DID self-check enforced by handler).
pub async fn admit_fixed_query_allowing_pending(
    pool: &DbPool,
    runtime: &ChatRuntime,
    name: &str,
    headers: &HeaderMap,
    query: Option<&str>,
    allowed: &[&str],
) -> LabyrinthResult<(Admission, Params)> {
    let nsid = format!("{NSID_PREFIX}{name}");
    let admission = auth::admit_fixed_query_allowing_pending(
        pool,
        runtime.cutover_enabled(),
        &nsid,
        headers,
        query,
    )
    .await?;
    let params = Params::parse_exact(query, allowed)?;
    Ok((admission, params))
}

/// Admit a procedure for `name` allowing `pending_approval` callers (chained `prevSig` enforced by handler).
pub async fn admit_procedure_allowing_pending(
    pool: &DbPool,
    runtime: &ChatRuntime,
    name: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> LabyrinthResult<Admission> {
    let nsid = format!("{NSID_PREFIX}{name}");
    auth::admit_procedure_allowing_pending(pool, runtime.cutover_enabled(), &nsid, headers, body)
        .await
}

/// Open a procedure transaction, or return the replayed response.
macro_rules! begin_write {
    ($pool:expr, $admission:expr) => {
        match crate::labyrinth::auth::begin_write($pool, $admission).await? {
            crate::labyrinth::auth::Begun::Replay(bytes) => return Ok(bytes),
            crate::labyrinth::auth::Begun::Fresh(w) => w,
        }
    };
}
pub(super) use begin_write;

/// Open a procedure transaction allowing `pending_approval` self-promotion, or return the replayed response.
macro_rules! begin_write_allowing_pending {
    ($pool:expr, $admission:expr) => {
        match crate::labyrinth::auth::begin_write_allowing_pending($pool, $admission).await? {
            crate::labyrinth::auth::Begun::Replay(bytes) => return Ok(bytes),
            crate::labyrinth::auth::Begun::Fresh(w) => w,
        }
    };
}
pub(super) use begin_write_allowing_pending;
