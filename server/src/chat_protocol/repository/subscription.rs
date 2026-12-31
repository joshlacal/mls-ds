// Durable clean-chat subscription reads.
//
// `chat.events` is the only durable source. `chat.event_recipients` freezes
// entitlement to the lean notification for an exact device. Optional inline
// entries additionally require current entry-read authority.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use catbird_server::blue_catbird::chat::{
    EventEnvelope, ProtocolEventPayload, SubscriptionMessage,
};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction};

use super::ticket::{
    insert_event_cursor_receipt, insert_event_cursor_receipts_batch, revalidate_consumed_ticket,
    revalidate_consumed_ticket_with_fence, CachedProtocolFence, ConsumedTicket,
    NewEventCursorReceipt, TicketRepositoryError,
};
use crate::{
    atproto_conv::{chrono_to_canonical_datetime, chrono_to_datetime},
    chat_protocol::cursor::{
        mint_capability_token, CursorSealer, OsSecureRandom, SealedCapability, SealerBinding,
    },
};

const MAX_BATCH: i64 = 256;
const INLINE_MESSAGE_ENTRY_MAX_BYTES: usize = 32 * 1024;
/// Flush batched `chat.channel_device_cursors` after this many channel events.
pub(crate) const CHANNEL_CURSOR_FLUSH_BATCH_THRESHOLD: usize = 50;
/// Periodic flush cadence for idle/low-volume channel cursor updates.
pub(crate) const CHANNEL_CURSOR_FLUSH_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(5);

#[derive(Clone)]
pub(crate) struct VisibleEvent {
    pub(crate) event_position: i64,
    pub(crate) payload: ProtocolEventPayload,
    pub(crate) created_at: DateTime<Utc>,
    pub(crate) entry_was_pruned: bool,
    /// True for channel-scoped events (`chat.channel_events` or
    /// `chat.channel_close_memberships`), which use in-memory cursors + batched
    /// `chat.channel_device_cursors` instead of per-event `chat.event_cursor_receipts`.
    pub(crate) is_channel_event: bool,
    /// Present for live `chat.channel_events` rows that advance a device's
    /// durable per-channel cursor; `None` for closed-channel tombstones.
    pub(crate) channel_conversation_id: Option<uuid::Uuid>,
    pub(crate) channel_entry_seq: Option<i64>,
    // Only used to verify an existing cursor issued while the entry was visible.
    // This projection must never be part of the outgoing message.
    previous_inline_projection: Option<Box<ProtocolEventPayload>>,
}

/// Freeze the durable replay boundary after the ticket/device/protocol locks
/// have been acquired. Events appended after this value are reconciled by the
/// live polling phase using the same strict `event_position > last` predicate.
#[expect(
    dead_code,
    reason = "subscription staged protocol or integration-harness API"
)]
pub(crate) async fn replay_high_water(
    transaction: &mut Transaction<'_, Postgres>,
    ticket: &ConsumedTicket,
) -> Result<i64, TicketRepositoryError> {
    let high_water: i64 = sqlx::query_scalar(
        "SELECT coalesce(max(event_position),0)::bigint FROM chat.events WHERE protocol_instance_id=$1",
    )
    .bind(ticket.protocol_instance_id)
    .fetch_one(&mut **transaction)
    .await?;
    let observed_at = crate::sim_hooks::current_utc();
    revalidate_consumed_ticket(transaction, ticket, ticket.event_position, observed_at).await?;
    Ok(high_water.max(ticket.event_position))
}

/// Separate durable replay boundaries for per-device (`event_recipients`) and
/// channel-scoped (`channel_events` / `channel_close_memberships`) streams.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DeviceReplayHighWater {
    pub(crate) direct: i64,
    pub(crate) channel: i64,
}

/// Freeze the durable replay boundaries for this exact device after authority
/// validation. Scoped to `(user_did, device_id)` in `chat.event_recipients` and
/// to entitled channels in `chat.channel_events` so unrelated conversations do
/// not advance either high-water mark.
pub(crate) async fn device_replay_high_water(
    transaction: &mut Transaction<'_, Postgres>,
    ticket: &ConsumedTicket,
    after_direct_position: i64,
    after_channel_position: i64,
    cached_fence: Option<&CachedProtocolFence>,
) -> Result<DeviceReplayHighWater, TicketRepositoryError> {
    let has_channel_events: bool = sqlx::query_scalar(
        "SELECT to_regclass('chat.channel_events') IS NOT NULL \
            AND to_regclass('chat.channel_close_memberships') IS NOT NULL",
    )
    .fetch_one(&mut **transaction)
    .await?;
    let (direct_hw, channel_hw): (i64, i64) = if has_channel_events {
        let direct: i64 = sqlx::query_scalar(
            r#"SELECT coalesce(max(event_position), 0)::bigint
                 FROM chat.event_recipients
                WHERE user_did = $1
                  AND device_id = $2
                  AND event_position > $3"#,
        )
        .bind(&ticket.user_did)
        .bind(ticket.device_id)
        .bind(after_direct_position)
        .fetch_one(&mut **transaction)
        .await?;
        let channel: i64 = sqlx::query_scalar(
            r#"SELECT GREATEST(
                   coalesce((
                       SELECT max(ce.event_position)
                         FROM chat.channel_events ce
                         JOIN chat.events e ON e.event_position = ce.event_position
                        WHERE e.protocol_instance_id = $3
                          AND ce.event_position > $4
                          AND (
                              EXISTS (
                                  SELECT 1
                                    FROM chat.application_intervals ai
                                   WHERE ai.conversation_id = ce.conversation_id
                                     AND ai.recipient_did = $1
                                     AND ai.recipient_device_id = $2
                                     AND (
                                         (e.event_kind = 'messageAvailable'
                                             AND ai.generation = ce.generation
                                             AND ce.entry_seq IS NOT NULL
                                             AND ai.start_seq <= ce.entry_seq
                                             AND (ai.terminal_seq IS NULL OR ce.entry_seq <= ai.terminal_seq))
                                         OR (e.event_kind <> 'messageAvailable'
                                             AND ((ce.entry_seq IS NULL AND ai.terminal_seq IS NULL)
                                                 OR (ce.entry_seq IS NOT NULL
                                                     AND ai.start_seq <= ce.entry_seq
                                                     AND (ai.terminal_seq IS NULL OR ce.entry_seq <= ai.terminal_seq))))
                                     )
                              )
                              OR (e.event_kind <> 'messageAvailable' AND (
                                  EXISTS (
                                      SELECT 1
                                        FROM chat.application_schedule_terminal_proofs tp
                                       WHERE tp.conversation_id = ce.conversation_id
                                         AND tp.recipient_did = $1
                                         AND tp.recipient_device_id = $2
                                         AND ce.entry_seq IS NOT NULL
                                         AND ce.entry_seq <= tp.terminal_seq
                                  )
                                  OR EXISTS (
                                      SELECT 1
                                        FROM chat.participants p
                                       WHERE p.conversation_id = ce.conversation_id
                                         AND p.user_did = $1
                                         AND p.current_membership
                                         AND e.created_at >= p.created_at
                                  )
                              ))
                              OR EXISTS (
                                  SELECT 1
                                    FROM chat.conversations rc
                                    JOIN chat.remote_group_memberships rm
                                      ON rm.conversation_id = rc.conversation_id
                                   WHERE rc.conversation_id = ce.conversation_id
                                     AND rc.kind = 'channel'
                                     AND rc.is_remote
                                     AND rm.user_did = $1
                                     AND rm.status = 'active'
                                     AND (
                                         e.event_kind <> 'messageAvailable'
                                         OR ce.entry_seq IS NULL
                                         OR ce.entry_seq >= rm.evidence_seq
                                     )
                              )
                          )
                   ), 0),
                   coalesce((
                       SELECT max(ccm.event_position)
                         FROM chat.channel_close_memberships ccm
                        WHERE ccm.user_did = $1
                          AND ccm.device_id = $2
                          AND ccm.event_position > $4
                   ), 0)
               )::bigint"#,
        )
        .bind(&ticket.user_did)
        .bind(ticket.device_id)
        .bind(ticket.protocol_instance_id)
        .bind(after_channel_position)
        .fetch_one(&mut **transaction)
        .await?;
        (direct, channel)
    } else {
        let direct: i64 = sqlx::query_scalar(
            r#"SELECT coalesce(max(event_position), 0)::bigint
                 FROM chat.event_recipients
                WHERE user_did = $1
                  AND device_id = $2
                  AND event_position > $3"#,
        )
        .bind(&ticket.user_did)
        .bind(ticket.device_id)
        .bind(after_direct_position)
        .fetch_one(&mut **transaction)
        .await?;
        (direct, after_channel_position)
    };
    let observed_at = crate::sim_hooks::current_utc();
    revalidate_consumed_ticket_with_fence(
        transaction,
        ticket,
        after_direct_position.min(after_channel_position),
        observed_at,
        cached_fence,
    )
    .await?;
    Ok(DeviceReplayHighWater {
        direct: direct_hw.max(after_direct_position),
        channel: channel_hw.max(after_channel_position),
    })
}

/// Read one ordered, exact-device-visible batch. `through_position` is an
/// explicit replay/live fence; callers use a frozen high-water for replay and
/// a targeted coordinator high-water for live delivery.
#[expect(
    dead_code,
    reason = "subscription staged protocol or integration-harness API"
)]
pub(crate) async fn visible_events(
    transaction: &mut Transaction<'_, Postgres>,
    ticket: &ConsumedTicket,
    after_position: i64,
    through_position: i64,
    limit: i64,
) -> Result<Vec<VisibleEvent>, TicketRepositoryError> {
    visible_events_with_fence(
        transaction,
        ticket,
        after_position,
        after_position,
        through_position,
        through_position,
        limit,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn visible_events_with_fence(
    transaction: &mut Transaction<'_, Postgres>,
    ticket: &ConsumedTicket,
    after_direct_position: i64,
    after_channel_position: i64,
    through_direct_position: i64,
    through_channel_position: i64,
    limit: i64,
    cached_fence: Option<&CachedProtocolFence>,
) -> Result<Vec<VisibleEvent>, TicketRepositoryError> {
    if after_direct_position < ticket.event_position
        || after_channel_position < ticket.event_position
        || through_direct_position < after_direct_position
        || through_channel_position < after_channel_position
        || !(1..=MAX_BATCH).contains(&limit)
    {
        return Err(TicketRepositoryError::InvalidReceipt);
    }
    let observed_at = crate::sim_hooks::current_utc();
    revalidate_consumed_ticket_with_fence(
        transaction,
        ticket,
        after_direct_position.min(after_channel_position),
        observed_at,
        cached_fence,
    )
    .await?;
    let has_channel_events: bool = sqlx::query_scalar(
        "SELECT to_regclass('chat.channel_events') IS NOT NULL \
            AND to_regclass('chat.channel_close_memberships') IS NOT NULL",
    )
    .fetch_one(&mut **transaction)
    .await?;
    let sql = if has_channel_events {
        r#"SELECT event_position, payload_bytes, payload_sha256, created_at,
                  is_channel_event, channel_conversation_id, channel_entry_seq
             FROM (
                 SELECT event.event_position,
                        event.payload_bytes,
                        event.payload_sha256,
                        event.created_at,
                        FALSE AS is_channel_event,
                        NULL::uuid AS channel_conversation_id,
                        NULL::bigint AS channel_entry_seq
                   FROM chat.event_recipients recipient
                   JOIN chat.events event USING (event_position)
                   JOIN chat.inventory_sessions session ON session.inventory_session_id = $7
                  WHERE recipient.user_did = $1
                    AND recipient.device_id = $2
                    AND event.protocol_instance_id = $3
                    AND event.event_position > $4
                    AND event.event_position <= $5
                    AND (session.supported_protocol_versions IS NULL
                         OR event.event_kind IN ('watermark', 'conversationClosed', 'joinRequest')
                         OR EXISTS (SELECT 1 FROM chat.conversations c
                             WHERE c.conversation_id = COALESCE(
                                 CASE
                                     WHEN (convert_from(event.payload_bytes, 'UTF8')::jsonb->>'conversationId')
                                          ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                                     THEN (convert_from(event.payload_bytes, 'UTF8')::jsonb->>'conversationId')::uuid
                                 END,
                                 (SELECT w.conversation_id FROM chat.welcome_bundles w
                                  WHERE w.welcome_id = CASE
                                      WHEN (convert_from(event.payload_bytes, 'UTF8')::jsonb->>'welcomeId')
                                           ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                                      THEN (convert_from(event.payload_bytes, 'UTF8')::jsonb->>'welcomeId')::uuid
                                  END))
                               AND c.protocol_version = ANY(session.supported_protocol_versions)))
                 UNION ALL
                 SELECT event.event_position,
                        event.payload_bytes,
                        event.payload_sha256,
                        event.created_at,
                        TRUE AS is_channel_event,
                        ce.conversation_id AS channel_conversation_id,
                        ce.entry_seq AS channel_entry_seq
                   FROM chat.channel_events ce
                   JOIN chat.events event ON event.event_position = ce.event_position
                   JOIN chat.inventory_sessions session ON session.inventory_session_id = $7
                  WHERE event.protocol_instance_id = $3
                    AND event.event_position > $8
                    AND event.event_position <= $9
                    AND (session.supported_protocol_versions IS NULL
                         OR event.event_kind IN ('watermark', 'conversationClosed', 'joinRequest')
                         OR EXISTS (SELECT 1 FROM chat.conversations c
                             WHERE c.conversation_id = ce.conversation_id
                               AND c.protocol_version = ANY(session.supported_protocol_versions)))
                    AND (
                        (
                            event.event_kind = 'messageAvailable'
                            AND (
                                EXISTS (
                                    SELECT 1
                                      FROM chat.application_intervals ai
                                     WHERE ai.conversation_id = ce.conversation_id
                                       AND ai.generation = ce.generation
                                       AND ai.recipient_did = $1
                                       AND ai.recipient_device_id = $2
                                       AND ce.entry_seq IS NOT NULL
                                       AND ai.start_seq <= ce.entry_seq
                                       AND (ai.terminal_seq IS NULL OR ce.entry_seq <= ai.terminal_seq)
                                )
                                OR EXISTS (
                                    SELECT 1
                                      FROM chat.conversations rc
                                      JOIN chat.remote_group_memberships rm
                                        ON rm.conversation_id = rc.conversation_id
                                     WHERE rc.conversation_id = ce.conversation_id
                                       AND rc.kind = 'channel'
                                       AND rc.is_remote
                                       AND rm.user_did = $1
                                       AND rm.status = 'active'
                                       AND (ce.entry_seq IS NULL OR ce.entry_seq >= rm.evidence_seq)
                                )
                            )
                        )
                        OR (
                            event.event_kind <> 'messageAvailable'
                            AND (
                                EXISTS (
                                    SELECT 1
                                      FROM chat.application_intervals ai
                                     WHERE ai.conversation_id = ce.conversation_id
                                       AND ai.recipient_did = $1
                                       AND ai.recipient_device_id = $2
                                       AND (
                                           (ce.entry_seq IS NULL AND ai.terminal_seq IS NULL)
                                           OR (ce.entry_seq IS NOT NULL
                                               AND ai.start_seq <= ce.entry_seq
                                               AND (ai.terminal_seq IS NULL OR ce.entry_seq <= ai.terminal_seq))
                                       )
                                )
                                OR EXISTS (
                                    SELECT 1
                                      FROM chat.application_schedule_terminal_proofs tp
                                     WHERE tp.conversation_id = ce.conversation_id
                                       AND tp.recipient_did = $1
                                       AND tp.recipient_device_id = $2
                                       AND ce.entry_seq IS NOT NULL
                                       AND ce.entry_seq <= tp.terminal_seq
                                )
                                OR EXISTS (
                                    SELECT 1
                                      FROM chat.participants p
                                     WHERE p.conversation_id = ce.conversation_id
                                       AND p.user_did = $1
                                       AND p.current_membership
                                       AND event.created_at >= p.created_at
                                )
                                OR EXISTS (
                                    SELECT 1
                                      FROM chat.conversations rc
                                      JOIN chat.remote_group_memberships rm
                                        ON rm.conversation_id = rc.conversation_id
                                     WHERE rc.conversation_id = ce.conversation_id
                                       AND rc.kind = 'channel'
                                       AND rc.is_remote
                                       AND rm.user_did = $1
                                       AND rm.status = 'active'
                                )
                            )
                        )
                    )
                 UNION ALL
                 SELECT event.event_position,
                        event.payload_bytes,
                        event.payload_sha256,
                        event.created_at,
                        TRUE AS is_channel_event,
                        NULL::uuid AS channel_conversation_id,
                        NULL::bigint AS channel_entry_seq
                   FROM chat.channel_close_memberships ccm
                   JOIN chat.events event ON event.event_position = ccm.event_position
                  WHERE ccm.user_did = $1
                    AND ccm.device_id = $2
                    AND event.protocol_instance_id = $3
                    AND event.event_position > $8
                    AND event.event_position <= $9
                    AND event.event_kind = 'conversationClosed'
                    AND NOT EXISTS (
                        SELECT 1 FROM chat.channel_events ce_dup
                         WHERE ce_dup.event_position = ccm.event_position
                    )
             ) AS combined
            ORDER BY event_position
            LIMIT $6"#
    } else {
        r#"SELECT event.event_position, event.payload_bytes,
                  event.payload_sha256, event.created_at,
                  FALSE AS is_channel_event,
                  NULL::uuid AS channel_conversation_id,
                  NULL::bigint AS channel_entry_seq
             FROM chat.event_recipients recipient
             JOIN chat.events event USING (event_position)
             JOIN chat.inventory_sessions session ON session.inventory_session_id = $7
            WHERE recipient.user_did = $1
              AND recipient.device_id = $2
              AND event.protocol_instance_id = $3
              AND event.event_position > $4
              AND event.event_position <= $5
              AND (session.supported_protocol_versions IS NULL
                   OR event.event_kind IN ('watermark', 'conversationClosed', 'joinRequest')
                   OR EXISTS (SELECT 1 FROM chat.conversations c
                       WHERE c.conversation_id = COALESCE(
                           CASE
                               WHEN (convert_from(event.payload_bytes, 'UTF8')::jsonb->>'conversationId')
                                    ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                               THEN (convert_from(event.payload_bytes, 'UTF8')::jsonb->>'conversationId')::uuid
                           END,
                           (SELECT w.conversation_id FROM chat.welcome_bundles w
                            WHERE w.welcome_id = CASE
                                WHEN (convert_from(event.payload_bytes, 'UTF8')::jsonb->>'welcomeId')
                                     ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                                THEN (convert_from(event.payload_bytes, 'UTF8')::jsonb->>'welcomeId')::uuid
                            END))
                         AND c.protocol_version = ANY(session.supported_protocol_versions)))
            ORDER BY event.event_position
            LIMIT $6"#
    };
    let rows = sqlx::query(sql)
        .bind(&ticket.user_did)
        .bind(ticket.device_id)
        .bind(ticket.protocol_instance_id)
        .bind(after_direct_position)
        .bind(through_direct_position)
        .bind(limit)
        .bind(ticket.inventory_session_id)
        .bind(after_channel_position)
        .bind(through_channel_position)
        .fetch_all(&mut **transaction)
        .await?;

    let mut events: Vec<VisibleEvent> = rows
        .into_iter()
        .map(|row| {
            let bytes: Vec<u8> = row.try_get("payload_bytes")?;
            let stored_hash: Vec<u8> = row.try_get("payload_sha256")?;
            let payload_sha256: [u8; 32] = stored_hash
                .try_into()
                .map_err(|_| TicketRepositoryError::InvalidReceipt)?;
            if <[u8; 32]>::from(Sha256::digest(&bytes)) != payload_sha256 {
                return Err(TicketRepositoryError::InvalidReceipt);
            }
            let payload = serde_json::from_slice(&bytes)
                .map_err(|_| TicketRepositoryError::InvalidReceipt)?;
            Ok(VisibleEvent {
                event_position: row.try_get("event_position")?,
                payload,
                created_at: row.try_get("created_at")?,
                entry_was_pruned: false,
                is_channel_event: row.try_get("is_channel_event")?,
                channel_conversation_id: row.try_get("channel_conversation_id")?,
                channel_entry_seq: row.try_get("channel_entry_seq")?,
                previous_inline_projection: None,
            })
        })
        .collect::<Result<_, TicketRepositoryError>>()?;

    hydrate_inline_message_entries(transaction, ticket, &mut events).await?;
    Ok(events)
}

pub(super) async fn current_inline_rooms(
    transaction: &mut Transaction<'_, Postgres>,
    user_did: &str,
    device_id: uuid::Uuid,
    conversations: &[uuid::Uuid],
) -> Result<Vec<uuid::Uuid>, sqlx::Error> {
    if conversations.is_empty() {
        return Ok(Vec::new());
    }
    // A sender may already hold the room lock and need our device lock to fan
    // out its event. Deliver lean notices for contended non-channel rooms
    // without waiting, NEVER take `FOR UPDATE` on `channel` heads (their
    // events never lock device rows), and verify current entry-read authority
    // through the canonical `lock_entry_membership_scope` gate (which enforces
    // quarantine, reset, removal, and close-interval boundaries).
    let current_rooms: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT conversation_id FROM chat.conversations
          WHERE conversation_id = ANY($1::uuid[])
            AND kind <> 'channel'
          ORDER BY conversation_id FOR UPDATE SKIP LOCKED",
    )
    .bind(conversations)
    .fetch_all(&mut **transaction)
    .await?;
    let mut open_rooms = Vec::new();
    for room in current_rooms {
        if let Ok((_, None)) = crate::chat_protocol::read_authority::lock_entry_membership_scope(
            transaction,
            user_did,
            device_id,
            room,
        )
        .await
        {
            open_rooms.push(room);
        }
    }
    let open_channels: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT c.conversation_id
           FROM chat.conversations c
          WHERE c.conversation_id = ANY($1::uuid[])
            AND c.kind = 'channel'
            AND EXISTS (
                SELECT 1 FROM chat.application_intervals i
                 WHERE i.conversation_id = c.conversation_id
                   AND i.recipient_did = $2
                   AND i.recipient_device_id = $3
                   AND i.terminal_seq IS NULL
            )
          ORDER BY c.conversation_id",
    )
    .bind(conversations)
    .bind(user_did)
    .bind(device_id)
    .fetch_all(&mut **transaction)
    .await?;
    open_rooms.extend(open_channels);

    Ok(open_rooms)
}

async fn hydrate_inline_message_entries(
    transaction: &mut Transaction<'_, Postgres>,
    ticket: &ConsumedTicket,
    events: &mut [VisibleEvent],
) -> Result<(), TicketRepositoryError> {
    let mut conv_ids = Vec::new();
    let mut seqs = Vec::new();
    let mut positions = Vec::new();
    let mut indices = Vec::new();
    for (idx, ev) in events.iter_mut().enumerate() {
        if let ProtocolEventPayload::MessageAvailableEvent(msg) = &mut ev.payload {
            // Only this projection may populate optional attachments.
            msg.entry = None;
            msg.sequencer_receipt = None;
            if let Ok(conv_uuid) = uuid::Uuid::parse_str(msg.conversation_id.as_ref()) {
                conv_ids.push(conv_uuid);
                seqs.push(msg.seq);
                positions.push(ev.event_position);
                indices.push((idx, conv_uuid, msg.seq));
            }
        }
    }
    if indices.is_empty() {
        return Ok(());
    }

    let open_rooms =
        current_inline_rooms(transaction, &ticket.user_did, ticket.device_id, &conv_ids).await?;
    type InlineEntryRow = (
        i64,
        uuid::Uuid,
        DateTime<Utc>,
        bool,
        bool,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
    );
    let rows: Vec<InlineEntryRow> = sqlx::query_as(
        r#"SELECT q.position,
                  e.entry_id,
                  e.received_at,
                  e.payload_pruned_at IS NOT NULL AS is_pruned,
                  visibility.can_inline,
                  CASE
                      WHEN e.payload_pruned_at IS NULL
                       AND (visibility.can_inline OR prior.cursor_hash IS NOT NULL)
                       AND e.entry_kind = 'blue.catbird.chat.defs#applicationEntry'
                       AND e.signed_request_bytes IS NOT NULL
                       AND octet_length(e.signed_request_bytes) <= 32768
                      THEN e.signed_request_bytes
                  END AS signed_request_bytes,
                  CASE
                      WHEN e.payload_pruned_at IS NULL
                       AND (visibility.can_inline OR prior.cursor_hash IS NOT NULL)
                      THEN e.sequencer_receipt_bytes
                  END AS sequencer_receipt_bytes
             FROM unnest($1::uuid[], $2::bigint[], $3::bigint[]) AS q(conversation_id, seq, position)
             JOIN chat.entries e
               ON e.conversation_id = q.conversation_id AND e.seq = q.seq
             LEFT JOIN chat.event_cursor_receipts prior
               ON prior.inventory_session_id = $7 AND prior.device_id = $5
              AND prior.event_position = q.position
             CROSS JOIN LATERAL (
                 SELECT e.conversation_id = ANY($6::uuid[])
                    AND EXISTS (
                        SELECT 1 FROM chat.application_intervals i
                         WHERE i.conversation_id = e.conversation_id
                           AND i.recipient_did = $4 AND i.recipient_device_id = $5
                           AND i.start_seq <= e.seq
                           AND (i.terminal_seq IS NULL OR e.seq <= i.terminal_seq)
                    )
                    AND NOT EXISTS (
                        SELECT 1 FROM chat.direct_request_publications p
                        LEFT JOIN chat.direct_request_lifecycle l USING(request_id)
                         WHERE p.conversation_id = e.conversation_id
                           AND COALESCE(l.consent, 'pending') = 'pending'
                    ) AS can_inline
             ) visibility"#,
    )
    .bind(&conv_ids)
    .bind(&seqs)
    .bind(&positions)
    .bind(&ticket.user_did)
    .bind(ticket.device_id)
    .bind(&open_rooms)
    .bind(ticket.inventory_session_id)
    .fetch_all(&mut **transaction)
    .await?;

    let mut by_key = std::collections::HashMap::with_capacity(rows.len());
    for row in rows {
        by_key.insert(row.0, row);
    }

    for (idx, conv_uuid, seq) in indices {
        let Some((
            _,
            entry_id,
            received_at,
            is_pruned,
            can_inline,
            ref signed_request_opt,
            ref receipt_bytes_opt,
        )) = by_key.get(&events[idx].event_position)
        else {
            continue;
        };
        if *is_pruned {
            events[idx].entry_was_pruned = true;
            continue;
        }
        let Some(signed_bytes) = signed_request_opt.as_deref() else {
            continue;
        };
        let Ok(signed_request) = serde_json::from_slice::<serde_json::Value>(signed_bytes) else {
            continue;
        };
        let opt_receipt = receipt_bytes_opt.as_deref().and_then(|rcpt_bytes| {
            let rcpt_val: serde_json::Value = serde_json::from_slice(rcpt_bytes).ok()?;
            let canonical_rcpt =
                crate::chat_protocol::read_projection::encode_canonical_generated_chat_json_v1(
                    &rcpt_val,
                    "blue.catbird.chat.defs#sequencerReceipt",
                )
                .ok()?;
            serde_json::from_slice::<catbird_server::blue_catbird::chat::SequencerReceipt>(
                canonical_rcpt.bytes(),
            )
            .ok()
        });
        let mut entry_val = serde_json::json!({
            "entryId": entry_id.hyphenated().to_string(),
            "conversationId": conv_uuid.hyphenated().to_string(),
            "seq": seq,
            "receivedAt": received_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "signedRequest": signed_request,
        });
        if let Some(ref rcpt) = opt_receipt {
            if let Ok(rcpt_json) = serde_json::to_value(rcpt) {
                entry_val["sequencerReceipt"] = rcpt_json;
            }
        }
        let Ok(canonical_entry) =
            crate::chat_protocol::read_projection::encode_canonical_generated_chat_json_v1(
                &entry_val,
                "blue.catbird.chat.defs#applicationEntry",
            )
        else {
            continue;
        };
        if canonical_entry.bytes().len() > INLINE_MESSAGE_ENTRY_MAX_BYTES {
            continue;
        }
        let Ok(app_entry) = serde_json::from_slice::<
            catbird_server::blue_catbird::chat::ApplicationEntry,
        >(canonical_entry.bytes()) else {
            continue;
        };
        let payload = if *can_inline {
            &mut events[idx].payload
        } else {
            let original = events[idx].payload.clone();
            events[idx]
                .previous_inline_projection
                .insert(Box::new(original))
        };
        if let ProtocolEventPayload::MessageAvailableEvent(msg) = payload {
            msg.entry = Some(Box::new(app_entry));
            msg.sequencer_receipt = opt_receipt.map(Box::new);
        }
    }
    Ok(())
}

/// Ensure the inventory snapshot cursor is the first durable receipt. Ticket
/// consumption locks the inventory session, making the read-before-insert safe
/// even when multiple separately minted tickets target the same session.
pub(crate) async fn ensure_initial_receipt(
    transaction: &mut Transaction<'_, Postgres>,
    ticket: &ConsumedTicket,
) -> Result<(), TicketRepositoryError> {
    type RowTuple357 = (i64, Option<Vec<u8>>, Option<Vec<u8>>);
    let existing: Option<RowTuple357> = sqlx::query_as(
        r#"SELECT event_position, predecessor_cursor_hash, canonical_envelope_sha256
             FROM chat.event_cursor_receipts
            WHERE cursor_hash=$1
            FOR UPDATE"#,
    )
    .bind(ticket.event_cursor_hash.as_slice())
    .fetch_optional(&mut **transaction)
    .await?;
    if let Some((position, predecessor, envelope_hash)) = existing {
        return if position == ticket.event_position
            && predecessor.is_none()
            && envelope_hash.is_none()
        {
            Ok(())
        } else {
            Err(TicketRepositoryError::InvalidReceipt)
        };
    }
    insert_event_cursor_receipt(
        transaction,
        &NewEventCursorReceipt {
            cursor_hash: ticket.event_cursor_hash,
            inventory_session_id: ticket.inventory_session_id,
            user_did: ticket.user_did.clone(),
            device_id: ticket.device_id,
            jkt: ticket.jkt.clone(),
            auth_generation: ticket.auth_generation,
            protocol_instance_id: ticket.protocol_instance_id,
            cursor_key_id: ticket.cursor_key_id.clone(),
            event_position: ticket.event_position,
            predecessor_cursor_hash: None,
            retained_floor_at_issue: ticket.snapshot_retained_floor,
            cursor_nonce: ticket.snapshot_cursor_nonce,
            cursor_ciphertext: ticket.snapshot_cursor_ciphertext.clone(),
            canonical_envelope_sha256: None,
            created_at: ticket.snapshot_created_at,
            expires_at: ticket.expires_at,
        },
    )
    .await
}

/// Derive a session-bound, deterministic in-memory wire cursor for a channel
/// event. Uses the session-invariant sealed snapshot ciphertext + nonce (so
/// resuming from either the snapshot cursor or any later durable receipt on
/// the same `inventory_session_id` produces the exact same cursor for a given
/// `event_position`) with zero DB queries or locks.
fn derive_channel_cursor(ticket: &ConsumedTicket, event_position: i64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"CATBIRD-CHAT-CHANNEL-CURSOR-V1\0");
    hasher.update(ticket.inventory_session_id.as_bytes());
    hasher.update(ticket.device_id.as_bytes());
    hasher.update(ticket.snapshot_cursor_nonce);
    hasher.update(&ticket.snapshot_cursor_ciphertext);
    hasher.update(event_position.to_be_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    URL_SAFE_NO_PAD.encode(digest)
}

/// Materialize a channel-scoped event envelope purely in memory: zero DB
/// writes, zero `chat.inventory_sessions FOR UPDATE` lock, and zero
/// `chat.event_cursor_receipts` row. Durable channel progress is persisted in
/// batched upserts via [`flush_channel_device_cursors`].
pub(crate) fn materialize_channel_envelope(
    ticket: &ConsumedTicket,
    event: VisibleEvent,
    previous_cursor: &str,
) -> Result<(SubscriptionMessage, String), TicketRepositoryError> {
    if crate::sim_hooks::current_utc() >= ticket.expires_at {
        return Err(TicketRepositoryError::TicketExpired);
    }
    let cursor = derive_channel_cursor(ticket, event.event_position);
    let message = SubscriptionMessage::EventEnvelope(Box::new(EventEnvelope {
        created_at: chrono_to_canonical_datetime(event.created_at),
        cursor: cursor.clone(),
        payload: event.payload,
        previous_cursor: previous_cursor.into(),
        extra_data: None,
    }));
    Ok((message, cursor))
}

/// Flush pending per-(device, channel) stream cursors in one batched `UNNEST`
/// upsert into `chat.channel_device_cursors`. Clears `pending` on commit.
pub(crate) async fn flush_channel_device_cursors(
    pool: &sqlx::PgPool,
    ticket: &ConsumedTicket,
    pending: &mut std::collections::HashMap<uuid::Uuid, (i64, Option<i64>)>,
) -> Result<usize, TicketRepositoryError> {
    if pending.is_empty() {
        return Ok(0);
    }
    let mut entries: Vec<(uuid::Uuid, i64, Option<i64>)> = pending
        .iter()
        .map(|(cid, (pos, seq))| (*cid, *pos, *seq))
        .collect();
    entries.sort_by_key(|(cid, _, _)| *cid);
    let mut tx = pool.begin().await?;
    let now = crate::sim_hooks::current_utc();
    super::delivery::upsert_channel_device_cursors(
        &mut tx,
        &ticket.user_did,
        ticket.device_id,
        &entries,
        now,
    )
    .await
    .map_err(|err| match err {
        super::delivery::DeliveryRepositoryError::Database(db) => {
            TicketRepositoryError::Database(db)
        }
        _ => TicketRepositoryError::InvalidReceipt,
    })?;
    tx.commit().await?;
    pending.clear();
    Ok(entries.len())
}

/// Materialize or replay one cursor-bound generated envelope. Delegates to
/// [`materialize_envelopes_batch_with_durable_predecessor`] so single-event
/// callers share the exact same receipt verification and sealing logic.
#[expect(
    dead_code,
    reason = "subscription staged protocol or integration-harness API"
)]
pub(crate) async fn materialize_envelope(
    transaction: &mut Transaction<'_, Postgres>,
    ticket: &ConsumedTicket,
    event: VisibleEvent,
    previous_cursor: &str,
    previous_cursor_hash: [u8; 32],
    sealer: &CursorSealer,
) -> Result<(SubscriptionMessage, String, [u8; 32]), TicketRepositoryError> {
    let mut batch = materialize_envelopes_batch_with_durable_predecessor(
        transaction,
        ticket,
        vec![event],
        previous_cursor,
        previous_cursor,
        previous_cursor_hash,
        sealer,
    )
    .await?;
    batch.pop().ok_or(TicketRepositoryError::InvalidReceipt)
}

/// Materialize or replay a batch of cursor-bound generated envelopes in one
/// transaction: locks `chat.inventory_sessions` once, fetches all existing
/// receipts for the batch in one set-based query, verifies/seals the cursor
/// chain in order, and inserts all new receipts in one batch query.
///
/// Separates the first frame's contiguous wire `initial_wire_previous_cursor` (which may be an in-memory
/// channel cursor) from `initial_durable_previous_cursor` (the exact receipt
/// predecessor whose SHA-256 equals `initial_previous_cursor_hash`).
///
/// Subsequent events in the same contiguous non-channel batch have
/// `wire_previous_cursor == durable_previous_cursor` and seal identically.
pub(crate) async fn materialize_envelopes_batch_with_durable_predecessor(
    transaction: &mut Transaction<'_, Postgres>,
    ticket: &ConsumedTicket,
    events: Vec<VisibleEvent>,
    initial_wire_previous_cursor: &str,
    initial_durable_previous_cursor: &str,
    initial_previous_cursor_hash: [u8; 32],
    sealer: &CursorSealer,
) -> Result<Vec<(SubscriptionMessage, String, [u8; 32])>, TicketRepositoryError> {
    if events.is_empty() {
        return Ok(Vec::new());
    }

    // Same-session streams must share one committed successor. Lock the
    // retained inventory session once for the entire batch before reading or
    // writing receipts.
    let session_present: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT inventory_session_id FROM chat.inventory_sessions WHERE inventory_session_id=$1 FOR UPDATE",
    )
    .bind(ticket.inventory_session_id)
    .fetch_optional(&mut **transaction)
    .await?;
    if session_present.is_none() {
        return Err(TicketRepositoryError::SessionMissing);
    }

    let event_positions: Vec<i64> = events.iter().map(|e| e.event_position).collect();
    let existing_rows = sqlx::query(
        r#"SELECT event_position, cursor_hash, predecessor_cursor_hash, retained_floor_at_issue,
                  cursor_nonce, cursor_ciphertext, canonical_envelope_sha256,
                  created_at, expires_at
             FROM chat.event_cursor_receipts
            WHERE inventory_session_id=$1
              AND device_id=$2
              AND event_position = ANY($3::bigint[])
            ORDER BY event_position
            FOR UPDATE"#,
    )
    .bind(ticket.inventory_session_id)
    .bind(ticket.device_id)
    .bind(&event_positions)
    .fetch_all(&mut **transaction)
    .await?;

    let mut existing_by_position = std::collections::HashMap::with_capacity(existing_rows.len());
    for row in existing_rows {
        let pos: i64 = row.try_get("event_position")?;
        existing_by_position.insert(pos, row);
    }

    let created_at = crate::sim_hooks::current_utc();
    let mut prev_wire_cursor = initial_wire_previous_cursor.to_owned();
    let mut prev_durable_cursor = initial_durable_previous_cursor.to_owned();
    let mut prev_hash = initial_previous_cursor_hash;
    let mut results = Vec::with_capacity(events.len());
    let mut new_receipts = Vec::new();

    for event in events {
        let (cursor, cursor_hash, expected_envelope_hash) =
            if let Some(row) = existing_by_position.remove(&event.event_position) {
                let cursor_hash: [u8; 32] = row
                    .try_get::<Vec<u8>, _>("cursor_hash")?
                    .try_into()
                    .map_err(|_| TicketRepositoryError::InvalidReceipt)?;
                let predecessor: [u8; 32] = row
                    .try_get::<Vec<u8>, _>("predecessor_cursor_hash")?
                    .try_into()
                    .map_err(|_| TicketRepositoryError::InvalidReceipt)?;
                let retained_floor: i64 = row.try_get("retained_floor_at_issue")?;
                let row_created_at: DateTime<Utc> = row.try_get("created_at")?;
                let expires_at: DateTime<Utc> = row.try_get("expires_at")?;
                if predecessor != prev_hash
                    || retained_floor != ticket.snapshot_retained_floor
                    || expires_at != ticket.expires_at
                {
                    return Err(TicketRepositoryError::InvalidReceipt);
                }
                let binding = event_binding(
                    ticket,
                    event.event_position,
                    Some(predecessor),
                    row_created_at,
                    expires_at,
                )?;
                let nonce: [u8; 12] = row
                    .try_get::<Vec<u8>, _>("cursor_nonce")?
                    .try_into()
                    .map_err(|_| TicketRepositoryError::InvalidReceipt)?;
                let plaintext = sealer
                    .verify_successor(
                        &SealedCapability {
                            nonce,
                            ciphertext: row.try_get::<Vec<u8>, _>("cursor_ciphertext")?,
                        },
                        &binding,
                    )
                    .map_err(|_| TicketRepositoryError::InvalidReceipt)?;
                if <[u8; 32]>::from(Sha256::digest(plaintext.as_slice())) != cursor_hash {
                    return Err(TicketRepositoryError::InvalidReceipt);
                }
                let expected_hash: [u8; 32] = row
                    .try_get::<Vec<u8>, _>("canonical_envelope_sha256")?
                    .try_into()
                    .map_err(|_| TicketRepositoryError::InvalidReceipt)?;
                (
                    URL_SAFE_NO_PAD.encode(plaintext.as_slice()),
                    cursor_hash,
                    expected_hash,
                )
            } else {
                if created_at >= ticket.expires_at {
                    return Err(TicketRepositoryError::TicketExpired);
                }
                let token = mint_capability_token(&mut OsSecureRandom::new())
                    .map_err(|_| TicketRepositoryError::InvalidReceipt)?;
                let cursor = token.encode();
                let cursor_hash = token.lookup_hash();
                // The envelope hash is filled after serializing the canonical wire frame.
                (cursor, cursor_hash, [0; 32])
            };

        let event_created_at = event.created_at;
        let message = SubscriptionMessage::EventEnvelope(Box::new(EventEnvelope {
            created_at: chrono_to_canonical_datetime(event_created_at),
            cursor: cursor.clone(),
            payload: event.payload,
            previous_cursor: prev_wire_cursor.as_str().into(),
            extra_data: None,
        }));
        let durable_message = if prev_wire_cursor == prev_durable_cursor {
            None
        } else {
            let mut durable = message.clone();
            if let SubscriptionMessage::EventEnvelope(env) = &mut durable {
                env.previous_cursor = prev_durable_cursor.as_str().into();
            }
            Some(durable)
        };
        let sealed_message = durable_message.as_ref().unwrap_or(&message);
        let canonical_bytes = catbird_server::atproto_conv::wire_json_bytes(sealed_message)
            .map_err(|_| TicketRepositoryError::InvalidReceipt)?;
        let envelope_hash: [u8; 32] = Sha256::digest(&canonical_bytes).into();

        if expected_envelope_hash != [0; 32] {
            if expected_envelope_hash != envelope_hash {
                let matches_known_variant =
                    |candidate: &SubscriptionMessage| -> Result<bool, TicketRepositoryError> {
                        let bytes = catbird_server::atproto_conv::wire_json_bytes(candidate)
                            .map_err(|_| TicketRepositoryError::InvalidReceipt)?;
                        if <[u8; 32]>::from(Sha256::digest(&bytes)) == expected_envelope_hash {
                            return Ok(true);
                        }
                        let mut legacy = candidate.clone();
                        let SubscriptionMessage::EventEnvelope(env) = &mut legacy else {
                            return Err(TicketRepositoryError::InvalidReceipt);
                        };
                        env.created_at = chrono_to_datetime(event_created_at);
                        let legacy_bytes = catbird_server::atproto_conv::wire_json_bytes(&legacy)
                            .map_err(|_| TicketRepositoryError::InvalidReceipt)?;
                        Ok(<[u8; 32]>::from(Sha256::digest(&legacy_bytes))
                            == expected_envelope_hash)
                    };

                let mut matched = matches_known_variant(sealed_message)?;
                if !matched && durable_message.is_some() {
                    matched = matches_known_variant(&message)?;
                }
                if !matched {
                    // Pre-WP-1 receipts were sealed over the lean `{conversationId, seq}`
                    // `messageAvailableEvent` before inline `entry` hydration existed.
                    let mut stripped = sealed_message.clone();
                    if let SubscriptionMessage::EventEnvelope(env) = &mut stripped {
                        if let ProtocolEventPayload::MessageAvailableEvent(msg) = &mut env.payload {
                            if msg.entry.is_some() || msg.sequencer_receipt.is_some() {
                                msg.entry = None;
                                msg.sequencer_receipt = None;
                                matched = matches_known_variant(&stripped)?;
                            }
                        }
                    }
                }
                if !matched {
                    if let Some(previous_payload) = event.previous_inline_projection {
                        // A current membership change can narrow this replay. Verify
                        // the original digest privately, then return the lean message.
                        let mut previous = sealed_message.clone();
                        if let SubscriptionMessage::EventEnvelope(env) = &mut previous {
                            env.payload = *previous_payload;
                            matched = matches_known_variant(&previous)?;
                        }
                    }
                }
                if !matched && !event.entry_was_pruned {
                    return Err(TicketRepositoryError::InvalidReceipt);
                }
            }
        } else {
            let decoded = URL_SAFE_NO_PAD
                .decode(&cursor)
                .map_err(|_| TicketRepositoryError::InvalidReceipt)?;
            let binding = event_binding(
                ticket,
                event.event_position,
                Some(prev_hash),
                created_at,
                ticket.expires_at,
            )?;
            let sealed = sealer
                .seal_successor(&decoded, &binding, &mut OsSecureRandom::new())
                .map_err(|_| TicketRepositoryError::InvalidReceipt)?;
            new_receipts.push(NewEventCursorReceipt {
                cursor_hash,
                inventory_session_id: ticket.inventory_session_id,
                user_did: ticket.user_did.clone(),
                device_id: ticket.device_id,
                jkt: ticket.jkt.clone(),
                auth_generation: ticket.auth_generation,
                protocol_instance_id: ticket.protocol_instance_id,
                cursor_key_id: ticket.cursor_key_id.clone(),
                event_position: event.event_position,
                predecessor_cursor_hash: Some(prev_hash),
                retained_floor_at_issue: ticket.snapshot_retained_floor,
                cursor_nonce: sealed.nonce,
                cursor_ciphertext: sealed.ciphertext,
                canonical_envelope_sha256: Some(envelope_hash),
                created_at,
                expires_at: ticket.expires_at,
            });
        }

        prev_wire_cursor = cursor.clone();
        prev_durable_cursor = cursor.clone();
        prev_hash = cursor_hash;
        results.push((message, cursor, cursor_hash));
    }

    if !new_receipts.is_empty() {
        insert_event_cursor_receipts_batch(transaction, &new_receipts).await?;
    }

    Ok(results)
}

fn event_binding(
    ticket: &ConsumedTicket,
    event_position: i64,
    predecessor: Option<[u8; 32]>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
) -> Result<SealerBinding, TicketRepositoryError> {
    SealerBinding::for_event_cursor_receipt(
        ticket.inventory_session_id,
        ticket.user_did.as_bytes(),
        ticket.device_id,
        ticket.jkt.as_deref().unwrap_or("").as_bytes(),
        u64::try_from(ticket.auth_generation).map_err(|_| TicketRepositoryError::InvalidReceipt)?,
        ticket.protocol_instance_id,
        ticket.cursor_key_id.as_bytes(),
        u64::try_from(event_position).map_err(|_| TicketRepositoryError::InvalidReceipt)?,
        predecessor,
        u64::try_from(ticket.snapshot_retained_floor)
            .map_err(|_| TicketRepositoryError::InvalidReceipt)?,
        u64::try_from(created_at.timestamp()).map_err(|_| TicketRepositoryError::InvalidReceipt)?,
        u64::try_from(expires_at.timestamp()).map_err(|_| TicketRepositoryError::InvalidReceipt)?,
    )
    .map_err(|_| TicketRepositoryError::InvalidReceipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;

    /// The encrypted-requests line sealed receipts over this hand-built JSON
    /// envelope (three-digit UTC millis). Main's generated-DTO receipt input
    /// must hash to the identical digest, or receipts written by either line
    /// would fail replay after the merge.
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct EncryptedRequestsLineWireEnvelope<'a> {
        #[serde(rename = "$type")]
        kind: &'static str,
        created_at: &'a str,
        cursor: &'a str,
        payload: &'a ProtocolEventPayload,
        previous_cursor: &'a str,
    }

    #[test]
    fn receipt_digest_matches_both_merged_producers() {
        let payload: ProtocolEventPayload = serde_json::from_value(serde_json::json!({
            "$type": "blue.catbird.chat.defs#watermarkEvent",
            "issuedAt": "2026-09-27T08:31:28.000000Z"
        }))
        .unwrap();
        for timestamp in ["2026-09-27T08:31:28.827456Z", "2026-09-27T08:31:28.827000Z"] {
            let created_at = DateTime::parse_from_rfc3339(timestamp)
                .unwrap()
                .with_timezone(&Utc);
            let message = SubscriptionMessage::EventEnvelope(Box::new(EventEnvelope {
                created_at: chrono_to_canonical_datetime(created_at),
                cursor: "successor".into(),
                payload: payload.clone(),
                previous_cursor: "predecessor".into(),
                extra_data: None,
            }));
            let main_bytes = catbird_server::atproto_conv::wire_json_bytes(&message).unwrap();
            let millis = created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let encrypted_line_bytes = serde_json::to_vec(&EncryptedRequestsLineWireEnvelope {
                kind: "blue.catbird.chat.defs#eventEnvelope",
                created_at: &millis,
                cursor: "successor",
                payload: &payload,
                previous_cursor: "predecessor",
            })
            .unwrap();
            assert_eq!(main_bytes, encrypted_line_bytes);
            let main_hash: [u8; 32] = Sha256::digest(&main_bytes).into();
            let encrypted_line_hash: [u8; 32] = Sha256::digest(&encrypted_line_bytes).into();
            assert_eq!(main_hash, encrypted_line_hash);
        }
    }
}
