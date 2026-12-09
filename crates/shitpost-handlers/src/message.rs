//! Event creation: the `EventCreationHandler` cut.
//!
//! Synapse: `handlers/message.py` (`create_and_send_nonmember_event` →
//! `create_new_client_event` → `handle_new_client_event`). This is the single
//! path every client event takes — send, redact, state set, and membership —
//! shared by [`crate::room_events`] and [`crate::room_membership`].
//!
//! There is no per-room Linearizer: the write is an explicit SQL transaction
//! with unique constraints (`repo::persist`), and stream ids are allocated
//! inside that transaction from the durable `stream_sequences` rows
//! (`docs/design/impl-plan.json` per-room-persist-race).
//!
//! What is left after ruma: the event build (prev/auth/depth + content hash +
//! reference hash), relation validation, state deduplication, the redaction
//! permission block, and the persist-transaction composition. Event signing is
//! the one Synapse step with no home here yet — `Config` carries no server
//! signing key, so locally created events are hashed (which mints their
//! `$reference_hash` id) but unsigned. Federation is out of scope, so nothing
//! verifies the missing signature locally; see the data-gaps note in the report.

use ruma::canonical_json::{CanonicalJsonObject, CanonicalJsonValue, to_canonical_value};
use ruma::events::{StateEventType, TimelineEventType};
use ruma::room_version_rules::RoomVersionRules;
use ruma::state_res::{
    StateMap as RumaStateMap, auth_types_for_event, check_state_dependent_auth_rules,
};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use shitpost_core::types::{
    EventBase, PersistResult, StateMap, StoredEvent, UnpersistedEventContext,
};
use shitpost_core::{ApiError, Result};
use shitpost_data::sea_orm::{ConnectionTrait, TransactionTrait};

use crate::Ctx;
use crate::event_auth;

/// The one entry point for "a client wants an event in a room": build, auth,
/// persist, and return the durable result. `sendMessage`, `redactEvent`, and
/// the state-set and membership operations all funnel through here
/// (Synapse `create_and_send_nonmember_event`).
#[derive(Clone, Debug)]
pub struct ClientEventRequest {
    pub room_id: String,
    pub sender: String,
    /// The sending device, for the MSC3970 transaction-id map. `None` for
    /// deviceless senders (application service puppeting without a device).
    pub device_id: Option<String>,
    pub event_type: String,
    pub state_key: Option<String>,
    pub content: serde_json::Value,
    /// `{txnId}` from the URL — the idempotency key. `None` for the POST
    /// variants, which have none.
    pub txn_id: Option<String>,
    /// Appservice timestamp massaging (`?ts=`); `None` takes the wall clock.
    pub origin_server_ts: Option<i64>,
    /// The event a redaction targets. Rooms before v11 carry it as the
    /// top-level `redacts` PDU field; v11+ keeps it in `content.redacts`
    /// (MSC4169 dual location).
    pub redacts: Option<String>,
    /// MSC4354 sticky duration; clamped to one hour by the builder.
    pub sticky_duration_ms: Option<u32>,
}

/// The half-built PDU plus the DAG fields [`EventBase`] cannot carry. Handed
/// to `repo::persist::EventToPersist` so what the reference hash covered is
/// exactly what is stored.
#[derive(Clone, Debug)]
struct BuiltPdu {
    prev_events: Vec<String>,
    auth_events: Vec<String>,
    /// MSC4242 `prev_state_events`; `Some` only for state-DAG rooms.
    prev_state_events: Option<Vec<String>>,
    depth: i64,
    pdu_json: serde_json::Value,
    sticky_duration_ms: Option<u32>,
}

/// Build, auth-check, and persist one client event (Synapse's
/// `create_and_send_nonmember_event`).
///
/// Opens its own database transaction and composes the multi-domain write
/// through `shitpost_data::repo::persist`. The transaction-id mapping is
/// written in that same transaction, so a crash rolls back both the event and
/// its idempotency claim, and a concurrent duplicate blocks on the unique
/// constraint (`event_txn_id_device_id`).
pub async fn create_and_send_nonmember_event(
    ctx: &Ctx,
    request: &ClientEventRequest,
) -> Result<PersistResult> {
    let plan = plan_client_event(ctx, request).await?;
    let txn = ctx.database.begin().await.map_err(db)?;
    let result = persist_planned_client_event(&txn, plan).await?;
    txn.commit().await.map_err(db)?;
    // One hint per committed transaction, never per event row: a replay is
    // cheap for every waiter, and a lost hint only costs the fallback poll.
    ctx.notify.publish("events");
    Ok(result)
}

/// Everything the durable write needs, computed BEFORE its transaction opens.
///
/// Reads must not queue behind the connection the writes hold (a pool can be
/// as small as one), and a txnId-cache hit never reaches the plan at all —
/// Synapse's `_do` is skipped wholesale on a replay.
pub struct PreparedClientEvent {
    input: shitpost_data::repo::persist::EventToPersist,
    depth: i64,
    push_actions: crate::push::bulk::EventPushActions,
    interested_appservices: Vec<String>,
    txn_pair: Option<(String, String)>,
    request: ClientEventRequest,
    projection_region: Option<String>,
    federation_region: Option<String>,
    server_name: String,
}

/// The outcome of planning one client event: either there is nothing to
/// write (shadow-ban pretend success, a txnId replay, or a state dedup) or
/// the prepared write set, ready for a transaction.
pub enum ClientEventPlan {
    Done(PersistResult),
    Persist(Box<PreparedClientEvent>),
}

impl PreparedClientEvent {
    /// The event id this plan will persist — known before the write, exactly
    /// as Synapse's `create_event` hands `EventBuilder`'s id to
    /// `handle_new_client_event` later (the room-upgrade tombstone is
    /// referenced by the replacement's `predecessor.event_id` before it is
    /// itself persisted).
    pub fn event_id(&self) -> &str {
        &self.input.event.event_id
    }

    /// The signed wire PDU of a planned event, for a federation handshake that
    /// must send it before it is persisted (remote invite).
    pub fn pdu_json(&self) -> &Value {
        &self.input.pdu_json
    }

    /// Replace the wire PDU with the resident server's returned copy (which
    /// carries its signature) before persisting.
    pub fn set_pdu_json(&mut self, pdu: Value) {
        self.input.pdu_json = pdu;
    }
}

/// Synapse `_validate_canonical_alias` (message.py:1435-1466): validate the
/// alias syntax of an `m.room.canonical_alias` / `m.room.aliases` state event
/// and refuse an alias that points at another room. Unknown aliases are
/// allowed; only a mapping to a different room is `M_BAD_ALIAS`.
async fn validate_canonical_aliases(ctx: &Ctx, request: &ClientEventRequest) -> Result<()> {
    let aliases: Vec<&str> = match request.event_type.as_str() {
        "m.room.canonical_alias" => {
            let mut out = Vec::new();
            if let Some(alias) = request.content.get("alias").and_then(Value::as_str) {
                out.push(alias);
            }
            if let Some(alt) = request.content.get("alt_aliases").and_then(Value::as_array) {
                out.extend(alt.iter().filter_map(Value::as_str));
            }
            out
        }
        "m.room.aliases" => request
            .content
            .get("aliases")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect(),
        _ => return Ok(()),
    };
    for alias in &aliases {
        if ruma::RoomAliasId::parse(alias).is_err() {
            return Err(ApiError::invalid_param(format!(
                "{alias} is not a valid room alias"
            )));
        }
    }
    for alias in aliases {
        if let Some(mapping) =
            shitpost_data::repo::rooms::get_association_from_room_alias(&ctx.database, alias)
                .await
                .map_err(db)?
            && mapping.room_id != request.room_id
        {
            return Err(event_auth::custom_code_error(
                http::StatusCode::BAD_REQUEST,
                "M_BAD_ALIAS",
                format!("The alias '{alias}' does not point to this room."),
            ));
        }
    }
    Ok(())
}

/// Synapse `EventCreationHandler.create_event`'s suspended-account gate
/// (message.py:666-708).
///
/// A suspended requester may only perform the "corrective" actions asked of
/// them by the server admins: redact their own events and leave rooms
/// (`content.membership == "leave"`, message.py:692-698). Everything else —
/// messages, state, and non-leave membership such as bans — is 403
/// `M_USER_SUSPENDED`, the wire value of `Codes.USER_ACCOUNT_SUSPENDED`
/// (api/errors.py:106).
///
/// The redaction own-ness check lives HERE, at the create_event choke point
/// every client send funnels through (`/send/`, `/state/`, and `/redact/` all
/// end up in this gate; Synapse message.py:681-691 looks the target up via
/// `event_dict["content"]["redacts"]` — and **only** that field: a target
/// that rides outside `content` in the pre-v11 top-level `redacts` is not
/// what the gate reads, and Synapse raises KeyError -> 500 on it).
///
/// `request_by_server` is Synapse's own skip (message.py:666-674): the
/// requester is the server puppeting a user
/// (`authenticated_entity == server_name`, e.g. the deactivation user-parter's
/// leaves, deactivate_account.py:246). Application-service sends do NOT take
/// this skip in Synapse — `get_appservice_user` builds the requester as the
/// effective user (api/auth/base.py:355-359) and `create_requester` defaults
/// `authenticated_entity` to that user id (types/__init__.py:325-326), so the
/// gate applies to them.
pub(crate) async fn reject_suspended_client_event(
    ctx: &Ctx,
    sender: &str,
    event_type: &str,
    content: &Value,
    request_by_server: bool,
) -> Result<()> {
    if request_by_server {
        return Ok(());
    }
    if !shitpost_data::repo::accounts::get_user_suspended_status(&ctx.database, sender).await? {
        return Ok(());
    }
    match event_type {
        "m.room.redaction" => {
            // Synapse message.py:681-691: fetch the redaction's target and
            // refuse to let a suspended account redact anything but their own
            // events. The target is `event_dict["content"]["redacts"]` — and
            // only that: a redaction whose target sits in the pre-v11
            // top-level `redacts` alone is targetless here, because Synapse
            // hard-indexes the content field (message.py:684) and raises
            // KeyError -> 500 without creating the event. A target that is
            // merely *unknown* is different: `get_event(..., allow_none=True)`
            // returns None, `if event:` is falsy, and the gate falls through
            // (message.py:685-686) to the later redaction block's
            // NotFoundError below the `redact` level.
            let Some(target) = redacts_target(content) else {
                return Err(ApiError::internal_error(
                    "m.room.redaction without a redacts target",
                ));
            };
            if let Some(original) = shitpost_data::repo::events::get_event(&ctx.database, &target)
                .await
                .map_err(db)?
                && original.event.sender().as_str() != sender
            {
                return Err(event_auth::custom_code_error(
                    http::StatusCode::FORBIDDEN,
                    "M_USER_SUSPENDED",
                    "You can only redact your own events while account is suspended.",
                ));
            }
            Ok(())
        }
        "m.room.member" => {
            if content.get("membership").and_then(Value::as_str) == Some("leave") {
                Ok(())
            } else {
                Err(event_auth::custom_code_error(
                    http::StatusCode::FORBIDDEN,
                    "M_USER_SUSPENDED",
                    "Changing membership while account is suspended is not allowed.",
                ))
            }
        }
        _ => Err(event_auth::custom_code_error(
            http::StatusCode::FORBIDDEN,
            "M_USER_SUSPENDED",
            "Sending messages while account is suspended is not allowed.",
        )),
    }
}

/// Plan one client event — Synapse `create_and_send_nonmember_event`'s
/// preflight (validation, DAG build, auth rules, push evaluation). All reads;
/// run outside any persist transaction.
pub async fn plan_client_event(ctx: &Ctx, request: &ClientEventRequest) -> Result<ClientEventPlan> {
    if request.event_type == "m.room.member"
        && (request.state_key.is_none()
            || request
                .content
                .get("membership")
                .and_then(|value| value.as_str())
                .is_none())
    {
        return Err(ApiError::internal_error(
            "member event without state_key and membership content",
        ));
    }

    // Synapse `create_and_send_nonmember_event` (message.py:1033-1038) raises
    // `ShadowBanError` for a shadow-banned requester and the servlets pretend
    // the request worked (`generate_fake_event_id` for sends, an empty 200 for
    // the rest) without persisting anything. The pretend-success is folded in
    // here so every caller sees the same wire behaviour; member events are
    // exempt (joins and leaves go through for real, Synapse
    // `handle_new_client_event`).
    if requester_shadow_banned(ctx, &request.sender).await? {
        return Ok(ClientEventPlan::Done(shadow_ban_pretend_success()));
    }

    // Synapse `create_event` (message.py:666-708) runs the suspended-account
    // gate right after `check_auth_blocking`, before anything is built: a
    // suspended sender may only redact their own events and leave. No caller
    // here is server-puppeted.
    reject_suspended_client_event(
        ctx,
        &request.sender,
        &request.event_type,
        &request.content,
        false,
    )
    .await?;

    // Synapse raises 403 "User not in room" when the room is unknown (its
    // `get_room_version` NotFoundError path, message.py:1148-1157).
    let room_version =
        shitpost_data::repo::rooms::get_room_version(&ctx.database, &request.room_id)
            .await
            .map_err(db)?
            .ok_or_else(|| not_in_room(&request.sender, &request.room_id))?;
    let rules = event_auth::room_version_rules(&room_version)?;
    validate_canonical_aliases(ctx, request).await?;

    // Synapse `_create_and_send_nonmember_event_locked` (message.py:1127-1135)
    // runs the in-room check for EVERY event type once no explicit prev events
    // were handed in — a state event from a non-member must not slip past it
    // just because it carries a state_key.
    let in_room = shitpost_data::repo::rooms::check_local_user_in_room(
        &ctx.database,
        &request.sender,
        &request.room_id,
    )
    .await
    .map_err(db)?;
    if !in_room {
        return Err(not_in_room(&request.sender, &request.room_id));
    }

    // Synapse `create_new_client_event` (message.py:1376-1381): an
    // `m.room.create` whose prev events would be non-empty is a second create
    // for a room that already exists — 400 `M_INVALID_PARAM`, never a fork of
    // the live DAG.
    if request.event_type == "m.room.create" && request.state_key.as_deref() == Some("") {
        let existing_tips = shitpost_data::repo::rooms::get_forward_extremities_for_room(
            &ctx.database,
            &request.room_id,
        )
        .await
        .map_err(db)?;
        if !existing_tips.is_empty() {
            return Err(ApiError::invalid_param("Cannot resend m.room.create event"));
        }
    }

    // Idempotent replay: the same (room, user, device, txn) returns the same
    // event id without re-persisting (Synapse `get_event_from_transaction`).
    if let Some(existing) = lookup_txn_id(ctx, request).await? {
        return Ok(ClientEventPlan::Done(replayed(existing)));
    }

    let state_dag = shitpost_core::room_version::is_state_dag(&room_version);
    let (event, context, built) = build_client_event(ctx, request, &rules, state_dag).await?;

    validate_event_relation(ctx, &event).await?;

    // Synapse's `deduplicate_state_event`: a retried state send with the same
    // sender and content returns the prior event rather than a new one.
    if event.state_key.is_some()
        && let Some(existing) = deduplicate_state_event(ctx, &event).await?
    {
        return Ok(ClientEventPlan::Done(replayed(existing)));
    }

    let txn_pair = request
        .device_id
        .as_deref()
        .zip(request.txn_id.as_deref())
        .map(|(device_id, txn_id)| (device_id.to_owned(), txn_id.to_owned()));
    let prepared = prepare_client_event(ctx, &event, &context, &built, txn_pair, request).await?;
    Ok(ClientEventPlan::Persist(Box::new(prepared)))
}

/// Build, auth-check, and persist one client event.
///
/// Opens its own database transaction and composes the multi-domain write
/// through `shitpost_data::repo::persist`. This is the form shared with the
/// membership operations, which already hold a built [`EventBase`].
pub async fn handle_new_client_event(
    ctx: &Ctx,
    event: EventBase,
    context: UnpersistedEventContext,
) -> Result<PersistResult> {
    // Synapse `handle_new_client_event` (message.py:1567-1575): shadow-ban
    // swallows non-member events; member events (join/leave) go through.
    if event.event_type != "m.room.member" && requester_shadow_banned(ctx, &event.sender).await? {
        return Ok(shadow_ban_pretend_success());
    }

    // Synapse `create_event` (message.py:666-708) gates the requester before
    // this persist-side entry ever runs; a pre-built event arriving here
    // carries the same policy. No caller here is server-puppeted; the
    // redaction target lives in `content.redacts` on this path.
    reject_suspended_client_event(ctx, &event.sender, &event.event_type, &event.content, false)
        .await?;

    // Synapse `handle_new_client_event` (message.py:1578-1586): a state event
    // identical to the one already in state returns the previous event id
    // rather than persisting a duplicate — the idempotency backstop the
    // membership retries rely on.
    if event.state_key.is_some()
        && let Some(existing) = deduplicate_state_event(ctx, &event).await?
    {
        return Ok(PersistResult {
            event_ids: vec![existing],
            stream_orderings: Vec::new(),
            max_stream_id: 0,
        });
    }

    let room_version = shitpost_data::repo::rooms::get_room_version(&ctx.database, &event.room_id)
        .await
        .map_err(db)?
        .ok_or_else(|| not_in_room(&event.sender, &event.room_id))?;
    let rules = event_auth::room_version_rules(&room_version)?;

    // The membership path builds its own PDU; rebuild the DAG fields from the
    // live tips so the persisted body is self-consistent.
    let state_dag = shitpost_core::room_version::is_state_dag(&room_version);
    let built = build_pdu_fields(
        ctx,
        &event,
        &rules,
        state_dag,
        request_redacts(&event),
        None,
    )
    .await?;
    let request = ClientEventRequest {
        room_id: event.room_id.clone(),
        sender: event.sender.clone(),
        device_id: None,
        event_type: event.event_type.clone(),
        state_key: event.state_key.clone(),
        content: event.content.clone(),
        txn_id: None,
        origin_server_ts: Some(event.origin_server_ts),
        redacts: request_redacts(&event),
        sticky_duration_ms: None,
    };
    persist_client_event(ctx, &event, &context, &built, None, &request).await
}

/// Build, auth-check, and persist one `m.room.member` client event — the
/// membership half of the same pipeline (Synapse funnels membership through
/// `create_and_send_nonmember_event` too, handlers/room_member.py:1861; the
/// split is this crate's guard against sending membership from the message
/// routes).
///
/// The caller owns the membership semantics (the join/leave/invite/knock/ban
/// state machine is `crate::room_membership`); this function only requires the
/// shape a member event must have — a `state_key` and a `membership` in the
/// content — and leaves the rest to the auth rules. The profile handler's
/// join-state rewrite (`crate::profile`, Synapse
/// `handlers/profile.py:_update_join_states_task`) is one caller: a join->join
/// event whose content carries the target's current global profile.
pub async fn create_and_send_member_event(
    ctx: &Ctx,
    request: &ClientEventRequest,
) -> Result<PersistResult> {
    if request.event_type != "m.room.member" {
        return Err(ApiError::internal_error(
            "member event codepath requires m.room.member",
        ));
    }
    if request.state_key.is_none()
        || request
            .content
            .get("membership")
            .and_then(|value| value.as_str())
            .is_none()
    {
        return Err(ApiError::internal_error(
            "member event without state_key and membership content",
        ));
    }

    // Synapse `create_event` (message.py:666-708): a suspended sender may only
    // leave rooms (`membership == "leave"`, which is also what a kick or unban
    // sends). Invite / join / knock / ban are 403 `M_USER_SUSPENDED` — the
    // gate `update_membership_locked` (room_member.py:773-805) does not cover
    // (it only refuses invite, join, and knock). No caller here is
    // server-puppeted.
    reject_suspended_client_event(
        ctx,
        &request.sender,
        &request.event_type,
        &request.content,
        false,
    )
    .await?;

    // Same pipeline as `create_and_send_nonmember_event`: room version, DAG
    // build, relation validation, state dedup, persist.
    let room_version =
        shitpost_data::repo::rooms::get_room_version(&ctx.database, &request.room_id)
            .await
            .map_err(db)?
            .ok_or_else(|| not_in_room(&request.sender, &request.room_id))?;
    let rules = event_auth::room_version_rules(&room_version)?;

    if let Some(existing) = lookup_txn_id(ctx, request).await? {
        return Ok(PersistResult {
            event_ids: vec![existing],
            stream_orderings: Vec::new(),
            max_stream_id: 0,
        });
    }

    let state_dag = shitpost_core::room_version::is_state_dag(&room_version);
    let (event, context, built) = build_client_event(ctx, request, &rules, state_dag).await?;
    validate_event_relation(ctx, &event).await?;
    if event.state_key.is_some()
        && let Some(existing) = deduplicate_state_event(ctx, &event).await?
    {
        return Ok(PersistResult {
            event_ids: vec![existing],
            stream_orderings: Vec::new(),
            max_stream_id: 0,
        });
    }

    let txn_pair = request
        .device_id
        .as_deref()
        .zip(request.txn_id.as_deref())
        .map(|(device_id, txn_id)| (device_id.to_owned(), txn_id.to_owned()));
    persist_client_event(ctx, &event, &context, &built, txn_pair.as_ref(), request).await
}

/// The `redacts` target a request carries: the top-level field if the caller
/// put one on the in-flight event, else `content.redacts`.
fn request_redacts(event: &EventBase) -> Option<String> {
    event
        .content
        .get("redacts")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
}

/// The redaction target the suspension gate sees. Synapse `create_event`
/// (message.py:682-685) hard-indexes `event_dict["content"]["redacts"]` and
/// never consults a top-level `redacts`, so a target that rides only in the
/// pre-v11 top-level field is *not* the gate's target: Synapse raises
/// KeyError -> 500 rather than own-ness-check it. The room-version
/// top-level-vs-content split is `build_pdu_json`'s concern and deliberately
/// does not apply to this lookup.
fn redacts_target(content: &Value) -> Option<String> {
    content
        .get("redacts")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
}

/// The redaction target Synapse `handle_new_client_event` resolves through
/// `event.redacts` (message.py:2112): the top-level field on pre-v11 rooms
/// and `content.redacts` on v11+ (rust/src/events/mod.rs:622-631). The two
/// placements are per room version (`build_pdu_json`), so accept either —
/// the explicit top-level parameter first, then the content field `/send/`
/// and `/state/` carry.
fn request_redacts_target(top_level_redacts: Option<&str>, content: &Value) -> Option<String> {
    top_level_redacts
        .map(str::to_owned)
        .or_else(|| redacts_target(content))
}

/// The MSC3970 transaction-id lookup, shared by the replay short-circuit.
async fn lookup_txn_id(ctx: &Ctx, request: &ClientEventRequest) -> Result<Option<String>> {
    let Some((device_id, txn_id)) = request.device_id.as_deref().zip(request.txn_id.as_deref())
    else {
        return Ok(None);
    };
    let existing = shitpost_data::repo::events::get_event_id_from_transaction_id_and_device_id(
        &ctx.database,
        &request.room_id,
        &request.sender,
        device_id,
        txn_id,
    )
    .await
    .map_err(db)?;
    Ok(existing)
}

// ---------------------------------------------------------------------------
// create_new_client_event
// ---------------------------------------------------------------------------

/// MSC4242 `prev_state_events`: the state DAG's 20 most recent extremities,
/// ties broken by event id so every server emits the same list (the field is
/// capped at 20, so the oldest ones are dropped).
async fn state_extremity_tips(ctx: &Ctx, room_id: &str) -> Result<Vec<String>> {
    let rows = ctx
        .database
        .query_all_raw(shitpost_data::repo::sql_stmt(
            ctx.database.get_database_backend(),
            "SELECT s.event_id FROM room_state_extremities AS s \
             INNER JOIN events AS e USING (event_id) \
             WHERE s.room_id = ? ORDER BY e.depth DESC, s.event_id ASC LIMIT 20",
            [room_id.into()],
        ))
        .await
        .map_err(db)?;
    let mut tips = Vec::with_capacity(rows.len());
    for row in rows {
        tips.push(row.try_get::<String>("", "event_id").map_err(db)?);
    }
    Ok(tips)
}

/// Synapse `create_new_client_event` + `EventBuilder.build`: prev events from
/// the forward extremities, depth one past the deepest prev, auth events from
/// the current state, and the content hash / reference hash that mint the
/// event id.
async fn build_client_event(
    ctx: &Ctx,
    request: &ClientEventRequest,
    rules: &RoomVersionRules,
    state_dag: bool,
) -> Result<(EventBase, UnpersistedEventContext, BuiltPdu)> {
    let now = request.origin_server_ts.unwrap_or_else(now_ms);

    // prev_events: the 10 newest forward extremities by depth (Synapse
    // `get_prev_events_for_room`, event_federation.py:1451-1486 — ordering by
    // depth, never by event id, so the DAG advances instead of forking). A
    // create event has none.
    let is_create =
        request.event_type == "m.room.create" && request.state_key.as_deref() == Some("");
    let mut prev_events: Vec<String> = Vec::new();
    if !is_create {
        prev_events =
            shitpost_data::repo::rooms::get_prev_events_for_room(&ctx.database, &request.room_id)
                .await
                .map_err(db)?;
        if prev_events.is_empty() {
            return Err(ApiError::forbidden(format!(
                "Room {} has no forward extremities to build on",
                request.room_id
            )));
        }
    }

    // MSC4242: the event names the state DAG's forward extremities. Its auth
    // state and room state are derived from those, never from `prev_events`.
    let prev_state_events = if state_dag {
        Some(if is_create {
            Vec::new()
        } else {
            let tips = state_extremity_tips(ctx, &request.room_id).await?;
            if tips.is_empty() {
                return Err(ApiError::forbidden(format!(
                    "Room {} has no state extremities to build on",
                    request.room_id
                )));
            }
            tips
        })
    } else {
        None
    };

    // The state before the event is the state at its prev events: one shared
    // state group when the tips agree, state resolution across the tips when
    // they fork (Synapse `state.calculate_context_info`).
    let state_tips = prev_state_events.as_deref().unwrap_or(&prev_events);
    let (current_state, state_group) = state_before_at_tips(ctx, rules, state_tips).await?;
    let auth_event_ids = event_auth::compute_auth_events(
        rules,
        &TimelineEventType::from(request.event_type.clone()),
        &parse_user_id(&request.sender)?,
        request.state_key.as_deref(),
        &raw_value(&request.content)?,
        &current_state,
    )?;

    // depth: one past the deepest prev event. `topological_ordering` is the
    // depth field (Synapse persists the two identically).
    let mut depth: i64 = 0;
    for prev in &prev_events {
        let (topo, _) =
            shitpost_data::repo::events::get_event_ordering(&ctx.database, prev, &request.room_id)
                .await
                .map_err(db)?;
        depth = depth.max(topo);
    }
    let depth = depth.saturating_add(1);

    let event_id = mint_event_id(
        rules,
        request,
        &prev_events,
        prev_state_events.as_deref(),
        &auth_event_ids,
        depth,
        now,
    )?;
    let pdu_json = build_pdu_json(
        request,
        &prev_events,
        prev_state_events.as_deref(),
        &auth_event_ids,
        depth,
        now,
        rules,
    )?;

    let event = EventBase {
        event_id,
        room_id: request.room_id.clone(),
        sender: request.sender.clone(),
        event_type: request.event_type.clone(),
        state_key: request.state_key.clone(),
        content: request.content.clone(),
        origin_server_ts: now,
    };
    // The ASes that must see this event (Synapse
    // `ApplicationServicesHandler._get_services_for_event`); the persist
    // path turns the list into `application_services_txns` rows.
    let app_service_requests =
        crate::appservice::background::interested_appservices_for_event(ctx, &event).await?;
    let context = UnpersistedEventContext {
        state_group,
        state_before: current_state,
        app_service_requests,
    };
    Ok((
        event,
        context,
        BuiltPdu {
            prev_events,
            auth_events: auth_event_ids,
            prev_state_events,
            depth,
            pdu_json,
            sticky_duration_ms: None,
        },
    ))
}

/// Rebuild the DAG fields for an event the membership path already assembled.
async fn build_pdu_fields(
    ctx: &Ctx,
    event: &EventBase,
    rules: &RoomVersionRules,
    state_dag: bool,
    redacts: Option<String>,
    sticky_duration_ms: Option<u32>,
) -> Result<BuiltPdu> {
    let is_create = event.event_type == "m.room.create" && event.state_key.as_deref() == Some("");
    let mut prev_events: Vec<String> = Vec::new();
    if !is_create {
        prev_events =
            shitpost_data::repo::rooms::get_prev_events_for_room(&ctx.database, &event.room_id)
                .await
                .map_err(db)?;
    }
    let mut depth: i64 = 0;
    for prev in &prev_events {
        let (topo, _) =
            shitpost_data::repo::events::get_event_ordering(&ctx.database, prev, &event.room_id)
                .await
                .map_err(db)?;
        depth = depth.max(topo);
    }
    let depth = depth.saturating_add(1);
    // MSC4242: state comes from the state DAG's extremities, and an
    // out-of-band leave also names the target membership it supersedes.
    let mut prev_state_events = if state_dag {
        let tips = if is_create {
            Vec::new()
        } else {
            state_extremity_tips(ctx, &event.room_id).await?
        };
        Some(tips)
    } else {
        None
    };
    let state_tips = prev_state_events.as_deref().unwrap_or(&prev_events);
    let (current_state, _state_group) = state_before_at_tips(ctx, rules, state_tips).await?;
    if let Some(prev_state) = &mut prev_state_events {
        add_out_of_band_membership(ctx, event, &current_state, prev_state).await?;
        // The field is capped at 20: a pushed supersession wins over the
        // oldest other tip.
        if prev_state.len() > 20 {
            prev_state.remove(19);
        }
    }
    let auth_event_ids = event_auth::compute_auth_events(
        rules,
        &TimelineEventType::from(event.event_type.clone()),
        &parse_user_id(&event.sender)?,
        event.state_key.as_deref(),
        &raw_value(&event.content)?,
        &current_state,
    )?;
    let request = ClientEventRequest {
        room_id: event.room_id.clone(),
        sender: event.sender.clone(),
        device_id: None,
        event_type: event.event_type.clone(),
        state_key: event.state_key.clone(),
        content: event.content.clone(),
        txn_id: None,
        origin_server_ts: Some(event.origin_server_ts),
        redacts,
        sticky_duration_ms,
    };
    let pdu_json = build_pdu_json(
        &request,
        &prev_events,
        prev_state_events.as_deref(),
        &auth_event_ids,
        depth,
        event.origin_server_ts,
        rules,
    )?;
    Ok(BuiltPdu {
        prev_events,
        auth_events: auth_event_ids,
        prev_state_events,
        depth,
        pdu_json,
        sticky_duration_ms,
    })
}

/// MSC4242 out-of-band leave: a leave from a user whose server is not in the
/// room must name the target's current membership, the only way the receiving
/// server can tell the event supersedes it. Other membership events only add
/// it when it is already a state extremity.
async fn add_out_of_band_membership(
    ctx: &Ctx,
    event: &EventBase,
    state: &StateMap<String>,
    prev_state: &mut Vec<String>,
) -> Result<()> {
    if event.event_type != "m.room.member"
        || event.content.get("membership").and_then(Value::as_str) != Some("leave")
        || event.state_key.as_deref() != Some(event.sender.as_str())
    {
        return Ok(());
    }
    let Ok(sender) = event.sender.parse::<ruma::OwnedUserId>() else {
        return Ok(());
    };
    let sender_server = sender.server_name();
    let server_in_room = state
        .iter()
        .filter(|((ty, _), _)| ty == "m.room.member")
        .any(|((_, key), id)| {
            let _ = id;
            key.parse::<ruma::OwnedUserId>()
                .is_ok_and(|user| user.server_name() == sender_server)
        });
    if server_in_room {
        return Ok(());
    }
    if let Some(membership) = shitpost_data::repo::state::get_current_state_event_id(
        &ctx.database,
        &event.room_id,
        "m.room.member",
        &event.sender,
    )
    .await
    .map_err(db)?
        && !prev_state.contains(&membership.to_string())
    {
        prev_state.push(membership.to_string());
    }
    Ok(())
}

/// The PDU body: the exact fields the reference hash covers, with `redacts`
/// in the location the room version requires (MSC4169).
fn build_pdu_json(
    request: &ClientEventRequest,
    prev_events: &[String],
    prev_state_events: Option<&[String]>,
    auth_event_ids: &[String],
    depth: i64,
    origin_server_ts: i64,
    rules: &RoomVersionRules,
) -> Result<serde_json::Value> {
    let mut pdu: serde_json::Map<String, serde_json::Value> = serde_json::Map::new();
    pdu.insert("type".to_owned(), json!(request.event_type));
    let is_create =
        request.event_type == "m.room.create" && request.state_key.as_deref() == Some("");
    if !is_create || rules.event_format.require_room_create_room_id {
        pdu.insert("room_id".to_owned(), json!(request.room_id));
    }
    pdu.insert("sender".to_owned(), json!(request.sender));
    pdu.insert("origin_server_ts".to_owned(), json!(origin_server_ts));
    pdu.insert("depth".to_owned(), json!(depth));
    pdu.insert(
        "prev_events".to_owned(),
        json!(prev_events.iter().map(|id| json!(id)).collect::<Vec<_>>()),
    );
    if let Some(duration) = request.sticky_duration_ms {
        pdu.insert(
            "msc4354_sticky".to_owned(),
            json!({ "duration_ms": duration.min(3_600_000) }),
        );
    }
    if let Some(prev_state_events) = prev_state_events {
        // MSC4242: the calculated auth set is not on the wire; the state DAG
        // edges are.
        pdu.insert(
            "prev_state_events".to_owned(),
            json!(
                prev_state_events
                    .iter()
                    .map(|id| json!(id))
                    .collect::<Vec<_>>()
            ),
        );
    } else {
        pdu.insert(
            "auth_events".to_owned(),
            json!(
                auth_event_ids
                    .iter()
                    .map(|id| json!(id))
                    .collect::<Vec<_>>()
            ),
        );
    }
    if let Some(state_key) = &request.state_key {
        pdu.insert("state_key".to_owned(), json!(state_key));
    }
    let mut content = request.content.clone();
    // Synapse `create_event` (message.py:1043-1065, MSC4169): a redaction's
    // target may arrive as the top-level `redacts` (the `/redact/` shape) or
    // only in `content.redacts` (the `/send/` and `/state/` shape). Resolve
    // the target and place it where the room version requires — otherwise a
    // pre-v11 `/send/m.room.redaction` keeps `redacts` in the content, where
    // neither the reference hash nor clients look for it.
    let redacts = request.redacts.clone().or_else(|| {
        if request.event_type == "m.room.redaction" {
            content
                .get("redacts")
                .and_then(|value| value.as_str())
                .map(str::to_owned)
        } else {
            None
        }
    });
    if let Some(redacts) = &redacts {
        if rules.redaction.content_field_redacts {
            // v11+: `redacts` lives in the content (and must already agree
            // with the caller's target — the REST layer checks that).
            if let Some(object) = content.as_object_mut() {
                object.insert("redacts".to_owned(), json!(redacts));
            }
        } else {
            // Rooms before v11 keep the target out of the content: the top
            // level field is the one the reference hash covers and the one
            // clients resolve.
            if let Some(object) = content.as_object_mut() {
                object.remove("redacts");
            }
            pdu.insert("redacts".to_owned(), json!(redacts));
        }
    }
    pdu.insert("content".to_owned(), content);
    Ok(serde_json::Value::Object(pdu))
}

/// The PDU shape the reference hash covers, and the event id it mints.
///
/// Room v3+ event ids are `'$' + base64(reference_hash)`. v1/v2 ids were
/// opaque; this server mints reference-hash ids for every version, which
/// clients treat as opaque anyway.
fn mint_event_id(
    rules: &RoomVersionRules,
    request: &ClientEventRequest,
    prev_events: &[String],
    prev_state_events: Option<&[String]>,
    auth_event_ids: &[String],
    depth: i64,
    origin_server_ts: i64,
) -> Result<String> {
    let pdu = build_pdu_json(
        request,
        prev_events,
        prev_state_events,
        auth_event_ids,
        depth,
        origin_server_ts,
        rules,
    )?;
    Ok(format!("${}", reference_hash_for_pdu(&pdu, rules)?))
}

pub fn reference_hash_for_pdu(pdu: &Value, rules: &RoomVersionRules) -> Result<String> {
    // Event ids are a hash of the event without the self-referential id field.
    let mut pdu = pdu.clone();
    if let Some(object) = pdu.as_object_mut() {
        object.remove("event_id");
    }
    // MSC4242: a create's room id is its event id, so the create must not
    // carry a `room_id` at all (version 12 tolerates a matching one).
    if pdu.get("type").and_then(Value::as_str) == Some("m.room.create")
        && pdu.get("state_key").and_then(Value::as_str) == Some("")
        && pdu.get("room_id").is_some()
    {
        let version = pdu
            .get("content")
            .and_then(|content| content.get("room_version"))
            .and_then(Value::as_str)
            .unwrap_or("1");
        if shitpost_core::room_version::create_omits_room_id(version) {
            return Err(ApiError::bad_json(format!(
                "m.room.create must not carry a room_id in {version}"
            )));
        }
    }
    let mut canonical: CanonicalJsonObject =
        match to_canonical_value(pdu).map_err(signature_error)? {
            CanonicalJsonValue::Object(object) => object,
            other => {
                return Err(ApiError::internal_error(format!(
                    "event canonical json is not an object: {other:?}"
                )));
            }
        };
    ruma::signatures::add_content_hash_to_event(&mut canonical).map_err(signature_error)?;
    ruma::signatures::reference_hash(&canonical, rules).map_err(signature_error)
}

/// Room-v12 create ID: the create event's reference hash with the `!` sigil.
/// The create PDU omits `room_id`; the same builder mints the matching `$`
/// event ID later.
pub fn create_room_id(
    sender: &str,
    content: &Value,
    origin_server_ts: i64,
    rules: &RoomVersionRules,
    state_dag: bool,
) -> Result<ruma::OwnedRoomId> {
    let request = ClientEventRequest {
        room_id: "!placeholder:example.org".to_owned(),
        sender: sender.to_owned(),
        device_id: None,
        event_type: "m.room.create".to_owned(),
        state_key: Some(String::new()),
        content: content.clone(),
        txn_id: None,
        origin_server_ts: Some(origin_server_ts),
        redacts: None,
        sticky_duration_ms: None,
    };
    let pdu = build_pdu_json(
        &request,
        &[],
        state_dag.then(Vec::new).as_deref(),
        &[],
        1,
        origin_server_ts,
        rules,
    )?;
    let hash = reference_hash_for_pdu(&pdu, rules)?;
    ruma::RoomId::new_v2(&hash).map_err(|error| {
        ApiError::internal_error(format!("v12 room id from reference hash: {error}"))
    })
}

/// Synapse `_validate_event_relation` (message.py:1471-1519): a relation must
/// name a known parent in the same room; annotations cannot repeat the same
/// `(parent, type, key)` for one sender; threads cannot start from a relation.
/// The plain 400s are Synapse `SynapseError` defaults — `M_UNKNOWN`, not
/// `M_INVALID_PARAM` (errors.py:260-270).
async fn validate_event_relation(ctx: &Ctx, event: &EventBase) -> Result<()> {
    let Some(relation) = relation_fields(&event.content) else {
        return Ok(());
    };
    let (parent_id, rel_type, aggregation_key) = relation;

    let parent = shitpost_data::repo::events::get_event(&ctx.database, &parent_id)
        .await
        .map_err(db)?;
    match &parent {
        Some(parent) if parent.event.room_id().as_str() == event.room_id => {}
        Some(_) => {
            return Err(unknown_400("Relations must be in the same room"));
        }
        None => {
            // There must be some reason the client knows the event exists;
            // see if there are existing relations. If so, assume everything
            // is fine (message.py:1496-1502).
            let is_target =
                shitpost_data::repo::events::event_is_target_of_relation(&ctx.database, &parent_id)
                    .await
                    .map_err(db)?;
            if !is_target {
                return Err(unknown_400("Can't send relation to unknown event"));
            }
        }
    }

    if rel_type == "m.annotation" {
        let Some(aggregation_key) = aggregation_key.as_deref() else {
            return Err(unknown_400("Missing aggregation key"));
        };
        if aggregation_key.len() > 500 {
            return Err(unknown_400("Aggregation key is too long"));
        }
        let already = shitpost_data::repo::events::has_user_annotated_event(
            &ctx.database,
            &parent_id,
            &event.event_type,
            aggregation_key,
            &event.sender,
        )
        .await
        .map_err(db)?;
        if already {
            return Err(crate::event_auth::custom_code_error(
                http::StatusCode::BAD_REQUEST,
                "M_DUPLICATE_ANNOTATION",
                "Can't send same reaction twice",
            ));
        }
    } else if rel_type == "m.thread" {
        // Don't attempt to start a thread if the parent event is a relation.
        let includes =
            shitpost_data::repo::events::event_includes_relation(&ctx.database, &parent_id)
                .await
                .map_err(db)?;
        if includes {
            return Err(unknown_400(
                "Cannot start threads from an event with a relation",
            ));
        }
    }
    Ok(())
}

/// Synapse's default `SynapseError(400, msg)` — errcode `M_UNKNOWN`.
fn unknown_400(message: impl Into<String>) -> ApiError {
    ApiError::new(
        http::StatusCode::BAD_REQUEST,
        ruma::api::error::ErrorKind::Unknown,
        message,
    )
}

/// `(relates_to_id, rel_type, aggregation_key)` from `m.relates_to`.
fn relation_fields(content: &serde_json::Value) -> Option<(String, String, Option<String>)> {
    let relates = content.get("m.relates_to")?;
    let relates_to = relates.get("event_id")?.as_str()?.to_owned();
    let rel_type = relates
        .get("rel_type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let aggregation_key = relates
        .get("key")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    Some((relates_to, rel_type, aggregation_key))
}

/// Synapse `deduplicate_state_event` (message.py:884-917): if the state the
/// event is being sent into already holds an identical event (same sender,
/// same content), hand that event id back instead of persisting a duplicate.
/// The content comparison is over the *raw stored* content as canonical JSON
/// (message.py:903-914) — a typed round-trip would drop unknown content keys
/// and fail to dedup a verbatim retry.
async fn deduplicate_state_event(ctx: &Ctx, event: &EventBase) -> Result<Option<String>> {
    let state_key = event.state_key.as_deref().expect("state event");
    let existing_id = shitpost_data::repo::state::get_current_state_event_id(
        &ctx.database,
        &event.room_id,
        &event.event_type,
        state_key,
    )
    .await
    .map_err(db)?;
    let Some(existing_id) = existing_id else {
        return Ok(None);
    };
    if existing_id.as_str() == event.event_id {
        return Ok(Some(existing_id.to_string()));
    }
    let Some(body) =
        shitpost_data::repo::events::get_event_json(&ctx.database, existing_id.as_str())
            .await
            .map_err(db)?
    else {
        return Ok(None);
    };
    let existing: serde_json::Value = serde_json::from_str(&body)
        .map_err(|error| ApiError::internal_error(format!("event_json: {error}")))?;
    let existing_sender = existing
        .get("sender")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let existing_content = existing
        .get("content")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let same = existing_sender == event.sender
        && canonical(&existing_content).ok() == canonical(&event.content).ok();
    Ok(same.then(|| existing_id.to_string()))
}

/// Canonical JSON form of a content object (Synapse `encode_canonical_json`).
fn canonical(value: &serde_json::Value) -> Result<String> {
    let canonical = to_canonical_value(value).map_err(signature_error)?;
    serde_json::to_string(&canonical)
        .map_err(|error| ApiError::internal_error(format!("canonical json: {error}")))
}

// ---------------------------------------------------------------------------
// handle_new_client_event → persist
// ---------------------------------------------------------------------------

/// Synapse `handle_new_client_event` (message.py:1528-1629): round-trip the
/// content, run the auth rules against the event's auth state, apply the
/// redaction permission block — the read half of the persist — then collect
/// the push evaluation and the appservice fan-out set. Runs BEFORE any write
/// transaction opens.
async fn prepare_client_event(
    ctx: &Ctx,
    event: &EventBase,
    context: &UnpersistedEventContext,
    built: &BuiltPdu,
    txn_pair: Option<(String, String)>,
    request: &ClientEventRequest,
) -> Result<PreparedClientEvent> {
    // Ensure the content round-trips before it can reach the database.
    serde_json::to_string(&event.content)
        .map_err(|error| ApiError::bad_json(format!("event content does not encode: {error}")))?;

    let room_version = shitpost_data::repo::rooms::get_room_version(&ctx.database, &event.room_id)
        .await
        .map_err(db)?
        .ok_or_else(|| not_in_room(&event.sender, &event.room_id))?;
    let rules = event_auth::room_version_rules(&room_version)?;
    let auth_events = event_auth::filter_auth_state(&rules, event, &context.state_before)?;
    if let Err(error) = event_auth::check_auth_rules_for_event(
        ctx,
        event,
        &auth_events,
        &built.prev_events,
        request.redacts.as_deref(),
    )
    .await
    {
        // Keep the refusal's status/message, but leave the rejected event
        // behind as an outlier with the auth reason (Synapse
        // `_store_rejected_events_txn`). A failed store never masks the auth
        // error.
        let item = shitpost_data::repo::persist::EventToPersist {
            event: event.clone(),
            context: context.clone(),
            prev_events: built.prev_events.clone(),
            auth_events: built.auth_events.clone(),
            prev_state_events: built.prev_state_events.clone(),
            depth: built.depth,
            redacts: request.redacts.clone(),
            sticky_duration_ms: built.sticky_duration_ms,
            pdu_json: built.pdu_json.clone(),
            soft_failed: false,
        };
        if let Ok(txn) = ctx.database.begin().await {
            let _ = shitpost_data::repo::persist::persist_rejected_event_txn(
                &txn,
                &item,
                &error.to_string(),
            )
            .await;
            let _ = txn.commit().await;
        }
        return Err(error);
    }

    if event.event_type == "m.room.redaction" {
        check_redaction_permissions(ctx, event, request.redacts.as_deref(), &rules).await?;
    }

    // Sign the outgoing PDU before it is stored: remote servers verify the
    // signature and content hash on the event body itself.
    let mut pdu_json = built.pdu_json.clone();
    if rules.signatures.check_event_id_server {
        pdu_json["event_id"] = json!(event.event_id);
    }
    if let Some(signer) = &ctx.signer {
        let mut canonical: ruma::canonical_json::CanonicalJsonObject =
            serde_json::from_value(pdu_json.clone())
                .map_err(|error| ApiError::bad_json(error.to_string()))?;
        ruma::signatures::add_content_hash_to_event(&mut canonical).map_err(signature_error)?;
        pdu_json["hashes"] = canonical["hashes"].clone().into();
        pdu_json["signatures"] = json!({});
        crate::federation::sign_pdu(ctx, &mut pdu_json, &rules).await?;
        let _ = signer;
    }

    let input = shitpost_data::repo::persist::EventToPersist {
        event: event.clone(),
        context: context.clone(),
        prev_events: built.prev_events.clone(),
        auth_events: built.auth_events.clone(),
        prev_state_events: built.prev_state_events.clone(),
        depth: built.depth,
        redacts: request.redacts.clone(),
        sticky_duration_ms: built.sticky_duration_ms,
        pdu_json,
        soft_failed: false,
    };

    // Push rule evaluation (Synapse `BulkPushRuleEvaluator`): which users get
    // which actions. Runs on reads only, exactly where Synapse runs it —
    // before the persist transaction — and the result is staged *inside* that
    // transaction below (RESOLVED.md `event-push-actions-staging`: staging is
    // written and flushed in the same txn as the event row).
    let push_actions = crate::push::bulk::evaluate_for_event(ctx, event, context).await?;

    // The appservice fan-out set is computed here (reads) and queued inside
    // the write transaction (an event is never visible without its
    // deliveries queued).
    let interested_appservices = if context.app_service_requests.is_empty() {
        crate::appservice::background::interested_appservices_for_event(ctx, event).await?
    } else {
        context.app_service_requests.clone()
    };

    Ok(PreparedClientEvent {
        input,
        depth: built.depth,
        push_actions,
        interested_appservices,
        txn_pair,
        request: request.clone(),
        projection_region: ctx
            .cluster
            .as_ref()
            .map(|cluster| cluster.self_region().to_owned()),
        federation_region: ctx
            .cluster
            .as_ref()
            .map(|cluster| cluster.self_region().to_owned()),
        server_name: ctx.config.server_name.to_string(),
    })
}

/// Persist a planned client event inside `outer` — no commit; the caller
/// commits (or the txnId cache commits its own transaction).
///
/// The writes run on a savepoint: a lost `event_txn_id_device_id` unique-index
/// race rolls back OUR writes and replays the winner's event id (Synapse
/// `get_event_from_transaction`) without poisoning `outer`.
pub async fn persist_planned_client_event(
    outer: &shitpost_data::sea_orm::DatabaseTransaction,
    plan: ClientEventPlan,
) -> Result<PersistResult> {
    let ClientEventPlan::Persist(prepared) = plan else {
        let ClientEventPlan::Done(result) = plan else {
            unreachable!("ClientEventPlan is a two-variant enum")
        };
        return Ok(result);
    };
    let PreparedClientEvent {
        input,
        depth,
        push_actions,
        interested_appservices,
        txn_pair,
        request,
        projection_region,
        federation_region,
        server_name,
    } = *prepared;
    let event = &input.event;

    let db_txn = outer.begin().await.map_err(db)?;
    let write = shitpost_data::repo::persist::persist_events_txn_region(
        &db_txn,
        std::slice::from_ref(&input),
        projection_region.as_deref(),
    )
    .await;
    let stream_ordering = match write {
        Ok(streams) => streams.first().copied().unwrap_or(0),
        Err(error) => {
            // Synapse's `fetch_or_execute_request` / `get_event_from_transaction`:
            // when two sends race on the same (room, user, device, txn) the
            // loser of the unique-index race must replay the winner's event
            // id, not surface a 500.
            let _ = db_txn.rollback().await;
            return replay_txn_race_or_err(outer, &txn_pair, &request, error).await;
        }
    };
    if let Some((device_id, txn_id)) = &txn_pair {
        let stored = shitpost_data::repo::events::store_event_txn_id_mapping(
            &db_txn,
            &event.room_id,
            &event.sender,
            device_id,
            txn_id,
            &event.event_id,
            now_ms(),
        )
        .await;
        if let Err(error) = stored {
            let _ = db_txn.rollback().await;
            return replay_txn_race_or_err(outer, &txn_pair, &request, error).await;
        }
    }
    // Directory-domain write-through, inside the same transaction as the event
    // row (Synapse `store_search_entries_txn` + `UserDirectoryHandler._handle_deltas`).
    persist_directory_side_effects(&db_txn, event, stream_ordering)
        .await
        .map_err(persist_error)?;

    // Outbound federation: enqueue before commit, only for events this
    // server authored and only to remote member servers of the room.
    if let Some(region) = &federation_region
        && event
            .sender
            .parse::<ruma::OwnedUserId>()
            .is_ok_and(|sender| sender.server_name().as_str() == server_name)
    {
        let destinations = shitpost_data::repo::federation_outbox::remote_destinations_in_room(
            &db_txn,
            &event.room_id,
            &server_name,
        )
        .await
        .map_err(persist_error)?;
        if !destinations.is_empty() {
            let pdu = serde_json::to_string(&input.pdu_json).map_err(|error| {
                persist_error(shitpost_data::sea_orm::DbErr::Json(error.to_string()))
            })?;
            shitpost_data::repo::federation_outbox::enqueue_event(
                &db_txn,
                region,
                &event.event_id,
                &event.room_id,
                &pdu,
                &destinations,
            )
            .await
            .map_err(persist_error)?;
        }
    }

    // Application-service fan-out, in the same transaction as the event
    // (Synapse's `notify_interested_services` enqueues from a stream
    // follower; doing it here makes the txn row and the event atomic — an
    // event is never visible without its deliveries queued).
    crate::appservice::background::enqueue_event_for_appservices(
        &db_txn,
        event,
        &interested_appservices,
    )
    .await
    .map_err(persist_error)?;

    // Push actions: stage the evaluation result, then fold it into
    // `event_push_actions` with this event's stream ordering — both in this
    // transaction (Synapse stages outside and `_set_push_actions_for_event_
    // and_users_txn` flushes inside; RESOLVED.md `event-push-actions-staging`
    // keeps the staging write and the flush in the persist txn instead).
    if !push_actions.user_actions.is_empty() {
        shitpost_data::repo::push::add_push_actions_to_staging(
            &db_txn,
            &event.event_id,
            &push_actions.user_actions,
            push_actions.count_as_unread,
            &push_actions.thread_id,
            now_ms(),
        )
        .await
        .map_err(persist_error)?;
    }
    shitpost_data::repo::push::flush_staging_txn(
        &db_txn,
        &event.room_id,
        &event.event_id,
        stream_ordering,
        depth,
    )
    .await
    .map_err(persist_error)?;

    // Release the savepoint into `outer`; `outer`'s owner commits.
    db_txn.commit().await.map_err(db)?;
    if projection_region.is_some()
        && let Ok(users) =
            shitpost_data::repo::membership_projection::joined_users(outer, &event.room_id).await
        && let Ok(json) = serde_json::to_string(&input.pdu_json)
    {
        shitpost_data::repo::wakeup::enqueue(outer, &event.room_id, &users, &json)
            .await
            .map_err(db)?;
    }

    Ok(PersistResult {
        event_ids: vec![event.event_id.clone()],
        stream_orderings: vec![stream_ordering],
        max_stream_id: stream_ordering,
    })
}

/// Synapse `handle_new_client_event`'s persist, for callers that are not the
/// txnId cache: prepare (reads) then persist in a transaction of our own.
async fn persist_client_event(
    ctx: &Ctx,
    event: &EventBase,
    context: &UnpersistedEventContext,
    built: &BuiltPdu,
    txn: Option<&(String, String)>,
    request: &ClientEventRequest,
) -> Result<PersistResult> {
    let txn_pair = txn.map(|(device_id, txn_id)| (device_id.clone(), txn_id.clone()));
    let prepared = prepare_client_event(ctx, event, context, built, txn_pair, request).await?;
    let outer = ctx.database.begin().await.map_err(db)?;
    let result =
        persist_planned_client_event(&outer, ClientEventPlan::Persist(Box::new(prepared))).await?;
    outer.commit().await.map_err(db)?;
    ctx.notify.publish("events");
    Ok(result)
}

/// The directory's per-event write-through (Synapse's persist-time
/// `store_event_search_txn` and the user-directory handler's state-delta
/// processing, done synchronously here because there is no background
/// stream). Runs in the caller's transaction so the event row and the
/// directory rows commit together.
async fn persist_directory_side_effects(
    db_txn: &shitpost_data::sea_orm::DatabaseTransaction,
    event: &EventBase,
    stream_ordering: i64,
) -> Result<(), shitpost_data::sea_orm::DbErr> {
    use shitpost_data::repo::directory as directory_repo;
    use shitpost_data::repo::persist as persist_repo;

    // 1. Full-text search index (`m.room.name` / `m.room.topic` /
    //    `m.room.message` only, as in Synapse).
    if let Some(entry) = persist_repo::search_entry_for_event(
        &event.event_id,
        &event.room_id,
        &event.sender,
        &event.event_type,
        &event.content,
        stream_ordering,
        event.origin_server_ts,
    ) {
        persist_repo::store_search_entries_txn(db_txn, std::slice::from_ref(&entry)).await?;
    }

    // 2. User-directory share tables (Synapse `UserDirectoryHandler._handle_deltas`).
    match event.event_type.as_str() {
        "m.room.member" => {
            let state_key = event.state_key.as_deref().unwrap_or_default();
            let membership = event
                .content
                .get("membership")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if membership == "join" {
                directory_repo::track_user_joined_room(db_txn, &event.room_id, state_key).await?;
            } else {
                directory_repo::handle_remove_user_from_room(db_txn, &event.room_id, state_key)
                    .await?;
            }
        }
        "m.room.join_rules" | "m.room.history_visibility" => {
            // Publicness is state-derived (world_readable OR publicly
            // joinable), so a change to either state event re-derives the
            // room's share rows.
            directory_repo::resync_room_share_rows(db_txn, &event.room_id).await?;
        }
        _ => {}
    }
    Ok(())
}

/// The loser's half of the `event_txn_id_device_id` unique-index race: our
/// savepoint is already rolled back; either replay the winner's event id
/// (Synapse `get_event_from_transaction` — both callers see the same 200) or
/// surface `error` when there is no winner to replay. The lookup reads
/// through `outer` — never a second pooled connection while it is open.
async fn replay_txn_race_or_err(
    outer: &shitpost_data::sea_orm::DatabaseTransaction,
    txn_pair: &Option<(String, String)>,
    request: &ClientEventRequest,
    error: shitpost_data::sea_orm::DbErr,
) -> Result<PersistResult> {
    match txn_race_winner(outer, txn_pair.as_ref(), request).await? {
        Some(existing) => Ok(replayed(existing)),
        None => Err(persist_error(error)),
    }
}

/// The replayed form of a lost race: the winner's event id, no stream move.
fn replayed(existing: String) -> PersistResult {
    PersistResult {
        event_ids: vec![existing],
        stream_orderings: Vec::new(),
        max_stream_id: 0,
    }
}

/// The event id already persisted for this request's transaction key, if the
/// unique index rejected us because another process won the race (Synapse
/// `get_event_from_transaction`). Once our own write has failed and rolled
/// back, any stored winner for the key is the other caller's event — return
/// it so both callers see the same 200.
async fn txn_race_winner(
    conn: &impl shitpost_data::sea_orm::ConnectionTrait,
    txn: Option<&(String, String)>,
    request: &ClientEventRequest,
) -> Result<Option<String>> {
    match txn {
        Some((device_id, txn_id)) => {
            let winner =
                shitpost_data::repo::events::get_event_id_from_transaction_id_and_device_id(
                    conn,
                    &request.room_id,
                    &request.sender,
                    device_id.as_str(),
                    txn_id.as_str(),
                )
                .await
                .map_err(db)?;
            Ok(winner)
        }
        None => Ok(None),
    }
}

/// Synapse `handle_new_client_event`'s redaction block (message.py:2111-2170)
/// and `event_auth.check_redaction`: fetch the target, refuse
/// create/ServerACL targets and cross-room targets, and when the sender
/// lacks the `redact` power level only allow redacting their own events.
///
/// The target is resolved like Synapse's `event.redacts` (message.py:2112
/// asserts it is set): the explicit top-level parameter first, then
/// `content.redacts`, because `/send/m.room.redaction` and `/state/` carry it
/// only in the content and pass `redacts: None`, while `/redact/` carries it
/// in the top-level field on pre-v11 rooms (`request_redacts_target`).
async fn check_redaction_permissions(
    ctx: &Ctx,
    event: &EventBase,
    redacts: Option<&str>,
    rules: &RoomVersionRules,
) -> Result<()> {
    // Synapse `handle_new_client_event` (message.py:2112) asserts
    // `event.redacts is not None` — a redaction that names no target is
    // never created, on `/send/`, `/state/`, or anywhere else. The same
    // shape trips `is_admin_redaction`'s `assert redacts is not None`
    // (message.py:2227) even earlier, in the ratelimit block.
    let Some(redacts) = request_redacts_target(redacts, &event.content) else {
        return Err(ApiError::internal_error(
            "m.room.redaction without a redacts target",
        ));
    };
    let redacts = redacts.as_str();
    let original = shitpost_data::repo::events::get_event(&ctx.database, redacts)
        .await
        .map_err(db)?;

    if let Some(original) = &original {
        let original_type = original.event.event_type().to_string();
        if original_type == "m.room.create" {
            return Err(ApiError::forbidden(
                "Redacting create events is not permitted",
            ));
        }
        if original.event.room_id().as_str() != event.room_id {
            return Err(ApiError::invalid_param(
                "Cannot redact event from a different room",
            ));
        }
        if original_type == "m.room.server_acl" {
            return Err(ApiError::forbidden(
                "Redacting server ACL events is not permitted",
            ));
        }
    }

    let state = current_state_ids(ctx, &event.room_id).await?;
    let user_level = event_auth::user_power_level(ctx, &event.sender, &state).await?;
    let redact_level = event_auth::named_power_level(ctx, "redact", 50, &state).await?;
    if user_level >= redact_level {
        return Ok(());
    }

    // No `redact` power: only self-redactions, and the target must exist.
    let Some(original) = original else {
        return Err(ApiError::not_found(format!(
            "Could not find event {redacts}"
        )));
    };
    if original.event.sender().as_str() != event.sender {
        return Err(ApiError::forbidden(
            "You don't have permission to redact events",
        ));
    }
    let _ = rules;
    Ok(())
}

// ---------------------------------------------------------------------------
// serialization: the client-format fold
// ---------------------------------------------------------------------------

/// Extra `unsigned` fields the read side contributes (Synapse's
/// `unsigned_additions`): `age`, `prev_content`, `m.relations` bundles and
/// `redacted_because`.
pub type UnsignedExtras = serde_json::Map<String, serde_json::Value>;

/// Client-format JSON for one persisted event.
///
/// ruma 0.35 deserializes `AnyTimelineEvent` but does not `Serialize` it —
/// events are deserialize-only and wire output is expected to go through
/// `Raw` — so the JSON is folded back together from the event's accessors and
/// its content enum. `unsigned` merges the accessors ruma exposes with the
/// caller-supplied [`UnsignedExtras`] (age, prev_content, `m.relations`).
fn sticky_of(
    event: &ruma::events::AnyTimelineEvent,
) -> Option<&ruma::events::sticky::StickyObject> {
    use ruma::events::{AnyMessageLikeEvent, AnyTimelineEvent};
    match event {
        AnyTimelineEvent::MessageLike(inner) => match inner {
            AnyMessageLikeEvent::RoomMessage(ruma::events::MessageLikeEvent::Original(e)) => {
                e.sticky.as_ref()
            }
            AnyMessageLikeEvent::RoomEncrypted(ruma::events::MessageLikeEvent::Original(e)) => {
                e.sticky.as_ref()
            }
            _ => None,
        },
        AnyTimelineEvent::State(_) => None,
    }
}

pub(crate) fn wire_json(
    event: &ruma::events::AnyTimelineEvent,
    extras: &UnsignedExtras,
) -> Result<serde_json::Value> {
    let mut out = serde_json::Map::new();
    out.insert("event_id".to_owned(), json!(event.event_id()));
    out.insert("room_id".to_owned(), json!(event.room_id()));
    out.insert("sender".to_owned(), json!(event.sender()));
    out.insert(
        "origin_server_ts".to_owned(),
        json!(event_auth::millis_as_i64(event.origin_server_ts())),
    );
    out.insert("type".to_owned(), json!(event.event_type()));
    match event {
        ruma::events::AnyTimelineEvent::MessageLike(inner) => {
            if let ruma::events::AnyMessageLikeEvent::RoomRedaction(redaction) = inner {
                // Redaction events carry `redacts` at the top level on rooms
                // before v11 (CS v1.19) and in `content` on v11+ (MSC4169).
                if let Some(redacts) = redaction_redacts(redaction) {
                    out.insert("redacts".to_owned(), json!(redacts));
                }
                let mut content = serde_json::Map::new();
                match redaction {
                    ruma::events::room::redaction::RoomRedactionEvent::Original(original) => {
                        let value = serde_json::to_value(&original.content).map_err(|error| {
                            ApiError::internal_error(format!("event content: {error}"))
                        })?;
                        if let Some(object) = value.as_object() {
                            content = object.clone();
                        }
                    }
                    ruma::events::room::redaction::RoomRedactionEvent::Redacted(redacted) => {
                        // A redacted redaction keeps `redacts` under v11 rules.
                        if let Some(redacts) = redacted.content.redacts.as_ref() {
                            content.insert("redacts".to_owned(), json!(redacts));
                        }
                    }
                }
                out.insert("content".to_owned(), serde_json::Value::Object(content));
            } else {
                // `original_content` is None for an event already loaded in
                // its redacted form. Message-like redaction rules empty the
                // content entirely, so `{}` is the pruned shape.
                let content = inner
                    .original_content()
                    .map(|content| serde_json::to_value(&content))
                    .transpose()
                    .map_err(|error| ApiError::internal_error(format!("event content: {error}")))?
                    .unwrap_or_else(|| json!({}));
                out.insert("content".to_owned(), content);
            }
        }
        ruma::events::AnyTimelineEvent::State(inner) => {
            out.insert("state_key".to_owned(), json!(inner.state_key()));
            // State events expose the possibly-redacted union directly, so a
            // redacted join keeps its `membership` (as the redaction rules
            // require).
            let content = serde_json::to_value(inner.content())
                .map_err(|error| ApiError::internal_error(format!("event content: {error}")))?;
            out.insert("content".to_owned(), content);
        }
    }

    let mut extras = extras.clone();
    if let Some(sticky) = sticky_of(event) {
        out.insert(
            "msc4354_sticky".to_owned(),
            serde_json::to_value(sticky)
                .map_err(|error| ApiError::internal_error(format!("sticky: {error}")))?,
        );
        let remaining = sticky.duration_ms.get().saturating_sub(
            (now_ms() - event_auth::millis_as_i64(event.origin_server_ts())).max(0) as u32,
        );
        if remaining > 0 {
            extras
                .entry("msc4354_sticky_duration_ttl_ms".to_owned())
                .or_insert_with(|| json!(remaining));
        }
    }
    let mut unsigned = extras;
    if let Some(txn_id) = event.transaction_id() {
        unsigned
            .entry("transaction_id".to_owned())
            .or_insert_with(|| json!(txn_id));
    }
    if !unsigned.is_empty() {
        out.insert("unsigned".to_owned(), serde_json::Value::Object(unsigned));
    }
    Ok(serde_json::Value::Object(out))
}

/// Client-format JSON for one stored event: the caller's extras plus the
/// stored `unsigned.replaces_state`. The field lives beside the parsed event
/// because ruma's unsigned types drop it for `m.room.member`.
pub(crate) fn wire_stored(
    event: &StoredEvent,
    extras: &UnsignedExtras,
) -> Result<serde_json::Value> {
    let mut extras = extras.clone();
    if let Some(replaces_state) = &event.replaces_state {
        extras
            .entry("replaces_state".to_owned())
            .or_insert_with(|| json!(replaces_state));
    }
    wire_json(&event.event, &extras)
}

/// The `redacts` target of a redaction event: the top-level field first (the
/// pre-v11 wire shape), falling back to `content.redacts` (v11+).
fn redaction_redacts(event: &ruma::events::room::redaction::RoomRedactionEvent) -> Option<String> {
    match event {
        ruma::events::room::redaction::RoomRedactionEvent::Original(original) => original
            .redacts
            .as_ref()
            .map(|id| id.to_string())
            .or_else(|| original.content.redacts.as_ref().map(|id| id.to_string())),
        ruma::events::room::redaction::RoomRedactionEvent::Redacted(redacted) => {
            redacted.content.redacts.as_ref().map(|id| id.to_string())
        }
    }
}

fn now_ms() -> i64 {
    shitpost_data::repo::auth::now_ms()
}

/// Is the sender shadow-banned (`users.shadow_banned`)?
async fn requester_shadow_banned(ctx: &Ctx, user_id: &str) -> Result<bool> {
    let user = shitpost_data::repo::accounts::get_user_by_id(&ctx.database, user_id).await?;
    Ok(user.map(|u| u.shadow_banned).unwrap_or(false))
}

/// What a shadow-banned sender is told: the request worked (Synapse's
/// `generate_fake_event_id`, util/events.py).
fn shadow_ban_pretend_success() -> PersistResult {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut bytes = [0u8; 43];
    let _ = getrandom::fill(&mut bytes);
    let mut event_id = String::with_capacity(44);
    event_id.push('$');
    for byte in bytes {
        event_id.push(ALPHABET[usize::from(byte) % ALPHABET.len()] as char);
    }
    PersistResult {
        event_ids: vec![event_id],
        stream_orderings: Vec::new(),
        max_stream_id: 0,
    }
}

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(format!("database error: {error}"))
}

/// A stubbed or failing persist call is a server fault, not a client error.
fn persist_error(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(format!("persist failed: {error}"))
}

fn signature_error(error: impl std::fmt::Display) -> ApiError {
    ApiError::internal_error(format!("event hashing failed: {error}"))
}

fn not_in_room(user_id: &str, room_id: &str) -> ApiError {
    ApiError::forbidden(format!("User {user_id} not in room {room_id}"))
}

fn parse_user_id(user_id: &str) -> Result<ruma::OwnedUserId> {
    user_id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("user_id {user_id:?}: {error}")))
}

fn raw_value(value: &serde_json::Value) -> Result<Box<serde_json::value::RawValue>> {
    serde_json::value::to_raw_value(value)
        .map_err(|error| ApiError::internal_error(format!("event content: {error}")))
}

async fn current_state_ids(ctx: &Ctx, room_id: &str) -> Result<StateMap<String>> {
    let ids = shitpost_data::repo::state::get_current_state_ids(
        &ctx.database,
        room_id,
        Default::default(),
    )
    .await
    .map_err(db)?;
    Ok(ids
        .into_iter()
        .map(|((event_type, state_key), event_id)| ((event_type, state_key), event_id.to_string()))
        .collect())
}

// ---------------------------------------------------------------------------
// create_and_send_new_client_events (room creation / upgrade batch)
// ---------------------------------------------------------------------------

/// One event of a room-creation batch (Synapse's `event_dicts` entry).
#[derive(Clone, Debug)]
pub struct NewRoomEvent {
    pub event_type: String,
    pub state_key: Option<String>,
    pub content: serde_json::Value,
}

/// Synapse `create_and_send_new_client_events` (message.py:1661-1729): the
/// batched form `handlers/room.py` uses to build a new room. Membership
/// events are allowed here (bans and joins copied between rooms), and there is
/// **no in-room gate** — the caller is creating the room the sender is about
/// to join.
///
/// Each event is built and persisted in order; the live forward extremities
/// are the previous batch entry after each write, so the batch chains without
/// explicit prev-event plumbing. The create event (empty `prev_events`) is
/// only legal as the first entry.
pub async fn create_and_send_new_client_events(
    ctx: &Ctx,
    base: &ClientEventRequest,
    events: &[NewRoomEvent],
    ratelimit: bool,
) -> Result<PersistResult> {
    if events.is_empty() {
        return Ok(PersistResult {
            event_ids: Vec::new(),
            stream_orderings: Vec::new(),
            max_stream_id: 0,
        });
    }

    if ratelimit {
        consume_send_rate_limit(ctx, &base.sender).await?;
    }

    let mut event_ids = Vec::with_capacity(events.len());
    let mut max_stream_id = 0;
    for (index, event) in events.iter().enumerate() {
        let request = ClientEventRequest {
            event_type: event.event_type.clone(),
            state_key: event.state_key.clone(),
            content: event.content.clone(),
            ..base.clone()
        };

        // Synapse `create_event` (message.py:666-708) runs the suspended gate
        // per event, not per batch. No caller here is server-puppeted.
        reject_suspended_client_event(
            ctx,
            &request.sender,
            &request.event_type,
            &request.content,
            false,
        )
        .await?;

        let room_version =
            shitpost_data::repo::rooms::get_room_version(&ctx.database, &request.room_id)
                .await
                .map_err(db)?
                .ok_or_else(|| not_in_room(&request.sender, &request.room_id))?;
        let rules = room_version_rules_for(&room_version)?;

        // Only the very first event of a brand-new room may be `m.room.create`
        // (Synapse `create_new_client_event`'s "Cannot resend m.room.create
        // event" guard is the `is_create` branch inside `build_client_event`).
        if request.event_type == "m.room.create"
            && request.state_key.as_deref() == Some("")
            && index != 0
        {
            return Err(ApiError::invalid_param("Cannot resend m.room.create event"));
        }

        let state_dag = shitpost_core::room_version::is_state_dag(&room_version);
        let (event, context, built) = build_client_event(ctx, &request, &rules, state_dag).await?;
        validate_event_relation(ctx, &event).await?;
        let result = persist_client_event(ctx, &event, &context, &built, None, &request).await?;
        max_stream_id = max_stream_id.max(result.max_stream_id);
        if let Some(id) = result.event_ids.first() {
            event_ids.push(id.clone());
        }
    }

    Ok(PersistResult {
        event_ids,
        stream_orderings: Vec::new(),
        max_stream_id,
    })
}

/// Synapse's `request_ratelimiter` (`util/ratelimit.py`) over a Redis leaky
/// bucket with TTL — never a process-local dict. Exhaustion is 429
/// `M_LIMIT_EXCEEDED`.
async fn consume_send_rate_limit(ctx: &Ctx, user_id: &str) -> Result<()> {
    if !ctx.temp.is_available() {
        return Ok(());
    }
    let outcome = ctx
        .temp
        .rate_limit(
            &format!("msg:{user_id}"),
            shitpost_ephemeral::RateLimit {
                burst_count: 10,
                rate_hz: 2.0,
            },
            1,
            true,
        )
        .await
        .map_err(|error| ApiError::internal_error(format!("rate limit: {error}")))?;
    if !outcome.allowed {
        return Err(ApiError::limit_exceeded(
            outcome.retry_after.map(ruma::api::error::RetryAfter::Delay),
        ));
    }
    Ok(())
}

/// The rules of a room version, with the same vocabulary as
/// [`crate::event_auth::room_version_rules`] (kept local so this module's
/// callers do not have to import the auth glue for a version map).
fn room_version_rules_for(
    room_version: &str,
) -> Result<ruma::room_version_rules::RoomVersionRules> {
    crate::event_auth::room_version_rules(room_version)
}
// ---------------------------------------------------------------------------
// state at the forward extremities (Synapse calculate_context_info)
// ---------------------------------------------------------------------------

/// A stored PDU in the shape `ruma::state_res::Event` wants, folded from the
/// raw `event_json.json` body (the PDU fields survive verbatim).
#[derive(Clone)]
struct StoredPdu {
    id: ruma::OwnedEventId,
    room_id: Option<ruma::OwnedRoomId>,
    sender: ruma::OwnedUserId,
    origin_server_ts: ruma::MilliSecondsSinceUnixEpoch,
    /// The event's depth, the v1 resolver's primary ordering key.
    depth: i64,
    event_type: ruma::events::TimelineEventType,
    content: Box<serde_json::value::RawValue>,
    state_key: Option<String>,
    prev_events: Vec<ruma::OwnedEventId>,
    auth_events: Vec<ruma::OwnedEventId>,
    redacts: Option<ruma::OwnedEventId>,
}

impl ruma::state_res::Event for StoredPdu {
    type Id = ruma::OwnedEventId;

    fn event_id(&self) -> &Self::Id {
        &self.id
    }
    fn room_id(&self) -> Option<&ruma::RoomId> {
        self.room_id.as_deref()
    }
    fn sender(&self) -> &ruma::UserId {
        &self.sender
    }
    fn origin_server_ts(&self) -> ruma::MilliSecondsSinceUnixEpoch {
        self.origin_server_ts
    }
    fn event_type(&self) -> &ruma::events::TimelineEventType {
        &self.event_type
    }
    fn content(&self) -> &serde_json::value::RawValue {
        &self.content
    }
    fn state_key(&self) -> Option<&str> {
        self.state_key.as_deref()
    }
    fn prev_events(&self) -> Box<dyn DoubleEndedIterator<Item = &Self::Id> + '_> {
        Box::new(self.prev_events.iter())
    }
    fn auth_events(&self) -> Box<dyn DoubleEndedIterator<Item = &Self::Id> + '_> {
        Box::new(self.auth_events.iter())
    }
    fn redacts(&self) -> Option<&Self::Id> {
        self.redacts.as_ref()
    }
    fn rejected(&self) -> bool {
        false
    }
}

fn stored_pdu_from_json(id: &str, body: &str) -> Result<StoredPdu> {
    let value: Value = serde_json::from_str(body)
        .map_err(|error| ApiError::internal_error(format!("event_json {id}: {error}")))?;
    let get_str = |key: &str| value.get(key).and_then(|v| v.as_str()).map(str::to_owned);
    let id_list = |key: &str| -> Vec<ruma::OwnedEventId> {
        value
            .get(key)
            .and_then(|v| v.as_array())
            .map(|list| {
                list.iter()
                    .filter_map(|v| v.as_str())
                    .filter_map(|v| v.parse().ok())
                    .collect()
            })
            .unwrap_or_default()
    };
    let event_id: ruma::OwnedEventId = id
        .parse()
        .map_err(|error| ApiError::internal_error(format!("event_id {id}: {error}")))?;
    let sender: ruma::OwnedUserId = get_str("sender")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ApiError::internal_error(format!("event {id}: no sender")))?;
    let content_raw = serde_json::value::to_raw_value(value.get("content").unwrap_or(&Value::Null))
        .map_err(|error| ApiError::internal_error(format!("event {id}: content: {error}")))?;
    let ts = value
        .get("origin_server_ts")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let redacts = get_str("redacts").and_then(|s| s.parse().ok()).or_else(|| {
        value
            .get("content")
            .and_then(|c| c.get("redacts"))
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse().ok())
    });
    Ok(StoredPdu {
        id: event_id,
        room_id: get_str("room_id").and_then(|s| s.parse().ok()),
        sender,
        origin_server_ts: ruma::MilliSecondsSinceUnixEpoch::from_system_time(
            std::time::UNIX_EPOCH + std::time::Duration::from_millis(ts.max(0) as u64),
        )
        .unwrap_or_else(ruma::MilliSecondsSinceUnixEpoch::now),
        depth: value.get("depth").and_then(Value::as_i64).unwrap_or(0),
        event_type: ruma::events::TimelineEventType::from(get_str("type").unwrap_or_default()),
        content: content_raw,
        state_key: get_str("state_key"),
        prev_events: id_list("prev_events"),
        auth_events: id_list("auth_events"),
        redacts,
    })
}

/// The state before an event built on `tips` (Synapse
/// `state.calculate_context_info`): when every tip shares one state group the
/// group is reused; when the tips disagree (a forked DAG) the maps are state
/// resolved — with ruma's v2 algorithm, or the v1 resolver for room version 1,
/// the only version that predates it — and the caller persist snapshots the
/// result as a fresh group.
pub(crate) async fn state_before_at_tips(
    ctx: &Ctx,
    rules: &RoomVersionRules,
    tips: &[String],
) -> Result<(StateMap<String>, Option<i64>)> {
    if tips.is_empty() {
        return Ok((StateMap::new(), None));
    }

    let mut groups: Vec<Option<i64>> = Vec::with_capacity(tips.len());
    for tip in tips {
        groups.push(
            shitpost_data::repo::rooms::get_state_group_for_event(&ctx.database, tip)
                .await
                .map_err(db)?,
        );
    }
    if let Some(first) = groups[0]
        && groups.iter().all(|group| *group == Some(first))
    {
        let map = state_ids_at_event(ctx, &tips[0]).await?;
        return Ok((map, Some(first)));
    }

    // Conflicting (or missing) groups: resolve the tips state maps.
    let mut maps: Vec<ruma::state_res::StateMap<ruma::OwnedEventId>> =
        Vec::with_capacity(tips.len());
    for tip in tips {
        let ids = shitpost_data::repo::state::get_state_ids_for_event(
            &ctx.database,
            tip,
            Default::default(),
        )
        .await
        .map_err(db)?;
        maps.push(
            ids.into_iter()
                .map(|((ty, key), id)| ((ruma::events::StateEventType::from(ty), key), id))
                .collect(),
        );
    }
    if maps.len() == 1 {
        let map = maps
            .pop()
            .unwrap_or_default()
            .into_iter()
            .map(|((ty, key), id)| ((ty.to_string(), key), id.to_string()))
            .collect();
        return Ok((map, groups[0]));
    }

    // Only version 1 predates state resolution v2.
    if rules.state_res.v2_rules().is_none() {
        return state_before_at_tips_v1(ctx, rules, maps).await;
    }

    // Auth chains per map (one set per input map).
    let mut auth_chains: Vec<std::collections::HashSet<String>> = Vec::with_capacity(maps.len());
    let mut preload: std::collections::BTreeMap<String, String> = Default::default();
    for map in &maps {
        let ids: Vec<String> = map.values().map(|id| id.to_string()).collect();
        let chain = shitpost_data::repo::rooms::get_auth_chain(&ctx.database, &ids, true)
            .await
            .map_err(db)?;
        auth_chains.push(chain.clone());
        for id in map.values().map(|id| id.to_string()).chain(chain) {
            if preload.contains_key(&id) {
                continue;
            }
            if let Some(body) = shitpost_data::repo::events::get_event_json(&ctx.database, &id)
                .await
                .map_err(db)?
            {
                preload.insert(id, body);
            }
        }
    }
    let mut pdus: std::collections::HashMap<String, StoredPdu> = Default::default();
    for (id, body) in &preload {
        pdus.insert(id.clone(), stored_pdu_from_json(id, body)?);
    }

    // Version 1 returned above; every other version has v2 rules.
    let v2_rules = *rules
        .state_res
        .v2_rules()
        .expect("versions returned above use state resolution v2");
    let chain_sets: Vec<ruma::state_res::utils::event_id_set::EventIdSet<ruma::OwnedEventId>> =
        auth_chains
            .into_iter()
            .map(|chain| {
                let mut set =
                    ruma::state_res::utils::event_id_set::EventIdSet::with_capacity(chain.len());
                for id in chain {
                    if let Ok(id) = id.parse::<ruma::OwnedEventId>() {
                        set.insert(id);
                    }
                }
                set
            })
            .collect();

    let fetch = {
        let pdus = pdus.clone();
        move |id: &ruma::EventId| pdus.get(id.as_str()).cloned()
    };
    let subgraph_chains: std::collections::HashMap<String, Vec<String>> = pdus
        .iter()
        .map(|(id, pdu)| {
            let chain = pdu
                .auth_events
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>();
            (id.clone(), chain)
        })
        .collect();
    let fetch_subgraph = move |conflicted: &ruma::state_res::StateMap<Vec<ruma::OwnedEventId>>| {
        // v12 only: the subgraph is the auth chains of the conflicted events.
        let mut set = ruma::state_res::utils::event_id_set::EventIdSet::new();
        for ids in conflicted.values() {
            for id in ids {
                set.insert(id.clone());
                for auth in subgraph_chains.get(id.as_str()).into_iter().flatten() {
                    if let Ok(auth) = auth.parse::<ruma::OwnedEventId>() {
                        set.insert(auth);
                    }
                }
            }
        }
        Some(set)
    };

    let resolved = ruma::state_res::resolve(
        &rules.authorization,
        &v2_rules,
        maps.iter(),
        chain_sets,
        fetch,
        fetch_subgraph,
    )
    .map_err(|error| ApiError::internal_error(format!("state resolution: {error}")))?;

    Ok((
        resolved
            .into_iter()
            .map(|((ty, key), id)| ((ty.to_string(), key), id.to_string()))
            .collect(),
        None,
    ))
}

/// State resolution v1 (Synapse `state/v1.py`), for room version 1.
///
/// ruma implements only v2, so this carries the version-1 algorithm: split
/// the tips' maps into unconflicted and conflicted state, then walk the
/// conflicted events — power levels, join rules, memberships, everything else
/// — under the auth rules of the state resolved so far.
async fn state_before_at_tips_v1(
    ctx: &Ctx,
    rules: &RoomVersionRules,
    maps: Vec<RumaStateMap<ruma::OwnedEventId>>,
) -> Result<(StateMap<String>, Option<i64>)> {
    let (mut unconflicted, conflicted) = separate_state_sets(&maps);

    let mut pdus: std::collections::HashMap<String, StoredPdu> = Default::default();
    let mut conflicted_events: std::collections::BTreeMap<
        (StateEventType, String),
        Vec<StoredPdu>,
    > = Default::default();
    for (key, ids) in conflicted {
        let mut events = Vec::with_capacity(ids.len());
        for id in ids {
            // Synapse's state_map_factory may omit an event it no longer has.
            // A single surviving event is unconflicted; if none survive, the
            // key is absent from the resolved state.
            let Some(body) =
                shitpost_data::repo::events::get_event_json(&ctx.database, id.as_str())
                    .await
                    .map_err(db)?
            else {
                continue;
            };
            let pdu = stored_pdu_from_json(id.as_str(), &body)?;
            pdus.insert(id.to_string(), pdu.clone());
            events.push(pdu);
        }
        match events.len() {
            0 => {}
            1 => {
                unconflicted.insert(key, events.pop().expect("one event").id);
            }
            _ => {
                conflicted_events.insert(key, events);
            }
        }
    }

    // The auth state comes from the unconflicted map, restricted to the auth
    // types the conflicted events actually read (Synapse
    // `_create_auth_events_from_maps`). The events themselves are fetched
    // here; ones missing from the store are pruned.
    let mut wanted: std::collections::BTreeSet<(StateEventType, String)> = Default::default();
    for events in conflicted_events.values() {
        for event in events {
            for key in auth_types_for_event(
                &event.event_type,
                &event.sender,
                event.state_key.as_deref(),
                &event.content,
                &rules.authorization,
            )
            .map_err(|error| ApiError::internal_error(format!("auth_types_for_event: {error}")))?
            {
                wanted.insert(key);
            }
        }
    }
    let mut auth: RumaStateMap<ruma::OwnedEventId> = Default::default();
    for key in wanted {
        let Some(id) = unconflicted.get(&key) else {
            continue;
        };
        if !pdus.contains_key(id.as_str()) {
            let Some(body) =
                shitpost_data::repo::events::get_event_json(&ctx.database, id.as_str())
                    .await
                    .map_err(db)?
            else {
                continue;
            };
            pdus.insert(id.to_string(), stored_pdu_from_json(id.as_str(), &body)?);
        }
        auth.insert(key, id.clone());
    }

    let resolved = resolve_state_v1(rules, unconflicted, &conflicted_events, auth, &pdus)?;
    Ok((
        resolved
            .into_iter()
            .map(|((ty, key), id)| ((ty.to_string(), key), id.to_string()))
            .collect(),
        None,
    ))
}

/// Split the state sets into the state no set disagrees on and the state at
/// least two sets do (Synapse `_seperate`).
#[allow(clippy::type_complexity)]
fn separate_state_sets(
    maps: &[RumaStateMap<ruma::OwnedEventId>],
) -> (
    RumaStateMap<ruma::OwnedEventId>,
    std::collections::BTreeMap<
        (StateEventType, String),
        std::collections::BTreeSet<ruma::OwnedEventId>,
    >,
) {
    let mut maps = maps.iter();
    let mut unconflicted = maps.next().cloned().unwrap_or_default();
    let mut conflicted: std::collections::BTreeMap<_, std::collections::BTreeSet<_>> =
        Default::default();
    for map in maps {
        for (key, value) in map {
            match unconflicted.get(key) {
                None => match conflicted.get_mut(key) {
                    Some(values) => {
                        values.insert(value.clone());
                    }
                    None => {
                        unconflicted.insert(key.clone(), value.clone());
                    }
                },
                Some(existing) if existing != value => {
                    let mut values = std::collections::BTreeSet::new();
                    values.insert(existing.clone());
                    values.insert(value.clone());
                    unconflicted.remove(key);
                    conflicted.insert(key.clone(), values);
                }
                Some(_) => {}
            }
        }
    }
    (unconflicted, conflicted)
}

fn sha1_hex(id: &ruma::EventId) -> String {
    format!("{:x}", Sha1::digest(id.as_str().as_bytes()))
}

/// Resolve one conflicted key whose events decide later auth (power levels,
/// join rules, memberships): ascending depth then descending event id hash,
/// accept the first, then each next only while it authenticates against the
/// resolved-so-far state; stop at the first failure (Synapse
/// `_resolve_auth_events`; spec v1 "resolution" step 3).
fn resolve_auth_events(
    rules: &RoomVersionRules,
    events: &[StoredPdu],
    auth: &RumaStateMap<ruma::OwnedEventId>,
    pdus: &std::collections::HashMap<String, StoredPdu>,
) -> Result<ruma::OwnedEventId> {
    let mut ordered: Vec<&StoredPdu> = events.iter().collect();
    ordered.sort_by(|a, b| {
        a.depth
            .cmp(&b.depth)
            .then_with(|| sha1_hex(&b.id).cmp(&sha1_hex(&a.id)))
    });

    // Only the auth types of this conflict's events matter, so a resolved
    // join rule (say) does not leak into a power-level check.
    let mut auth_types: std::collections::BTreeSet<(StateEventType, String)> = Default::default();
    for event in &ordered {
        for key in auth_types_for_event(
            &event.event_type,
            &event.sender,
            event.state_key.as_deref(),
            &event.content,
            &rules.authorization,
        )
        .map_err(|error| ApiError::internal_error(format!("auth_types_for_event: {error}")))?
        {
            auth_types.insert(key);
        }
    }
    let mut state: RumaStateMap<ruma::OwnedEventId> = auth
        .iter()
        .filter(|(key, _)| auth_types.contains(*key))
        .map(|(key, id)| (key.clone(), id.clone()))
        .collect();

    let mut previous = ordered[0];
    for event in &ordered[1..] {
        state.insert(
            (
                StateEventType::from(previous.event_type.to_string()),
                previous.state_key.clone().unwrap_or_default(),
            ),
            previous.id.clone(),
        );
        if check_state_dependent_auth_rules(
            &rules.authorization,
            *event,
            |event_type, state_key| {
                state
                    .get(&(event_type.clone(), state_key.to_owned()))
                    .and_then(|id| pdus.get(id.as_str()))
            },
        )
        .is_ok()
        {
            previous = event;
        } else {
            return Ok(previous.id.clone());
        }
    }
    Ok(previous.id.clone())
}

/// Resolve a conflicted key with no say over auth: the highest depth and
/// lowest event id hash that authenticates, else the last of that order
/// (Synapse `_resolve_normal_events`).
fn resolve_normal_events(
    rules: &RoomVersionRules,
    events: &[StoredPdu],
    auth: &RumaStateMap<ruma::OwnedEventId>,
    pdus: &std::collections::HashMap<String, StoredPdu>,
) -> ruma::OwnedEventId {
    let mut ordered: Vec<&StoredPdu> = events.iter().collect();
    ordered.sort_by(|a, b| {
        b.depth
            .cmp(&a.depth)
            .then_with(|| sha1_hex(&a.id).cmp(&sha1_hex(&b.id)))
    });
    let mut last = None;
    for event in &ordered {
        if check_state_dependent_auth_rules(
            &rules.authorization,
            *event,
            |event_type, state_key| {
                auth.get(&(event_type.clone(), state_key.to_owned()))
                    .and_then(|id| pdus.get(id.as_str()))
            },
        )
        .is_ok()
        {
            return event.id.clone();
        }
        last = Some(event.id.clone());
    }
    last.expect("a conflicted key always has at least two events")
}

/// The resolved state of a conflicting map set: the unconflicted state, plus
/// the authored conflicts resolved in spec order (Synapse
/// `_resolve_state_events`).
fn resolve_state_v1(
    rules: &RoomVersionRules,
    mut unconflicted: RumaStateMap<ruma::OwnedEventId>,
    conflicted: &std::collections::BTreeMap<(StateEventType, String), Vec<StoredPdu>>,
    mut auth: RumaStateMap<ruma::OwnedEventId>,
    pdus: &std::collections::HashMap<String, StoredPdu>,
) -> Result<RumaStateMap<ruma::OwnedEventId>> {
    let mut resolved: RumaStateMap<ruma::OwnedEventId> = Default::default();
    for phase in [
        StateEventType::RoomPowerLevels,
        StateEventType::RoomJoinRules,
        StateEventType::RoomMember,
    ] {
        // Synapse resolves every key in a class against the same auth state,
        // then calls auth_events.update(resolved_state) before starting the
        // next class. In particular, one membership conflict must not leak
        // into the auth checks for another membership conflict.
        let mut phase_resolved: RumaStateMap<ruma::OwnedEventId> = Default::default();
        for (key, events) in conflicted {
            if key.0 != phase {
                continue;
            }
            let id = resolve_auth_events(rules, events, &auth, pdus)?;
            phase_resolved.insert(key.clone(), id);
        }
        for (key, id) in &phase_resolved {
            auth.insert(key.clone(), id.clone());
        }
        resolved.extend(phase_resolved);
    }
    for (key, events) in conflicted {
        if resolved.contains_key(key) {
            continue;
        }
        let id = resolve_normal_events(rules, events, &auth, pdus);
        resolved.insert(key.clone(), id);
    }
    unconflicted.extend(resolved);
    Ok(unconflicted)
}

/// `(type, state_key) -> event_id` at one event.
async fn state_ids_at_event(ctx: &Ctx, event_id: &str) -> Result<StateMap<String>> {
    let ids = shitpost_data::repo::state::get_state_ids_for_event(
        &ctx.database,
        event_id,
        Default::default(),
    )
    .await
    .map_err(|error| match error {
        shitpost_data::sea_orm::DbErr::RecordNotFound(_) => {
            ApiError::not_found(format!("event {event_id}"))
        }
        other => db(other),
    })?;
    Ok(ids
        .into_iter()
        .map(|(key, id)| (key, id.to_string()))
        .collect())
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    //! The suspended-account send gate (Synapse `create_event`,
    //! message.py:666-708) against SQLite in-memory. The gate fires before any
    //! room is read, so the fixture is the `users` row it consults plus the
    //! `rooms` table the allowed cases fall through to.

    use super::*;
    use shitpost_data::sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection};

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../../shitpost-data/src/migrations/0100_accounts.sql"),
            include_str!("../../shitpost-data/src/migrations/0400_rooms.sql"),
            include_str!("../../shitpost-data/src/migrations/0500_events.sql"),
            include_str!("../../shitpost-data/src/migrations/0700_streams.sql"),
            include_str!("../../shitpost-data/src/migrations/1900_membership_projection.sql"),
            include_str!("../../shitpost-data/src/migrations/2700_thread_subscriptions.sql"),
            include_str!("../../shitpost-data/src/migrations/2500_delayed_events.sql"),
            include_str!("../../shitpost-data/src/migrations/2600_dehydrated_devices.sql"),
            include_str!("../../shitpost-data/src/migrations/2800_sliding_sync.sql"),
            include_str!("../../shitpost-data/src/migrations/3100_sliding_snapshots.sql"),
            include_str!("../../shitpost-data/src/migrations/3200_sliding_sent_lists.sql"),
            include_str!("../../shitpost-data/src/migrations/2900_batch_import.sql"),
            include_str!("../../shitpost-data/src/migrations/2400_event_soft_failed.sql"),
            include_str!("../../shitpost-data/src/migrations/0600_state.sql"),
            include_str!("../../shitpost-data/src/migrations/3000_state_dags.sql"),
        ] {
            let body: String = file
                .lines()
                .filter(|line| !line.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n");
            for chunk in body.split(';') {
                let chunk = chunk.trim();
                if chunk.is_empty() {
                    continue;
                }
                db.execute_unprepared(chunk).await.expect("migration");
            }
        }
        db
    }

    async fn test_ctx(db: DatabaseConnection) -> Ctx {
        let config = shitpost_core::Config {
            public_base_url: None,
            ldap: shitpost_core::config::LdapConfig::default(),
            cluster: shitpost_core::config::ClusterConfig::default(),
            idp: shitpost_core::config::IdpConfig::default(),
            threepid: shitpost_core::config::ThreepidConfig::default(),
            server_name: "example.org".try_into().unwrap(),
            listen_addr: ([127, 0, 0, 1], 0).into(),
            database_url: "sqlite::memory:".to_owned(),
            redis_url: None,
            memcached_url: None,
            media: shitpost_core::config::MediaConfig {
                max_upload_size: 50 * 1024 * 1024,
                ..Default::default()
            },
            registration: shitpost_core::config::RegistrationConfig {
                enable_registration: true,
                enable_registration_without_verification: false,
                enable_3pid_changes: true,
                enable_set_displayname: true,
                enable_set_avatar_url: true,
                registration_shared_secret: None,
                registration_token_validity: std::time::Duration::from_secs(24 * 60 * 60),
            },
            turn: Box::new(shitpost_core::config::TurnConfig::default()),
            ephemeral: shitpost_core::config::EphemeralConfig {
                typing_timeout: std::time::Duration::from_secs(2 * 60),
                presence_timeout: std::time::Duration::from_secs(60),
            },

            ..Default::default()
        };
        Ctx::new(config, db).await.unwrap()
    }

    async fn suspended_sender(db: &DatabaseConnection, user_id: &str) {
        shitpost_data::repo::accounts::register_user(
            db, user_id, None, false, false, None, None, false,
        )
        .await
        .expect("register");
        shitpost_data::repo::accounts::set_user_suspended_status(db, user_id, true)
            .await
            .expect("suspend");
    }

    fn request(event_type: &str, state_key: Option<&str>, content: Value) -> ClientEventRequest {
        ClientEventRequest {
            room_id: "!room:example.org".to_owned(),
            sender: "@alice:example.org".to_owned(),
            device_id: Some("ALICEDEV".to_owned()),
            event_type: event_type.to_owned(),
            state_key: state_key.map(str::to_owned),
            content,
            txn_id: Some("txn-1".to_owned()),
            origin_server_ts: None,
            redacts: None,
            sticky_duration_ms: None,
        }
    }

    /// The wire `errcode`: the gate's codes are custom JSON bodies.
    fn errcode_of(error: &ApiError) -> String {
        match &error.0.body {
            ruma::api::error::ErrorBody::Json(value) => value
                .get("errcode")
                .and_then(|code| code.as_str())
                .unwrap_or_default()
                .to_owned(),
            _ => error.errcode().as_str().to_owned(),
        }
    }

    fn error_text(error: &ApiError) -> String {
        match &error.0.body {
            ruma::api::error::ErrorBody::Json(value) => value
                .get("error")
                .and_then(|text| text.as_str())
                .unwrap_or_default()
                .to_owned(),
            ruma::api::error::ErrorBody::Standard(standard) => standard.message.clone(),
            _ => String::new(),
        }
    }

    /// A suspended sender may not send messages or state (Synapse
    /// message.py:699-708): 403 `M_USER_SUSPENDED`.
    #[tokio::test]
    async fn suspended_sender_cannot_send_messages_or_state() {
        let ctx = test_ctx(test_db().await).await;
        suspended_sender(&ctx.database, "@alice:example.org").await;

        for (event_type, state_key) in [("m.room.message", None), ("m.room.topic", Some(""))] {
            let Err(error) = plan_client_event(
                &ctx,
                &request(event_type, state_key, json!({"body": "hello"})),
            )
            .await
            else {
                panic!("suspended {event_type} send must be refused");
            };
            assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
            assert_eq!(errcode_of(&error), "M_USER_SUSPENDED");
            assert_eq!(
                error_text(&error),
                "Sending messages while account is suspended is not allowed."
            );
        }
    }

    /// Non-leave membership from a suspended sender is 403 `M_USER_SUSPENDED`
    /// (Synapse message.py:692-698) — the ban half the gap names. Kick and
    /// unban carry `membership: "leave"` in the event and pass this gate, as
    /// in Synapse.
    #[tokio::test]
    async fn suspended_sender_cannot_change_membership() {
        let ctx = test_ctx(test_db().await).await;
        suspended_sender(&ctx.database, "@alice:example.org").await;

        for membership in ["ban", "invite", "join", "knock"] {
            let error = create_and_send_member_event(
                &ctx,
                &request(
                    "m.room.member",
                    Some("@bob:example.org"),
                    json!({"membership": membership}),
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
            assert_eq!(errcode_of(&error), "M_USER_SUSPENDED");
            assert_eq!(
                error_text(&error),
                "Changing membership while account is suspended is not allowed."
            );
        }
    }

    /// One persisted timeline event, written straight to `events` +
    /// `event_json` (the persist seam is `repo::persist`, not under test here).
    async fn seed_event(
        db: &DatabaseConnection,
        event_id: &str,
        sender: &str,
        event_type: &str,
        state_key: Option<&str>,
        content: Value,
        stream: i64,
    ) {
        let state_key_sql = match state_key {
            Some(key) => {
                let escaped = key.replace('\'', "''");
                format!("'{escaped}'")
            }
            None => "NULL".to_owned(),
        };
        db.execute_unprepared(&format!(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             origin_server_ts, sender, stream_ordering, state_key) \
             VALUES ({stream}, '{event_id}', '{event_type}', '!room:example.org', 0, {stream}, \
             1000, '{sender}', {stream}, {state_key_sql})"
        ))
        .await
        .expect("events row");
        let mut json = serde_json::Map::new();
        json.insert("event_id".to_owned(), json!(event_id));
        json.insert("room_id".to_owned(), json!("!room:example.org"));
        json.insert("sender".to_owned(), json!(sender));
        json.insert("type".to_owned(), json!(event_type));
        json.insert("origin_server_ts".to_owned(), json!(1000));
        json.insert("content".to_owned(), content.clone());
        json.insert("depth".to_owned(), json!(stream));
        if let Some(state_key) = state_key {
            json.insert("state_key".to_owned(), json!(state_key));
        }
        let json_text = Value::Object(json).to_string().replace('\'', "''");
        db.execute_unprepared(&format!(
            "INSERT INTO event_json (event_id, room_id, internal_metadata, json) \
             VALUES ('{event_id}', '!room:example.org', '{{}}', '{json_text}')"
        ))
        .await
        .expect("event_json row");
    }

    /// Seed the create + power-levels pair in `current_state_events`: Alice is
    /// the PL 100 creator, `redact` is 50, everyone else defaults to 0.
    async fn seed_power_state(db: &DatabaseConnection) {
        seed_event(
            db,
            "$create",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": "10"}),
            1,
        )
        .await;
        seed_event(
            db,
            "$power",
            "@alice:example.org",
            "m.room.power_levels",
            Some(""),
            json!({
                "users": {"@alice:example.org": 100},
                "users_default": 0,
                "redact": 50,
            }),
            2,
        )
        .await;
        for (event_type, state_key, event_id) in [
            ("m.room.create", "", "$create"),
            ("m.room.power_levels", "", "$power"),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO current_state_events (event_id, room_id, type, state_key, membership, \
                 event_stream_ordering) VALUES ('{event_id}', '!room:example.org', '{event_type}', \
                 '{state_key}', NULL, 1)"
            ))
            .await
            .expect("current state row");
        }
    }

    /// The corrective actions stay open: leaves pass the gate (they fail later
    /// on room facts, never with `M_USER_SUSPENDED`), a redaction of the
    /// sender's own event falls through, and a server-puppeted requester skips
    /// the gate entirely (Synapse message.py:666-674).
    #[tokio::test]
    async fn suspended_sender_may_leave_redact_own_and_be_server_puppeted() {
        let ctx = test_ctx(test_db().await).await;
        suspended_sender(&ctx.database, "@alice:example.org").await;
        seed_event(
            &ctx.database,
            "$alice-event",
            "@alice:example.org",
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "hello"}),
            1,
        )
        .await;

        let leave = create_and_send_member_event(
            &ctx,
            &request(
                "m.room.member",
                Some("@alice:example.org"),
                json!({"membership": "leave"}),
            ),
        )
        .await
        .unwrap_err();
        assert_ne!(errcode_of(&leave), "M_USER_SUSPENDED");

        // Synapse message.py:681-691: the target is looked up through
        // `content.redacts` and own-ness is enforced at the gate. Alice's own
        // event passes; the room checks then reject (no room here).
        let Err(redact) = plan_client_event(
            &ctx,
            &request(
                "m.room.redaction",
                None,
                json!({"redacts": "$alice-event", "reason": "spam"}),
            ),
        )
        .await
        else {
            panic!("the redaction must fall through the gate to the room checks");
        };
        assert_ne!(errcode_of(&redact), "M_USER_SUSPENDED");

        reject_suspended_client_event(
            &ctx,
            "@alice:example.org",
            "m.room.message",
            &json!({"body": "hello"}),
            true,
        )
        .await
        .expect("server-puppeted sends skip the gate");
    }

    /// A suspended sender may only redact their OWN events — enforced at the
    /// `create_event` choke point so `/send/m.room.redaction` and `/state/`
    /// cannot dodge it (Synapse message.py:681-691, 403 `M_USER_SUSPENDED`
    /// "You can only redact your own events while account is suspended.").
    #[tokio::test]
    async fn suspended_sender_cannot_redact_others_events() {
        let ctx = test_ctx(test_db().await).await;
        suspended_sender(&ctx.database, "@alice:example.org").await;
        seed_event(
            &ctx.database,
            "$bob-event",
            "@bob:example.org",
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "hello"}),
            1,
        )
        .await;

        // The exact /send/m.room.redaction request shape: the body is the
        // content, `redacts` rides in it, and the request has no top-level
        // target (room_events::send_message passes `redacts: None`).
        let Err(error) = plan_client_event(
            &ctx,
            &request(
                "m.room.redaction",
                None,
                json!({"redacts": "$bob-event", "reason": "x"}),
            ),
        )
        .await
        else {
            panic!("the suspended redaction of another's event must be refused");
        };
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
        assert_eq!(errcode_of(&error), "M_USER_SUSPENDED");
        assert_eq!(
            error_text(&error),
            "You can only redact your own events while account is suspended."
        );

        // A target in the pre-v11 top-level `redacts` alone is not the gate's
        // target at all — Synapse hard-indexes `event_dict["content"]["redacts"]`
        // (message.py:684) and raises KeyError -> 500. That placement pin
        // lives in `suspended_gate_reads_only_content_redacts`.

        // An unknown target falls through (Synapse `allow_none=True`).
        reject_suspended_client_event(
            &ctx,
            "@alice:example.org",
            "m.room.redaction",
            &json!({"redacts": "$missing", "reason": "x"}),
            false,
        )
        .await
        .expect("unknown targets pass the gate");
    }

    /// Synapse's suspension gate resolves the redaction target through
    /// `event_dict["content"]["redacts"]` **only** (message.py:682-685): it
    /// never consults a top-level `redacts`, so the two placements have no
    /// precedence order — the top-level one is simply not the gate's target
    /// (Synapse: KeyError -> 500; here `internal_error`), and `content.redacts`
    /// is (own-ness enforced, message.py:685-691).
    #[tokio::test]
    async fn suspended_gate_reads_only_content_redacts() {
        let ctx = test_ctx(test_db().await).await;
        suspended_sender(&ctx.database, "@alice:example.org").await;
        seed_event(
            &ctx.database,
            "$alice-event",
            "@alice:example.org",
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "mine"}),
            1,
        )
        .await;
        seed_event(
            &ctx.database,
            "$bob-event",
            "@bob:example.org",
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "hello"}),
            2,
        )
        .await;
        // Both wire placements at once: `redacts` is the pre-v11 top-level
        // field (`/redact/` on a pre-v11 room sets it) and `content.redacts`
        // is what `/send/m.room.redaction` carries.
        let request = |content: Value, redacts: Option<&str>| ClientEventRequest {
            room_id: "!room:example.org".to_owned(),
            sender: "@alice:example.org".to_owned(),
            device_id: Some("ALICEDEV".to_owned()),
            event_type: "m.room.redaction".to_owned(),
            state_key: None,
            content,
            txn_id: Some("txn-1".to_owned()),
            origin_server_ts: None,
            redacts: redacts.map(str::to_owned),
            sticky_duration_ms: None,
        };

        // Target ONLY in the top-level `redacts`: Synapse's gate never looks
        // there — `event_dict["content"]["redacts"]` raises KeyError -> 500
        // (message.py:684) rather than own-ness-check the target.
        let Err(error) =
            plan_client_event(&ctx, &request(json!({"reason": "x"}), Some("$bob-event"))).await
        else {
            panic!("a top-level-only target must be targetless to the gate");
        };
        assert_eq!(
            error.0.status_code,
            http::StatusCode::INTERNAL_SERVER_ERROR,
            "a top-level-only target must be targetless to the gate, as in Synapse"
        );
        assert!(error_text(&error).contains("redacts"));

        // Target ONLY in `content.redacts`: that IS the gate's target, and
        // redacting another sender's event is 403 `M_USER_SUSPENDED`
        // (message.py:685-691).
        let Err(error) = plan_client_event(
            &ctx,
            &request(json!({"redacts": "$bob-event", "reason": "x"}), None),
        )
        .await
        else {
            panic!("the suspended redaction of another's event must be refused");
        };
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
        assert_eq!(errcode_of(&error), "M_USER_SUSPENDED");

        // Both placements at once: the gate reads ONLY the content field, so
        // the content target wins even when the top-level one names the
        // sender's own event.
        let Err(error) = plan_client_event(
            &ctx,
            &request(
                json!({"redacts": "$bob-event", "reason": "x"}),
                Some("$alice-event"),
            ),
        )
        .await
        else {
            panic!("the content target must win over the top-level one");
        };
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
        assert_eq!(errcode_of(&error), "M_USER_SUSPENDED");

        // ...and the other way round: a content target naming the sender's
        // own event passes the gate even when the top-level field points at
        // somebody else's (the room checks then refuse for want of a room).
        let Err(error) = plan_client_event(
            &ctx,
            &request(
                json!({"redacts": "$alice-event", "reason": "x"}),
                Some("$bob-event"),
            ),
        )
        .await
        else {
            panic!("the content target passes the gate; the room checks then refuse");
        };
        assert_ne!(errcode_of(&error), "M_USER_SUSPENDED");
    }

    /// A redaction that names no target at all is refused, at the suspended
    /// gate (Synapse `create_event` message.py:684 hard-indexes
    /// `event_dict["content"]["redacts"]` -> KeyError -> 500) and at the
    /// later redaction block (`handle_new_client_event` message.py:2112
    /// asserts `event.redacts is not None`, `is_admin_redaction`
    /// message.py:2227 asserts the same for every sender). The shape must
    /// not persist as a smuggled message.
    #[tokio::test]
    async fn targetless_redactions_are_refused() {
        let ctx = test_ctx(test_db().await).await;
        suspended_sender(&ctx.database, "@alice:example.org").await;
        let spam = json!({"reason": "hello everyone", "body": "spam", "msgtype": "m.text"});

        // The gate, in the /send/ shape (no `content.redacts`).
        let error = reject_suspended_client_event(
            &ctx,
            "@alice:example.org",
            "m.room.redaction",
            &spam,
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::INTERNAL_SERVER_ERROR);
        assert!(error_text(&error).contains("redacts"));

        // The same through the /send/ plan path.
        let Err(error) =
            plan_client_event(&ctx, &request("m.room.redaction", None, spam.clone())).await
        else {
            panic!("the targetless redaction must be refused");
        };
        assert_eq!(error.0.status_code, http::StatusCode::INTERNAL_SERVER_ERROR);

        // The later redaction block refuses the shape for ANY sender
        // (message.py:2112/2227), suspended or not.
        let rules = event_auth::room_version_rules("10").unwrap();
        let error = check_redaction_permissions(
            &ctx,
            &EventBase {
                event_id: "$redaction".to_owned(),
                room_id: "!room:example.org".to_owned(),
                sender: "@bob:example.org".to_owned(),
                event_type: "m.room.redaction".to_owned(),
                state_key: None,
                content: spam,
                origin_server_ts: 1000,
            },
            None,
            &rules,
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// Redaction own-ness and the `redact` power level are enforced on the
    /// send path even when the target only rides in `content.redacts`
    /// (Synapse `handle_new_client_event` message.py:2111-2170 +
    /// `check_redaction`): a PL 0 sender may redact only their own events, and
    /// the `redact` power exempts that.
    #[tokio::test]
    async fn redaction_ownness_runs_on_the_send_path() {
        let ctx = test_ctx(test_db().await).await;
        seed_power_state(&ctx.database).await;
        seed_event(
            &ctx.database,
            "$alice-event",
            "@alice:example.org",
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "hello"}),
            20,
        )
        .await;
        seed_event(
            &ctx.database,
            "$bob-event",
            "@bob:example.org",
            "m.room.message",
            None,
            json!({"msgtype": "m.text", "body": "hello"}),
            21,
        )
        .await;
        let rules = event_auth::room_version_rules("10").unwrap();

        let redaction = |sender: &str, target: &str| EventBase {
            event_id: "$redaction".to_owned(),
            room_id: "!room:example.org".to_owned(),
            sender: sender.to_owned(),
            event_type: "m.room.redaction".to_owned(),
            state_key: None,
            content: json!({"redacts": target, "reason": "x"}),
            origin_server_ts: 1000,
        };

        // Bob (PL 0) cannot redact Alice's event — the `redact` level is 50.
        let error = check_redaction_permissions(
            &ctx,
            &redaction("@bob:example.org", "$alice-event"),
            None,
            &rules,
        )
        .await
        .unwrap_err();
        assert_eq!(error.0.status_code, http::StatusCode::FORBIDDEN);
        assert_eq!(
            error_text(&error),
            "You don't have permission to redact events"
        );

        // Bob may redact his own event.
        check_redaction_permissions(
            &ctx,
            &redaction("@bob:example.org", "$bob-event"),
            None,
            &rules,
        )
        .await
        .expect("self-redaction is allowed below the redact level");

        // Alice holds the `redact` power (100 >= 50) and may redact Bob's.
        check_redaction_permissions(
            &ctx,
            &redaction("@alice:example.org", "$bob-event"),
            None,
            &rules,
        )
        .await
        .expect("the redact power level allows any target");

        // A create-event target is refused outright (Synapse message.py:2122).
        let error = check_redaction_permissions(
            &ctx,
            &redaction("@alice:example.org", "$create"),
            None,
            &rules,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error_text(&error),
            "Redacting create events is not permitted"
        );
    }

    /// Synapse `create_event` (message.py:1043-1065, MSC4169): a redaction
    /// target that only rides in `content.redacts` — the shape `/send/` and
    /// `/state/` deliver — is moved to the top-level `redacts` field on rooms
    /// before v11 and left in the content on v11+.
    #[test]
    fn pdu_places_content_redacts_where_the_room_version_requires() {
        let request = |content: Value, redacts: Option<&str>| ClientEventRequest {
            room_id: "!room:example.org".to_owned(),
            sender: "@alice:example.org".to_owned(),
            device_id: None,
            event_type: "m.room.redaction".to_owned(),
            state_key: None,
            content,
            txn_id: None,
            origin_server_ts: Some(1000),
            redacts: redacts.map(str::to_owned),
            sticky_duration_ms: None,
        };
        let prev = ["$prev".to_owned()];
        let auth = ["$auth".to_owned()];
        let content = json!({"redacts": "$target", "reason": "x"});

        // Pre-v11: the target moves out of the content into the top-level
        // field the reference hash and clients resolve.
        let legacy = event_auth::room_version_rules("10").unwrap();
        let pdu = build_pdu_json(
            &request(content.clone(), None),
            &prev,
            None,
            &auth,
            2,
            1000,
            &legacy,
        )
        .unwrap();
        assert_eq!(pdu["redacts"], json!("$target"));
        assert!(pdu["content"].get("redacts").is_none());

        // v11+: the target stays in the content, no top-level field.
        let modern = event_auth::room_version_rules("11").unwrap();
        let pdu = build_pdu_json(
            &request(content.clone(), None),
            &prev,
            None,
            &auth,
            2,
            1000,
            &modern,
        )
        .unwrap();
        assert!(pdu.get("redacts").is_none());
        assert_eq!(pdu["content"]["redacts"], json!("$target"));

        // A non-redaction event keeps whatever `redacts` its content carries:
        // Synapse only normalises `EventTypes.Redaction`.
        let mut message = request(json!({"redacts": "$target", "body": "hi"}), None);
        message.event_type = "m.room.message".to_owned();
        let pdu = build_pdu_json(&message, &prev, None, &auth, 2, 1000, &legacy).unwrap();
        assert!(pdu.get("redacts").is_none());
        assert_eq!(pdu["content"]["redacts"], json!("$target"));
    }
    /// v12 create IDs are the create event reference hash with the `!` sigil;
    /// the create PDU itself has no `room_id` (spec v12, MSC4291).
    #[test]
    fn v12_create_room_id_is_the_event_id_with_bang_sigil() {
        let request = ClientEventRequest {
            room_id: "!placeholder:example.org".to_owned(),
            sender: "@alice:example.org".to_owned(),
            device_id: None,
            event_type: "m.room.create".to_owned(),
            state_key: Some(String::new()),
            content: json!({"creator": "@alice:example.org", "room_version": "12"}),
            txn_id: None,
            origin_server_ts: Some(1000),
            redacts: None,
            sticky_duration_ms: None,
        };
        let rules = event_auth::room_version_rules("12").unwrap();
        let pdu = build_pdu_json(&request, &[], None, &[], 1, 1000, &rules).unwrap();
        assert!(pdu.get("room_id").is_none());
        let room_id =
            create_room_id(&request.sender, &request.content, 1000, &rules, false).unwrap();
        let event_id = mint_event_id(&rules, &request, &[], None, &[], 1, 1000).unwrap();
        assert_eq!(format!("!{}", &event_id[1..]), room_id.as_str());

        let v11 = event_auth::room_version_rules("11").unwrap();
        let pdu = build_pdu_json(&request, &[], None, &[], 1, 1000, &v11).unwrap();
        assert_eq!(pdu["room_id"], json!("!placeholder:example.org"));
    }

    /// MSC4242: the calculated auth set is not on the wire, the state DAG
    /// edges are — including on a create (empty), which also has no
    /// `auth_events`.
    #[test]
    fn state_dag_pdu_carries_prev_state_events_and_no_auth_events() {
        let legacy = event_auth::room_version_rules("12").unwrap();
        let request = |event_type: &str, state_key: Option<&str>| ClientEventRequest {
            room_id: "!room:example.org".to_owned(),
            sender: "@alice:example.org".to_owned(),
            device_id: None,
            event_type: event_type.to_owned(),
            state_key: state_key.map(str::to_owned),
            content: json!({"body": "hi"}),
            txn_id: None,
            origin_server_ts: Some(1000),
            redacts: None,
            sticky_duration_ms: None,
        };
        let prev_state = ["$state".to_owned()];

        let pdu = build_pdu_json(
            &request("m.room.message", None),
            &["$prev".to_owned()],
            Some(&prev_state),
            &["$auth".to_owned()],
            2,
            1000,
            &legacy,
        )
        .unwrap();
        assert_eq!(pdu["prev_state_events"], json!(["$state"]));
        assert!(pdu.get("auth_events").is_none());
        assert_eq!(pdu["prev_events"], json!(["$prev"]));

        // A create names no state before it.
        let create = request("m.room.create", Some(""));
        let pdu = build_pdu_json(&create, &[], Some(&[]), &[], 1, 1000, &legacy).unwrap();
        assert_eq!(pdu["prev_state_events"], json!([]));
        assert!(pdu.get("auth_events").is_none());
    }

    #[test]
    fn reference_hash_ignores_the_event_id() {
        let rules = event_auth::room_version_rules("12").unwrap();
        let pdu = json!({
            "type": "m.room.message",
            "room_id": "!room:example.org",
            "sender": "@alice:example.org",
            "content": {"msgtype": "m.text", "body": "x"},
            "depth": 1,
            "prev_events": [],
            "prev_state_events": [],
            "origin_server_ts": 1000,
        });
        let mut with_id = pdu.clone();
        with_id["event_id"] = json!("$advisory");
        assert_eq!(
            reference_hash_for_pdu(&pdu, &rules).unwrap(),
            reference_hash_for_pdu(&with_id, &rules).unwrap()
        );
    }

    /// MSC4242 create events have no `room_id` (the create event id is the
    /// room id), and a wire `room_id` is refused; version 12 accepts one.
    #[test]
    fn state_dag_create_rejects_room_id() {
        let rules = event_auth::room_version_rules(shitpost_core::room_version::MSC4242).unwrap();
        let create = ClientEventRequest {
            room_id: "!room:example.org".to_owned(),
            sender: "@alice:example.org".to_owned(),
            device_id: None,
            event_type: "m.room.create".to_owned(),
            state_key: Some(String::new()),
            content: json!({"room_version": shitpost_core::room_version::MSC4242}),
            txn_id: None,
            origin_server_ts: Some(1000),
            redacts: None,
            sticky_duration_ms: None,
        };
        let pdu = build_pdu_json(&create, &[], Some(&[]), &[], 1, 1000, &rules).unwrap();
        assert!(pdu.get("room_id").is_none());
        assert!(reference_hash_for_pdu(&pdu, &rules).is_ok());

        let mut with_room_id = pdu;
        with_room_id["room_id"] = json!("!room:example.org");
        let error = reference_hash_for_pdu(&with_room_id, &rules).unwrap_err();
        assert!(
            error_text(&error).contains("room_id"),
            "{}",
            error_text(&error)
        );

        // Version 12 derives the id too, but tolerates the field.
        let v12 = event_auth::room_version_rules("12").unwrap();
        let mut v12_pdu = with_room_id;
        v12_pdu["content"]["room_version"] = json!("12");
        assert!(reference_hash_for_pdu(&v12_pdu, &v12).is_ok());
    }

    /// `prev_state_events` is capped at the 20 most recent extremities; equal
    /// depths break on event id, and the oldest ones are dropped.
    #[tokio::test]
    async fn state_extremity_tips_cap_at_the_newest_twenty() {
        let ctx = test_ctx(test_db().await).await;
        let room = "!room:example.org";
        // 25 extremities on unique streams; `$e24z` is then given the depth
        // `$e24` already has, so the tie-break decides which comes first.
        for index in 1..=25_i64 {
            let id = format!("$e{index:02}");
            seed_event(
                &ctx.database,
                &id,
                "@alice:example.org",
                "m.room.topic",
                Some(""),
                json!({}),
                index,
            )
            .await;
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO room_state_extremities (room_id, event_id) VALUES \
                     ('{room}', '{id}')"
                ))
                .await
                .unwrap();
        }
        ctx.database
            .execute_unprepared("UPDATE events SET depth = 24 WHERE event_id = '$e25'")
            .await
            .unwrap();

        let tips = state_extremity_tips(&ctx, room).await.unwrap();
        assert_eq!(tips.len(), 20);
        assert_eq!(tips[0], "$e24", "the event-id tie-break puts $e24 first");
        assert_eq!(tips[1], "$e25");
        assert_eq!(tips[19], "$e06", "the five oldest are dropped");
    }

    /// The state-DAG version is advertised as stateful, version 12 keeps the
    /// old wire shape.
    #[test]
    fn state_dag_version_and_legacy_version_split() {
        assert!(shitpost_core::room_version::is_state_dag(
            shitpost_core::room_version::MSC4242
        ));
        assert!(!shitpost_core::room_version::is_state_dag("12"));
        let rules = event_auth::room_version_rules(shitpost_core::room_version::MSC4242).unwrap();
        assert!(!rules.event_format.require_room_create_room_id);
        assert!(event_auth::room_version_rules("13").is_err());
    }

    /// The client form exposes the stored `unsigned.replaces_state`. It never
    /// rides the signed PDU itself, and ruma's member unsigned drops it, so
    /// the member case is the one `wire_stored` exists for.
    #[test]
    fn wire_stored_exposes_unsigned_replaces_state() {
        let stored = |event: Value| StoredEvent {
            event: std::sync::Arc::new(serde_json::from_value(event).unwrap()),
            stream_ordering: 1,
            topological_ordering: 1,
            replaces_state: Some("$old".to_owned()),
        };
        let topic = stored(json!({
            "event_id": "$new",
            "room_id": "!room:example.org",
            "sender": "@alice:example.org",
            "origin_server_ts": 1000,
            "type": "m.room.topic",
            "state_key": "",
            "content": {"topic": "new"},
        }));
        let wire = wire_stored(&topic, &Default::default()).unwrap();
        assert_eq!(wire["unsigned"]["replaces_state"], "$old");

        let member = stored(json!({
            "event_id": "$join",
            "room_id": "!room:example.org",
            "sender": "@alice:example.org",
            "origin_server_ts": 1000,
            "type": "m.room.member",
            "state_key": "@alice:example.org",
            "content": {"membership": "join"},
        }));
        let wire = wire_stored(&member, &Default::default()).unwrap();
        assert_eq!(wire["unsigned"]["replaces_state"], "$old");
        assert_eq!(wire["content"]["membership"], "join");
    }

    /// Seed a room with two forks whose state groups disagree on the topic,
    /// for `version`.
    async fn conflict_fixture(version: &str) -> Ctx {
        let ctx = test_ctx(test_db().await).await;
        shitpost_data::repo::rooms::store_room(
            &ctx.database,
            "!room:example.org",
            "@alice:example.org",
            false,
            version,
        )
        .await
        .unwrap();
        // Minimal room: create, power, and a join, so the conflicting topics
        // pass the resolver's auth checks.
        seed_event(
            &ctx.database,
            "$create",
            "@alice:example.org",
            "m.room.create",
            Some(""),
            json!({"creator": "@alice:example.org", "room_version": version}),
            1,
        )
        .await;
        seed_event(
            &ctx.database,
            "$power",
            "@alice:example.org",
            "m.room.power_levels",
            Some(""),
            json!({"users": {"@alice:example.org": 100}}),
            2,
        )
        .await;
        seed_event(
            &ctx.database,
            "$join",
            "@alice:example.org",
            "m.room.member",
            Some("@alice:example.org"),
            json!({"membership": "join"}),
            3,
        )
        .await;
        seed_event(
            &ctx.database,
            "$topicA",
            "@alice:example.org",
            "m.room.topic",
            Some(""),
            json!({"topic": "a"}),
            4,
        )
        .await;
        seed_event(
            &ctx.database,
            "$topicB",
            "@alice:example.org",
            "m.room.topic",
            Some(""),
            json!({"topic": "b"}),
            5,
        )
        .await;
        seed_event(
            &ctx.database,
            "$tipA",
            "@alice:example.org",
            "m.room.message",
            None,
            json!({"body": "a"}),
            6,
        )
        .await;
        seed_event(
            &ctx.database,
            "$tipB",
            "@alice:example.org",
            "m.room.message",
            None,
            json!({"body": "b"}),
            7,
        )
        .await;
        // The resolver folds auth from the stored PDU body.
        for (id, auths) in [
            ("$power", vec!["$create"]),
            ("$join", vec!["$create"]),
            ("$topicA", vec!["$create", "$power", "$join"]),
            ("$topicB", vec!["$create", "$power", "$join"]),
        ] {
            let body = shitpost_data::repo::events::get_event_json(&ctx.database, id)
                .await
                .unwrap()
                .unwrap();
            let mut value: Value = serde_json::from_str(&body).unwrap();
            value["auth_events"] = json!(auths);
            ctx.database
                .execute_unprepared(&format!(
                    "UPDATE event_json SET json = '{}' WHERE event_id = '{id}'",
                    value.to_string().replace('\'', "''")
                ))
                .await
                .unwrap();
        }
        // Two conflicting forks: the tips' state groups disagree on the
        // topic.
        for (group, topic) in [(1_i64, "$topicA"), (2_i64, "$topicB")] {
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO state_groups (id, room_id, event_id) VALUES ({group}, \
                     '!room:example.org', '{topic}')"
                ))
                .await
                .unwrap();
            for (event_type, state_key, event_id) in [
                ("m.room.create", "", "$create"),
                ("m.room.power_levels", "", "$power"),
                ("m.room.member", "@alice:example.org", "$join"),
                ("m.room.topic", "", topic),
            ] {
                ctx.database
                    .execute_unprepared(&format!(
                        "INSERT INTO state_groups_state (state_group, room_id, type, state_key, \
                         event_id) VALUES ({group}, '!room:example.org', '{event_type}', \
                         '{state_key}', '{event_id}')"
                    ))
                    .await
                    .unwrap();
            }
        }
        for (event_id, group) in [("$tipA", 1_i64), ("$tipB", 2_i64)] {
            ctx.database
                .execute_unprepared(&format!(
                    "INSERT INTO event_to_state_groups (event_id, state_group) VALUES \
                     ('{event_id}', {group})"
                ))
                .await
                .unwrap();
        }
        ctx
    }

    /// Version 1 runs the v1 resolver: the unconflicted state survives and the
    /// conflicted topic resolves to the deeper of the two authentic events.
    #[tokio::test]
    async fn conflicting_state_in_version_one_resolves() {
        let ctx = conflict_fixture("1").await;
        let rules = event_auth::room_version_rules("1").unwrap();
        let (state, group) =
            state_before_at_tips(&ctx, &rules, &["$tipA".to_owned(), "$tipB".to_owned()])
                .await
                .expect("version 1 conflict must resolve with the v1 algorithm");
        assert!(group.is_none());
        assert_eq!(
            state.get(&("m.room.create".to_owned(), String::new())),
            Some(&"$create".to_owned())
        );
        assert_eq!(
            state.get(&("m.room.member".to_owned(), "@alice:example.org".to_owned())),
            Some(&"$join".to_owned())
        );
        assert_eq!(
            state.get(&("m.room.topic".to_owned(), String::new())),
            Some(&"$topicB".to_owned()),
            "the deeper topic must win"
        );
    }

    /// All membership conflicts in Synapse v1 are resolved against the auth
    /// state captured after join-rules resolution. Alice's winning join must
    /// therefore not authenticate Bob's deeper ban until the next phase.
    #[test]
    fn version_one_membership_conflicts_share_phase_start_auth_state() {
        let rules = event_auth::room_version_rules("1").unwrap();
        let pdu =
            |id: &str, event_type: &str, state_key: &str, content: Value, depth: i64| StoredPdu {
                id: id.parse().unwrap(),
                room_id: Some("!room:example.org".parse().unwrap()),
                sender: "@alice:example.org".parse().unwrap(),
                origin_server_ts: ruma::MilliSecondsSinceUnixEpoch::from_system_time(
                    std::time::UNIX_EPOCH,
                )
                .unwrap(),
                depth,
                event_type: TimelineEventType::from(event_type.to_owned()),
                content: serde_json::value::to_raw_value(&content).unwrap(),
                state_key: Some(state_key.to_owned()),
                prev_events: Vec::new(),
                auth_events: Vec::new(),
                redacts: None,
            };
        let create = pdu(
            "$create",
            "m.room.create",
            "",
            json!({"creator": "@alice:example.org", "room_version": "1"}),
            1,
        );
        let power = pdu(
            "$power",
            "m.room.power_levels",
            "",
            json!({"users": {"@alice:example.org": 100}}),
            2,
        );
        let join_rules = pdu(
            "$joinRules",
            "m.room.join_rules",
            "",
            json!({"join_rule": "public"}),
            3,
        );
        let join_a1 = pdu(
            "$joinA1",
            "m.room.member",
            "@alice:example.org",
            json!({"membership": "join"}),
            10,
        );
        let join_a2 = pdu(
            "$joinA2",
            "m.room.member",
            "@alice:example.org",
            json!({"membership": "join"}),
            20,
        );
        let ban_b1 = pdu(
            "$banB1",
            "m.room.member",
            "@bob:example.org",
            json!({"membership": "ban"}),
            10,
        );
        let ban_b2 = pdu(
            "$banB2",
            "m.room.member",
            "@bob:example.org",
            json!({"membership": "ban"}),
            20,
        );
        let pdus = [
            &create,
            &power,
            &join_rules,
            &join_a1,
            &join_a2,
            &ban_b1,
            &ban_b2,
        ]
        .into_iter()
        .map(|event| (event.id.to_string(), event.clone()))
        .collect();
        let unconflicted = RumaStateMap::from([
            (
                (StateEventType::RoomCreate, String::new()),
                create.id.clone(),
            ),
            (
                (StateEventType::RoomPowerLevels, String::new()),
                power.id.clone(),
            ),
            (
                (StateEventType::RoomJoinRules, String::new()),
                join_rules.id.clone(),
            ),
        ]);
        let alice_key = (StateEventType::RoomMember, "@alice:example.org".to_owned());
        let bob_key = (StateEventType::RoomMember, "@bob:example.org".to_owned());
        let conflicted = std::collections::BTreeMap::from([
            (alice_key.clone(), vec![join_a1, join_a2]),
            (bob_key.clone(), vec![ban_b1, ban_b2]),
        ]);

        let resolved = resolve_state_v1(
            &rules,
            unconflicted.clone(),
            &conflicted,
            unconflicted,
            &pdus,
        )
        .unwrap();

        assert_eq!(
            resolved.get(&alice_key).map(|id| id.as_str()),
            Some("$joinA2")
        );
        assert_eq!(
            resolved.get(&bob_key).map(|id| id.as_str()),
            Some("$banB1"),
            "Bob's deeper ban must not see Alice's same-phase resolved join"
        );
    }

    /// Versions 2–5 use the original v2 algorithm: mainline position, then
    /// timestamp and event id, decides this pair rather than v1 depth.
    #[tokio::test]
    async fn conflicting_state_in_versions_two_through_five_uses_v2() {
        for version in ["2", "3", "4", "5"] {
            let ctx = conflict_fixture(version).await;
            let rules = event_auth::room_version_rules(version).unwrap();
            assert!(rules.state_res.v2_rules().is_some());
            let (state, group) =
                state_before_at_tips(&ctx, &rules, &["$tipA".to_owned(), "$tipB".to_owned()])
                    .await
                    .expect("version 2–5 conflict must resolve");
            assert!(group.is_none());
            assert_eq!(
                state.get(&("m.room.create".to_owned(), String::new())),
                Some(&"$create".to_owned())
            );
            assert_eq!(
                state
                    .get(&("m.room.topic".to_owned(), String::new()))
                    .map(String::as_str),
                Some("$topicB"),
                "version {version} must apply both equal-mainline topics in event-id order"
            );
        }
    }
}
