//! Repository free functions for the `rooms` domain.
//!
//! Tables owned here (see `docs/design/schema-rooms.json` and
//! `docs/design/impl-plan.json`): `rooms`, `room_aliases`, `room_depth`,
//! `blocked_rooms`, `room_stats_current`, `room_stats_state`,
//! `room_stats_earliest_token`, `local_current_membership`, `room_memberships`,
//! `room_retention`, `event_edges`, `event_forward_extremities`,
//! `stream_ordering_to_exterm`, `event_auth`, `event_auth_chains`,
//! `event_auth_chain_links`.
//!
//! Multi-domain write composition lives in [`crate::repo::persist`]; those
//! wrappers delegate to the tables' own write helpers implemented here
//! (`update_forward_extremities`, `delete_forward_extremities_for_room`,
//! `insert_event_auth_edges`, `insert_auth_chain_cover`,
//! `calculate_chain_cover_index_for_events`, `store_room_memberships_txn`,
//! `upsert_local_current_membership`).
//!
//! Every function is a pure function of its connection and arguments — no
//! `&self`, no cached handle, no process-local state. Multi-statement writes
//! take the caller's [`DatabaseTransaction`].
//!
//! Synapse sources ported here:
//!   storage/databases/main/room.py          (store_room, get_room*,
//!                                            public rooms, blocked, retention,
//!                                            rooms pagination)
//!   storage/databases/main/roommember.py    (membership queries, forget)
//!   storage/databases/main/events.py        (_update_forward_extremities_txn,
//!                                            _update_min_depth_for_room_txn,
//!                                            _store_room_members_txn,
//!                                            chain cover: _calculate_chain_cover_index,
//!                                            _allocate_chain_ids,
//!                                            _persist_chain_cover_index)
//!   storage/databases/main/event_federation.py (get_auth_chain*,
//!                                            get_auth_chain_difference)
//!   storage/databases/main/stats.py         (update_room_state,
//!                                            *_stats_delta)

#![allow(clippy::too_many_arguments)] // signatures match the design

use ruma::events::room::member::MembershipState;
use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseTransaction, DbErr, Statement, Value};
use shitpost_core::Result;
use shitpost_core::types::{
    EventType, InviteForUser, MemberSummary, ProfileInfo, PublicRoomRow, PublicRoomsFilter,
    RetentionPolicy, RoomAliasMapping, RoomOrdering, RoomRow, RoomWithStats, StatsDelta,
};
use std::collections::{BTreeMap, HashMap, HashSet};

// ---------------------------------------------------------------------------
// Extra types (the design's shared vocabulary lives in shitpost-core; anything
// that is only this domain's contract is defined here).
// ---------------------------------------------------------------------------

/// One room's stats counter delta plus the stream position it covers.
///
/// The design's `bulk_update_stats_delta(&[StatsDelta])` cannot express a batch
/// of per-room updates ( [`StatsDelta`] carries neither a room id nor a stream
/// position), so the batch entry is this struct and
/// [`update_stats_delta_with_stream_id`] is the single-room equivalent of
/// Synapse's `_update_stats_delta_txn`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatsDeltaEntry {
    pub room_id: String,
    pub delta: StatsDelta,
    /// `completed_delta_stream_id` written absolutely into the row.
    pub completed_delta_stream_id: i64,
}

/// One row of `room_memberships` as written by the persist path
/// (Synapse `_store_room_members_txn`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomMembershipRow {
    /// Membership event id (the unique key).
    pub event_id: String,
    /// The user the membership event is about (`state_key`).
    pub user_id: String,
    /// Sender of the membership event.
    pub sender: String,
    pub room_id: String,
    /// `join|invite|leave|ban|knock`.
    pub membership: String,
    /// `displayname` from the event content.
    pub display_name: Option<String>,
    /// `avatar_url` from the event content.
    pub avatar_url: Option<String>,
    /// Denormalised `events.stream_ordering` of `event_id` (delta 74/03).
    pub event_stream_ordering: Option<i64>,
}

/// One state event's chain-cover inputs
/// (Synapse `calculate_chain_cover_index_for_events`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainCoverInput {
    pub event_id: String,
    pub event_type: String,
    pub state_key: String,
    pub auth_event_ids: Vec<String>,
}

/// The chain cover index position assigned to a newly calculated event, plus
/// the chain links it introduces (Synapse `NewEventChainLinks`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewChainLinks {
    pub chain_id: i64,
    pub sequence_number: i64,
    /// `(target_chain_id, target_sequence_number)` links to add for this event.
    pub links: Vec<(i64, i64)>,
}

// ---------------------------------------------------------------------------
// Small SQL helpers
// ---------------------------------------------------------------------------

fn v(s: &str) -> Value {
    Value::from(s)
}

fn opt_s(s: Option<&str>) -> Value {
    match s {
        Some(s) => Value::from(s),
        None => Value::from(None::<String>),
    }
}

/// `IN (?, ?, ...)` placeholder list plus flattened args.
fn in_clause(prefix: &str, items: &[String]) -> (String, Vec<Value>) {
    let mut sql = String::from(prefix);
    let mut args = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            sql.push_str(", ");
        }
        sql.push('?');
        args.push(v(item));
    }
    sql.push(')');
    (sql, args)
}

/// Topologically sort `nodes` by the `graph` edges (Kahn's algorithm), matching
/// Synapse's `util.iterutils.sorted_topologically`. Yields dependencies first.
fn sorted_topologically<T: Clone + Ord + std::hash::Hash + Eq>(
    nodes: impl IntoIterator<Item = T>,
    graph: &HashMap<T, Vec<T>>,
) -> Vec<T> {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    let mut degree: HashMap<T, usize> = HashMap::new();
    let mut reverse: HashMap<T, Vec<T>> = HashMap::new();
    for node in nodes {
        degree.entry(node.clone()).or_insert(0);
    }
    for (node, edges) in graph {
        if !degree.contains_key(node) {
            continue;
        }
        for edge in edges {
            if degree.contains_key(edge) {
                *degree.get_mut(node).expect("checked") += 1;
                reverse.entry(edge.clone()).or_default().push(node.clone());
            }
        }
        reverse.entry(node.clone()).or_default();
    }
    let mut heap: BinaryHeap<Reverse<T>> = BinaryHeap::new();
    for (node, deg) in &degree {
        if *deg == 0 {
            heap.push(Reverse(node.clone()));
        }
    }
    let mut out = Vec::new();
    while let Some(Reverse(node)) = heap.pop() {
        out.push(node.clone());
        if let Some(children) = reverse.get(&node) {
            for child in children {
                if let Some(d) = degree.get_mut(child) {
                    *d -= 1;
                    if *d == 0 {
                        heap.push(Reverse(child.clone()));
                    }
                }
            }
        }
    }
    out
}

/// A link between two chains of the auth-chain cover index
/// (Synapse `_LinkMap`): keeps only non-redundant links and answers
/// reachability questions used to drop redundant links.
#[derive(Default)]
struct LinkMap {
    /// source chain -> target chain -> source seq -> target seq
    maps: HashMap<i64, HashMap<i64, HashMap<i64, i64>>>,
    additions: Vec<(i64, i64, i64, i64)>,
}

impl LinkMap {
    /// Returns true if the link was added (false when it was redundant).
    fn add_link(&mut self, src: (i64, i64), target: (i64, i64), new: bool) -> bool {
        let (src_chain, src_seq) = src;
        let (target_chain, target_seq) = target;
        if src_chain == target_chain {
            return false;
        }
        let current = self
            .maps
            .entry(src_chain)
            .or_default()
            .entry(target_chain)
            .or_default();
        if new {
            for (cur_src, cur_target) in current.iter() {
                // A link that crosses an existing link is redundant.
                if *cur_src <= src_seq && target_seq <= *cur_target {
                    return false;
                }
            }
            self.additions
                .push((src_chain, src_seq, target_chain, target_seq));
        }
        current.insert(src_seq, target_seq);
        true
    }

    fn exists_path_from(&self, src: (i64, i64), target: (i64, i64)) -> bool {
        let (src_chain, src_seq) = src;
        let (target_chain, target_seq) = target;
        if src_chain == target_chain {
            return target_seq <= src_seq;
        }
        let mut visited: HashMap<i64, i64> = HashMap::new();
        let mut search = vec![src];
        while let Some((chain, seq)) = search.pop() {
            let e = visited.entry(chain).or_insert(0);
            if seq > *e {
                *e = seq;
            } else {
                continue;
            }
            if let Some(targets) = self.maps.get(&chain) {
                for (t_chain, links) in targets {
                    for (s_seq, t_seq) in links {
                        if *t_seq <= visited.get(t_chain).copied().unwrap_or(0) {
                            continue;
                        }
                        if *s_seq <= seq {
                            if *t_chain == target_chain {
                                if target_seq <= *t_seq {
                                    return true;
                                }
                            } else {
                                search.push((*t_chain, *t_seq));
                            }
                        }
                    }
                }
            }
        }
        false
    }
}

/// Graph traversal over the chain-link map (Synapse `_materialize`,
/// backwards). Fills `materialized` with the max sequence number reachable per
/// chain.
fn materialize_backwards(
    origin: (i64, i64),
    links: &HashMap<i64, Vec<(i64, i64, i64)>>,
    materialized: &mut HashMap<i64, i64>,
) {
    let mut stack = vec![origin];
    while let Some((c, s)) = stack.pop() {
        let empty = Vec::new();
        for (seq, t_chain, t_seq) in links.get(&c).unwrap_or(&empty) {
            if *seq > s {
                continue; // ignore links higher up the chain
            }
            if materialized.get(t_chain).copied().unwrap_or(0) < *t_seq {
                stack.push((*t_chain, *t_seq));
                materialized.insert(*t_chain, *t_seq);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// rooms: identity, visibility, stats
// ---------------------------------------------------------------------------

/// Insert the `rooms` row at createRoom / first-seen membership. Mirrors
/// Synapse `RoomWorkerStore.store_room` (a plain INSERT — a duplicate room id
/// is an error, not a no-op).
pub async fn store_room(
    db: &impl ConnectionTrait,
    room_id: &str,
    creator: &str,
    is_public: bool,
    room_version: &str,
) -> Result<(), DbErr> {
    let sql = "INSERT INTO rooms (room_id, creator, is_public, room_version, has_auth_chain_index) VALUES (?, ?, ?, ?, ?)";
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        [
            v(room_id),
            v(creator),
            Value::from(is_public),
            v(room_version),
            Value::from(true),
        ],
    ))
    .await
    .map(|_| ())
}

/// Fetch the `rooms` row (is_public, creator, room_version, has_auth_chain_index).
pub async fn get_room(db: &impl ConnectionTrait, room_id: &str) -> Result<Option<RoomRow>, DbErr> {
    let sql = "SELECT room_id, is_public, creator, room_version, has_auth_chain_index FROM rooms WHERE room_id = ?";
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(Some(RoomRow {
            room_id: row.try_get("", "room_id")?,
            is_public: row.try_get("", "is_public")?,
            creator: row.try_get("", "creator")?,
            room_version: row.try_get("", "room_version")?,
            has_auth_chain_index: row.try_get("", "has_auth_chain_index")?,
        })),
    }
}

/// `rooms` + `room_stats_current` + `room_stats_state` for summary / public
/// rooms. Mirrors Synapse `get_room_with_stats` (LEFT JOINs, missing stats read
/// as zero).
pub async fn get_room_with_stats(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Option<RoomWithStats>, DbErr> {
    let sql = r"SELECT rooms.room_id, rooms.is_public, rooms.creator, rooms.room_version, rooms.has_auth_chain_index,
            COALESCE(curr.joined_members, 0) AS joined_members, COALESCE(curr.invited_members, 0) AS invited_members,
            COALESCE(curr.left_members, 0) AS left_members, COALESCE(curr.banned_members, 0) AS banned_members,
            curr.knocked_members AS knocked_members,
            state.name, state.canonical_alias, state.topic
        FROM rooms
        LEFT JOIN room_stats_state AS state ON state.room_id = rooms.room_id
        LEFT JOIN room_stats_current AS curr ON curr.room_id = rooms.room_id
        WHERE rooms.room_id = ?";
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(Some(RoomWithStats {
            room_id: row.try_get("", "room_id")?,
            is_public: row.try_get("", "is_public")?,
            creator: row.try_get("", "creator")?,
            room_version: row.try_get("", "room_version")?,
            has_auth_chain_index: row.try_get("", "has_auth_chain_index")?,
            joined_members: row.try_get("", "joined_members")?,
            invited_members: row.try_get("", "invited_members")?,
            left_members: row.try_get("", "left_members")?,
            banned_members: row.try_get("", "banned_members")?,
            knocked_members: row.try_get("", "knocked_members")?,
            name: row.try_get("", "name")?,
            canonical_alias: row.try_get("", "canonical_alias")?,
            topic: row.try_get("", "topic")?,
        })),
    }
}

/// `rooms.is_public` for directory listing (Synapse `get_public_room_ids`).
pub async fn get_public_room_ids(db: &impl ConnectionTrait) -> Result<Vec<String>, DbErr> {
    let sql = "SELECT room_id FROM rooms WHERE is_public";
    let rows = db
        .query_all_raw(Statement::from_string(db.get_database_backend(), sql))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row.try_get("", "room_id")?);
    }
    Ok(out)
}

/// Visibility + search predicate shared by the public-room queries
/// (Synapse `count_public_rooms` / `get_largest_public_rooms`): a published
/// room must be joinable (`public` / `knock` / `knock_restricted`) or
/// `world_readable`, and must have at least one joined member.
///
/// The published set is `rooms.is_public`. Synapse also unions
/// `appservice_room_list` (directory domain) and can filter non-federatable
/// rooms; both seams are out of this domain's scope.
fn public_rooms_where(filter: &PublicRoomsFilter) -> (String, Vec<Value>) {
    let mut where_sql = String::from(
        "(state.join_rules IN ('public', 'knock', 'knock_restricted') \
             OR state.history_visibility = 'world_readable') \
             AND curr.joined_members > 0",
    );
    let mut args: Vec<Value> = Vec::new();
    if let Some(term) = filter.generic_search_term.as_deref() {
        where_sql.push_str(
            " AND (LOWER(state.name) LIKE ? OR LOWER(state.topic) LIKE ? \
                 OR LOWER(state.canonical_alias) LIKE ?)",
        );
        let pattern = format!("%{}%", term.to_lowercase());
        args.push(v(&pattern));
        args.push(v(&pattern));
        args.push(v(&pattern));
    }
    if let Some(room_types) = &filter.room_types
        && !room_types.is_empty()
    {
        let (clause, type_args) = in_clause(" AND state.room_type IN (", room_types);
        where_sql.push_str(&clause);
        args.extend(type_args);
    }
    if let Some(not_room_types) = &filter.not_room_types
        && !not_room_types.is_empty()
    {
        // NULL room_type (untyped rooms) must survive a NOT IN filter, as
        // in Synapse's `_construct_room_type_where_clause`.
        let (clause, type_args) = in_clause(
            " AND (state.room_type IS NULL OR state.room_type NOT IN (",
            not_room_types,
        );
        where_sql.push_str(&clause);
        where_sql.push(')');
        args.extend(type_args);
    }
    (where_sql, args)
}

/// `GET/POST /publicRooms` count query (Synapse `count_public_rooms`, minus the
/// appservice-network and federation filters).
pub async fn count_public_rooms(
    db: &impl ConnectionTrait,
    filter: &PublicRoomsFilter,
) -> Result<u64, DbErr> {
    let (where_sql, mut args) = public_rooms_where(filter);
    let sql = format!(
        "SELECT COUNT(*) AS count FROM rooms \
         INNER JOIN room_stats_state AS state ON state.room_id = rooms.room_id \
         INNER JOIN room_stats_current AS curr ON curr.room_id = rooms.room_id \
         WHERE rooms.is_public AND {}",
        where_sql
    );
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            std::mem::take(&mut args),
        ))
        .await?;
    let count: i64 = row
        .map(|r| r.try_get("", "count"))
        .transpose()?
        .unwrap_or(0);
    Ok(count as u64)
}

/// Public-room sort helper: biggest number of joined users first, room_id as
/// tie-break (Synapse `get_largest_public_rooms`).
pub async fn get_largest_public_rooms(
    db: &impl ConnectionTrait,
    limit: u64,
) -> Result<Vec<PublicRoomRow>, DbErr> {
    let (where_sql, mut args) = public_rooms_where(&PublicRoomsFilter::default());
    let sql = format!(
        "SELECT rooms.room_id, state.name, state.topic, state.canonical_alias, curr.joined_members \
         FROM rooms \
         INNER JOIN room_stats_state AS state ON state.room_id = rooms.room_id \
         INNER JOIN room_stats_current AS curr ON curr.room_id = rooms.room_id \
         WHERE rooms.is_public AND {} \
         ORDER BY curr.joined_members DESC, rooms.room_id ASC \
         LIMIT ?",
        where_sql
    );
    args.push(Value::from(limit as i64));
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(db.get_database_backend(), sql, args))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(PublicRoomRow {
            room_id: row.try_get("", "room_id")?,
            name: row.try_get("", "name")?,
            topic: row.try_get("", "topic")?,
            canonical_alias: row.try_get("", "canonical_alias")?,
            num_joined_members: row.try_get("", "joined_members")?,
        });
    }
    Ok(out)
}

/// Admin / room-list pagination (Synapse `get_rooms_paginate`, narrowed to the
/// design's four orderings and no search/visibility filters).
pub async fn get_rooms_paginate(
    db: &impl ConnectionTrait,
    order_by: RoomOrdering,
    start: u64,
    limit: u64,
) -> Result<Vec<RoomWithStats>, DbErr> {
    // Synapse: `ORDER BY {order_by} {direction}, state.room_id {direction}`.
    let (order_column, ascending) = match order_by {
        RoomOrdering::Name => ("state.name", true),
        RoomOrdering::Size => ("curr.joined_members", false),
        RoomOrdering::CanonicalAlias => ("state.canonical_alias", true),
        RoomOrdering::RoomId => ("rooms.room_id", true),
    };
    let direction = if ascending { "ASC" } else { "DESC" };
    let sql = format!(
        "SELECT rooms.room_id, rooms.is_public, rooms.creator, rooms.room_version, rooms.has_auth_chain_index, \
            COALESCE(curr.joined_members, 0) AS joined_members, COALESCE(curr.invited_members, 0) AS invited_members, \
            COALESCE(curr.left_members, 0) AS left_members, COALESCE(curr.banned_members, 0) AS banned_members, \
            curr.knocked_members, state.name, state.canonical_alias, state.topic \
         FROM rooms \
         LEFT JOIN room_stats_state AS state ON state.room_id = rooms.room_id \
         LEFT JOIN room_stats_current AS curr ON curr.room_id = rooms.room_id \
         ORDER BY {} {} , rooms.room_id {} \
         LIMIT ? OFFSET ?",
        order_column, direction, direction
    );
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [Value::from(limit as i64), Value::from(start as i64)],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(RoomWithStats {
            room_id: row.try_get("", "room_id")?,
            is_public: row.try_get("", "is_public")?,
            creator: row.try_get("", "creator")?,
            room_version: row.try_get("", "room_version")?,
            has_auth_chain_index: row.try_get("", "has_auth_chain_index")?,
            joined_members: row.try_get("", "joined_members")?,
            invited_members: row.try_get("", "invited_members")?,
            left_members: row.try_get("", "left_members")?,
            banned_members: row.try_get("", "banned_members")?,
            knocked_members: row.try_get("", "knocked_members")?,
            name: row.try_get("", "name")?,
            canonical_alias: row.try_get("", "canonical_alias")?,
            topic: row.try_get("", "topic")?,
        });
    }
    Ok(out)
}

/// Directory visibility PUT/DELETE. Only rows that exist are updated — the
/// directory handler creates the row through [`store_room`].
pub async fn set_room_is_public(
    db: &impl ConnectionTrait,
    room_id: &str,
    is_public: bool,
) -> Result<(), DbErr> {
    let sql = "UPDATE rooms SET is_public = ? WHERE room_id = ?";
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        [Value::from(is_public), v(room_id)],
    ))
    .await
    .map(|_| ())
}

/// `rooms.has_auth_chain_index`; defaults to `true` when the room row is
/// absent and the room has no events (Synapse `get_room` + chain-cover callers).
pub async fn has_auth_chain_index(db: &impl ConnectionTrait, room_id: &str) -> Result<bool, DbErr> {
    if let Some(row) = get_room(db, room_id).await? {
        return Ok(row.has_auth_chain_index.unwrap_or(false));
    }
    // Room row absent: the room is unknown. Synapse's chain-cover callers treat
    // "no row" as "no cover" except when the room has no events at all (a room
    // being created right now), where an empty cover is trivially complete.
    let count: i64 = {
        let sql = "SELECT COUNT(*) AS count FROM event_auth WHERE room_id = ?";
        let row = db
            .query_one_raw(crate::repo::sql_stmt(
                db.get_database_backend(),
                sql,
                [v(room_id)],
            ))
            .await?;
        row.map(|r| r.try_get("", "count"))
            .transpose()?
            .unwrap_or(0)
    };
    Ok(count == 0)
}

/// `rooms.room_version` for event auth / state res.
pub async fn get_room_version(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Option<String>, DbErr> {
    Ok(get_room(db, room_id).await?.and_then(|r| r.room_version))
}

/// Synapse `_upsert_room_version_txn`: record the room version on the rooms
/// row (used when a room is created after the row was pre-inserted).
pub async fn upsert_room_version(
    db: &impl ConnectionTrait,
    room_id: &str,
    room_version: &str,
) -> Result<(), DbErr> {
    let sql = "INSERT INTO rooms (room_id, room_version, has_auth_chain_index) VALUES (?, ?, ?) \
               ON CONFLICT (room_id) DO UPDATE SET room_version = excluded.room_version";
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        [v(room_id), v(room_version), Value::from(true)],
    ))
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// blocked_rooms (admin room-block)
// ---------------------------------------------------------------------------

/// `blocked_rooms` lookup before join / send.
pub async fn is_room_blocked(db: &impl ConnectionTrait, room_id: &str) -> Result<bool, DbErr> {
    let sql = "SELECT room_id FROM blocked_rooms WHERE room_id = ?";
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    Ok(row.is_some())
}

/// Return the admin MXID recorded on the block.
pub async fn room_is_blocked_by(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Option<String>, DbErr> {
    let sql = "SELECT user_id FROM blocked_rooms WHERE room_id = ?";
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(Some(row.try_get("", "user_id")?)),
    }
}

/// Upsert a `blocked_rooms` row (admin).
///
/// Synapse `block_room` calls `simple_upsert(keyvalues={room_id}, values={},
/// insertion_values={user_id})`, which compiles to `ON CONFLICT DO NOTHING`:
/// the row is a no-op if the room is already blocked and the *first* blocker
/// is kept (despite the docstring claiming the last one wins). That SQL
/// behaviour is what is ported here.
pub async fn block_room(
    db: &impl ConnectionTrait,
    room_id: &str,
    user_id: &str,
) -> Result<(), DbErr> {
    let sql = "INSERT INTO blocked_rooms (room_id, user_id) VALUES (?, ?) ON CONFLICT (room_id) DO NOTHING";
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        [v(room_id), v(user_id)],
    ))
    .await
    .map(|_| ())
}

/// Delete a `blocked_rooms` row (admin). Idempotent.
pub async fn unblock_room(db: &impl ConnectionTrait, room_id: &str) -> Result<(), DbErr> {
    let sql = "DELETE FROM blocked_rooms WHERE room_id = ?";
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        [v(room_id)],
    ))
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// room_aliases (directory)
// ---------------------------------------------------------------------------

/// `room_aliases` lookup for directory (Synapse `get_association_from_room_alias`).
pub async fn get_association_from_room_alias(
    db: &impl ConnectionTrait,
    room_alias: &str,
) -> Result<Option<RoomAliasMapping>, DbErr> {
    let sql = "SELECT room_id, creator FROM room_aliases WHERE room_alias = ?";
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_alias)],
        ))
        .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(Some(RoomAliasMapping {
            room_id: row.try_get("", "room_id")?,
            creator: row.try_get("", "creator")?,
        })),
    }
}

/// Alias creator for deletion rights.
pub async fn get_room_alias_creator(
    db: &impl ConnectionTrait,
    room_alias: &str,
) -> Result<Option<String>, DbErr> {
    Ok(get_association_from_room_alias(db, room_alias)
        .await?
        .and_then(|m| m.creator))
}

/// `getLocalAliases` CS op (Synapse `get_aliases_for_room`).
pub async fn get_aliases_for_room(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Vec<String>, DbErr> {
    let sql = "SELECT room_alias FROM room_aliases WHERE room_id = ? ORDER BY room_alias";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row.try_get("", "room_alias")?);
    }
    Ok(out)
}

/// `PUT /directory/room/{alias}`. A duplicate alias is an error (Synapse
/// raises on the unique constraint), not a silent no-op.
pub async fn create_room_alias_association(
    db: &impl ConnectionTrait,
    room_alias: &str,
    room_id: &str,
    creator: &str,
) -> Result<(), DbErr> {
    let sql = "INSERT INTO room_aliases (room_alias, room_id, creator) VALUES (?, ?, ?)";
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        [v(room_alias), v(room_id), v(creator)],
    ))
    .await
    .map(|_| ())
}

/// `DELETE /directory/room/{alias}`; returns the removed `room_id`.
pub async fn delete_room_alias(
    db: &impl ConnectionTrait,
    room_alias: &str,
) -> Result<Option<String>, DbErr> {
    let existing = get_association_from_room_alias(db, room_alias).await?;
    if existing.is_none() {
        return Ok(None);
    }
    let sql = "DELETE FROM room_aliases WHERE room_alias = ?";
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        [v(room_alias)],
    ))
    .await?;
    Ok(existing.map(|m| m.room_id))
}

/// Room upgrade re-points aliases (Synapse `update_aliases_for_room`).
pub async fn update_aliases_for_room(
    db: &impl ConnectionTrait,
    old_room_id: &str,
    new_room_id: &str,
) -> Result<(), DbErr> {
    let sql = "UPDATE room_aliases SET room_id = ? WHERE room_id = ?";
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        [v(new_room_id), v(old_room_id)],
    ))
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// room_depth
// ---------------------------------------------------------------------------

/// `room_depth.min_depth`.
pub async fn get_min_depth(db: &impl ConnectionTrait, room_id: &str) -> Result<Option<i64>, DbErr> {
    let sql = "SELECT min_depth FROM room_depth WHERE room_id = ?";
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(row.try_get("", "min_depth")?),
    }
}

/// Record a depth observation for a room.
///
/// Semantics are Synapse `_update_min_depth_for_room_txn`: the row holds the
/// MINIMUM depth seen, so a call with `min_depth >= ` the stored value is a
/// no-op and the row is only inserted or lowered. (The design's prose says
/// "raise the room depth floor"; on the forward-persist path the floor never
/// moves because new depths are higher — Synapse wins.)
pub async fn upsert_min_depth(
    db: &impl ConnectionTrait,
    room_id: &str,
    min_depth: i64,
) -> Result<(), DbErr> {
    // Two statements, but the read-then-write is safe under the caller's
    // per-room persist lock; the unique key on room_id backstops a race with
    // a plain insert failure that the caller can retry.
    if let Some(existing) = get_min_depth(db, room_id).await?
        && min_depth >= existing
    {
        return Ok(());
    }
    let sql = "INSERT INTO room_depth (room_id, min_depth) VALUES (?, ?) \
               ON CONFLICT (room_id) DO UPDATE SET min_depth = excluded.min_depth \
               WHERE excluded.min_depth < room_depth.min_depth";
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        [v(room_id), Value::from(min_depth)],
    ))
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// room_retention
// ---------------------------------------------------------------------------

/// Record an `m.room.retention` state event's policy — Synapse
/// `_store_retention_policy_for_room_txn` (events.py:3375-3408), called from
/// the persist transaction. The live policy is whichever row joins
/// `current_state_events`, so a superseding state event simply adds its own
/// row (PK `(room_id, event_id)`; the reader's JOIN picks the current one).
///
/// Non-state `m.room.retention` events and events whose `min_lifetime` /
/// `max_lifetime` are present but not integers are ignored by the caller
/// (Synapse's guards live next to the dispatch).
pub async fn upsert_room_retention(
    db: &impl ConnectionTrait,
    room_id: &str,
    event_id: &str,
    min_lifetime: Option<i64>,
    max_lifetime: Option<i64>,
) -> Result<(), DbErr> {
    // Idempotent on `(room_id, event_id)` so a retried persist of the same
    // state event cannot fail the PK (Synapse's `simple_insert_txn` assumes
    // write-once; the port keeps the row shape and makes the write safe).
    let sql = "INSERT INTO room_retention (room_id, event_id, min_lifetime, max_lifetime) \
               VALUES (?, ?, ?, ?) \
               ON CONFLICT (room_id, event_id) DO UPDATE SET \
                 min_lifetime = excluded.min_lifetime, \
                 max_lifetime = excluded.max_lifetime";
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        [
            v(room_id),
            v(event_id),
            Value::from(min_lifetime),
            Value::from(max_lifetime),
        ],
    ))
    .await
    .map(|_| ())
}

/// Live retention policy via `room_retention` JOIN `current_state_events`
/// (Synapse `get_retention_policy_for_room`, minus the configured default
/// policy which the handler layers on top).
pub async fn get_retention_policy_for_room(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<RetentionPolicy, DbErr> {
    let sql = "SELECT r.min_lifetime, r.max_lifetime FROM room_retention AS r \
               INNER JOIN current_state_events AS c ON c.event_id = r.event_id AND c.room_id = r.room_id \
               WHERE r.room_id = ?";
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    match row {
        None => Ok(RetentionPolicy {
            min_lifetime: None,
            max_lifetime: None,
        }),
        Some(row) => Ok(RetentionPolicy {
            min_lifetime: row.try_get("", "min_lifetime")?,
            max_lifetime: row.try_get("", "max_lifetime")?,
        }),
    }
}

/// Retention purge scheduler input (Synapse
/// `get_rooms_for_retention_period_in_range`). Rooms whose live policy has a
/// `max_lifetime` in `(min_ms, max_ms]` are returned; `include_null` also
/// pulls in rooms with no live policy (as a null policy).
pub async fn get_rooms_for_retention_period_in_range(
    db: &impl ConnectionTrait,
    min_ms: Option<i64>,
    max_ms: Option<i64>,
    include_null: bool,
) -> Result<HashMap<String, RetentionPolicy>, DbErr> {
    let mut where_sql = String::new();
    let mut args: Vec<Value> = Vec::new();
    let mut conditions: Vec<String> = Vec::new();
    if let Some(min_ms) = min_ms {
        conditions.push("r.max_lifetime > ?".to_owned());
        args.push(Value::from(min_ms));
    }
    if let Some(max_ms) = max_ms {
        conditions.push("r.max_lifetime <= ?".to_owned());
        args.push(Value::from(max_ms));
    }
    if !conditions.is_empty() {
        where_sql.push_str(" WHERE (");
        where_sql.push_str(&conditions.join(" AND "));
        where_sql.push(')');
        if include_null {
            where_sql.push_str(" OR r.max_lifetime IS NULL");
        }
    }
    let sql = format!(
        "SELECT r.room_id, r.min_lifetime, r.max_lifetime FROM room_retention AS r \
         INNER JOIN current_state_events AS c ON c.event_id = r.event_id AND c.room_id = r.room_id{}",
        where_sql
    );
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(db.get_database_backend(), sql, args))
        .await?;
    let mut out = HashMap::new();
    for row in rows {
        let room_id: String = row.try_get("", "room_id")?;
        out.insert(
            room_id,
            RetentionPolicy {
                min_lifetime: row.try_get("", "min_lifetime")?,
                max_lifetime: row.try_get("", "max_lifetime")?,
            },
        );
    }
    if include_null {
        // Synapse: a second query for every room with current state, adding a
        // null policy for rooms that have none.
        let sql = "SELECT DISTINCT room_id FROM current_state_events";
        let rows = db
            .query_all_raw(Statement::from_string(db.get_database_backend(), sql))
            .await?;
        for row in rows {
            let room_id: String = row.try_get("", "room_id")?;
            out.entry(room_id).or_insert(RetentionPolicy {
                min_lifetime: None,
                max_lifetime: None,
            });
        }
    }
    Ok(out)
}

/// Delete the non-state events in `room_id` whose `origin_server_ts` is before
/// `cutoff_ts`, together with their event-scoped rows. The caller supplies the
/// cutoff from the live retention policy and runs the whole purge in one
/// transaction.
///
/// Forward extremities (and the newest stored event, when a fixture has no
/// extremity rows) are retained even when expired. This is the MSC1763
/// exception which leaves a `prev_events` target for the next event. State
/// events are deliberately not candidates: retention applies to timeline
/// events, while current state must remain available for auth and visibility.
///
/// A temporary table keeps the candidate set fixed while the related rows are
/// removed. In particular, deleting an event must not make a subsequent
/// delete's `IN` subquery choose a different set of events.
pub async fn purge_expired_events_for_room(
    txn: &DatabaseTransaction,
    room_id: &str,
    cutoff_ts: i64,
) -> Result<u64, DbErr> {
    txn.execute_raw(crate::repo::sql_stmt(
        txn.get_database_backend(),
        "DROP TABLE IF EXISTS retention_events_to_purge",
        [],
    ))
    .await?;
    txn.execute_raw(crate::repo::sql_stmt(
        txn.get_database_backend(),
        "CREATE TEMPORARY TABLE retention_events_to_purge (event_id VARCHAR(255) NOT NULL PRIMARY KEY)",
        [],
    ))
    .await?;
    txn.execute_raw(crate::repo::sql_stmt(
        txn.get_database_backend(),
        "INSERT INTO retention_events_to_purge (event_id) \
         SELECT e.event_id FROM events AS e \
         WHERE e.room_id = ? AND e.state_key IS NULL \
           AND e.origin_server_ts IS NOT NULL AND e.origin_server_ts < ? \
           AND NOT EXISTS ( \
               SELECT 1 FROM event_forward_extremities AS f \
               WHERE f.room_id = e.room_id AND f.event_id = e.event_id \
           ) \
           AND EXISTS ( \
               SELECT 1 FROM events AS newer \
               WHERE newer.room_id = e.room_id \
                 AND newer.stream_ordering > e.stream_ordering \
           )",
        [v(room_id), Value::from(cutoff_ts)],
    ))
    .await?;

    // The relation/redaction tables have references in both directions. Drop
    // rows which either belong to a purged event or point at one; leaving the
    // latter behind would retain an event id after its event row disappeared.
    let statements = [
        "DELETE FROM event_relations WHERE event_id IN (SELECT event_id FROM retention_events_to_purge) OR relates_to_id IN (SELECT event_id FROM retention_events_to_purge)",
        "DELETE FROM redactions WHERE event_id IN (SELECT event_id FROM retention_events_to_purge) OR redacts IN (SELECT event_id FROM retention_events_to_purge)",
        "DELETE FROM event_labels WHERE event_id IN (SELECT event_id FROM retention_events_to_purge)",
        "DELETE FROM event_search WHERE event_id IN (SELECT event_id FROM retention_events_to_purge)",
        "DELETE FROM event_txn_id_device_id WHERE event_id IN (SELECT event_id FROM retention_events_to_purge)",
        "DELETE FROM event_edges WHERE event_id IN (SELECT event_id FROM retention_events_to_purge)",
        "DELETE FROM event_auth WHERE event_id IN (SELECT event_id FROM retention_events_to_purge)",
        "DELETE FROM event_forward_extremities WHERE event_id IN (SELECT event_id FROM retention_events_to_purge)",
        "DELETE FROM stream_ordering_to_exterm WHERE event_id IN (SELECT event_id FROM retention_events_to_purge)",
        "DELETE FROM event_to_state_groups WHERE event_id IN (SELECT event_id FROM retention_events_to_purge)",
        "DELETE FROM event_auth_chain_links \
         WHERE origin_chain_id IN ( \
             SELECT chain_id FROM event_auth_chains \
             WHERE event_id IN (SELECT event_id FROM retention_events_to_purge) \
         ) OR target_chain_id IN ( \
             SELECT chain_id FROM event_auth_chains \
             WHERE event_id IN (SELECT event_id FROM retention_events_to_purge) \
         )",
        "DELETE FROM event_auth_chains WHERE event_id IN (SELECT event_id FROM retention_events_to_purge)",
        "DELETE FROM event_json WHERE event_id IN (SELECT event_id FROM retention_events_to_purge)",
    ];
    for sql in statements {
        txn.execute_raw(crate::repo::sql_stmt(txn.get_database_backend(), sql, []))
            .await?;
    }

    let deleted = txn
        .execute_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            "DELETE FROM events WHERE event_id IN (SELECT event_id FROM retention_events_to_purge)",
            [],
        ))
        .await?;
    txn.execute_raw(crate::repo::sql_stmt(
        txn.get_database_backend(),
        "DROP TABLE IF EXISTS retention_events_to_purge",
        [],
    ))
    .await?;
    Ok(deleted.rows_affected())
}

// ---------------------------------------------------------------------------
// room_stats_*
// ---------------------------------------------------------------------------

const STATS_STATE_STRING_COLUMNS: [&str; 9] = [
    "join_rules",
    "history_visibility",
    "encryption",
    "name",
    "topic",
    "avatar",
    "canonical_alias",
    "guest_access",
    "room_type",
];

/// Sentinel `room_stats_earliest_token.room_id` holding the global incremental
/// room-stats cursor — the position `current_state_delta_stream` has been
/// folded into `room_stats_*` through.
///
/// Synapse keeps this singleton in `stats_incremental_position` (one row,
/// `lock = 'X'`, `storage/databases/main/stats.py:get_stats_positions` /
/// `bulk_update_stats_delta`); our schema has no such table and the
/// background-consumer contract forbids inventing a second stats table, so the
/// cursor rides the existing `room_stats_earliest_token` key space under the
/// same `'X'` singleton idiom this port already uses for
/// `appservice_stream_position`. Real room ids always carry the `!` sigil, so
/// the row can never collide with a room. Read and write it only through
/// [`get_earliest_token_for_stats`] / [`set_earliest_token_for_stats`].
pub const STATS_CURSOR_KEY: &str = "X";

/// Upsert `room_stats_state` from current-state deltas (Synapse
/// `update_room_state`).
///
/// Only the keys present in `fields` are written; a missing key keeps its
/// previous value. A non-string value, or a string containing a NUL byte, is
/// written as NULL (Synapse overwrites invalid data with null). `is_federatable`
/// accepts a boolean.
pub async fn update_room_state(
    db: &impl ConnectionTrait,
    room_id: &str,
    fields: &HashMap<String, serde_json::Value>,
) -> Result<(), DbErr> {
    let mut columns: Vec<String> = Vec::new();
    let mut values: Vec<Value> = vec![v(room_id)];
    for col in STATS_STATE_STRING_COLUMNS {
        if let Some(field) = fields.get(col) {
            columns.push(col.to_owned());
            match field.as_str() {
                Some(s) if !s.contains('\0') => values.push(v(s)),
                _ => values.push(Value::from(None::<String>)),
            }
        }
    }
    if let Some(field) = fields.get("is_federatable") {
        columns.push("is_federatable".to_owned());
        values.push(Value::from(field.as_bool().unwrap_or(false)));
    }
    // INSERT ... ON CONFLICT DO UPDATE SET only the supplied columns: exactly
    // Synapse's `simple_upsert(values=fields)` (missing keys are untouched).
    let mut sql = String::from("INSERT INTO room_stats_state (room_id");
    for col in &columns {
        sql.push_str(", ");
        sql.push_str(col);
    }
    sql.push_str(") VALUES (?"); // room_id
    for _ in &columns {
        sql.push_str(", ?");
    }
    sql.push(')');
    // Synapse `simple_upsert(values=fields)`: only the supplied columns are
    // updated, and an empty `fields` is `ON CONFLICT DO NOTHING`.
    if columns.is_empty() {
        sql.push_str(" ON CONFLICT (room_id) DO NOTHING");
    } else {
        sql.push_str(" ON CONFLICT (room_id) DO UPDATE SET ");
        let sets: Vec<String> = columns
            .iter()
            .map(|c| format!("{c} = excluded.{c}"))
            .collect();
        sql.push_str(&sets.join(", "));
    }
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        values,
    ))
    .await
    .map(|_| ())
}

/// `room_stats_earliest_token.token`.
pub async fn get_earliest_token_for_stats(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Option<i64>, DbErr> {
    let sql = "SELECT token FROM room_stats_earliest_token WHERE room_id = ?";
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(Some(row.try_get("", "token")?)),
    }
}

/// Write `room_stats_earliest_token.token` (upsert).
pub async fn set_earliest_token_for_stats(
    db: &impl ConnectionTrait,
    room_id: &str,
    token: i64,
) -> Result<(), DbErr> {
    let sql = "INSERT INTO room_stats_earliest_token (room_id, token) VALUES (?, ?) \
               ON CONFLICT (room_id) DO UPDATE SET token = excluded.token";
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        [v(room_id), Value::from(token)],
    ))
    .await
    .map(|_| ())
}

/// Take the stats fold's serialization point: a row lock on the global stats
/// cursor ([`STATS_CURSOR_KEY`]) inside the caller's transaction.
///
/// `docs/design/RESOLVED.md` `linearizer-and-locks`: a `worker_locks` lease is
/// advisory scheduling only — "a stolen lease can never commit a second
/// critical section because the section's own row lock / unique constraint /
/// CAS still holds". The room-stats fold's critical section is "read
/// `completed_delta_stream_id`, fold the window's deltas, apply the additive
/// upserts, advance the cursor"; this lock is its row lock, taken *before* the
/// guard read so two fold windows cannot compute+apply concurrently. It is
/// the same singleton row Synapse's `stats_incremental_position` advances in
/// `bulk_update_stats_delta` (`storage/databases/main/stats.py`), so folding
/// stays one-window-at-a-time exactly like the single `StatsHandler`.
///
/// The row is created on first use so the lock always has an anchor. On
/// SQLite the `FOR UPDATE` is omitted: the backend serialises write
/// transactions wholesale (`repo/persist.rs` `lock_rooms_for_update`).
pub async fn lock_stats_cursor_for_update(db: &impl ConnectionTrait) -> Result<(), DbErr> {
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        "INSERT INTO room_stats_earliest_token (room_id, token) VALUES (?, 0) \
         ON CONFLICT (room_id) DO NOTHING",
        [v(STATS_CURSOR_KEY)],
    ))
    .await?;
    let for_update = matches!(
        db.get_database_backend(),
        DatabaseBackend::Postgres | DatabaseBackend::MySql
    );
    let sql = if for_update {
        "SELECT 1 FROM room_stats_earliest_token WHERE room_id = ? FOR UPDATE"
    } else {
        "SELECT 1 FROM room_stats_earliest_token WHERE room_id = ?"
    };
    db.query_one_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        [v(STATS_CURSOR_KEY)],
    ))
    .await?;
    Ok(())
}

/// Read the whole `room_stats_current` row as `(current_state_events,
/// joined_members, invited_members, left_members, banned_members,
/// knocked_members, local_users_in_room, completed_delta_stream_id)`.
pub async fn get_room_stats_current(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Option<(i32, i32, i32, i32, i32, Option<i32>, i32, i64)>, DbErr> {
    let sql = "SELECT current_state_events, joined_members, invited_members, left_members, \
               banned_members, knocked_members, local_users_in_room, completed_delta_stream_id \
               FROM room_stats_current WHERE room_id = ?";
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(Some((
            row.try_get("", "current_state_events")?,
            row.try_get("", "joined_members")?,
            row.try_get("", "invited_members")?,
            row.try_get("", "left_members")?,
            row.try_get("", "banned_members")?,
            row.try_get("", "knocked_members")?,
            row.try_get("", "local_users_in_room")?,
            row.try_get("", "completed_delta_stream_id")?,
        ))),
    }
}

/// Single-room stats delta (Synapse `_update_stats_delta_txn`): the seven
/// counters are added to any existing row and the row is created at zero if
/// missing. `completed_delta_stream_id` is left untouched here because
/// [`StatsDelta`] does not carry one — use
/// [`update_stats_delta_with_stream_id`] for the background stats updater.
pub async fn update_stats_delta(
    db: &impl ConnectionTrait,
    room_id: &str,
    delta: &StatsDelta,
) -> Result<(), DbErr> {
    update_stats_delta_inner(db, room_id, delta, None).await
}

/// Single-room stats delta with an absolute `completed_delta_stream_id`
/// (Synapse `update_stats_delta` / `_update_stats_delta_txn`).
pub async fn update_stats_delta_with_stream_id(
    db: &impl ConnectionTrait,
    room_id: &str,
    delta: &StatsDelta,
    completed_delta_stream_id: i64,
) -> Result<(), DbErr> {
    update_stats_delta_inner(db, room_id, delta, Some(completed_delta_stream_id)).await
}

async fn update_stats_delta_inner(
    db: &impl ConnectionTrait,
    room_id: &str,
    delta: &StatsDelta,
    completed_delta_stream_id: Option<i64>,
) -> Result<(), DbErr> {
    let additive = |col: &str| format!("{col} = room_stats_current.{col} + excluded.{col}");
    let mut set_clause = vec![
        additive("current_state_events"),
        additive("joined_members"),
        additive("invited_members"),
        additive("left_members"),
        additive("banned_members"),
        additive("local_users_in_room"),
    ];
    // knocked_members is nullable: COALESCE so a NULL row accumulates.
    set_clause.push(
        "knocked_members = COALESCE(room_stats_current.knocked_members, 0) + excluded.knocked_members"
            .to_owned(),
    );
    let values = vec![
        v(room_id),
        Value::from(delta.current_state_events),
        Value::from(delta.joined_members),
        Value::from(delta.invited_members),
        Value::from(delta.left_members),
        Value::from(delta.banned_members),
        Value::from(delta.knocked_members),
        Value::from(delta.local_users_in_room),
        Value::from(completed_delta_stream_id.unwrap_or(0)),
    ];
    if completed_delta_stream_id.is_some() {
        set_clause
            .push("completed_delta_stream_id = excluded.completed_delta_stream_id".to_owned());
    }
    // CAS (RESOLVED.md `linearizer-and-locks`): a delta batch only applies if
    // it advances `completed_delta_stream_id`. The counters are additive and
    // non-idempotent, so a re-delivered or raced duplicate window must not
    // double-count — the row's own `completed_delta_stream_id` is the guard,
    // re-checked here inside whatever transaction the caller holds.
    let where_clause = if completed_delta_stream_id.is_some() {
        " WHERE room_stats_current.completed_delta_stream_id < excluded.completed_delta_stream_id"
    } else {
        ""
    };
    let sql = format!(
        "INSERT INTO room_stats_current (room_id, current_state_events, joined_members, invited_members, \
             left_members, banned_members, knocked_members, local_users_in_room, completed_delta_stream_id) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (room_id) DO UPDATE SET {}{}",
        set_clause.join(", "),
        where_clause
    );
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        values,
    ))
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// Membership: local_current_membership + room_memberships
// ---------------------------------------------------------------------------

/// Joined members of a room (Synapse `get_users_in_room`).
///
/// Synapse reads `current_state_events`; this port reads
/// `local_current_membership`, which on a homeserver with no federation holds
/// exactly the local half of that set (see `docs/design/schema-rooms.json`).
pub async fn get_users_in_room(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Vec<String>, DbErr> {
    get_members_of_membership(db, room_id, "join").await
}

/// Invited members for visibility / kick checks (Synapse
/// `get_invited_users_in_room`).
pub async fn get_invited_users_in_room(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Vec<String>, DbErr> {
    get_members_of_membership(db, room_id, "invite").await
}

async fn get_members_of_membership(
    db: &impl ConnectionTrait,
    room_id: &str,
    membership: &str,
) -> Result<Vec<String>, DbErr> {
    let sql = "SELECT user_id FROM local_current_membership WHERE room_id = ? AND membership = ? ORDER BY user_id";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id), v(membership)],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(row.try_get("", "user_id")?);
    }
    Ok(out)
}

/// Membership + display_name / avatar_url for one member
/// (Synapse `get_user_in_room_with_profile`).
///
/// The profile comes from the *current* membership event's `room_memberships`
/// row (Synapse joins `room_memberships` to `current_state_events`).
pub async fn get_user_in_room_with_profile(
    db: &impl ConnectionTrait,
    room_id: &str,
    user_id: &str,
) -> Result<Option<ProfileInfo>, DbErr> {
    let sql = "SELECT m.display_name, m.avatar_url FROM local_current_membership AS c \
               INNER JOIN room_memberships AS m ON m.event_id = c.event_id \
               WHERE c.room_id = ? AND c.user_id = ? AND c.membership = 'join'";
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id), v(user_id)],
        ))
        .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(Some(ProfileInfo {
            user_id: user_id.to_owned(),
            display_name: row.try_get("", "display_name")?,
            avatar_url: row.try_get("", "avatar_url")?,
        })),
    }
}

/// `GET /joined_members` and `/members`
/// (Synapse `get_users_in_room_with_profiles`).
pub async fn get_users_in_room_with_profiles(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Vec<ProfileInfo>, DbErr> {
    let rows = profiles_for_room(db, room_id, None, "join").await?;
    Ok(rows.into_iter().map(|(_, p)| p).collect())
}

/// Filtered member list (Synapse `get_subset_users_in_room_with_profiles`).
pub async fn get_subset_users_in_room_with_profiles(
    db: &impl ConnectionTrait,
    room_id: &str,
    user_ids: &[String],
) -> Result<Vec<ProfileInfo>, DbErr> {
    if user_ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = profiles_for_room(db, room_id, Some(user_ids), "join").await?;
    Ok(rows.into_iter().map(|(_, p)| p).collect())
}

async fn profiles_for_room(
    db: &impl ConnectionTrait,
    room_id: &str,
    user_ids: Option<&[String]>,
    membership: &str,
) -> Result<Vec<(String, ProfileInfo)>, DbErr> {
    let mut sql = String::from(
        "SELECT c.user_id, m.display_name, m.avatar_url FROM local_current_membership AS c \
         INNER JOIN room_memberships AS m ON m.event_id = c.event_id \
         WHERE c.room_id = ? AND c.membership = ?",
    );
    let mut args = vec![v(room_id), v(membership)];
    if let Some(user_ids) = user_ids {
        let (clause, id_args) = in_clause(" AND c.user_id IN (", user_ids);
        sql.push_str(&clause);
        args.extend(id_args);
    }
    sql.push_str(" ORDER BY c.user_id");
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(db.get_database_backend(), sql, args))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push((
            row.try_get("", "user_id")?,
            ProfileInfo {
                user_id: row.try_get("", "user_id")?,
                display_name: row.try_get("", "display_name")?,
                avatar_url: row.try_get("", "avatar_url")?,
            },
        ));
    }
    Ok(out)
}

/// Per-user member summary for getRoomSummary.
///
/// Returns a map keyed by `user_id` over every current local membership of the
/// room (Synapse's `get_room_summary` returns per-membership counts plus the
/// six hero candidates ordered by `event_stream_ordering`; counts live in
/// [`get_member_counts`] and the design's [`MemberSummary`] is one row per
/// user).
pub async fn get_room_summary(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<HashMap<String, MemberSummary>, DbErr> {
    let sql = "SELECT c.user_id, c.membership, m.display_name, m.avatar_url \
               FROM local_current_membership AS c \
               LEFT JOIN room_memberships AS m ON m.event_id = c.event_id \
               WHERE c.room_id = ?";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    let mut out = HashMap::new();
    for row in rows {
        let user_id: String = row.try_get("", "user_id")?;
        out.insert(
            user_id.clone(),
            MemberSummary {
                user_id,
                membership: row.try_get("", "membership")?,
                display_name: row.try_get("", "display_name")?,
                avatar_url: row.try_get("", "avatar_url")?,
            },
        );
    }
    Ok(out)
}

/// Joined/invited/left/banned/knocked counts keyed by membership string
/// (Synapse `_get_member_counts_txn`, live scan of
/// `local_current_membership`).
pub async fn get_member_counts(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<HashMap<String, i64>, DbErr> {
    let sql = "SELECT membership, COUNT(*) AS count FROM local_current_membership \
               WHERE room_id = ? GROUP BY membership";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    let mut out = HashMap::new();
    for row in rows {
        let membership: String = row.try_get("", "membership")?;
        out.insert(membership, row.try_get("", "count")?);
    }
    Ok(out)
}

/// Join-count for public rooms sorting
/// (Synapse `get_number_joined_users_in_room`).
pub async fn get_number_joined_users_in_room(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<i64, DbErr> {
    let sql = "SELECT COUNT(*) AS count FROM local_current_membership WHERE room_id = ? AND membership = 'join'";
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    Ok(row
        .map(|r| r.try_get("", "count"))
        .transpose()?
        .unwrap_or(0))
}

/// Invited room ids for a local user (Synapse
/// `get_invited_rooms_for_local_user`). Forgotten rooms are not filtered here
/// because a user cannot forget an invited room.
pub async fn get_invited_rooms_for_local_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<String>, DbErr> {
    let rows =
        get_rooms_for_local_user_where_membership_is(db, user_id, &[MembershipState::Invite])
            .await?;
    Ok(rows.into_iter().map(|(room_id, _, _)| room_id).collect())
}

/// Knock membership queries (Synapse `get_knocked_at_rooms_for_local_user`).
pub async fn get_knocked_at_rooms_for_local_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<String>, DbErr> {
    let rows = get_rooms_for_local_user_where_membership_is(db, user_id, &[MembershipState::Knock])
        .await?;
    Ok(rows.into_iter().map(|(room_id, _, _)| room_id).collect())
}

/// Invite payload for `/sync` and `/rooms/{id}/invite`.
///
/// `event_state` maps `(type, state_key)` to the stripped state event from the
/// invite event's `unsigned.invite_room_state` (what Synapse sends as
/// `rooms.invite.state`). The invite event body is read from the events
/// domain's `event_json` (a cross-domain read).
pub async fn get_invite_for_local_user_in_room(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
) -> Result<Option<InviteForUser>, DbErr> {
    let sql = "SELECT event_id FROM local_current_membership \
               WHERE user_id = ? AND room_id = ? AND membership = 'invite'";
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(user_id), v(room_id)],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let event_id: String = row.try_get("", "event_id")?;

    let mut event_state: BTreeMap<(String, String), serde_json::Value> = BTreeMap::new();
    let sql = "SELECT json FROM event_json WHERE event_id = ?";
    if let Some(row) = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(&event_id)],
        ))
        .await?
    {
        let json: String = row.try_get("", "json")?;
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&json)
            && let Some(stripped) = parsed
                .pointer("/unsigned/invite_room_state")
                .and_then(|s| s.as_array())
        {
            for entry in stripped {
                let event_type = entry
                    .get("type")
                    .and_then(|t| t.as_str())
                    .unwrap_or_default()
                    .to_owned();
                let state_key = entry
                    .get("state_key")
                    .and_then(|t| t.as_str())
                    .unwrap_or_default()
                    .to_owned();
                event_state.insert((event_type, state_key), entry.clone());
            }
        }
    }
    Ok(Some(InviteForUser {
        room_id: room_id.to_owned(),
        event_state,
    }))
}

/// Join/invite/leave/ban/knock room sets. Each entry is
/// `(room_id, stream_ordering, topological_ordering)` of the user's current
/// membership event in that room — the same field order as
/// [`shitpost_core::types::StoredEvent`]. Forgotten rooms are filtered out
/// unless every requested membership is `join` or `invite` (users cannot
/// forget joined/invited rooms), matching Synapse
/// `get_rooms_for_local_user_where_membership_is`.
pub async fn get_rooms_for_local_user_where_membership_is(
    db: &impl ConnectionTrait,
    user_id: &str,
    memberships: &[MembershipState],
) -> Result<Vec<(String, i64, i64)>, DbErr> {
    if memberships.is_empty() {
        return Ok(Vec::new());
    }
    let membership_strs: Vec<String> = memberships.iter().map(|m| m.as_str().to_owned()).collect();
    let mut sql = String::from(
        "SELECT c.room_id, COALESCE(c.event_stream_ordering, e.stream_ordering, 0) AS stream_ordering, \
                COALESCE(e.topological_ordering, 0) AS topological_ordering \
         FROM local_current_membership AS c \
         LEFT JOIN events AS e ON e.event_id = c.event_id \
         WHERE c.user_id = ?",
    );
    let mut args = vec![v(user_id)];
    let (clause, membership_args) = in_clause(" AND c.membership IN (", &membership_strs);
    sql.push_str(&clause);
    args.extend(membership_args);

    let rows = db
        .query_all_raw(crate::repo::sql_stmt(db.get_database_backend(), sql, args))
        .await?;
    let mut rooms_found: Vec<(String, i64, i64)> = Vec::with_capacity(rows.len());
    for row in rows {
        rooms_found.push((
            row.try_get("", "room_id")?,
            row.try_get("", "stream_ordering")?,
            row.try_get("", "topological_ordering")?,
        ));
    }

    let skip_forgotten = memberships
        .iter()
        .any(|m| !matches!(m, MembershipState::Join | MembershipState::Invite));
    if !skip_forgotten {
        return Ok(rooms_found);
    }
    let forgotten = get_forgotten_rooms_for_user(db, user_id).await?;
    Ok(rooms_found
        .into_iter()
        .filter(|(room_id, _, _)| !forgotten.contains(room_id))
        .collect())
}

/// Current local room members of a room (Synapse `get_local_users_in_room`).
pub async fn get_local_users_in_room(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Vec<String>, DbErr> {
    get_members_of_membership(db, room_id, "join").await
}

/// Local members and their membership state (Synapse
/// `get_local_users_related_to_room`) as `(user_id, membership)`.
pub async fn get_local_memberships_for_room(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Vec<(String, String)>, DbErr> {
    let sql = "SELECT user_id, membership FROM local_current_membership WHERE room_id = ? ORDER BY user_id";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push((row.try_get("", "user_id")?, row.try_get("", "membership")?));
    }
    Ok(out)
}

/// `(event_id, membership)` from `local_current_membership`
/// (Synapse returns `(membership, event_id)`; the design's tuple is
/// `(event_id, membership)`).
pub async fn get_local_current_membership_for_user_in_room(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
) -> Result<Option<(String, String)>, DbErr> {
    let sql = "SELECT event_id, membership FROM local_current_membership WHERE room_id = ? AND user_id = ?";
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id), v(user_id)],
        ))
        .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(Some((
            row.try_get("", "event_id")?,
            row.try_get("", "membership")?,
        ))),
    }
}

/// Is the local user currently joined? (Synapse `check_local_user_in_room`.)
pub async fn check_local_user_in_room(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
) -> Result<bool, DbErr> {
    Ok(matches!(
        get_local_current_membership_for_user_in_room(db, user_id, room_id).await?,
        Some((_, ref m)) if m == "join"
    ))
}

/// Users that share a joined room with `user_id`, excluding `user_id` itself
/// (leave/kick residual membership for device lists / presence).
///
/// Synapse's `get_users_server_still_shares_room_with` takes a *set* of users
/// and returns the subset still joined to any room; the design's signature
/// takes one user, so the port returns the co-occupants that predicate is
/// normally used to filter.
pub async fn get_users_server_still_shares_room_with(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<String>, DbErr> {
    let sql = "SELECT DISTINCT b.user_id FROM \
               (SELECT room_id FROM local_current_membership WHERE user_id = ? AND membership = 'join') AS a \
               INNER JOIN (SELECT room_id, user_id FROM local_current_membership WHERE membership = 'join') AS b \
               USING (room_id) WHERE b.user_id != ?";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(user_id), v(user_id)],
        ))
        .await?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.try_get("", "user_id")?);
    }
    Ok(out)
}

/// Rooms the user is currently banned from (Synapse
/// `get_rooms_user_currently_banned_from`).
pub async fn get_rooms_user_currently_banned_from(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<String>, DbErr> {
    let sql =
        "SELECT room_id FROM local_current_membership WHERE user_id = ? AND membership = 'ban'";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(user_id)],
        ))
        .await?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.try_get("", "room_id")?);
    }
    Ok(out)
}

/// `room_id -> membership` for a user (Synapse `get_memberships_for_user`).
pub async fn get_memberships_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<HashMap<String, String>, DbErr> {
    let sql = "SELECT room_id, membership FROM local_current_membership WHERE user_id = ?";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(user_id)],
        ))
        .await?;
    let mut out = HashMap::new();
    for row in rows {
        out.insert(row.try_get("", "room_id")?, row.try_get("", "membership")?);
    }
    Ok(out)
}

/// Joined rooms (the common membership query; Synapse `get_rooms_for_user`).
pub async fn get_rooms_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<HashSet<String>, DbErr> {
    let sql =
        "SELECT room_id FROM local_current_membership WHERE user_id = ? AND membership = 'join'";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(user_id)],
        ))
        .await?;
    let mut out = HashSet::new();
    for row in rows {
        out.insert(row.try_get("", "room_id")?);
    }
    Ok(out)
}

/// Batch membership lookup (Synapse `get_rooms_for_users`). Users with no
/// joined rooms map to an empty set.
pub async fn get_rooms_for_users(
    db: &impl ConnectionTrait,
    user_ids: &[String],
) -> Result<HashMap<String, HashSet<String>>, DbErr> {
    let mut out: HashMap<String, HashSet<String>> = user_ids
        .iter()
        .map(|u| (u.clone(), HashSet::new()))
        .collect();
    if user_ids.is_empty() {
        return Ok(out);
    }
    let mut sql = String::from(
        "SELECT user_id, room_id FROM local_current_membership WHERE membership = 'join'",
    );
    let (clause, args) = in_clause(" AND user_id IN (", user_ids);
    sql.push_str(&clause);
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(db.get_database_backend(), sql, args))
        .await?;
    for row in rows {
        let user_id: String = row.try_get("", "user_id")?;
        let room_id: String = row.try_get("", "room_id")?;
        out.entry(user_id).or_default().insert(room_id);
    }
    Ok(out)
}

/// Mutual-rooms / visibility predicate: both users joined to at least one
/// common room (Synapse `does_pair_of_users_share_a_room`).
pub async fn does_pair_of_users_share_a_room(
    db: &impl ConnectionTrait,
    user_id: &str,
    other_user_id: &str,
) -> Result<bool, DbErr> {
    share_a_room_inner(db, user_id, other_user_id, &["join"]).await
}

/// Share-a-room predicate (joined). The design collapsed Synapse's batch
/// `do_users_share_a_room` onto a pair, so this is
/// [`does_pair_of_users_share_a_room`].
pub async fn do_users_share_a_room(
    db: &impl ConnectionTrait,
    user_id: &str,
    other_user_id: &str,
) -> Result<bool, DbErr> {
    does_pair_of_users_share_a_room(db, user_id, other_user_id).await
}

/// Share-a-room predicate (joined or invited), for profile visibility
/// (Synapse `does_pair_of_users_share_a_room_joined_or_invited`).
pub async fn does_pair_of_users_share_a_room_joined_or_invited(
    db: &impl ConnectionTrait,
    user_id: &str,
    other_user_id: &str,
) -> Result<bool, DbErr> {
    share_a_room_inner(db, user_id, other_user_id, &["join", "invite"]).await
}

async fn share_a_room_inner(
    db: &impl ConnectionTrait,
    user_id: &str,
    other_user_id: &str,
    memberships: &[&str],
) -> Result<bool, DbErr> {
    let memberships: Vec<String> = memberships.iter().map(|m| (*m).to_owned()).collect();
    let mut sql = String::from(
        "SELECT 1 AS hit FROM \
         (SELECT room_id FROM local_current_membership WHERE user_id = ?",
    );
    let mut args = vec![v(user_id)];
    let (clause, m_args) = in_clause(" AND membership IN (", &memberships);
    sql.push_str(&clause);
    args.extend(m_args);
    sql.push_str(
        ") AS a INNER JOIN (SELECT room_id FROM local_current_membership WHERE user_id = ?",
    );
    args.push(v(other_user_id));
    let (clause, m_args) = in_clause(" AND membership IN (", &memberships);
    sql.push_str(&clause);
    args.extend(m_args);
    sql.push_str(") AS b USING (room_id) LIMIT 1");
    let row = db
        .query_one_raw(crate::repo::sql_stmt(db.get_database_backend(), sql, args))
        .await?;
    Ok(row.is_some())
}

/// User-directory / profile visibility: every user sharing a joined room with
/// `user_id` (Synapse `get_users_who_share_room_with_user`, which includes
/// `user_id` itself).
pub async fn get_users_who_share_room_with_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<String>, DbErr> {
    let sql = "SELECT DISTINCT b.user_id FROM \
               (SELECT room_id FROM local_current_membership WHERE user_id = ? AND membership = 'join') AS a \
               INNER JOIN (SELECT room_id, user_id FROM local_current_membership WHERE membership = 'join') AS b \
               USING (room_id)";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(user_id)],
        ))
        .await?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.try_get("", "user_id")?);
    }
    Ok(out)
}

/// Local subset of [`get_users_who_share_room_with_user`]. On a homeserver
/// with no federation every user is local, so this is the same set; the
/// predicate stays so callers do not have to filter by server name.
pub async fn get_local_users_who_share_room_with_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<String>, DbErr> {
    get_users_who_share_room_with_user(db, user_id).await
}

/// `GET /mutual_rooms`: rooms both users are joined to
/// (Synapse `get_mutual_rooms_between_users`).
pub async fn get_mutual_rooms_between_users(
    db: &impl ConnectionTrait,
    user_id: &str,
    other_user_id: &str,
) -> Result<Vec<String>, DbErr> {
    let sql = "SELECT a.room_id FROM \
               (SELECT room_id FROM local_current_membership WHERE user_id = ? AND membership = 'join') AS a \
               INNER JOIN (SELECT room_id FROM local_current_membership WHERE user_id = ? AND membership = 'join') AS b \
               USING (room_id) ORDER BY a.room_id";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(user_id), v(other_user_id)],
        ))
        .await?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.try_get("", "room_id")?);
    }
    Ok(out)
}

/// Has the user elected to discard history for the room? (Synapse
/// `did_forget`.) True when no membership row for `(user, room)` is still
/// marked `forgotten = 0` — including when there are no rows at all.
pub async fn did_forget(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
) -> Result<bool, DbErr> {
    let sql = "SELECT COUNT(*) AS count FROM room_memberships \
               WHERE user_id = ? AND room_id = ? AND COALESCE(forgotten, 0) = 0";
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(user_id), v(room_id)],
        ))
        .await?;
    let count: i64 = row
        .map(|r| r.try_get("", "count"))
        .transpose()?
        .unwrap_or(0);
    Ok(count == 0)
}

/// Rooms the user has forgotten (Synapse `get_forgotten_rooms_for_user`): a
/// room is forgotten when *every* membership row for that user and room has
/// `forgotten = 1`. Ported with the same two-step shape that rides the partial
/// `forgotten = 1` index in Synapse.
pub async fn get_forgotten_rooms_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<HashSet<String>, DbErr> {
    let sql = "SELECT room_id, (SELECT COUNT(*) FROM room_memberships \
               WHERE room_id = m.room_id AND user_id = m.user_id AND COALESCE(forgotten, 0) = 0) AS count \
               FROM room_memberships AS m WHERE user_id = ? AND forgotten = 1 \
               GROUP BY room_id, user_id";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(user_id)],
        ))
        .await?;
    let mut out = HashSet::new();
    for row in rows {
        let count: i64 = row.try_get("", "count")?;
        if count == 0 {
            out.insert(row.try_get("", "room_id")?);
        }
    }
    Ok(out)
}

/// `POST /rooms/{id}/forget`: mark every membership row for `(user, room)`
/// forgotten (Synapse `forget`). Idempotent.
pub async fn forget_room_for_user(
    db: &impl ConnectionTrait,
    user_id: &str,
    room_id: &str,
) -> Result<(), DbErr> {
    let sql = "UPDATE room_memberships SET forgotten = 1 WHERE user_id = ? AND room_id = ?";
    db.execute_raw(crate::repo::sql_stmt(
        db.get_database_backend(),
        sql,
        [v(user_id), v(room_id)],
    ))
    .await
    .map(|_| ())
}

/// Insert historical membership rows (Synapse `_store_room_members_txn`'s
/// `room_memberships` write). Duplicate `event_id`s are ignored so a
/// re-persist is a no-op.
pub async fn store_room_memberships_txn(
    txn: &DatabaseTransaction,
    rows: &[RoomMembershipRow],
) -> Result<(), DbErr> {
    for row in rows {
        let sql = "INSERT INTO room_memberships \
             (event_id, user_id, sender, room_id, membership, forgotten, display_name, avatar_url, event_stream_ordering) \
             VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?) ON CONFLICT (event_id) DO NOTHING";
        txn.execute_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            sql,
            [
                v(&row.event_id),
                v(&row.user_id),
                v(&row.sender),
                v(&row.room_id),
                v(&row.membership),
                opt_s(row.display_name.as_deref()),
                opt_s(row.avatar_url.as_deref()),
                Value::from(row.event_stream_ordering),
            ],
        ))
        .await?;
    }
    Ok(())
}

/// Upsert the current membership of one local user
/// (Synapse `_update_current_state_txn`'s `local_current_membership` write and
/// `_store_room_members_txn`'s out-of-band upsert).
pub async fn upsert_local_current_membership(
    txn: &DatabaseTransaction,
    room_id: &str,
    user_id: &str,
    event_id: &str,
    membership: &str,
    event_stream_ordering: Option<i64>,
) -> Result<(), DbErr> {
    let sql = "INSERT INTO local_current_membership \
         (room_id, user_id, event_id, membership, event_stream_ordering) VALUES (?, ?, ?, ?, ?) \
         ON CONFLICT (user_id, room_id) DO UPDATE SET \
         event_id = excluded.event_id, membership = excluded.membership, \
         event_stream_ordering = excluded.event_stream_ordering";
    txn.execute_raw(crate::repo::sql_stmt(
        txn.get_database_backend(),
        sql,
        [
            v(room_id),
            v(user_id),
            v(event_id),
            v(membership),
            Value::from(event_stream_ordering),
        ],
    ))
    .await
    .map(|_| ())
}

/// Drop the current-membership row for a local user (Synapse
/// `_update_current_state_txn` deletes before re-inserting). Idempotent.
pub async fn delete_local_current_membership(
    txn: &DatabaseTransaction,
    room_id: &str,
    user_id: &str,
) -> Result<(), DbErr> {
    let sql = "DELETE FROM local_current_membership WHERE room_id = ? AND user_id = ?";
    txn.execute_raw(crate::repo::sql_stmt(
        txn.get_database_backend(),
        sql,
        [v(room_id), v(user_id)],
    ))
    .await
    .map(|_| ())
}

/// Membership rows by membership-event id (Synapse
/// `get_membership_from_event_ids`) as `event_id -> (user_id, membership)`.
pub async fn get_memberships_for_event_ids(
    db: &impl ConnectionTrait,
    event_ids: &[String],
) -> Result<HashMap<String, (String, String)>, DbErr> {
    let mut out = HashMap::new();
    if event_ids.is_empty() {
        return Ok(out);
    }
    let mut sql = String::from("SELECT event_id, user_id, membership FROM room_memberships WHERE ");
    let (clause, args) = in_clause("event_id IN (", event_ids);
    sql.push_str(&clause);
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(db.get_database_backend(), sql, args))
        .await?;
    for row in rows {
        out.insert(
            row.try_get("", "event_id")?,
            (row.try_get("", "user_id")?, row.try_get("", "membership")?),
        );
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Room DAG: event_edges, forward extremities
// ---------------------------------------------------------------------------

/// Persist `event_edges` rows (Synapse `_handle_mult_prev_events`'s edge
/// write). Each tuple is `(event_id, prev_event_id, room_id, is_state)`;
/// duplicates are ignored (`ON CONFLICT DO NOTHING` on the unique pair).
pub async fn insert_event_edges(
    txn: &DatabaseTransaction,
    edges: &[(String, String, Option<String>, bool)],
) -> Result<(), DbErr> {
    for (event_id, prev_event_id, room_id, is_state) in edges {
        let sql = "INSERT INTO event_edges (event_id, prev_event_id, room_id, is_state) \
                   VALUES (?, ?, ?, ?) ON CONFLICT (event_id, prev_event_id) DO NOTHING";
        txn.execute_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            sql,
            [
                v(event_id),
                v(prev_event_id),
                opt_s(room_id.as_deref()),
                Value::from(*is_state),
            ],
        ))
        .await?;
    }
    Ok(())
}

/// Prev-event ids recorded for an event (walks `event_edges`).
pub async fn get_prev_events_for_event(
    db: &impl ConnectionTrait,
    event_id: &str,
) -> Result<Vec<String>, DbErr> {
    let sql = "SELECT prev_event_id FROM event_edges WHERE event_id = ? ORDER BY prev_event_id";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(event_id)],
        ))
        .await?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.try_get("", "prev_event_id")?);
    }
    Ok(out)
}

/// `event_forward_extremities` by room (Synapse
/// `get_forward_extremities_for_room`).
pub async fn get_forward_extremities_for_room(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Vec<String>, DbErr> {
    let sql = "SELECT event_id FROM event_forward_extremities WHERE room_id = ? ORDER BY event_id";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.try_get("", "event_id")?);
    }
    Ok(out)
}

/// Persist `event_prev_state` rows (MSC4242 state-DAG edges). Each tuple is
/// `(event_id, room_id, state_event_id)`; duplicates are ignored.
pub async fn insert_event_prev_state(
    txn: &DatabaseTransaction,
    edges: &[(String, String, String)],
) -> Result<(), DbErr> {
    for (event_id, room_id, state_event_id) in edges {
        let sql = "INSERT INTO event_prev_state (event_id, room_id, state_event_id) \
                   VALUES (?, ?, ?) \
                   ON CONFLICT (event_id, state_event_id) DO NOTHING";
        txn.execute_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            sql,
            [v(event_id), v(room_id), v(state_event_id)],
        ))
        .await?;
    }
    Ok(())
}

/// `prev_state_events` recorded for an event, ordered by event id.
pub async fn get_prev_state_events_for_event(
    db: &impl ConnectionTrait,
    event_id: &str,
) -> Result<Vec<String>, DbErr> {
    let sql =
        "SELECT state_event_id FROM event_prev_state WHERE event_id = ? ORDER BY state_event_id";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(event_id)],
        ))
        .await?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.try_get("", "state_event_id")?);
    }
    Ok(out)
}

/// The state DAG's forward extremities: state events no state event has
/// referenced. Used as `prev_state_events` for the next event.
pub async fn get_state_forward_extremities_for_room(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Vec<String>, DbErr> {
    let sql = "SELECT s.event_id FROM room_state_extremities AS s \
               INNER JOIN events AS e USING (event_id) \
               WHERE s.room_id = ? ORDER BY e.depth DESC LIMIT 20";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.try_get("", "event_id")?);
    }
    Ok(out)
}

/// Remove consumed state extremities and add a new state event.
pub async fn update_state_extremities(
    txn: &DatabaseTransaction,
    room_id: &str,
    consumed: &[String],
    added: Option<&str>,
) -> Result<(), DbErr> {
    for event_id in consumed {
        txn.execute_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            "DELETE FROM room_state_extremities WHERE room_id = ? AND event_id = ?",
            [v(room_id), v(event_id)],
        ))
        .await?;
    }
    if let Some(event_id) = added {
        txn.execute_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            "INSERT INTO room_state_extremities (room_id, event_id) VALUES (?, ?) \
             ON CONFLICT (room_id, event_id) DO NOTHING",
            [v(room_id), v(event_id)],
        ))
        .await?;
    }
    Ok(())
}

/// Replace a room's state extremities outright (used when a batch is the
/// whole new state tip set).
pub async fn replace_state_extremities(
    txn: &DatabaseTransaction,
    room_id: &str,
    new_extremities: &HashSet<String>,
) -> Result<(), DbErr> {
    txn.execute_raw(crate::repo::sql_stmt(
        txn.get_database_backend(),
        "DELETE FROM room_state_extremities WHERE room_id = ?",
        [v(room_id)],
    ))
    .await?;
    for event_id in new_extremities {
        txn.execute_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            "INSERT INTO room_state_extremities (room_id, event_id) VALUES (?, ?) \
             ON CONFLICT (room_id, event_id) DO NOTHING",
            [v(room_id), v(event_id)],
        ))
        .await?;
    }
    Ok(())
}

/// The `prev_events` of the next event to be created in this room: the 10
/// newest forward extremities by depth (Synapse
/// `get_prev_events_for_room`, event_federation.py:1451-1486).
pub async fn get_prev_events_for_room(
    db: &impl ConnectionTrait,
    room_id: &str,
) -> Result<Vec<String>, DbErr> {
    let sql = "SELECT e.event_id FROM event_forward_extremities AS f \
               INNER JOIN events AS e USING (event_id) \
               WHERE f.room_id = ? ORDER BY e.depth DESC LIMIT 10";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.try_get("", "event_id")?);
    }
    Ok(out)
}

/// Replace a room's tips and write `stream_ordering_to_exterm`
/// (Synapse `_update_forward_extremities_txn`).
///
/// Synapse passes `max_stream_order` explicitly (the batch's highest stream
/// ordering); the design's signature drops it, so it is derived here as the
/// highest `events.stream_ordering` among the new tips. Must run inside the
/// caller's persist transaction.
pub async fn update_forward_extremities(
    txn: &DatabaseTransaction,
    room_id: &str,
    new_extremities: &HashSet<String>,
) -> Result<(), DbErr> {
    txn.execute_raw(crate::repo::sql_stmt(
        txn.get_database_backend(),
        "DELETE FROM event_forward_extremities WHERE room_id = ?",
        [v(room_id)],
    ))
    .await?;
    for event_id in new_extremities {
        txn.execute_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            "INSERT INTO event_forward_extremities (event_id, room_id) VALUES (?, ?) \
             ON CONFLICT (event_id, room_id) DO NOTHING",
            [v(event_id), v(room_id)],
        ))
        .await?;
    }

    let mut max_stream_order: i64 = 0;
    if !new_extremities.is_empty() {
        let ids: Vec<String> = new_extremities.iter().cloned().collect();
        let mut sql =
            String::from("SELECT COALESCE(MAX(stream_ordering), 0) AS max_so FROM events WHERE ");
        let (clause, args) = in_clause("event_id IN (", &ids);
        sql.push_str(&clause);
        if let Some(row) = txn
            .query_one_raw(crate::repo::sql_stmt(txn.get_database_backend(), sql, args))
            .await?
        {
            max_stream_order = row.try_get("", "max_so")?;
        }
    }

    for event_id in new_extremities {
        let sql = "INSERT INTO stream_ordering_to_exterm (stream_ordering, room_id, event_id) \
                   VALUES (?, ?, ?) ON CONFLICT (stream_ordering, room_id, event_id) DO NOTHING";
        txn.execute_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            sql,
            [Value::from(max_stream_order), v(room_id), v(event_id)],
        ))
        .await?;
    }
    Ok(())
}

/// Room purge: drop the room's tips (Synapse `purge_events`'s extremity
/// delete). Returns the number of rows removed.
pub async fn delete_forward_extremities_for_room(
    txn: &DatabaseTransaction,
    room_id: &str,
) -> Result<u64, DbErr> {
    let result = txn
        .execute_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            "DELETE FROM event_forward_extremities WHERE room_id = ?",
            [v(room_id)],
        ))
        .await?;
    txn.execute_raw(crate::repo::sql_stmt(
        txn.get_database_backend(),
        "DELETE FROM room_state_extremities WHERE room_id = ?",
        [v(room_id)],
    ))
    .await?;
    Ok(result.rows_affected())
}

/// Drop a room's `stream_ordering_to_exterm` rows (purge helper).
pub async fn delete_stream_ordering_to_exterm_for_room(
    txn: &DatabaseTransaction,
    room_id: &str,
) -> Result<u64, DbErr> {
    let result = txn
        .execute_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            "DELETE FROM stream_ordering_to_exterm WHERE room_id = ?",
            [v(room_id)],
        ))
        .await?;
    Ok(result.rows_affected())
}

// ---------------------------------------------------------------------------
// event_auth + the auth-chain cover index
// ---------------------------------------------------------------------------

/// Persist `event_auth` rows during event persist (Synapse
/// `_persist_event_auth_chain_txn`). Each tuple is
/// `(event_id, room_id, auth_id)`. Duplicates are a no-op
/// (`ON CONFLICT DO NOTHING` on the `(event_id, auth_id)` key).
pub async fn insert_event_auth_edges(
    txn: &DatabaseTransaction,
    edges: &[(String, String, String)],
) -> Result<(), DbErr> {
    for (event_id, room_id, auth_id) in edges {
        // Synapse `_persist_event_auth_chain_txn` (events.py:1228-1241)
        // writes each value into its own column: keys are
        // ("event_id", "room_id", "auth_id") with values
        // (event.event_id, event.room_id, auth_id). The column list below is
        // (event_id, auth_id, room_id), so bind in that order — the tuple is
        // (event_id, room_id, auth_id) and a positional mix-up would store
        // the room id in `auth_id`.
        let sql = "INSERT INTO event_auth (event_id, auth_id, room_id) VALUES (?, ?, ?) \
                   ON CONFLICT (event_id, auth_id) DO NOTHING";
        txn.execute_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            sql,
            [v(event_id), v(auth_id), v(room_id)],
        ))
        .await?;
    }
    Ok(())
}

/// Raw auth-event ids of one event (walks `event_auth`).
pub async fn get_auth_event_ids_for_event(
    db: &impl ConnectionTrait,
    event_id: &str,
) -> Result<Vec<String>, DbErr> {
    let sql = "SELECT auth_id FROM event_auth WHERE event_id = ? ORDER BY auth_id";
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(event_id)],
        ))
        .await?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.try_get("", "auth_id")?);
    }
    Ok(out)
}

/// Allocate `n` fresh chain ids (Synapse's `event_chain_id_gen`, a plain
/// IdGenerator over the `event_auth_chain_id` sequence).
///
/// The portable substitution is `MAX(chain_id) + 1` inside the caller's
/// transaction; the UNIQUE `(chain_id, sequence_number)` constraint is the
/// concurrency backstop (a racing allocator loses and the caller retries).
/// On PostgreSQL a deployment may create the `event_auth_chain_id` sequence
/// (see `migrations/0400_rooms.sql`); the MAX form is used everywhere so the
/// same code runs on SQLite.
async fn allocate_chain_ids(db: &impl ConnectionTrait, n: usize) -> Result<Vec<i64>, DbErr> {
    if n == 0 {
        return Ok(Vec::new());
    }
    let row = db
        .query_one_raw(Statement::from_string(
            db.get_database_backend(),
            "SELECT COALESCE(MAX(chain_id), 0) AS max_chain FROM event_auth_chains",
        ))
        .await?;
    let max_chain: i64 = row
        .map(|r| r.try_get("", "max_chain"))
        .transpose()?
        .unwrap_or(0);
    Ok((1..=n as i64).map(|i| max_chain + i).collect())
}

/// Fetch chain ids and sequence numbers for events
/// (`event_auth_chains`), keeping only the ones present.
async fn fetch_chain_info(
    db: &impl ConnectionTrait,
    event_ids: &HashSet<String>,
) -> Result<HashMap<String, (i64, i64)>, DbErr> {
    let mut out = HashMap::new();
    if event_ids.is_empty() {
        return Ok(out);
    }
    let ids: Vec<String> = event_ids.iter().cloned().collect();
    let mut sql =
        String::from("SELECT event_id, chain_id, sequence_number FROM event_auth_chains WHERE ");
    let (clause, args) = in_clause("event_id IN (", &ids);
    sql.push_str(&clause);
    let rows = db
        .query_all_raw(crate::repo::sql_stmt(db.get_database_backend(), sql, args))
        .await?;
    for row in rows {
        out.insert(
            row.try_get("", "event_id")?,
            (
                row.try_get("", "chain_id")?,
                row.try_get("", "sequence_number")?,
            ),
        );
    }
    Ok(out)
}

/// Fetch every chain link reachable (backwards) from `chains_to_fetch`
/// (Synapse `EventFederationStore._get_chain_links`). Returns a map from
/// origin chain id to its outgoing `(origin_seq, target_chain, target_seq)`
/// links.
async fn get_chain_links(
    db: &impl ConnectionTrait,
    mut chains_to_fetch: HashSet<i64>,
) -> Result<HashMap<i64, Vec<(i64, i64, i64)>>, DbErr> {
    let mut all_links: HashMap<i64, Vec<(i64, i64, i64)>> = HashMap::new();
    while !chains_to_fetch.is_empty() {
        let batch: Vec<i64> = chains_to_fetch.iter().copied().take(1000).collect();
        for id in &batch {
            chains_to_fetch.remove(id);
        }
        let mut placeholders = String::from("(");
        let mut args: Vec<Value> = Vec::new();
        for (i, id) in batch.iter().enumerate() {
            if i > 0 {
                placeholders.push_str(", ");
            }
            placeholders.push('?');
            args.push(Value::from(*id));
        }
        placeholders.push(')');
        // Recursive walk to every chain reachable from the batch, then all
        // links out of those chains (Synapse's CTE).
        let sql = format!(
            "WITH RECURSIVE links(chain_id) AS ( \
                 SELECT DISTINCT origin_chain_id FROM event_auth_chain_links WHERE origin_chain_id IN {placeholders} \
                 UNION \
                 SELECT target_chain_id FROM event_auth_chain_links \
                 INNER JOIN links ON chain_id = origin_chain_id \
             ) \
             SELECT origin_chain_id, origin_sequence_number, target_chain_id, target_sequence_number \
             FROM links INNER JOIN event_auth_chain_links ON chain_id = origin_chain_id",
            placeholders = placeholders
        );
        let rows = db
            .query_all_raw(crate::repo::sql_stmt(db.get_database_backend(), sql, args))
            .await?;
        for row in rows {
            let origin: i64 = row.try_get("", "origin_chain_id")?;
            let target_chain: i64 = row.try_get("", "target_chain_id")?;
            all_links.entry(origin).or_default().push((
                row.try_get("", "origin_sequence_number")?,
                target_chain,
                row.try_get("", "target_sequence_number")?,
            ));
            chains_to_fetch.remove(&target_chain);
        }
    }
    Ok(all_links)
}

/// Calculate the chain cover index for the given state events (Synapse
/// `calculate_chain_cover_index_for_events`), WITHOUT persisting it.
///
/// Returns, for every event that needs one, its `(chain_id, sequence_number)`
/// and the chain links it introduces. Call [`persist_chain_cover_index`] to
/// write the result. Only state events need chain cover; non-state events are
/// ignored. Events that already have a chain id are ignored.
pub async fn calculate_chain_cover_index_for_events(
    txn: &DatabaseTransaction,
    room_id: &str,
    events: &[ChainCoverInput],
) -> Result<HashMap<String, NewChainLinks>, DbErr> {
    // Legacy rooms without a cover index are not filled (Synapse checks
    // rooms.has_auth_chain_index here).
    let sql = "SELECT has_auth_chain_index FROM rooms WHERE room_id = ?";
    if let Some(row) = txn
        .query_one_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            sql,
            [v(room_id)],
        ))
        .await?
    {
        let has_index: Option<bool> = row.try_get("", "has_auth_chain_index")?;
        if has_index == Some(false) {
            return Ok(HashMap::new());
        }
    }

    // Event id -> (type, state_key) and event id -> auth ids for the batch.
    let mut event_to_types: HashMap<String, (String, String)> = HashMap::new();
    let mut event_to_auth_chain: HashMap<String, Vec<String>> = HashMap::new();
    let mut events_to_calc: HashSet<String> = HashSet::new();
    for event in events {
        if event.state_key.is_empty() && event.event_type.is_empty() {
            continue;
        }
        event_to_types.insert(
            event.event_id.clone(),
            (event.event_type.clone(), event.state_key.clone()),
        );
        event_to_auth_chain.insert(event.event_id.clone(), event.auth_event_ids.clone());
        events_to_calc.insert(event.event_id.clone());
    }

    // Drop events that already have a chain id.
    let already = fetch_chain_info(txn, &events_to_calc).await?;
    events_to_calc.retain(|id| !already.contains_key(id));
    if events_to_calc.is_empty() {
        return Ok(HashMap::new());
    }

    let mut chain_map: HashMap<String, (i64, i64)> = already;

    // Resolve chain info for the batch's auth events, pulling in any auth
    // event that has not been indexed yet (Synapse's out-of-band loop; without
    // `event_auth_chain_to_calculate` this only fires when an auth event was
    // persisted without a cover, which the local persist path never does).
    let mut missing: HashSet<String> = HashSet::new();
    for auth_ids in event_to_auth_chain.values() {
        for auth_id in auth_ids {
            if !events_to_calc.contains(auth_id) && !chain_map.contains_key(auth_id) {
                missing.insert(auth_id.clone());
            }
        }
    }
    while !missing.is_empty() {
        let ids: Vec<String> = missing.iter().cloned().collect();
        missing.clear();
        let mut sql = String::from(
            "SELECT e.event_id, e.type, e.state_key, c.chain_id, c.sequence_number \
             FROM events AS e LEFT JOIN event_auth_chains AS c ON c.event_id = e.event_id WHERE ",
        );
        let (clause, args) = in_clause("e.event_id IN (", &ids);
        sql.push_str(&clause);
        let rows = txn
            .query_all_raw(crate::repo::sql_stmt(txn.get_database_backend(), sql, args))
            .await?;
        for row in rows {
            let event_id: String = row.try_get("", "event_id")?;
            let event_type: String = row.try_get("", "type")?;
            let state_key: Option<String> = row.try_get("", "state_key")?;
            let chain_id: Option<i64> = row.try_get("", "chain_id")?;
            let sequence_number: Option<i64> = row.try_get("", "sequence_number")?;
            event_to_types
                .entry(event_id.clone())
                .or_insert((event_type, state_key.unwrap_or_default()));
            if let (Some(chain_id), Some(sequence_number)) = (chain_id, sequence_number) {
                chain_map.insert(event_id, (chain_id, sequence_number));
            } else {
                // Not indexed: calculate for it too.
                events_to_calc.insert(event_id.clone());
                let auth_ids = get_auth_event_ids_for_event(txn, &event_id).await?;
                event_to_auth_chain
                    .entry(event_id.clone())
                    .or_insert(auth_ids.clone());
                for auth_id in auth_ids {
                    if !event_to_types.contains_key(&auth_id) && !chain_map.contains_key(&auth_id) {
                        missing.insert(auth_id);
                    }
                }
            }
        }
    }

    // Any event we cannot resolve chain info for (its auth events are unknown,
    // e.g. a federation seam) is dropped from the calculation set.
    let unresolved: Vec<String> = events_to_calc
        .iter()
        .filter(|id| {
            event_to_auth_chain
                .get(*id)
                .map(|auths| {
                    auths
                        .iter()
                        .any(|a| !chain_map.contains_key(a) && !events_to_calc.contains(a))
                })
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    for id in unresolved {
        events_to_calc.remove(&id);
    }
    if events_to_calc.is_empty() {
        return Ok(HashMap::new());
    }

    let new_chain_tuples = allocate_chain_ids_for_events(
        txn,
        &events_to_calc,
        &event_to_types,
        &event_to_auth_chain,
        &mut chain_map,
    )
    .await?;

    // New links between chains caused by the new events (Synapse steps 1-2).
    let mut chain_links = LinkMap::default();
    let referenced_chains: HashSet<i64> = chain_map.values().map(|(c, _)| *c).collect();
    for (origin, links) in get_chain_links(txn, referenced_chains).await? {
        for (origin_seq, target_chain, target_seq) in links {
            chain_links.add_link((origin, origin_seq), (target_chain, target_seq), false);
        }
    }

    let mut to_return: HashMap<String, NewChainLinks> = new_chain_tuples
        .iter()
        .map(|(event_id, (chain_id, sequence_number))| {
            (
                event_id.clone(),
                NewChainLinks {
                    chain_id: *chain_id,
                    sequence_number: *sequence_number,
                    links: Vec::new(),
                },
            )
        })
        .collect();

    for event_id in sorted_topologically(events_to_calc.clone(), &event_to_auth_chain) {
        let Some((chain_id, sequence_number)) = chain_map.get(&event_id).copied() else {
            continue;
        };
        // Drop auth events reachable through other auth events, and those on
        // the same chain.
        let mut reduction: Vec<String> = event_to_auth_chain
            .get(&event_id)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|a_id| {
                chain_map
                    .get(a_id)
                    .map(|(c, _)| *c != chain_id)
                    .unwrap_or(false)
            })
            .collect();
        let auth_ids: Vec<String> = event_to_auth_chain
            .get(&event_id)
            .cloned()
            .unwrap_or_default();
        for start_auth_id in &auth_ids {
            for end_auth_id in &auth_ids {
                if start_auth_id == end_auth_id {
                    continue;
                }
                let (Some(start), Some(end)) =
                    (chain_map.get(start_auth_id), chain_map.get(end_auth_id))
                else {
                    continue;
                };
                if chain_links.exists_path_from(*start, *end) {
                    reduction.retain(|a| a != end_auth_id);
                }
            }
        }
        for auth_id in reduction {
            let Some((auth_chain_id, auth_sequence_number)) = chain_map.get(&auth_id).copied()
            else {
                continue;
            };
            if let Some(entry) = to_return.get_mut(&event_id) {
                entry.links.push((auth_chain_id, auth_sequence_number));
            }
            chain_links.add_link(
                (chain_id, sequence_number),
                (auth_chain_id, auth_sequence_number),
                true,
            );
        }
    }

    Ok(to_return)
}

/// Synapse `_allocate_chain_ids`: give each event in `events_to_calc` a chain
/// id / sequence number, inheriting from an auth event with the same
/// `(type, state_key)` when the next sequence number is free, and starting a
/// new chain otherwise.
async fn allocate_chain_ids_for_events(
    txn: &DatabaseTransaction,
    events_to_calc: &HashSet<String>,
    event_to_types: &HashMap<String, (String, String)>,
    event_to_auth_chain: &HashMap<String, Vec<String>>,
    chain_map: &mut HashMap<String, (i64, i64)>,
) -> Result<HashMap<String, (i64, i64)>, DbErr> {
    // Tree of (event, inheriting auth event) in topological order.
    let mut tree: Vec<(String, Option<String>)> = Vec::new();
    let mut existing_chains: HashSet<i64> = HashSet::new();
    for event_id in sorted_topologically(events_to_calc.clone(), event_to_auth_chain) {
        let mut inherited = None;
        for auth_id in event_to_auth_chain
            .get(&event_id)
            .cloned()
            .unwrap_or_default()
        {
            if event_to_types.get(&event_id) == event_to_types.get(&auth_id) {
                if let Some((chain_id, _)) = chain_map.get(&auth_id) {
                    existing_chains.insert(*chain_id);
                }
                inherited = Some(auth_id);
                break;
            }
        }
        tree.push((event_id, inherited));
    }

    // Max sequence number already taken per referenced chain.
    let mut chain_to_max_seq_no: HashMap<i64, i64> = HashMap::new();
    if !existing_chains.is_empty() {
        let ids: Vec<String> = Vec::new();
        let _ = ids;
        let mut placeholders = String::from("(");
        let mut args: Vec<Value> = Vec::new();
        for (i, chain_id) in existing_chains.iter().enumerate() {
            if i > 0 {
                placeholders.push_str(", ");
            }
            placeholders.push('?');
            args.push(Value::from(*chain_id));
        }
        placeholders.push(')');
        let sql = format!(
            "SELECT chain_id, MAX(sequence_number) AS max_seq FROM event_auth_chains \
             WHERE chain_id IN {placeholders} GROUP BY chain_id",
            placeholders = placeholders
        );
        let rows = txn
            .query_all_raw(crate::repo::sql_stmt(txn.get_database_backend(), sql, args))
            .await?;
        for row in rows {
            chain_to_max_seq_no.insert(row.try_get("", "chain_id")?, row.try_get("", "max_seq")?);
        }
    }

    // Allocate. A temporary negative chain id stands in for a new chain until
    // the real ids are generated in one batch.
    let mut unallocated: Vec<i64> = Vec::new();
    let mut temp_to_real: HashMap<i64, i64> = HashMap::new();
    let mut new_chain_tuples: HashMap<String, (i64, i64)> = HashMap::new();
    for (event_id, auth_event_id) in tree {
        let existing_chain_id = match auth_event_id {
            Some(auth_id) => new_chain_tuples
                .get(&auth_id)
                .copied()
                .or_else(|| chain_map.get(&auth_id).copied()),
            None => None,
        };
        let mut new_chain_tuple: Option<(i64, i64)> = None;
        if let Some((candidate_chain, candidate_seq)) = existing_chain_id {
            let proposed_seq = candidate_seq + 1;
            let taken = chain_to_max_seq_no
                .get(&candidate_chain)
                .copied()
                .unwrap_or(0);
            if taken < proposed_seq {
                new_chain_tuple = Some((candidate_chain, proposed_seq));
            }
        }
        let tuple = match new_chain_tuple {
            Some(tuple) => tuple,
            None => {
                let temp = -(unallocated.len() as i64) - 1;
                unallocated.push(temp);
                (temp, 1)
            }
        };
        chain_to_max_seq_no.insert(tuple.0, tuple.1);
        new_chain_tuples.insert(event_id, tuple);
    }

    let real_ids = allocate_chain_ids(txn, unallocated.len()).await?;
    for (temp, real) in unallocated.into_iter().zip(real_ids) {
        temp_to_real.insert(temp, real);
    }
    let mut out = HashMap::with_capacity(new_chain_tuples.len());
    for (event_id, (chain_id, seq)) in new_chain_tuples {
        let real = temp_to_real.get(&chain_id).copied().unwrap_or(chain_id);
        chain_map.insert(event_id.clone(), (real, seq));
        out.insert(event_id, (real, seq));
    }
    Ok(out)
}

/// Write the chain cover index rows produced by
/// [`calculate_chain_cover_index_for_events`] (Synapse
/// `_persist_chain_cover_index`).
pub async fn persist_chain_cover_index(
    txn: &DatabaseTransaction,
    new_event_links: &HashMap<String, NewChainLinks>,
) -> Result<(), DbErr> {
    for (event_id, links) in new_event_links {
        let sql = "INSERT INTO event_auth_chains (event_id, chain_id, sequence_number) VALUES (?, ?, ?) \
                   ON CONFLICT (event_id) DO NOTHING";
        txn.execute_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            sql,
            [
                v(event_id),
                Value::from(links.chain_id),
                Value::from(links.sequence_number),
            ],
        ))
        .await?;
        for (target_chain_id, target_sequence_number) in &links.links {
            let sql = "INSERT INTO event_auth_chain_links \
                 (origin_chain_id, origin_sequence_number, target_chain_id, target_sequence_number) \
                 VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING";
            txn.execute_raw(crate::repo::sql_stmt(
                txn.get_database_backend(),
                sql,
                [
                    Value::from(links.chain_id),
                    Value::from(links.sequence_number),
                    Value::from(*target_chain_id),
                    Value::from(*target_sequence_number),
                ],
            ))
            .await?;
        }
    }
    Ok(())
}

/// Maintain `event_auth_chains` + `event_auth_chain_links` for one event
/// (Synapse `_add_chain_cover_index`), resolving the event's `(type,
/// state_key)` from the events domain's `events` row (a cross-domain read; the
/// events row is written before the chain cover in the persist transaction).
///
/// Callers that already have the event's type and state_key should prefer
/// [`calculate_chain_cover_index_for_events`] + [`persist_chain_cover_index`].
pub async fn insert_auth_chain_cover(
    txn: &DatabaseTransaction,
    room_id: &str,
    event_id: &str,
    auth_event_ids: &[String],
) -> Result<(), DbErr> {
    let sql = "SELECT type, state_key FROM events WHERE event_id = ?";
    let (event_type, state_key) = match txn
        .query_one_raw(crate::repo::sql_stmt(
            txn.get_database_backend(),
            sql,
            [v(event_id)],
        ))
        .await?
    {
        Some(row) => (
            row.try_get("", "type")?,
            row.try_get::<Option<String>>("", "state_key")?
                .unwrap_or_default(),
        ),
        // No events row (not yet persisted, or a seam): use a per-event
        // synthetic type/state_key so the event starts a fresh chain instead
        // of inheriting the wrong one.
        None => (String::from("m.room.member"), event_id.to_owned()),
    };
    let inputs = [ChainCoverInput {
        event_id: event_id.to_owned(),
        event_type,
        state_key,
        auth_event_ids: auth_event_ids.to_vec(),
    }];
    let links = calculate_chain_cover_index_for_events(txn, room_id, &inputs).await?;
    persist_chain_cover_index(txn, &links).await
}

/// Walk `event_auth` (the cover index when present) and return the auth chain
/// of `event_ids` (Synapse `get_auth_chain_ids`). `include_given` controls
/// whether the input events themselves are part of the result.
pub async fn get_auth_chain(
    db: &impl ConnectionTrait,
    event_ids: &[String],
    include_given: bool,
) -> Result<HashSet<String>, DbErr> {
    if event_ids.is_empty() {
        return Ok(HashSet::new());
    }
    let mut initial: HashSet<String> = event_ids.iter().cloned().collect();
    // Cover-index walk.
    let chain_info = fetch_chain_info(db, &initial).await?;
    if chain_info.len() == initial.len() {
        let mut event_chains: HashMap<i64, i64> = HashMap::new();
        for (chain_id, seq) in chain_info.values() {
            let e = event_chains.entry(*chain_id).or_insert(0);
            if *seq > *e {
                *e = *seq;
            }
        }
        let mut chains: HashMap<i64, i64> = HashMap::new();
        let links = get_chain_links(db, event_chains.keys().copied().collect()).await?;
        for (chain_id, start) in &event_chains {
            materialize_backwards((*chain_id, *start), &links, &mut chains);
        }
        for (chain_id, seq_no) in &event_chains {
            if *seq_no == 1 {
                continue;
            }
            let e = chains.entry(*chain_id).or_insert(0);
            if *seq_no - 1 > *e {
                *e = *seq_no - 1;
            }
        }
        let mut results: HashSet<String> = if include_given {
            initial.clone()
        } else {
            HashSet::new()
        };
        for (chain_id, max_seq) in chains {
            let rows = db
                .query_all_raw(crate::repo::sql_stmt(
                    db.get_database_backend(),
                    "SELECT event_id FROM event_auth_chains WHERE chain_id = ? AND sequence_number <= ?",
                    [Value::from(chain_id), Value::from(max_seq)],
                ))
                .await?;
            for row in rows {
                results.insert(row.try_get("", "event_id")?);
            }
        }
        return Ok(results);
    }

    // Fallback: plain BFS over event_auth (Synapse `_get_auth_chain_ids_txn`).
    let mut results: HashSet<String> = if include_given {
        initial.clone()
    } else {
        HashSet::new()
    };
    let mut front: HashSet<String> = std::mem::take(&mut initial);
    while !front.is_empty() {
        let ids: Vec<String> = front.iter().cloned().collect();
        front.clear();
        let mut sql = String::from("SELECT event_id, auth_id FROM event_auth WHERE ");
        let (clause, args) = in_clause("event_id IN (", &ids);
        sql.push_str(&clause);
        let rows = db
            .query_all_raw(crate::repo::sql_stmt(db.get_database_backend(), sql, args))
            .await?;
        for row in rows {
            let auth_id: String = row.try_get("", "auth_id")?;
            if !results.contains(&auth_id) {
                front.insert(auth_id.clone());
                results.insert(auth_id);
            }
        }
    }
    Ok(results)
}

/// Auth-chain difference for room-version 6+ state resolution (Synapse
/// `get_auth_chain_difference`).
///
/// `state_sets` are full state maps (`(type, state_key) -> event_id`), one per
/// state set; the result is the set of event ids in the auth chains of the
/// sets that are not in *every* set's auth chain. Uses the chain cover index
/// when every input event is indexed, falling back to a per-set auth-chain
/// walk (Synapse's tandem BFS computes the same set).
pub async fn get_auth_chain_difference(
    db: &impl ConnectionTrait,
    state_sets: &[HashMap<(EventType, String), String>],
) -> Result<HashSet<String>, DbErr> {
    if state_sets.is_empty() {
        return Ok(HashSet::new());
    }
    let mut sets: Vec<HashSet<String>> = Vec::with_capacity(state_sets.len());
    for state in state_sets {
        sets.push(state.values().cloned().collect());
    }
    let initial: HashSet<String> = sets.iter().flatten().cloned().collect();
    let chain_info = fetch_chain_info(db, &initial).await?;
    if chain_info.len() != initial.len() {
        // Fallback: full auth chain per set, union minus intersection.
        let mut chains: Vec<HashSet<String>> = Vec::with_capacity(sets.len());
        for set in &sets {
            let ids: Vec<String> = set.iter().cloned().collect();
            chains.push(get_auth_chain(db, &ids, true).await?);
        }
        let mut union: HashSet<String> = HashSet::new();
        for chain in &chains {
            union.extend(chain.iter().cloned());
        }
        let mut intersection = chains[0].clone();
        for chain in chains.iter().skip(1) {
            intersection = intersection.intersection(chain).cloned().collect();
        }
        return Ok(union.difference(&intersection).cloned().collect());
    }

    // Cover-index algorithm (Synapse
    // `_get_auth_chain_difference_using_cover_index_txn`).
    let mut chain_to_event: HashMap<i64, HashMap<i64, String>> = HashMap::new();
    let mut seen_chains: HashSet<i64> = HashSet::new();
    for (event_id, (chain_id, seq)) in &chain_info {
        seen_chains.insert(*chain_id);
        chain_to_event
            .entry(*chain_id)
            .or_default()
            .insert(*seq, event_id.clone());
    }

    let mut set_to_chain: Vec<HashMap<i64, i64>> = Vec::with_capacity(sets.len());
    for set in &sets {
        let mut chains: HashMap<i64, i64> = HashMap::new();
        for event_id in set {
            if let Some((chain_id, seq)) = chain_info.get(event_id) {
                let e = chains.entry(*chain_id).or_insert(0);
                if *seq > *e {
                    *e = *seq;
                }
            }
        }
        set_to_chain.push(chains);
    }

    let mut auth_difference: HashSet<String> = HashSet::new();
    // Walk every chain link once per state set (Synapse walks the link map in
    // batches and materialises each batch into every state set).
    let links_by_chain: HashMap<i64, Vec<(i64, i64, i64)>> =
        get_chain_links(db, seen_chains.clone()).await?;
    for chains in set_to_chain.iter_mut() {
        for (chain_id, start) in chains.clone() {
            materialize_backwards((chain_id, start), &links_by_chain, chains);
        }
    }

    // Gaps: sequence numbers reachable from some set but not all.
    let mut gap_ranges: Vec<(i64, i64, i64)> = Vec::new(); // (chain_id, min_seq, max_seq)
    for chain_id in &seen_chains {
        let min_seq = set_to_chain
            .iter()
            .map(|c| c.get(chain_id).copied().unwrap_or(0))
            .min()
            .unwrap_or(0);
        let max_seq = set_to_chain
            .iter()
            .map(|c| c.get(chain_id).copied().unwrap_or(0))
            .max()
            .unwrap_or(0);
        if min_seq < max_seq {
            for seq in (min_seq + 1)..=max_seq {
                if let Some(event_id) = chain_to_event
                    .get(chain_id)
                    .and_then(|m| m.get(&seq))
                    .cloned()
                {
                    auth_difference.insert(event_id);
                } else {
                    gap_ranges.push((*chain_id, min_seq, max_seq));
                    break;
                }
            }
        }
    }
    // Fill the remaining gaps from the table.
    for (chain_id, min_seq, max_seq) in gap_ranges {
        let rows = db
            .query_all_raw(crate::repo::sql_stmt(
                db.get_database_backend(),
                "SELECT event_id FROM event_auth_chains \
                 WHERE chain_id = ? AND ? < sequence_number AND sequence_number <= ?",
                [
                    Value::from(chain_id),
                    Value::from(min_seq),
                    Value::from(max_seq),
                ],
            ))
            .await?;
        for row in rows {
            auth_difference.insert(row.try_get("", "event_id")?);
        }
    }
    Ok(auth_difference)
}

// ---------------------------------------------------------------------------
// event -> state group (the table is state-domain; the design's repos list
// puts the lookups here and persist calls the upsert)
// ---------------------------------------------------------------------------

/// `event_to_state_groups` lookup used by state res and context
/// (Synapse `get_state_group_for_event`).
pub async fn get_state_group_for_event(
    db: &impl ConnectionTrait,
    event_id: &str,
) -> Result<Option<i64>, DbErr> {
    let sql = "SELECT state_group FROM event_to_state_groups WHERE event_id = ?";
    let row = db
        .query_one_raw(crate::repo::sql_stmt(
            db.get_database_backend(),
            sql,
            [v(event_id)],
        ))
        .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(Some(row.try_get("", "state_group")?)),
    }
}

/// Persist the event -> state group mapping (Synapse `_store_event_state_mappings_txn`'s
/// `event_to_state_groups` write).
///
/// The reconciled design gives `event_to_state_groups` to the state domain
/// (`docs/design/placement.json` placement_notes); this function stays here
/// because `docs/design/schema-rooms.json` lists it as a rooms repo and the
/// scaffold places it in this module. It is a plain upsert — `state` domain
/// callers should prefer their own wrapper if one exists.
pub async fn upsert_event_to_state_group(
    txn: &DatabaseTransaction,
    event_id: &str,
    state_group: i64,
) -> Result<(), DbErr> {
    let sql = "INSERT INTO event_to_state_groups (event_id, state_group) VALUES (?, ?) \
               ON CONFLICT (event_id) DO UPDATE SET state_group = excluded.state_group";
    txn.execute_raw(crate::repo::sql_stmt(
        txn.get_database_backend(),
        sql,
        [v(event_id), Value::from(state_group)],
    ))
    .await
    .map(|_| ())
}

/// Batch `room_stats_current` counter updates (Synapse `bulk_update_stats_delta`).
pub async fn bulk_update_stats_delta(
    db: &impl ConnectionTrait,
    updates: &[StatsDeltaEntry],
) -> Result<(), DbErr> {
    for entry in updates {
        update_stats_delta_with_stream_id(
            db,
            &entry.room_id,
            &entry.delta,
            entry.completed_delta_stream_id,
        )
        .await?;
    }
    Ok(())
}
// ---------------------------------------------------------------------------
// Tests: SQLite in-memory round-trips of every write/read pair.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection, TransactionTrait};

    /// Strip `--` line comments and split on `;` (same helper as the other
    /// domain suites).
    fn split_sql(sql: &str) -> Vec<String> {
        let mut stripped = String::new();
        for line in sql.lines() {
            match line.find("--") {
                Some(idx) => stripped.push_str(&line[..idx]),
                None => stripped.push_str(line),
            }
            stripped.push('\n');
        }
        stripped
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// In-memory SQLite (one connection so every statement shares the same
    /// scratch database) with the rooms migration applied plus minimal fixtures
    /// for the cross-domain tables these queries read (`events`, `event_json`,
    /// `current_state_events`).
    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        for statement in split_sql(include_str!("../migrations/0400_rooms.sql")) {
            db.execute_unprepared(&statement).await.expect("migration");
        }
        for statement in split_sql(include_str!("../migrations/3000_state_dags.sql")) {
            db.execute_unprepared(&statement).await.expect("migration");
        }
        db.execute_unprepared(
            "CREATE TABLE events (
                event_id TEXT NOT NULL PRIMARY KEY,
                topological_ordering BIGINT NOT NULL DEFAULT 0,
                stream_ordering BIGINT NOT NULL DEFAULT 0,
                room_id TEXT NOT NULL DEFAULT '',
                type TEXT NOT NULL DEFAULT '',
                state_key TEXT,
                depth BIGINT NOT NULL DEFAULT 0,
                origin_server_ts BIGINT
            )",
        )
        .await
        .expect("events fixture");
        db.execute_unprepared(
            "CREATE TABLE event_json (
                event_id TEXT NOT NULL PRIMARY KEY,
                json TEXT NOT NULL DEFAULT '{}'
            )",
        )
        .await
        .expect("event_json fixture");
        for sql in [
            "CREATE TABLE event_relations (event_id TEXT NOT NULL, relates_to_id TEXT NOT NULL, relation_type TEXT)",
            "CREATE TABLE redactions (event_id TEXT NOT NULL, redacts TEXT NOT NULL)",
            "CREATE TABLE event_labels (event_id TEXT NOT NULL, label TEXT NOT NULL)",
            "CREATE TABLE event_search (event_id TEXT, room_id TEXT)",
            "CREATE TABLE event_txn_id_device_id (event_id TEXT NOT NULL, room_id TEXT NOT NULL)",
        ] {
            db.execute_unprepared(sql).await.expect("event fixture");
        }
        db.execute_unprepared(
            "CREATE TABLE event_to_state_groups (
                event_id TEXT NOT NULL,
                state_group BIGINT NOT NULL,
                CONSTRAINT event_to_state_groups_event_id_key UNIQUE (event_id)
            )",
        )
        .await
        .expect("event_to_state_groups fixture");
        db.execute_unprepared(
            "CREATE TABLE current_state_events (
                event_id TEXT NOT NULL,
                room_id TEXT NOT NULL,
                type TEXT NOT NULL DEFAULT '',
                state_key TEXT NOT NULL DEFAULT '',
                membership TEXT
            )",
        )
        .await
        .expect("current_state_events fixture");
        db
    }

    async fn insert_event(
        db: &DatabaseConnection,
        event_id: &str,
        room_id: &str,
        event_type: &str,
        state_key: &str,
        topological: i64,
        stream: i64,
    ) {
        let sql = format!(
            "INSERT INTO events (event_id, room_id, type, state_key, topological_ordering, stream_ordering) \
             VALUES ('{}', '{}', '{}', '{}', {}, {})",
            event_id, room_id, event_type, state_key, topological, stream
        );
        db.execute_unprepared(&sql).await.expect("events row");
    }

    fn zero_delta() -> StatsDelta {
        StatsDelta {
            current_state_events: 0,
            joined_members: 0,
            invited_members: 0,
            left_members: 0,
            banned_members: 0,
            knocked_members: 0,
            local_users_in_room: 0,
        }
    }

    fn delta_with(joined: i32, knocked: i32, local_users: i32) -> StatsDelta {
        StatsDelta {
            current_state_events: 0,
            joined_members: joined,
            invited_members: 0,
            left_members: 0,
            banned_members: 0,
            knocked_members: knocked,
            local_users_in_room: local_users,
        }
    }

    #[tokio::test]
    async fn rooms_round_trip() {
        let db = test_db().await;
        assert!(get_room(&db, "!a:test").await.unwrap().is_none());
        store_room(&db, "!a:test", "@alice:test", true, "10")
            .await
            .unwrap();
        let row = get_room(&db, "!a:test").await.unwrap().unwrap();
        assert_eq!(row.creator.as_deref(), Some("@alice:test"));
        assert_eq!(row.is_public, Some(true));
        assert_eq!(row.room_version.as_deref(), Some("10"));
        assert_eq!(row.has_auth_chain_index, Some(true));
        assert!(has_auth_chain_index(&db, "!a:test").await.unwrap());
        // Unknown room with no events: the cover is trivially complete.
        assert!(has_auth_chain_index(&db, "!missing:test").await.unwrap());

        set_room_is_public(&db, "!a:test", false).await.unwrap();
        assert_eq!(
            get_room(&db, "!a:test").await.unwrap().unwrap().is_public,
            Some(false)
        );
        assert!(get_public_room_ids(&db).await.unwrap().is_empty());
        set_room_is_public(&db, "!a:test", true).await.unwrap();
        assert_eq!(
            get_public_room_ids(&db).await.unwrap(),
            vec!["!a:test".to_owned()]
        );

        assert_eq!(
            get_room_version(&db, "!a:test").await.unwrap().as_deref(),
            Some("10")
        );
        upsert_room_version(&db, "!a:test", "11").await.unwrap();
        assert_eq!(
            get_room_version(&db, "!a:test").await.unwrap().as_deref(),
            Some("11")
        );
    }

    #[tokio::test]
    async fn blocked_rooms_round_trip() {
        let db = test_db().await;
        assert!(!is_room_blocked(&db, "!a:test").await.unwrap());
        block_room(&db, "!a:test", "@admin:test").await.unwrap();
        assert!(is_room_blocked(&db, "!a:test").await.unwrap());
        assert_eq!(
            room_is_blocked_by(&db, "!a:test").await.unwrap().as_deref(),
            Some("@admin:test")
        );
        // Synapse's upsert is ON CONFLICT DO NOTHING: the first blocker is kept.
        block_room(&db, "!a:test", "@other:test").await.unwrap();
        assert_eq!(
            room_is_blocked_by(&db, "!a:test").await.unwrap().as_deref(),
            Some("@admin:test")
        );
        unblock_room(&db, "!a:test").await.unwrap();
        assert!(!is_room_blocked(&db, "!a:test").await.unwrap());
        assert!(room_is_blocked_by(&db, "!a:test").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn aliases_round_trip() {
        let db = test_db().await;
        create_room_alias_association(&db, "#a:test", "!a:test", "@alice:test")
            .await
            .unwrap();
        create_room_alias_association(&db, "#b:test", "!a:test", "@bob:test")
            .await
            .unwrap();
        let mapping = get_association_from_room_alias(&db, "#a:test")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mapping.room_id, "!a:test");
        assert_eq!(mapping.creator.as_deref(), Some("@alice:test"));
        assert_eq!(
            get_room_alias_creator(&db, "#a:test")
                .await
                .unwrap()
                .as_deref(),
            Some("@alice:test")
        );
        assert_eq!(
            get_aliases_for_room(&db, "!a:test").await.unwrap(),
            vec!["#a:test".to_owned(), "#b:test".to_owned()]
        );
        update_aliases_for_room(&db, "!a:test", "!new:test")
            .await
            .unwrap();
        assert!(
            get_aliases_for_room(&db, "!a:test")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            get_aliases_for_room(&db, "!new:test").await.unwrap(),
            vec!["#a:test".to_owned(), "#b:test".to_owned()]
        );
        assert_eq!(
            delete_room_alias(&db, "#a:test").await.unwrap().as_deref(),
            Some("!new:test")
        );
        assert!(delete_room_alias(&db, "#a:test").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn min_depth_keeps_the_minimum() {
        let db = test_db().await;
        assert_eq!(get_min_depth(&db, "!a:test").await.unwrap(), None);
        upsert_min_depth(&db, "!a:test", 10).await.unwrap();
        assert_eq!(get_min_depth(&db, "!a:test").await.unwrap(), Some(10));
        // A higher depth is a no-op.
        upsert_min_depth(&db, "!a:test", 20).await.unwrap();
        assert_eq!(get_min_depth(&db, "!a:test").await.unwrap(), Some(10));
        // A lower depth moves the floor down (Synapse's min-depth semantics).
        upsert_min_depth(&db, "!a:test", 5).await.unwrap();
        assert_eq!(get_min_depth(&db, "!a:test").await.unwrap(), Some(5));
    }

    #[tokio::test]
    async fn retention_round_trip() {
        let db = test_db().await;
        let policy = get_retention_policy_for_room(&db, "!a:test").await.unwrap();
        assert_eq!(policy.min_lifetime, None);

        db.execute_unprepared(
            "INSERT INTO room_retention (room_id, event_id, min_lifetime, max_lifetime) \
             VALUES ('!a:test', '$ret', 1000, 2000)",
        )
        .await
        .unwrap();
        // Not in current state yet: still a null policy.
        let policy = get_retention_policy_for_room(&db, "!a:test").await.unwrap();
        assert_eq!(policy.max_lifetime, None);

        db.execute_unprepared(
            "INSERT INTO current_state_events (event_id, room_id, type, state_key) \
             VALUES ('$ret', '!a:test', 'm.room.retention', '')",
        )
        .await
        .unwrap();
        let policy = get_retention_policy_for_room(&db, "!a:test").await.unwrap();
        assert_eq!(policy.min_lifetime, Some(1000));
        assert_eq!(policy.max_lifetime, Some(2000));

        let in_range = get_rooms_for_retention_period_in_range(&db, Some(1500), None, false)
            .await
            .unwrap();
        assert!(in_range.contains_key("!a:test"));
        let out_of_range = get_rooms_for_retention_period_in_range(&db, Some(2500), None, false)
            .await
            .unwrap();
        assert!(out_of_range.is_empty());
    }

    #[tokio::test]
    async fn upsert_room_retention_writes_and_replaces_the_row() {
        let db = test_db().await;
        upsert_room_retention(&db, "!a:test", "$ret", Some(1000), Some(2000))
            .await
            .unwrap();
        // Not in current state yet: the reader's JOIN still sees no policy.
        let policy = get_retention_policy_for_room(&db, "!a:test").await.unwrap();
        assert_eq!(policy.max_lifetime, None);

        db.execute_unprepared(
            "INSERT INTO current_state_events (event_id, room_id, type, state_key) \
             VALUES ('$ret', '!a:test', 'm.room.retention', '')",
        )
        .await
        .unwrap();
        let policy = get_retention_policy_for_room(&db, "!a:test").await.unwrap();
        assert_eq!(policy.min_lifetime, Some(1000));
        assert_eq!(policy.max_lifetime, Some(2000));

        // Re-persisting the same state event is idempotent on the PK and
        // replaces the values (a corrected policy).
        upsert_room_retention(&db, "!a:test", "$ret", Some(1500), None)
            .await
            .unwrap();
        let policy = get_retention_policy_for_room(&db, "!a:test").await.unwrap();
        assert_eq!(policy.min_lifetime, Some(1500));
        assert_eq!(policy.max_lifetime, None);

        // A second state event adds its own row; the live one is whichever
        // joins `current_state_events`.
        upsert_room_retention(&db, "!a:test", "$ret2", Some(1), Some(2))
            .await
            .unwrap();
        let policy = get_retention_policy_for_room(&db, "!a:test").await.unwrap();
        assert_eq!(policy.min_lifetime, Some(1500));
    }

    #[tokio::test]
    async fn purge_expired_events_deletes_non_state_rows_before_cutoff() {
        let db = test_db().await;
        insert_event(&db, "$old", "!a:test", "m.room.message", "", 1, 1).await;
        insert_event(&db, "$latest", "!a:test", "m.room.message", "", 2, 2).await;
        insert_event(&db, "$state", "!a:test", "m.room.topic", "", 3, 3).await;
        db.execute_unprepared(
            "UPDATE events SET state_key = NULL, origin_server_ts = 100 WHERE event_id = '$old'; \
             UPDATE events SET state_key = NULL, origin_server_ts = 900 WHERE event_id = '$latest'; \
             UPDATE events SET origin_server_ts = 100 WHERE event_id = '$state'",
        )
        .await
        .unwrap();
        for event_id in ["$old", "$latest", "$state"] {
            db.execute_unprepared(&format!(
                "INSERT INTO event_json (event_id, json) VALUES ('{event_id}', '{{}}')"
            ))
            .await
            .unwrap();
        }
        db.execute_unprepared(
            "INSERT INTO event_relations (event_id, relates_to_id, relation_type) \
             VALUES ('$old', '$latest', 'm.thread')",
        )
        .await
        .unwrap();

        let txn = db.begin().await.unwrap();
        let deleted = purge_expired_events_for_room(&txn, "!a:test", 500)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(deleted, 1);

        let rows = db
            .query_all_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT event_id FROM events ORDER BY event_id",
            ))
            .await
            .unwrap();
        let ids: Vec<String> = rows
            .into_iter()
            .map(|row| row.try_get("", "event_id").unwrap())
            .collect();
        assert_eq!(ids, ["$latest", "$state"]);
        for table in ["event_json", "event_relations"] {
            let row = db
                .query_one_raw(Statement::from_string(
                    db.get_database_backend(),
                    format!("SELECT event_id FROM {table} WHERE event_id = '$old'"),
                ))
                .await
                .unwrap();
            assert!(row.is_none(), "old event remained in {table}");
        }
    }

    #[tokio::test]
    async fn room_stats_round_trip() {
        let db = test_db().await;
        store_room(&db, "!a:test", "@alice:test", true, "10")
            .await
            .unwrap();

        let mut fields = HashMap::new();
        fields.insert("name".to_owned(), serde_json::json!("Room A"));
        fields.insert("topic".to_owned(), serde_json::json!("hi"));
        fields.insert("is_federatable".to_owned(), serde_json::json!(true));
        update_room_state(&db, "!a:test", &fields).await.unwrap();
        // A partial update must not clobber the fields it omits, and invalid
        // values are written as NULL (Synapse overwrites bad data with null).
        let mut fields = HashMap::new();
        fields.insert("topic".to_owned(), serde_json::json!("bye"));
        fields.insert("name".to_owned(), serde_json::json!(42));
        update_room_state(&db, "!a:test", &fields).await.unwrap();

        let with_stats = get_room_with_stats(&db, "!a:test").await.unwrap().unwrap();
        assert_eq!(with_stats.name, None);
        assert_eq!(with_stats.joined_members, 0);

        let mut fields = HashMap::new();
        fields.insert("name".to_owned(), serde_json::json!("Room A"));
        update_room_state(&db, "!a:test", &fields).await.unwrap();
        let with_stats = get_room_with_stats(&db, "!a:test").await.unwrap().unwrap();
        assert_eq!(with_stats.name.as_deref(), Some("Room A"));

        update_stats_delta(&db, "!a:test", &delta_with(2, 0, 1))
            .await
            .unwrap();
        let stats = get_room_stats_current(&db, "!a:test")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stats.1, 2);
        assert_eq!(stats.6, 1);
        assert_eq!(stats.7, 0);

        update_stats_delta_with_stream_id(&db, "!a:test", &delta_with(-1, 1, -1), 42)
            .await
            .unwrap();
        let stats = get_room_stats_current(&db, "!a:test")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stats.1, 1);
        assert_eq!(stats.5, Some(1));
        assert_eq!(stats.6, 0);
        assert_eq!(stats.7, 42);

        bulk_update_stats_delta(
            &db,
            &[StatsDeltaEntry {
                room_id: "!a:test".to_owned(),
                delta: zero_delta(),
                completed_delta_stream_id: 43,
            }],
        )
        .await
        .unwrap();
        let stats = get_room_stats_current(&db, "!a:test")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stats.7, 43);

        assert_eq!(
            get_earliest_token_for_stats(&db, "!a:test").await.unwrap(),
            None
        );
        set_earliest_token_for_stats(&db, "!a:test", 7)
            .await
            .unwrap();
        assert_eq!(
            get_earliest_token_for_stats(&db, "!a:test").await.unwrap(),
            Some(7)
        );
        set_earliest_token_for_stats(&db, "!a:test", 9)
            .await
            .unwrap();
        assert_eq!(
            get_earliest_token_for_stats(&db, "!a:test").await.unwrap(),
            Some(9)
        );
    }

    #[tokio::test]
    async fn public_room_queries() {
        let db = test_db().await;
        store_room(&db, "!a:test", "@alice:test", true, "10")
            .await
            .unwrap();
        store_room(&db, "!b:test", "@bob:test", true, "10")
            .await
            .unwrap();
        store_room(&db, "!priv:test", "@carol:test", false, "10")
            .await
            .unwrap();
        let mut fields = HashMap::new();
        fields.insert("name".to_owned(), serde_json::json!("Alpha"));
        fields.insert("join_rules".to_owned(), serde_json::json!("public"));
        update_room_state(&db, "!a:test", &fields).await.unwrap();
        let mut fields = HashMap::new();
        fields.insert("name".to_owned(), serde_json::json!("Beta"));
        fields.insert("join_rules".to_owned(), serde_json::json!("knock"));
        update_room_state(&db, "!b:test", &fields).await.unwrap();
        let mut fields = HashMap::new();
        fields.insert("name".to_owned(), serde_json::json!("Private"));
        update_room_state(&db, "!priv:test", &fields).await.unwrap();

        update_stats_delta(&db, "!a:test", &delta_with(5, 0, 0))
            .await
            .unwrap();
        update_stats_delta(&db, "!b:test", &delta_with(9, 0, 0))
            .await
            .unwrap();

        let filter = PublicRoomsFilter {
            generic_search_term: None,
            room_types: None,
            not_room_types: None,
        };
        assert_eq!(count_public_rooms(&db, &filter).await.unwrap(), 2);
        let filter = PublicRoomsFilter {
            generic_search_term: Some("alph".to_owned()),
            room_types: None,
            not_room_types: None,
        };
        assert_eq!(count_public_rooms(&db, &filter).await.unwrap(), 1);

        let largest = get_largest_public_rooms(&db, 10).await.unwrap();
        assert_eq!(largest.len(), 2);
        assert_eq!(largest[0].room_id, "!b:test");
        assert_eq!(largest[0].num_joined_members, 9);
        assert_eq!(largest[1].room_id, "!a:test");

        let page = get_rooms_paginate(&db, RoomOrdering::Name, 0, 10)
            .await
            .unwrap();
        let names: Vec<Option<String>> = page.iter().map(|r| r.name.clone()).collect();
        assert_eq!(
            names,
            vec![
                Some("Alpha".to_owned()),
                Some("Beta".to_owned()),
                Some("Private".to_owned())
            ]
        );
        let page = get_rooms_paginate(&db, RoomOrdering::Size, 0, 1)
            .await
            .unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].room_id, "!b:test");
    }
    #[tokio::test]
    async fn membership_round_trip() {
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        store_room_memberships_txn(
            &txn,
            &[
                RoomMembershipRow {
                    event_id: "$join_alice".to_owned(),
                    user_id: "@alice:test".to_owned(),
                    sender: "@alice:test".to_owned(),
                    room_id: "!a:test".to_owned(),
                    membership: "join".to_owned(),
                    display_name: Some("Alice".to_owned()),
                    avatar_url: Some("mxc://a/1".to_owned()),
                    event_stream_ordering: Some(10),
                },
                RoomMembershipRow {
                    event_id: "$invite_bob".to_owned(),
                    user_id: "@bob:test".to_owned(),
                    sender: "@alice:test".to_owned(),
                    room_id: "!a:test".to_owned(),
                    membership: "invite".to_owned(),
                    display_name: None,
                    avatar_url: None,
                    event_stream_ordering: Some(11),
                },
                RoomMembershipRow {
                    event_id: "$join_carol".to_owned(),
                    user_id: "@carol:test".to_owned(),
                    sender: "@carol:test".to_owned(),
                    room_id: "!a:test".to_owned(),
                    membership: "join".to_owned(),
                    display_name: None,
                    avatar_url: None,
                    event_stream_ordering: Some(12),
                },
            ],
        )
        .await
        .unwrap();
        upsert_local_current_membership(
            &txn,
            "!a:test",
            "@alice:test",
            "$join_alice",
            "join",
            Some(10),
        )
        .await
        .unwrap();
        upsert_local_current_membership(
            &txn,
            "!a:test",
            "@bob:test",
            "$invite_bob",
            "invite",
            Some(11),
        )
        .await
        .unwrap();
        upsert_local_current_membership(
            &txn,
            "!a:test",
            "@carol:test",
            "$join_carol",
            "join",
            Some(12),
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();

        assert_eq!(
            get_users_in_room(&db, "!a:test").await.unwrap(),
            vec!["@alice:test".to_owned(), "@carol:test".to_owned()]
        );
        assert_eq!(
            get_local_users_in_room(&db, "!a:test").await.unwrap(),
            vec!["@alice:test".to_owned(), "@carol:test".to_owned()]
        );
        assert_eq!(
            get_invited_users_in_room(&db, "!a:test").await.unwrap(),
            vec!["@bob:test".to_owned()]
        );
        assert_eq!(
            get_number_joined_users_in_room(&db, "!a:test")
                .await
                .unwrap(),
            2
        );

        let profile = get_user_in_room_with_profile(&db, "!a:test", "@alice:test")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(profile.display_name.as_deref(), Some("Alice"));
        assert_eq!(profile.avatar_url.as_deref(), Some("mxc://a/1"));
        let profiles = get_users_in_room_with_profiles(&db, "!a:test")
            .await
            .unwrap();
        assert_eq!(profiles.len(), 2);
        let subset =
            get_subset_users_in_room_with_profiles(&db, "!a:test", &["@bob:test".to_owned()])
                .await
                .unwrap();
        assert!(subset.is_empty()); // bob is invited, not joined

        let counts = get_member_counts(&db, "!a:test").await.unwrap();
        assert_eq!(counts.get("join"), Some(&2));
        assert_eq!(counts.get("invite"), Some(&1));

        let summary = get_room_summary(&db, "!a:test").await.unwrap();
        assert_eq!(summary.len(), 3);
        assert_eq!(summary["@alice:test"].membership, "join");
        assert_eq!(
            summary["@alice:test"].display_name.as_deref(),
            Some("Alice")
        );

        assert_eq!(
            get_local_current_membership_for_user_in_room(&db, "@alice:test", "!a:test")
                .await
                .unwrap(),
            Some(("$join_alice".to_owned(), "join".to_owned()))
        );
        assert!(
            check_local_user_in_room(&db, "@alice:test", "!a:test")
                .await
                .unwrap()
        );
        assert!(
            !check_local_user_in_room(&db, "@bob:test", "!a:test")
                .await
                .unwrap()
        );

        assert_eq!(
            get_memberships_for_user(&db, "@alice:test")
                .await
                .unwrap()
                .get("!a:test"),
            Some(&"join".to_owned())
        );
        assert_eq!(
            get_rooms_for_user(&db, "@alice:test").await.unwrap(),
            HashSet::from(["!a:test".to_owned()])
        );
        let batch = get_rooms_for_users(&db, &["@alice:test".to_owned(), "@bob:test".to_owned()])
            .await
            .unwrap();
        assert_eq!(batch["@alice:test"].len(), 1);
        assert!(batch["@bob:test"].is_empty());

        assert!(
            does_pair_of_users_share_a_room(&db, "@alice:test", "@carol:test")
                .await
                .unwrap()
        );
        assert!(
            !does_pair_of_users_share_a_room(&db, "@alice:test", "@bob:test")
                .await
                .unwrap()
        );
        assert!(
            do_users_share_a_room(&db, "@alice:test", "@carol:test")
                .await
                .unwrap()
        );
        assert!(
            does_pair_of_users_share_a_room_joined_or_invited(&db, "@alice:test", "@bob:test")
                .await
                .unwrap()
        );

        let sharers = get_users_who_share_room_with_user(&db, "@alice:test")
            .await
            .unwrap();
        assert_eq!(sharers.len(), 2); // alice + carol
        let sharers = get_users_server_still_shares_room_with(&db, "@alice:test")
            .await
            .unwrap();
        assert_eq!(sharers, vec!["@carol:test".to_owned()]);
        let mutual = get_mutual_rooms_between_users(&db, "@alice:test", "@carol:test")
            .await
            .unwrap();
        assert_eq!(mutual, vec!["!a:test".to_owned()]);

        let invited = get_invited_rooms_for_local_user(&db, "@bob:test")
            .await
            .unwrap();
        assert_eq!(invited, vec!["!a:test".to_owned()]);
        assert!(
            get_knocked_at_rooms_for_local_user(&db, "@bob:test")
                .await
                .unwrap()
                .is_empty()
        );

        let rooms_for_user = get_rooms_for_local_user_where_membership_is(
            &db,
            "@alice:test",
            &[MembershipState::Join],
        )
        .await
        .unwrap();
        assert_eq!(rooms_for_user.len(), 1);
        assert_eq!(rooms_for_user[0], ("!a:test".to_owned(), 10, 0));

        // Current membership replacement.
        let txn = db.begin().await.unwrap();
        upsert_local_current_membership(
            &txn,
            "!a:test",
            "@carol:test",
            "$leave_carol",
            "leave",
            Some(20),
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(
            get_users_in_room(&db, "!a:test").await.unwrap(),
            vec!["@alice:test".to_owned()]
        );
        assert_eq!(
            get_memberships_for_event_ids(
                &db,
                &["$join_alice".to_owned(), "$invite_bob".to_owned()]
            )
            .await
            .unwrap()
            .len(),
            2
        );
    }

    #[tokio::test]
    async fn forget_round_trip() {
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        store_room_memberships_txn(
            &txn,
            &[RoomMembershipRow {
                event_id: "$join_alice".to_owned(),
                user_id: "@alice:test".to_owned(),
                sender: "@alice:test".to_owned(),
                room_id: "!a:test".to_owned(),
                membership: "join".to_owned(),
                display_name: None,
                avatar_url: None,
                event_stream_ordering: Some(1),
            }],
        )
        .await
        .unwrap();
        store_room_memberships_txn(
            &txn,
            &[RoomMembershipRow {
                event_id: "$leave_alice".to_owned(),
                user_id: "@alice:test".to_owned(),
                sender: "@alice:test".to_owned(),
                room_id: "!b:test".to_owned(),
                membership: "leave".to_owned(),
                display_name: None,
                avatar_url: None,
                event_stream_ordering: Some(2),
            }],
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();

        assert!(!did_forget(&db, "@alice:test", "!a:test").await.unwrap());
        forget_room_for_user(&db, "@alice:test", "!b:test")
            .await
            .unwrap();
        assert!(did_forget(&db, "@alice:test", "!b:test").await.unwrap());
        assert_eq!(
            get_forgotten_rooms_for_user(&db, "@alice:test")
                .await
                .unwrap(),
            HashSet::from(["!b:test".to_owned()])
        );
        // Re-joining un-forgets (a new row with forgotten = 0).
        let txn = db.begin().await.unwrap();
        store_room_memberships_txn(
            &txn,
            &[RoomMembershipRow {
                event_id: "$rejoin".to_owned(),
                user_id: "@alice:test".to_owned(),
                sender: "@alice:test".to_owned(),
                room_id: "!b:test".to_owned(),
                membership: "join".to_owned(),
                display_name: None,
                avatar_url: None,
                event_stream_ordering: Some(3),
            }],
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
        assert!(!did_forget(&db, "@alice:test", "!b:test").await.unwrap());
        assert!(
            get_forgotten_rooms_for_user(&db, "@alice:test")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn forgotten_rooms_filter_membership_lookups() {
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        store_room_memberships_txn(
            &txn,
            &[
                RoomMembershipRow {
                    event_id: "$leave_a".to_owned(),
                    user_id: "@alice:test".to_owned(),
                    sender: "@alice:test".to_owned(),
                    room_id: "!a:test".to_owned(),
                    membership: "leave".to_owned(),
                    display_name: None,
                    avatar_url: None,
                    event_stream_ordering: Some(1),
                },
                RoomMembershipRow {
                    event_id: "$join_b".to_owned(),
                    user_id: "@alice:test".to_owned(),
                    sender: "@alice:test".to_owned(),
                    room_id: "!b:test".to_owned(),
                    membership: "join".to_owned(),
                    display_name: None,
                    avatar_url: None,
                    event_stream_ordering: Some(2),
                },
            ],
        )
        .await
        .unwrap();
        upsert_local_current_membership(
            &txn,
            "!a:test",
            "@alice:test",
            "$leave_a",
            "leave",
            Some(1),
        )
        .await
        .unwrap();
        upsert_local_current_membership(&txn, "!b:test", "@alice:test", "$join_b", "join", Some(2))
            .await
            .unwrap();
        txn.commit().await.unwrap();
        forget_room_for_user(&db, "@alice:test", "!a:test")
            .await
            .unwrap();

        let rooms = get_rooms_for_local_user_where_membership_is(
            &db,
            "@alice:test",
            &[MembershipState::Leave, MembershipState::Join],
        )
        .await
        .unwrap();
        // The forgotten leave-room is filtered out; the join room is not.
        assert_eq!(rooms.len(), 1);
        assert_eq!(rooms[0].0, "!b:test");
    }

    #[tokio::test]
    async fn dag_extremities_and_edges() {
        let db = test_db().await;
        insert_event(&db, "$e1", "!a:test", "m.room.message", "", 1, 1).await;
        insert_event(&db, "$e2", "!a:test", "m.room.message", "", 2, 2).await;
        insert_event(&db, "$e3", "!a:test", "m.room.message", "", 3, 3).await;

        let txn = db.begin().await.unwrap();
        insert_event_edges(
            &txn,
            &[
                (
                    "$e2".to_owned(),
                    "$e1".to_owned(),
                    Some("!a:test".to_owned()),
                    false,
                ),
                (
                    "$e3".to_owned(),
                    "$e2".to_owned(),
                    Some("!a:test".to_owned()),
                    false,
                ),
                (
                    "$e3".to_owned(),
                    "$e2".to_owned(),
                    Some("!a:test".to_owned()),
                    false,
                ), // dup
            ],
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(
            get_prev_events_for_event(&db, "$e3").await.unwrap(),
            vec!["$e2".to_owned()]
        );

        let txn = db.begin().await.unwrap();
        update_forward_extremities(&txn, "!a:test", &HashSet::from(["$e1".to_owned()]))
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(
            get_forward_extremities_for_room(&db, "!a:test")
                .await
                .unwrap(),
            vec!["$e1".to_owned()]
        );

        let txn = db.begin().await.unwrap();
        update_forward_extremities(&txn, "!a:test", &HashSet::from(["$e3".to_owned()]))
            .await
            .unwrap();
        txn.commit().await.unwrap();
        assert_eq!(
            get_forward_extremities_for_room(&db, "!a:test")
                .await
                .unwrap(),
            vec!["$e3".to_owned()]
        );

        let txn = db.begin().await.unwrap();
        let removed = delete_forward_extremities_for_room(&txn, "!a:test")
            .await
            .unwrap();
        assert_eq!(removed, 1);
        let removed = delete_stream_ordering_to_exterm_for_room(&txn, "!a:test")
            .await
            .unwrap();
        assert_eq!(removed, 2);
        txn.commit().await.unwrap();
        assert!(
            get_forward_extremities_for_room(&db, "!a:test")
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// Build the classic cover-index fixture:
    ///
    ///   A (create) <- B (member @alice) <- C (member @alice again)
    ///              <- D (member @bob)
    ///
    /// A is chain 1 seq 1; B/C share chain 2 (seq 1, 2); D is chain 3 seq 1.
    async fn build_chain_fixture(db: &DatabaseConnection) {
        store_room(db, "!a:test", "@alice:test", true, "10")
            .await
            .unwrap();
        insert_event(db, "$a", "!a:test", "m.room.create", "", 1, 1).await;
        insert_event(db, "$b", "!a:test", "m.room.member", "@alice:test", 2, 2).await;
        insert_event(db, "$c", "!a:test", "m.room.member", "@alice:test", 3, 3).await;
        insert_event(db, "$d", "!a:test", "m.room.member", "@bob:test", 4, 4).await;

        let txn = db.begin().await.unwrap();
        insert_event_auth_edges(
            &txn,
            &[
                ("$b".to_owned(), "!a:test".to_owned(), "$a".to_owned()),
                ("$c".to_owned(), "!a:test".to_owned(), "$b".to_owned()),
                ("$d".to_owned(), "!a:test".to_owned(), "$a".to_owned()),
            ],
        )
        .await
        .unwrap();
        let inputs = vec![
            ChainCoverInput {
                event_id: "$a".to_owned(),
                event_type: "m.room.create".to_owned(),
                state_key: String::new(),
                auth_event_ids: vec![],
            },
            ChainCoverInput {
                event_id: "$b".to_owned(),
                event_type: "m.room.member".to_owned(),
                state_key: "@alice:test".to_owned(),
                auth_event_ids: vec!["$a".to_owned()],
            },
            ChainCoverInput {
                event_id: "$c".to_owned(),
                event_type: "m.room.member".to_owned(),
                state_key: "@alice:test".to_owned(),
                auth_event_ids: vec!["$b".to_owned()],
            },
            ChainCoverInput {
                event_id: "$d".to_owned(),
                event_type: "m.room.member".to_owned(),
                state_key: "@bob:test".to_owned(),
                auth_event_ids: vec!["$a".to_owned()],
            },
        ];
        let links = calculate_chain_cover_index_for_events(&txn, "!a:test", &inputs)
            .await
            .unwrap();
        assert_eq!(links.len(), 4);
        assert_eq!(links["$a"].chain_id, 1);
        assert_eq!(links["$a"].sequence_number, 1);
        assert_eq!(links["$b"].chain_id, 2);
        assert_eq!(links["$b"].sequence_number, 1);
        assert_eq!(links["$c"].chain_id, 2);
        assert_eq!(links["$c"].sequence_number, 2);
        assert_eq!(links["$d"].chain_id, 3);
        assert_eq!(links["$d"].sequence_number, 1);
        // B and D link back to A; C inherits B's chain so it adds no link.
        assert_eq!(links["$b"].links, vec![(1, 1)]);
        assert_eq!(links["$d"].links, vec![(1, 1)]);
        assert!(links["$c"].links.is_empty());
        persist_chain_cover_index(&txn, &links).await.unwrap();
        txn.commit().await.unwrap();
    }

    #[tokio::test]
    async fn auth_chain_cover_round_trip() {
        let db = test_db().await;
        build_chain_fixture(&db).await;

        // C's auth chain is {B, A}.
        let chain = get_auth_chain(&db, &["$c".to_owned()], false)
            .await
            .unwrap();
        assert_eq!(chain, HashSet::from(["$a".to_owned(), "$b".to_owned()]));
        let chain = get_auth_chain(&db, &["$c".to_owned()], true).await.unwrap();
        assert_eq!(
            chain,
            HashSet::from(["$a".to_owned(), "$b".to_owned(), "$c".to_owned()])
        );
        // D's auth chain is {A}.
        let chain = get_auth_chain(&db, &["$d".to_owned()], false)
            .await
            .unwrap();
        assert_eq!(chain, HashSet::from(["$a".to_owned()]));
    }

    #[tokio::test]
    async fn auth_chain_difference_round_trip() {
        let db = test_db().await;
        build_chain_fixture(&db).await;

        let mut set1: HashMap<(EventType, String), String> = HashMap::new();
        set1.insert(("m.room.create".to_owned(), String::new()), "$a".to_owned());
        set1.insert(
            ("m.room.member".to_owned(), "@alice:test".to_owned()),
            "$c".to_owned(),
        );
        let mut set2: HashMap<(EventType, String), String> = HashMap::new();
        set2.insert(("m.room.create".to_owned(), String::new()), "$a".to_owned());
        set2.insert(
            ("m.room.member".to_owned(), "@bob:test".to_owned()),
            "$d".to_owned(),
        );

        let diff = get_auth_chain_difference(&db, &[set1.clone(), set2.clone()])
            .await
            .unwrap();
        // Auth chain of set1 = {A, B, C}; of set2 = {A, D}; the difference is
        // what is not in both: {B, C, D}.
        assert_eq!(
            diff,
            HashSet::from(["$b".to_owned(), "$c".to_owned(), "$d".to_owned()])
        );
        // Symmetric.
        let diff = get_auth_chain_difference(&db, &[set2, set1]).await.unwrap();
        assert_eq!(
            diff,
            HashSet::from(["$b".to_owned(), "$c".to_owned(), "$d".to_owned()])
        );
        // Identical sets: empty difference.
        let mut same: HashMap<(EventType, String), String> = HashMap::new();
        same.insert(("m.room.create".to_owned(), String::new()), "$a".to_owned());
        let diff = get_auth_chain_difference(&db, &[same.clone(), same])
            .await
            .unwrap();
        assert!(diff.is_empty());
    }

    #[tokio::test]
    async fn insert_auth_chain_cover_single_event() {
        let db = test_db().await;
        store_room(&db, "!a:test", "@alice:test", true, "10")
            .await
            .unwrap();
        insert_event(&db, "$a", "!a:test", "m.room.create", "", 1, 1).await;
        insert_event(&db, "$b", "!a:test", "m.room.member", "@alice:test", 2, 2).await;

        let txn = db.begin().await.unwrap();
        insert_event_auth_edges(
            &txn,
            &[("$b".to_owned(), "!a:test".to_owned(), "$a".to_owned())],
        )
        .await
        .unwrap();
        insert_auth_chain_cover(&txn, "!a:test", "$a", &[])
            .await
            .unwrap();
        insert_auth_chain_cover(&txn, "!a:test", "$b", &["$a".to_owned()])
            .await
            .unwrap();
        txn.commit().await.unwrap();

        let chain = get_auth_chain(&db, &["$b".to_owned()], true).await.unwrap();
        assert_eq!(chain, HashSet::from(["$a".to_owned(), "$b".to_owned()]));

        // Re-persisting the same cover is a no-op.
        let txn = db.begin().await.unwrap();
        insert_auth_chain_cover(&txn, "!a:test", "$b", &["$a".to_owned()])
            .await
            .unwrap();
        txn.commit().await.unwrap();
    }

    #[tokio::test]
    async fn event_to_state_group_round_trip() {
        let db = test_db().await;
        assert_eq!(get_state_group_for_event(&db, "$a").await.unwrap(), None);
        let txn = db.begin().await.unwrap();
        upsert_event_to_state_group(&txn, "$a", 7).await.unwrap();
        txn.commit().await.unwrap();
        assert_eq!(get_state_group_for_event(&db, "$a").await.unwrap(), Some(7));
        let txn = db.begin().await.unwrap();
        upsert_event_to_state_group(&txn, "$a", 9).await.unwrap();
        txn.commit().await.unwrap();
        assert_eq!(get_state_group_for_event(&db, "$a").await.unwrap(), Some(9));
    }

    #[tokio::test]
    async fn invite_for_local_user_reads_stripped_state() {
        let db = test_db().await;
        let txn = db.begin().await.unwrap();
        store_room_memberships_txn(
            &txn,
            &[RoomMembershipRow {
                event_id: "$invite_bob".to_owned(),
                user_id: "@bob:test".to_owned(),
                sender: "@alice:test".to_owned(),
                room_id: "!a:test".to_owned(),
                membership: "invite".to_owned(),
                display_name: None,
                avatar_url: None,
                event_stream_ordering: Some(5),
            }],
        )
        .await
        .unwrap();
        upsert_local_current_membership(
            &txn,
            "!a:test",
            "@bob:test",
            "$invite_bob",
            "invite",
            Some(5),
        )
        .await
        .unwrap();
        txn.commit().await.unwrap();

        let stripped = serde_json::json!([
            {"type": "m.room.member", "state_key": "@bob:test", "sender": "@alice:test",
             "content": {"membership": "invite"}},
            {"type": "m.room.name", "state_key": "", "sender": "@alice:test",
             "content": {"name": "Room A"}}
        ]);
        let body = serde_json::json!({
            "type": "m.room.member",
            "unsigned": {"invite_room_state": stripped}
        });
        db.execute_unprepared(&format!(
            "INSERT INTO event_json (event_id, json) VALUES ('$invite_bob', '{}')",
            body.to_string().replace('\'', "''")
        ))
        .await
        .unwrap();

        let invite = get_invite_for_local_user_in_room(&db, "@bob:test", "!a:test")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(invite.room_id, "!a:test");
        assert_eq!(invite.event_state.len(), 2);
        assert!(
            invite
                .event_state
                .contains_key(&("m.room.name".to_owned(), String::new()))
        );
        assert!(
            invite
                .event_state
                .contains_key(&("m.room.member".to_owned(), "@bob:test".to_owned()))
        );
        assert!(
            get_invite_for_local_user_in_room(&db, "@alice:test", "!a:test")
                .await
                .unwrap()
                .is_none()
        );
    }
}
