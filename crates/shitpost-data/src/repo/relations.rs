//! Repository free functions for the `event_relations` read side.
//!
//! Synapse: `storage/databases/main/relations.py` (`RelationsWorkerStore`) —
//! `get_relations_for_event`, `get_threads_participated`,
//! `get_thread_summaries`, `get_applicable_edits`,
//! `get_references_for_events`, plus the bundled-aggregation helpers the
//! client serializer needs. Write-side relation bookkeeping (the
//! `event_relations` insert and the `threads` tip) already lives in
//! [`crate::repo::persist`]; this module is the read half the relation pages
//! (`getRelatingEvents*`) and `unsigned.m.relations` bundles are assembled
//! from.
//!
//! Free functions over `&impl ConnectionTrait`, no cached handles and no
//! process-local state (the stateless contract). Pagination is Synapse's
//! `(topological_ordering, stream_ordering)` two-column predicate.

#![allow(clippy::too_many_arguments)] // signatures match the design

use sea_orm::{ConnectionTrait, DbErr, Statement, Value};
use std::collections::{HashMap, HashSet};

fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<Value>) -> Statement {
    crate::repo::sql_stmt(db.get_database_backend(), sql, values)
}

/// One related event row: the child of a relation plus its ordering pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelatedEventRow {
    pub event_id: String,
    pub relation_type: String,
    pub sender: String,
    pub topological_ordering: i64,
    pub stream_ordering: i64,
}

/// A thread summary: how many replies the root has and which one is the tip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadSummary {
    pub count: i64,
    pub latest_event_id: String,
}

/// The `(topological, stream)` bounds a relation page walks between. `None`
/// in the topological slot means "live token" (stream-only bound).
type TopoBound = (Option<i64>, i64);

/// Synapse `_make_generic_sql_bound` for SQLite/MySQL: expand
/// `(val1, val2) < (col1, col2)` into the OR form so older SQLite parses it.
fn two_column_bound(bound: &str, columns: (&str, &str), values: TopoBound) -> String {
    let (col1, col2) = columns;
    let (val1, val2) = values;
    match val1 {
        None => format!("({val2} {bound} {col2})"),
        Some(val1) => {
            let strict = &bound[..1];
            format!("({val1} {strict} {col1} OR ({val1} = {col1} AND {val2} {bound} {col2}))")
        }
    }
}

/// Synapse `generate_pagination_where_clause` over
/// `(topological_ordering, stream_ordering)`.
///
/// The token values are *inlined* by [`two_column_bound`], exactly as
/// Synapse's `_make_generic_sql_bound` (`%d` literals) does — so the clause
/// carries no bind parameters and callers must not push any (an extra value
/// silently rebinds `LIMIT` on SQLite).
fn pagination_clause(forward: bool, from: Option<TopoBound>, to: Option<TopoBound>) -> String {
    let mut parts = Vec::new();
    // Synapse: from is an exclusive minimum going forwards and an inclusive
    // maximum going backwards; to is the mirror.
    if let Some((topo, stream)) = from {
        let bound = if forward { "<" } else { ">=" };
        parts.push(two_column_bound(
            bound,
            ("topological_ordering", "stream_ordering"),
            (topo, stream),
        ));
    }
    if let Some((topo, stream)) = to {
        let bound = if forward { ">=" } else { "<" };
        parts.push(two_column_bound(
            bound,
            ("topological_ordering", "stream_ordering"),
            (topo, stream),
        ));
    }
    parts.join(" AND ")
}

/// One related event of `event_id`, ordered topologically — Synapse
/// `RelationsWorkerStore.get_relations_for_event` (relations.py:163-289),
/// including the recursive variant.
///
/// With `recurse` the SQL follows the relation chain down to a fixed depth
/// (`depth <= 3`, Synapse's bound) before the filters and the page are
/// applied, so indirect relations share the page and its ordering with the
/// direct ones. The walk is bounded by that depth alone, which keeps cyclic
/// relation graphs from looping.
///
/// `from_token`/`to_token` are `(topological, stream)` pairs; `None` in the
/// topological slot means the token is live (stream-only bound). Returns the
/// page and the next token when a lookahead row exists.
pub async fn get_relations_for_event(
    db: &impl ConnectionTrait,
    event_id: &str,
    relation_type: Option<&str>,
    event_type: Option<&str>,
    limit: i64,
    forward: bool,
    from_token: Option<TopoBound>,
    to_token: Option<TopoBound>,
    recurse: bool,
) -> Result<(Vec<RelatedEventRow>, Option<TopoBound>), DbErr> {
    if limit <= 0 {
        return Ok((Vec::new(), None));
    }
    let page_clause = pagination_clause(forward, from_token, to_token);
    let order = if forward { "ASC" } else { "DESC" };

    let (sql, args): (String, Vec<Value>) = if recurse {
        // `relates_to_id` anchors the CTE; every other filter applies to the
        // CTE's output, exactly the outer SELECT Synapse uses.
        let mut where_clause = vec!["NOT soft_failed".to_owned()];
        let mut args: Vec<Value> = vec![event_id.into()];
        if let Some(rel_type) = relation_type {
            where_clause.push("relation_type = ?".to_owned());
            args.push(rel_type.into());
        }
        if let Some(event_type) = event_type {
            where_clause.push("type = ?".to_owned());
            args.push(event_type.into());
        }
        if !page_clause.is_empty() {
            where_clause.push(page_clause);
        }
        args.push((limit + 1).into());
        // Synapse joins `events` inside the recursion so every step is an
        // index probe; the depth column bounds the walk.
        (
            format!(
                "WITH RECURSIVE related_events AS (
                     SELECT er.event_id, er.relation_type, ev.room_id, ev.sender,
                         ev.topological_ordering, ev.stream_ordering, ev.type, ev.soft_failed,
                         0 AS depth
                     FROM event_relations er
                     INNER JOIN events ev ON ev.event_id = er.event_id
                     WHERE er.relates_to_id = ?
                     UNION ALL
                     SELECT er.event_id, er.relation_type, ev.room_id, ev.sender,
                         ev.topological_ordering, ev.stream_ordering, ev.type, ev.soft_failed,
                         r.depth + 1
                     FROM related_events r
                     INNER JOIN event_relations er ON er.relates_to_id = r.event_id
                     INNER JOIN events ev ON ev.event_id = er.event_id
                     WHERE r.depth <= 3
                 )
                 SELECT event_id, relation_type, sender, topological_ordering, stream_ordering
                 FROM related_events
                 WHERE {}
                 ORDER BY topological_ordering {order}, stream_ordering {order}
                 LIMIT ?",
                where_clause.join(" AND ")
            ),
            args,
        )
    } else {
        let mut where_clause = vec![
            "r.relates_to_id = ?".to_owned(),
            "NOT e.soft_failed".to_owned(),
        ];
        let mut args: Vec<Value> = vec![event_id.into()];
        if let Some(rel_type) = relation_type {
            where_clause.push("r.relation_type = ?".to_owned());
            args.push(rel_type.into());
        }
        if let Some(event_type) = event_type {
            where_clause.push("e.type = ?".to_owned());
            args.push(event_type.into());
        }
        if !page_clause.is_empty() {
            where_clause.push(page_clause);
        }
        args.push((limit + 1).into());
        (
            format!(
                "SELECT r.event_id, r.relation_type, e.sender, e.topological_ordering, e.stream_ordering
                 FROM event_relations r INNER JOIN events e ON e.event_id = r.event_id
                 WHERE {}
                 ORDER BY e.topological_ordering {order}, e.stream_ordering {order}
                 LIMIT ?",
                where_clause.join(" AND ")
            ),
            args,
        )
    };

    let rows = db.query_all_raw(stmt(db, &sql, args)).await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(RelatedEventRow {
            event_id: row.try_get_by_index(0)?,
            relation_type: row.try_get_by_index(1)?,
            sender: row.try_get_by_index(2)?,
            topological_ordering: row.try_get_by_index(3)?,
            stream_ordering: row.try_get_by_index(4)?,
        });
    }
    // Synapse skips `m.replace` rows for an already-redacted parent (they
    // leak the original content); callers pass the parent's redaction state
    // in by filtering after the query, so the SQL itself is unfiltered here.
    let next_token = if out.len() as i64 > limit {
        out.truncate(limit.max(0) as usize);
        out.last().map(|row| {
            let stream = if forward {
                row.stream_ordering
            } else {
                // Backwards tokens point *after* the chunk: subtract one.
                row.stream_ordering - 1
            };
            (Some(row.topological_ordering), stream)
        })
    } else {
        None
    };
    Ok((out, next_token))
}

/// Threads the user replied into (any `m.thread` relation they sent under the
/// root) — Synapse `RelationsWorkerStore.get_threads_participated`
/// (relations.py). OR'd into the "participated" set of GET /threads.
pub async fn get_threads_participated(
    db: &impl ConnectionTrait,
    thread_ids: &[String],
    user_id: &str,
) -> Result<HashSet<String>, DbErr> {
    let mut out = HashSet::new();
    if thread_ids.is_empty() {
        return Ok(out);
    }
    let mut placeholders = Vec::with_capacity(thread_ids.len());
    let mut args: Vec<Value> = Vec::with_capacity(thread_ids.len() + 2);
    for id in thread_ids {
        placeholders.push("?");
        args.push(id.as_str().into());
    }
    args.push("m.thread".into());
    args.push(user_id.into());
    let sql = format!(
        "SELECT DISTINCT r.relates_to_id FROM event_relations r
         INNER JOIN events e ON e.event_id = r.event_id
         WHERE r.relates_to_id IN ({}) AND r.relation_type = ? AND e.sender = ?",
        placeholders.join(", ")
    );
    for row in db.query_all_raw(stmt(db, &sql, args)).await? {
        out.insert(row.try_get_by_index::<String>(0)?);
    }
    Ok(out)
}

/// Thread summaries for the given root event ids — Synapse
/// `RelationsWorkerStore.get_thread_summaries`: reply count plus the newest
/// reply. Roots with no replies are absent from the map.
pub async fn get_thread_summaries(
    db: &impl ConnectionTrait,
    event_ids: &[String],
) -> Result<HashMap<String, ThreadSummary>, DbErr> {
    let mut out = HashMap::new();
    if event_ids.is_empty() {
        return Ok(out);
    }
    let mut placeholders = Vec::with_capacity(event_ids.len());
    let mut args: Vec<Value> = Vec::with_capacity(event_ids.len() + 1);
    for id in event_ids {
        placeholders.push("?");
        args.push(id.as_str().into());
    }
    args.push("m.thread".into());
    let sql = format!(
        "SELECT r.relates_to_id, r.event_id, e.topological_ordering, e.stream_ordering
         FROM event_relations r INNER JOIN events e ON e.event_id = r.event_id
         WHERE r.relates_to_id IN ({}) AND r.relation_type = ?
         ORDER BY e.topological_ordering DESC, e.stream_ordering DESC",
        placeholders.join(", ")
    );
    let mut counts: HashMap<String, i64> = HashMap::new();
    for row in db.query_all_raw(stmt(db, &sql, args)).await? {
        let root: String = row.try_get_by_index(0)?;
        let latest: String = row.try_get_by_index(1)?;
        *counts.entry(root.clone()).or_insert(0) += 1;
        out.entry(root).or_insert(ThreadSummary {
            count: 0,
            latest_event_id: latest,
        });
    }
    for (root, summary) in out.iter_mut() {
        summary.count = counts.get(root).copied().unwrap_or(0);
    }
    Ok(out)
}

/// The applicable edit (`m.replace`) for each event — Synapse
/// `RelationsWorkerStore.get_applicable_edits` (relations.py:517-584).
///
/// Synapse settles "was this edit allowed to happen" in the join itself
/// (relations.py:552-560, SQLite branch 566-578): `edit.sender =
/// original.sender AND edit.type = original.type AND edit.room_id =
/// original.room_id`. Only those candidates compete, and the newest one wins
/// — a later `m.replace` from another sender (or of another type) is not an
/// edit of the original at all and must not displace the author's own edit.
pub async fn get_applicable_edits(
    db: &impl ConnectionTrait,
    event_ids: &[String],
) -> Result<HashMap<String, String>, DbErr> {
    let mut out = HashMap::new();
    if event_ids.is_empty() {
        return Ok(out);
    }
    let mut placeholders = Vec::with_capacity(event_ids.len());
    let mut args: Vec<Value> = Vec::with_capacity(event_ids.len() + 1);
    for id in event_ids {
        placeholders.push("?");
        args.push(id.as_str().into());
    }
    args.push("m.replace".into());
    let sql = format!(
        "SELECT r.relates_to_id, r.event_id
         FROM event_relations r
         INNER JOIN events e ON e.event_id = r.event_id
         INNER JOIN events o ON o.event_id = r.relates_to_id
             AND e.sender = o.sender AND e.type = o.type AND e.room_id = o.room_id
         WHERE r.relates_to_id IN ({}) AND r.relation_type = ?
         ORDER BY e.topological_ordering DESC, e.stream_ordering DESC",
        placeholders.join(", ")
    );
    for row in db.query_all_raw(stmt(db, &sql, args)).await? {
        let parent: String = row.try_get_by_index(0)?;
        let edit: String = row.try_get_by_index(1)?;
        // First row per parent is the newest (ORDER BY ... DESC).
        out.entry(parent).or_insert(edit);
    }
    Ok(out)
}

/// The senders of the given events (the edit's, for the `m.replace` bundle).
/// [`get_applicable_edits`] already restricts candidates to edits whose
/// sender matches the original's; the bundle still needs the sender to
/// render the replacement event.
pub async fn get_event_senders(
    db: &impl ConnectionTrait,
    event_ids: &[String],
) -> Result<HashMap<String, String>, DbErr> {
    let mut out = HashMap::new();
    if event_ids.is_empty() {
        return Ok(out);
    }
    let mut placeholders = Vec::with_capacity(event_ids.len());
    let mut args: Vec<Value> = Vec::with_capacity(event_ids.len());
    for id in event_ids {
        placeholders.push("?");
        args.push(id.as_str().into());
    }
    let sql = format!(
        "SELECT event_id, sender FROM events WHERE event_id IN ({})",
        placeholders.join(", ")
    );
    for row in db.query_all_raw(stmt(db, &sql, args)).await? {
        out.insert(row.try_get_by_index::<String>(0)?, row.try_get_by_index(1)?);
    }
    Ok(out)
}

/// Reference relations (`m.reference`) for the given events — Synapse
/// `RelationsWorkerStore.get_references_for_events`, capped at 20 per event
/// (the `chunk` cap of the bundled aggregation).
pub async fn get_references_for_events(
    db: &impl ConnectionTrait,
    event_ids: &[String],
) -> Result<HashMap<String, Vec<String>>, DbErr> {
    let mut out = HashMap::new();
    if event_ids.is_empty() {
        return Ok(out);
    }
    let mut placeholders = Vec::with_capacity(event_ids.len());
    let mut args: Vec<Value> = Vec::with_capacity(event_ids.len() + 1);
    for id in event_ids {
        placeholders.push("?");
        args.push(id.as_str().into());
    }
    args.push("m.reference".into());
    let sql = format!(
        "SELECT r.relates_to_id, r.event_id
         FROM event_relations r INNER JOIN events e ON e.event_id = r.event_id
         WHERE r.relates_to_id IN ({}) AND r.relation_type = ?
         ORDER BY e.topological_ordering DESC, e.stream_ordering DESC",
        placeholders.join(", ")
    );
    for row in db.query_all_raw(stmt(db, &sql, args)).await? {
        let parent: String = row.try_get_by_index(0)?;
        let child: String = row.try_get_by_index(1)?;
        let list = out.entry(parent).or_insert_with(Vec::new);
        if list.len() < 20 {
            list.push(child);
        }
    }
    Ok(out)
}

/// The redaction event ids that redact any of `event_ids` — used to attach
/// `unsigned.redacted_because` when the stored JSON is already censored.
pub async fn get_redactions_for_events(
    db: &impl ConnectionTrait,
    event_ids: &[String],
) -> Result<HashMap<String, String>, DbErr> {
    let mut out = HashMap::new();
    if event_ids.is_empty() {
        return Ok(out);
    }
    let mut placeholders = Vec::with_capacity(event_ids.len());
    let mut args: Vec<Value> = Vec::with_capacity(event_ids.len());
    for id in event_ids {
        placeholders.push("?");
        args.push(id.as_str().into());
    }
    let sql = format!(
        "SELECT redacts, event_id FROM redactions WHERE redacts IN ({})",
        placeholders.join(", ")
    );
    for row in db.query_all_raw(stmt(db, &sql, args)).await? {
        out.insert(row.try_get_by_index::<String>(0)?, row.try_get_by_index(1)?);
    }
    Ok(out)
}

/// The event id of the state event that `(event_type, state_key)` held
/// *before* `before_stream` — the `unsigned.prev_content` source (Synapse
/// stores `prev_content` at persist time; the local-only cut recomputes it
/// from the timeline, which is equivalent without federation backfill).
pub async fn get_prev_state_event_id(
    db: &impl ConnectionTrait,
    room_id: &str,
    event_type: &str,
    state_key: &str,
    before_stream: i64,
) -> Result<Option<String>, DbErr> {
    let sql = "SELECT event_id FROM events
               WHERE room_id = ? AND type = ? AND state_key = ?
                 AND stream_ordering < ? AND NOT outlier
               ORDER BY stream_ordering DESC LIMIT 1";
    let rows = db
        .query_all_raw(stmt(
            db,
            sql,
            vec![
                room_id.into(),
                event_type.into(),
                state_key.into(),
                before_stream.into(),
            ],
        ))
        .await?;
    rows.first().map(|row| row.try_get_by_index(0)).transpose()
}

/// The users `ignorer_user_id` has on their `m.ignored_user_list`
/// (Synapse `MainStore.ignored_users`).
pub async fn get_ignored_users(
    db: &impl ConnectionTrait,
    ignorer_user_id: &str,
) -> Result<Vec<String>, DbErr> {
    let sql = "SELECT ignored_user_id FROM ignored_users WHERE ignorer_user_id = ?";
    let mut out = Vec::new();
    for row in db
        .query_all_raw(stmt(db, sql, vec![ignorer_user_id.into()]))
        .await?
    {
        out.push(row.try_get_by_index(0)?);
    }
    Ok(out)
}

/// Synapse `RelationsWorkerStore.get_thread_id`: follow `event_relations`
/// upwards from `event_id` and return the thread root once a `m.thread` edge
/// is found — `"main"` when the walk reaches an event with no parent (or no
/// `m.thread` edge at all, e.g. a plain reply or annotation on the main
/// timeline). Multi-level relations (an annotation of a threaded event) land
/// in the thread of their parent.
pub async fn get_thread_id(db: &impl ConnectionTrait, event_id: &str) -> Result<String, DbErr> {
    let sql = "SELECT relates_to_id, relation_type FROM event_relations WHERE event_id = ?";
    let mut current = event_id.to_owned();
    // Cycles cannot occur in a well-formed DAG; the cap only stops a runaway
    // walk on a corrupted table.
    for _ in 0..64 {
        let Some(row) = db
            .query_one_raw(stmt(db, sql, vec![current.as_str().into()]))
            .await?
        else {
            return Ok("main".to_owned());
        };
        let relates_to: String = row.try_get_by_index(0)?;
        let relation_type: String = row.try_get_by_index(1)?;
        if relation_type == "m.thread" {
            return Ok(relates_to);
        }
        current = relates_to;
    }
    Ok("main".to_owned())
}

/// Count each thread root's replies per sender — Synapse
/// `RelationsWorkerStore.get_threaded_messages_per_user` (relations.py:719),
/// consumed by the bundled-aggregation `m.thread` count so the viewer's
/// ignored users can be subtracted from the raw [`get_thread_summaries`] count.
///
/// Returns `(thread_root, sender) -> reply count`. `user_ids` empty is a
/// no-op returning an empty map (Synapse's early return).
pub async fn get_threaded_messages_per_user(
    db: &impl ConnectionTrait,
    thread_ids: &[String],
    user_ids: &[String],
) -> Result<HashMap<(String, String), i64>, DbErr> {
    let mut out = HashMap::new();
    if thread_ids.is_empty() || user_ids.is_empty() {
        return Ok(out);
    }
    let mut thread_marks = Vec::with_capacity(thread_ids.len());
    let mut user_marks = Vec::with_capacity(user_ids.len());
    let mut args: Vec<Value> = Vec::with_capacity(thread_ids.len() + user_ids.len() + 1);
    args.push("m.thread".into());
    for user_id in user_ids {
        user_marks.push("?");
        args.push(user_id.as_str().into());
    }
    for thread_id in thread_ids {
        thread_marks.push("?");
        args.push(thread_id.as_str().into());
    }
    let sql = format!(
        "SELECT parent.event_id, child.sender, COUNT(child.event_id)
         FROM events AS child
         INNER JOIN event_relations USING (event_id)
         INNER JOIN events AS parent ON
             parent.event_id = relates_to_id
             AND parent.room_id = child.room_id
         WHERE relation_type = ?
           AND child.sender IN ({})
           AND relates_to_id IN ({})
         GROUP BY parent.event_id, child.sender",
        user_marks.join(", "),
        thread_marks.join(", ")
    );
    for row in db.query_all_raw(stmt(db, &sql, args)).await? {
        let parent: String = row.try_get_by_index(0)?;
        let sender: String = row.try_get_by_index(1)?;
        let count: i64 = row.try_get_by_index(2)?;
        out.insert((parent, sender), count);
    }
    Ok(out)
}

/// Which of `event_ids` have at least one relation from `senders` of type
/// `rel_types` — Synapse `RelationsWorkerStore.events_have_relations`
/// (relations.py:824), backing `Filter.related_by_senders` /
/// `related_by_rel_types` (MSC3871). Empty `senders` / `rel_types` is no
/// restriction (Synapse's "the event has the required relations" early
/// return), so the answer is then the input set.
pub async fn events_have_relations(
    db: &impl ConnectionTrait,
    event_ids: &[String],
    senders: &[String],
    rel_types: &[String],
) -> Result<HashSet<String>, DbErr> {
    if event_ids.is_empty() {
        return Ok(HashSet::new());
    }
    if senders.is_empty() && rel_types.is_empty() {
        return Ok(event_ids.iter().cloned().collect());
    }
    let mut clauses = Vec::new();
    let mut args: Vec<Value> = Vec::new();
    let mut marks = Vec::with_capacity(event_ids.len());
    for id in event_ids {
        marks.push("?");
        args.push(id.as_str().into());
    }
    clauses.push(format!("relates_to_id IN ({})", marks.join(", ")));
    if !senders.is_empty() {
        let mut sender_marks = Vec::with_capacity(senders.len());
        for sender in senders {
            sender_marks.push("?");
            args.push(sender.as_str().into());
        }
        clauses.push(format!("sender IN ({})", sender_marks.join(", ")));
    }
    if !rel_types.is_empty() {
        let mut type_marks = Vec::with_capacity(rel_types.len());
        for rel_type in rel_types {
            type_marks.push("?");
            args.push(rel_type.as_str().into());
        }
        clauses.push(format!("relation_type IN ({})", type_marks.join(", ")));
    }
    let sql = format!(
        "SELECT relates_to_id FROM event_relations
         INNER JOIN events USING (event_id)
         WHERE {}",
        clauses.join(" AND ")
    );
    let mut out = HashSet::new();
    for row in db.query_all_raw(stmt(db, &sql, args)).await? {
        out.insert(row.try_get_by_index(0)?);
    }
    Ok(out)
}

/// Paginate a room's events by `(topological_ordering, stream_ordering)` —
/// Synapse `_paginate_room_events_by_topological_ordering_txn`
/// (stream.py:694-801) minus the multi-writer instance map, which the
/// local-only cut does not exercise.
///
/// Returns `(events, next_token, limited)` where `next_token` is the
/// `(topo, stream)` pair Synapse hands back (`stream - 1` when walking
/// backwards). `from`/`to` are `(topological, stream)` bounds; a `None`
/// topological slot means the token is live and only the stream is compared.
///
/// When `filter` is given it is pushed into the query as a WHERE over the
/// event's `type`/`sender`/`state_key` presence so `limit` counts *matching*
/// events (Synapse `filter_to_clause` applied before LIMIT).
pub async fn paginate_room_events_by_topological_ordering(
    db: &impl ConnectionTrait,
    room_id: &str,
    from: Option<TopoBound>,
    to: Option<TopoBound>,
    forward: bool,
    limit: i64,
    filter: Option<&RoomEventFilterSql>,
) -> Result<(Vec<(String, i64, i64)>, TopoBound, bool), DbErr> {
    if limit <= 0 {
        return Ok((Vec::new(), from.unwrap_or((Some(0), 0)), false));
    }
    let mut where_clause = vec![
        "room_id = ?".to_owned(),
        "NOT outlier".to_owned(),
        "rejection_reason IS NULL".to_owned(),
        "NOT soft_failed".to_owned(),
    ];
    let mut args: Vec<Value> = vec![room_id.into()];
    let page_clause = pagination_clause(forward, from, to);
    if !page_clause.is_empty() {
        where_clause.push(page_clause);
    }
    if let Some(filter) = filter {
        let (clause, filter_args) = filter.to_sql();
        if !clause.is_empty() {
            where_clause.push(clause);
            args.extend(filter_args);
        }
    }
    // Synapse stream.py:2305-2330: only join `event_labels` when a labels
    // filter is present (an unlabeled join multiplies rows per label), and
    // only go DISTINCT when several labels could match one event.
    let mut select_keywords = "SELECT";
    let mut join_clause = String::new();
    let labels_multi = filter
        .and_then(|f| f.labels.as_ref())
        .is_some_and(|labels| labels.len() > 1);
    if filter.is_some_and(|f| f.labels.as_ref().is_some_and(|l| !l.is_empty())) {
        join_clause
            .push_str(" LEFT JOIN event_labels USING (event_id, room_id, topological_ordering)");
        if labels_multi {
            select_keywords = "SELECT DISTINCT";
        }
    }
    let fetch_limit = limit.saturating_add(1).max(1);
    args.push(fetch_limit.into());
    let order = if forward { "ASC" } else { "DESC" };
    let sql = format!(
        "{select_keywords} event_id, topological_ordering, stream_ordering FROM events{join_clause}
         WHERE {}
         ORDER BY topological_ordering {order}, stream_ordering {order}
         LIMIT ?",
        where_clause.join(" AND ")
    );
    let rows = db.query_all_raw(stmt(db, &sql, args)).await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push((
            row.try_get_by_index(0)?,
            row.try_get_by_index(1)?,
            row.try_get_by_index(2)?,
        ));
    }
    let limited = out.len() as i64 > limit;
    if limited {
        out.truncate(limit.max(0) as usize);
    }
    let next = match out.last() {
        Some((_, topo, stream)) => {
            let stream = if forward { *stream } else { *stream - 1 };
            (Some(*topo), stream)
        }
        None => to.or(from).unwrap_or((Some(0), 0)),
    };
    Ok((out, next, limited))
}

/// The SQL half of a `RoomEventFilter` (Synapse `stream.py:filter_to_clause`).
#[derive(Clone, Debug, Default)]
pub struct RoomEventFilterSql {
    pub types: Option<Vec<String>>,
    pub not_types: Vec<String>,
    pub senders: Option<Vec<String>>,
    pub not_senders: Vec<String>,
    pub rooms: Option<Vec<String>>,
    pub not_rooms: Vec<String>,
    pub contains_url: Option<bool>,
    /// `Filter.labels` (MSC2326): keep only events carrying one of these
    /// labels. Pushed into the query as an OR-clause over the
    /// `event_labels` LEFT JOIN Synapse adds (stream.py:2305-2330).
    pub labels: Option<Vec<String>>,
    /// `Filter.not_labels`: drop events carrying any of these labels.
    ///
    /// Synapse applies this in `Filter.check_fields` (application layer,
    /// stream.py:536-542 leaves it out of `filter_to_clause` because "via a
    /// SQL query is non-trivial"). The port folds it into the same WHERE as a
    /// `NOT EXISTS (event_labels ...)` — the same result set as the post
    /// filter, and the only place it can live given the handler reads this
    /// struct. See the data-gate summary for the recorded deviation.
    pub not_labels: Vec<String>,
}

impl RoomEventFilterSql {
    /// The WHERE fragment plus its bind parameters. Empty clause means "no
    /// restriction". Synapse `stream.py:filter_to_clause`: a trailing `*` in
    /// a type pattern becomes a SQL `LIKE` (`m.room.*` → `m.room.%`).
    ///
    /// The `labels` OR-clause reads the `label` column of the
    /// `event_labels` LEFT JOIN the caller must add (see
    /// [`paginate_room_events_by_topological_ordering`]); `not_labels` is
    /// self-contained.
    pub fn to_sql(&self) -> (String, Vec<Value>) {
        let mut parts: Vec<String> = Vec::new();
        let mut args: Vec<Value> = Vec::new();
        if let Some(types) = &self.types
            && !types.is_empty()
        {
            let mut marks = Vec::with_capacity(types.len());
            for pattern in types {
                if pattern.contains('*') {
                    marks.push("type LIKE ?".to_owned());
                    args.push(pattern.replace('*', "%").into());
                } else {
                    marks.push("type = ?".to_owned());
                    args.push(pattern.as_str().into());
                }
            }
            parts.push(format!("({})", marks.join(" OR ")));
        }
        for pattern in &self.not_types {
            if pattern.contains('*') {
                parts.push("type NOT LIKE ?".to_owned());
                args.push(pattern.replace('*', "%").into());
            } else {
                parts.push("type != ?".to_owned());
                args.push(pattern.as_str().into());
            }
        }
        if let Some(senders) = &self.senders
            && !senders.is_empty()
        {
            let marks = vec!["sender = ?"; senders.len()].join(" OR ");
            parts.push(format!("({marks})"));
            args.extend(senders.iter().map(|t| t.as_str().into()));
        }
        for sender in &self.not_senders {
            parts.push("sender != ?".to_owned());
            args.push(sender.as_str().into());
        }
        if let Some(rooms) = &self.rooms
            && !rooms.is_empty()
        {
            let marks = vec!["room_id = ?"; rooms.len()].join(" OR ");
            parts.push(format!("({marks})"));
            args.extend(rooms.iter().map(|t| t.as_str().into()));
        }
        for room in &self.not_rooms {
            parts.push("room_id != ?".to_owned());
            args.push(room.as_str().into());
        }
        match self.contains_url {
            Some(true) => parts.push("contains_url = true".to_owned()),
            Some(false) => parts.push("(contains_url IS NULL OR contains_url = false)".to_owned()),
            None => {}
        }
        // Synapse `filter_to_clause` labels clause: an OR over `label = ?`
        // against the joined `event_labels` rows (stream.py:536-542). The
        // join is only added when this is set (stream.py:2309-2313).
        if let Some(labels) = &self.labels
            && !labels.is_empty()
        {
            let marks = vec!["label = ?"; labels.len()].join(" OR ");
            parts.push(format!("({marks})"));
            args.extend(labels.iter().map(|t| t.as_str().into()));
        }
        // `not_labels`: NOT EXISTS over `event_labels` — see the struct field
        // docs for why this is SQL here and a post-filter in Synapse.
        if !self.not_labels.is_empty() {
            let mut marks = Vec::with_capacity(self.not_labels.len());
            for label in &self.not_labels {
                marks.push("?");
                args.push(label.as_str().into());
            }
            parts.push(format!(
                "NOT EXISTS (SELECT 1 FROM event_labels AS nl \
                 WHERE nl.event_id = events.event_id AND nl.label IN ({}))",
                marks.join(", ")
            ));
        }
        (parts.join(" AND "), args)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    //! SQLite in-memory coverage for the relations read surface, running the
    //! real `0500_events.sql` DDL (`events`, `event_relations`, `redactions`)
    //! plus `0900_account_data.sql`'s `ignored_users` denormalisation. Seeding
    //! writes rows straight to the tables (the persist path is
    //! [`crate::repo::persist`], a separate seam) — what is under test is the
    //! read half. Expected semantics are Synapse
    //! `storage/databases/main/relations.py` and the ported DAG of
    //! `tests/storage/test_relations.py`.

    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection};

    /// Strip `--` line comments and split on `;` (same splitter as
    /// repo/threads.rs).
    fn split_sql(sql: &str) -> Vec<String> {
        let mut stripped = String::new();
        for line in sql.lines() {
            match line.find("--") {
                Some(idx) => {
                    stripped.push_str(&line[..idx]);
                }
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

    async fn test_db() -> DatabaseConnection {
        let mut opt = ConnectOptions::new("sqlite::memory:");
        opt.max_connections(1).sqlx_logging(false);
        let db = Database::connect(opt).await.expect("connect sqlite");
        for file in [
            include_str!("../migrations/0500_events.sql"),
            include_str!("../migrations/2400_event_soft_failed.sql"),
            include_str!("../migrations/0900_account_data.sql"),
        ] {
            for statement in split_sql(file) {
                db.execute_unprepared(&statement).await.expect("migration");
            }
        }
        db
    }

    /// One `events` row with every column spelled out; the read side only
    /// ever sees these columns.
    #[allow(clippy::too_many_arguments)]
    async fn seed_full(
        db: &DatabaseConnection,
        id: &str,
        topo: i64,
        stream: i64,
        sender: &str,
        event_type: &str,
        room_id: &str,
        state_key: Option<&str>,
        outlier: bool,
        rejection_reason: Option<&str>,
        contains_url: Option<bool>,
    ) {
        let state_key_sql = match state_key {
            Some(key) => format!("'{key}'"),
            None => "NULL".to_owned(),
        };
        let rejection_sql = match rejection_reason {
            Some(reason) => format!("'{reason}'"),
            None => "NULL".to_owned(),
        };
        let contains_url_sql = match contains_url {
            Some(value) => if value { "1" } else { "0" }.to_owned(),
            None => "NULL".to_owned(),
        };
        db.execute_unprepared(&format!(
            "INSERT INTO events (topological_ordering, event_id, type, room_id, outlier, depth, \
             origin_server_ts, sender, stream_ordering, state_key, rejection_reason, contains_url) \
             VALUES ({topo}, '{id}', '{event_type}', '{room_id}', {}, {topo}, {topo}, '{sender}', \
             {stream}, {state_key_sql}, {rejection_sql}, {contains_url_sql})",
            if outlier { 1 } else { 0 },
        ))
        .await
        .expect("events row");
    }

    /// A plain timeline message in `!r:hs`.
    async fn seed_msg(
        db: &DatabaseConnection,
        id: &str,
        topo: i64,
        stream: i64,
        sender: &str,
        event_type: &str,
    ) {
        seed_full(
            db, id, topo, stream, sender, event_type, "!r:hs", None, false, None, None,
        )
        .await;
    }

    /// One `event_relations` row: `child` relates to `parent`.
    async fn seed_relation(
        db: &DatabaseConnection,
        child: &str,
        parent: &str,
        rel_type: &str,
        aggregation_key: Option<&str>,
    ) {
        let key_sql = match aggregation_key {
            Some(key) => format!("'{key}'"),
            None => "NULL".to_owned(),
        };
        db.execute_unprepared(&format!(
            "INSERT INTO event_relations (event_id, relates_to_id, relation_type, aggregation_key) \
             VALUES ('{child}', '{parent}', '{rel_type}', {key_sql})"
        ))
        .await
        .expect("event_relations row");
    }

    /// One `redactions` row: `redaction_id` redacts `target_id`.
    async fn seed_redaction(db: &DatabaseConnection, redaction_id: &str, target_id: &str) {
        db.execute_unprepared(&format!(
            "INSERT INTO redactions (event_id, redacts, have_censored) \
             VALUES ('{redaction_id}', '{target_id}', 1)"
        ))
        .await
        .expect("redactions row");
    }

    /// One `event_labels` row (the persist path's
    /// `events::insert_labels_for_event_txn` shape).
    async fn seed_label(db: &DatabaseConnection, event_id: &str, label: &str, topo: i64) {
        db.execute_unprepared(&format!(
            "INSERT INTO event_labels (event_id, label, room_id, topological_ordering) \
             VALUES ('{event_id}', '{label}', '!r:hs', {topo})"
        ))
        .await
        .expect("event_labels row");
    }

    /// The shared four-kind fixture: `$p` carries a reply, an edit and a
    /// reaction (plus a redaction of the reaction, recorded in `redactions`).
    async fn seed_kinds(db: &DatabaseConnection) {
        seed_msg(db, "$p", 1, 1, "@alice:hs", "m.room.message").await;
        seed_msg(db, "$reply", 2, 2, "@bob:hs", "m.room.message").await;
        seed_relation(db, "$reply", "$p", "m.in_reply_to", None).await;
        seed_msg(db, "$edit", 3, 3, "@alice:hs", "m.room.message").await;
        seed_relation(db, "$edit", "$p", "m.replace", None).await;
        seed_msg(db, "$react", 4, 4, "@bob:hs", "m.reaction").await;
        seed_relation(db, "$react", "$p", "m.annotation", Some("+1")).await;
        seed_msg(db, "$redact", 5, 5, "@alice:hs", "m.room.redaction").await;
        seed_redaction(db, "$redact", "$react").await;
    }

    fn ids_of(rows: &[RelatedEventRow]) -> Vec<String> {
        rows.iter().map(|row| row.event_id.clone()).collect()
    }

    // -- get_relations_for_event --------------------------------------------

    #[tokio::test]
    async fn relations_for_event_lists_reply_edit_reaction() {
        let db = test_db().await;
        seed_kinds(&db).await;

        let (rows, next) =
            get_relations_for_event(&db, "$p", None, None, 10, true, None, None, false)
                .await
                .unwrap();
        // Topological ordering, ascending: reply, edit, reaction.
        assert_eq!(ids_of(&rows), ["$reply", "$edit", "$react"]);
        assert_eq!(next, None);
        assert_eq!(rows[0].relation_type, "m.in_reply_to");
        assert_eq!(rows[1].relation_type, "m.replace");
        assert_eq!(rows[2].relation_type, "m.annotation");
        assert_eq!(rows[2].sender, "@bob:hs");
        assert_eq!(rows[2].topological_ordering, 4);
        assert_eq!(rows[2].stream_ordering, 4);

        // Backwards is the Synapse default direction: newest first.
        let (rows, next) =
            get_relations_for_event(&db, "$p", None, None, 10, false, None, None, false)
                .await
                .unwrap();
        assert_eq!(ids_of(&rows), ["$react", "$edit", "$reply"]);
        assert_eq!(next, None);

        // Unknown parent: empty page.
        let (rows, next) =
            get_relations_for_event(&db, "$missing", None, None, 10, true, None, None, false)
                .await
                .unwrap();
        assert!(rows.is_empty());
        assert_eq!(next, None);
    }

    #[tokio::test]
    async fn relations_for_event_redaction_bookkeeping() {
        let db = test_db().await;
        seed_kinds(&db).await;

        // A redaction of the reaction is recorded in `redactions`, keyed by
        // the redacted event (what `unsigned.redacted_because` is built from).
        let redactions = get_redactions_for_events(&db, &["$react".to_owned(), "$p".to_owned()])
            .await
            .unwrap();
        assert_eq!(redactions.len(), 1);
        assert_eq!(
            redactions.get("$react").map(String::as_str),
            Some("$redact")
        );

        // The read side stays unfiltered: the row is still listed. Synapse
        // drops `m.replace` rows of an already-redacted *parent* in
        // relations.py:281-283 (they leak the original content); that check
        // is the caller's (it knows the parent's redaction state), exactly as
        // the module doc says.
        let (rows, _) = get_relations_for_event(&db, "$p", None, None, 10, true, None, None, false)
            .await
            .unwrap();
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().any(|row| row.relation_type == "m.replace"));

        // Unknown events have no redactions.
        let none = get_redactions_for_events(&db, &["$p".to_owned()])
            .await
            .unwrap();
        assert!(none.is_empty());
    }

    #[tokio::test]
    async fn relations_for_event_rel_type_and_event_type_filters() {
        let db = test_db().await;
        seed_kinds(&db).await;

        let (rows, _) = get_relations_for_event(
            &db,
            "$p",
            Some("m.annotation"),
            None,
            10,
            true,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(ids_of(&rows), ["$react"]);

        let (rows, _) = get_relations_for_event(
            &db,
            "$p",
            None,
            Some("m.reaction"),
            10,
            true,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(ids_of(&rows), ["$react"]);

        let (rows, _) = get_relations_for_event(
            &db,
            "$p",
            None,
            Some("m.room.message"),
            10,
            true,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(ids_of(&rows), ["$reply", "$edit"]);

        // Both filters combine; a mismatched pair returns nothing.
        let (rows, _) = get_relations_for_event(
            &db,
            "$p",
            Some("m.replace"),
            Some("m.room.message"),
            10,
            true,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(ids_of(&rows), ["$edit"]);

        let (rows, _) = get_relations_for_event(
            &db,
            "$p",
            Some("m.replace"),
            Some("m.reaction"),
            10,
            true,
            None,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(rows.is_empty());
    }

    #[tokio::test]
    async fn relations_for_event_pagination_bound_is_two_column() {
        let db = test_db().await;
        seed_msg(&db, "$p", 1, 1, "@alice:hs", "m.room.message").await;
        // Two children share a topological ordering; the stream column is
        // the tiebreak Synapse's `(topo, stream)` predicate exists for.
        for (id, topo, stream) in [
            ("$c1", 2, 20),
            ("$c2", 2, 21),
            ("$c3", 3, 22),
            ("$c4", 4, 23),
        ] {
            seed_msg(&db, id, topo, stream, "@bob:hs", "m.reaction").await;
            seed_relation(&db, id, "$p", "m.annotation", None).await;
        }

        // Forward: oldest first, next token is the last row verbatim.
        let (rows, next) =
            get_relations_for_event(&db, "$p", None, None, 2, true, None, None, false)
                .await
                .unwrap();
        assert_eq!(ids_of(&rows), ["$c1", "$c2"]);
        assert_eq!(next, Some((Some(2), 21)));

        // Resuming forward is exclusive of the token's row.
        let (rows, next) = get_relations_for_event(
            &db,
            "$p",
            None,
            None,
            2,
            true,
            Some((Some(2), 21)),
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(ids_of(&rows), ["$c3", "$c4"]);
        assert_eq!(next, None);

        // Backwards: newest first, next token is `stream - 1` so the last
        // row of the chunk is not returned again.
        let (rows, next) =
            get_relations_for_event(&db, "$p", None, None, 1, false, None, None, false)
                .await
                .unwrap();
        assert_eq!(ids_of(&rows), ["$c4"]);
        assert_eq!(next, Some((Some(4), 22)));

        let (rows, _) = get_relations_for_event(
            &db,
            "$p",
            None,
            None,
            10,
            false,
            Some((Some(4), 22)),
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(ids_of(&rows), ["$c3", "$c2", "$c1"]);

        // The equal-topo row is found through the stream column only.
        let (rows, _) = get_relations_for_event(
            &db,
            "$p",
            None,
            None,
            10,
            true,
            Some((Some(2), 20)),
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(ids_of(&rows), ["$c2", "$c3", "$c4"]);

        // `to` is inclusive forwards and exclusive backwards (Synapse
        // `generate_pagination_where_clause`).
        let (rows, _) = get_relations_for_event(
            &db,
            "$p",
            None,
            None,
            10,
            true,
            Some((Some(2), 20)),
            Some((Some(3), 22)),
            false,
        )
        .await
        .unwrap();
        assert_eq!(ids_of(&rows), ["$c2", "$c3"]);

        let (rows, _) = get_relations_for_event(
            &db,
            "$p",
            None,
            None,
            10,
            false,
            Some((Some(3), 22)),
            Some((Some(2), 20)),
            false,
        )
        .await
        .unwrap();
        assert_eq!(ids_of(&rows), ["$c3", "$c2"]);

        // A live token has no topological slot and bounds the stream only.
        let (rows, _) = get_relations_for_event(
            &db,
            "$p",
            None,
            None,
            10,
            true,
            Some((None, 21)),
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(ids_of(&rows), ["$c3", "$c4"]);

        // Non-positive limits are a short-circuit empty page.
        let (rows, next) =
            get_relations_for_event(&db, "$p", None, None, 0, true, None, None, false)
                .await
                .unwrap();
        assert!(rows.is_empty());
        assert_eq!(next, None);
    }

    #[tokio::test]
    async fn relations_for_event_recurse_follows_the_chain_to_the_bound() {
        let db = test_db().await;
        seed_msg(&db, "$p", 1, 1, "@alice:hs", "m.room.message").await;
        // $a..$f: a five-level chain hanging off $p.
        for (id, topo, stream) in [
            ("$a", 2, 20),
            ("$b", 3, 21),
            ("$c", 4, 22),
            ("$d", 5, 23),
            ("$e", 6, 24),
            ("$f", 7, 25),
        ] {
            seed_msg(&db, id, topo, stream, "@bob:hs", "m.room.message").await;
        }
        seed_relation(&db, "$a", "$p", "m.in_reply_to", None).await;
        seed_relation(&db, "$b", "$a", "m.in_reply_to", None).await;
        seed_relation(&db, "$c", "$b", "m.in_reply_to", None).await;
        seed_relation(&db, "$d", "$c", "m.in_reply_to", None).await;
        seed_relation(&db, "$e", "$d", "m.in_reply_to", None).await;
        seed_relation(&db, "$f", "$e", "m.in_reply_to", None).await;

        // Without recursion only the direct child.
        let (rows, _) = get_relations_for_event(&db, "$p", None, None, 10, true, None, None, false)
            .await
            .unwrap();
        assert_eq!(ids_of(&rows), ["$a"]);

        // Recursion reaches depth 4 (`depth <= 3`), so $f at depth 5 is out.
        let (rows, _) = get_relations_for_event(&db, "$p", None, None, 10, true, None, None, true)
            .await
            .unwrap();
        assert_eq!(ids_of(&rows), ["$a", "$b", "$c", "$d", "$e"]);

        // The page and its lookahead span the whole recursive set.
        let (rows, next) =
            get_relations_for_event(&db, "$p", None, None, 2, true, None, None, true)
                .await
                .unwrap();
        assert_eq!(ids_of(&rows), ["$a", "$b"]);
        assert_eq!(next, Some((Some(3), 21)));
        let (rows, _) = get_relations_for_event(&db, "$p", None, None, 10, true, next, None, true)
            .await
            .unwrap();
        assert_eq!(ids_of(&rows), ["$c", "$d", "$e"]);
    }

    #[tokio::test]
    async fn relations_for_event_recurse_filters_every_level() {
        let db = test_db().await;
        seed_msg(&db, "$p", 1, 1, "@alice:hs", "m.room.message").await;
        // A message, a reaction, then another message.
        seed_msg(&db, "$a", 2, 20, "@bob:hs", "m.room.message").await;
        seed_msg(&db, "$b", 3, 21, "@bob:hs", "m.reaction").await;
        seed_msg(&db, "$c", 4, 22, "@bob:hs", "m.room.message").await;
        seed_relation(&db, "$a", "$p", "m.annotation", None).await;
        seed_relation(&db, "$b", "$a", "m.annotation", None).await;
        seed_relation(&db, "$c", "$b", "m.annotation", None).await;

        // The relation-type filter keeps the reaction out of the result, and
        // the walk still traverses it to find `$c`.
        let (rows, _) = get_relations_for_event(
            &db,
            "$p",
            Some("m.annotation"),
            Some("m.room.message"),
            10,
            true,
            None,
            None,
            true,
        )
        .await
        .unwrap();
        assert_eq!(ids_of(&rows), ["$a", "$c"]);
    }

    #[tokio::test]
    async fn relations_for_event_recurse_terminates_on_a_cycle() {
        let db = test_db().await;
        seed_msg(&db, "$p", 1, 1, "@alice:hs", "m.room.message").await;
        seed_msg(&db, "$a", 2, 20, "@bob:hs", "m.room.message").await;
        // `$p -> $a -> $p -> ...`: one row per event, so this pair is a cycle.
        seed_relation(&db, "$a", "$p", "m.in_reply_to", None).await;
        seed_relation(&db, "$p", "$a", "m.in_reply_to", None).await;

        // The depth bound ends the walk after five rows instead of looping.
        let (rows, _) = get_relations_for_event(&db, "$p", None, None, 10, true, None, None, true)
            .await
            .unwrap();
        assert_eq!(rows.len(), 5);
        assert_eq!(rows.iter().filter(|row| row.event_id == "$p").count(), 2);
        assert_eq!(rows.iter().filter(|row| row.event_id == "$a").count(), 3);
    }

    // -- thread summaries / participation ----------------------------------

    #[tokio::test]
    async fn thread_summaries_count_replies_and_pick_the_latest() {
        let db = test_db().await;
        // $t1: three threaded replies; $t2: one; $empty: none.
        seed_msg(&db, "$t1", 1, 1, "@alice:hs", "m.room.message").await;
        seed_msg(&db, "$t2", 1, 2, "@alice:hs", "m.room.message").await;
        seed_msg(&db, "$empty", 1, 3, "@alice:hs", "m.room.message").await;
        for (id, topo, stream, sender) in [
            ("$r1", 2, 20, "@alice:hs"),
            ("$r2", 3, 21, "@bob:hs"),
            ("$r3", 4, 22, "@alice:hs"),
        ] {
            seed_msg(&db, id, topo, stream, sender, "m.room.message").await;
            seed_relation(&db, id, "$t1", "m.thread", None).await;
        }
        seed_msg(&db, "$r4", 2, 30, "@bob:hs", "m.room.message").await;
        seed_relation(&db, "$r4", "$t2", "m.thread", None).await;

        let summaries = get_thread_summaries(
            &db,
            &[
                "$t1".to_owned(),
                "$t2".to_owned(),
                "$empty".to_owned(),
                "$missing".to_owned(),
            ],
        )
        .await
        .unwrap();

        let t1 = summaries.get("$t1").expect("t1 summary");
        assert_eq!(t1.count, 3);
        assert_eq!(t1.latest_event_id, "$r3");
        let t2 = summaries.get("$t2").expect("t2 summary");
        assert_eq!(t2.count, 1);
        assert_eq!(t2.latest_event_id, "$r4");
        // Roots without threaded replies are absent (Synapse maps them to
        // `None`; the absent key is this cut's spelling of that).
        assert!(!summaries.contains_key("$empty"));
        assert!(!summaries.contains_key("$missing"));

        // Empty input: empty map.
        assert!(get_thread_summaries(&db, &[]).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn thread_summary_latest_is_topological_ordering_first() {
        let db = test_db().await;
        // Synapse relations.py:653-656: the latest reply is the first row of
        // `ORDER BY child.topological_ordering DESC, child.stream_ordering DESC`
        // — topological ordering wins over stream position.
        seed_msg(&db, "$t", 1, 1, "@alice:hs", "m.room.message").await;
        seed_msg(&db, "$hi_topo", 5, 2, "@alice:hs", "m.room.message").await;
        seed_relation(&db, "$hi_topo", "$t", "m.thread", None).await;
        seed_msg(&db, "$hi_stream", 4, 9, "@bob:hs", "m.room.message").await;
        seed_relation(&db, "$hi_stream", "$t", "m.thread", None).await;

        let summaries = get_thread_summaries(&db, &["$t".to_owned()]).await.unwrap();
        let summary = summaries.get("$t").expect("summary");
        assert_eq!(summary.count, 2);
        assert_eq!(summary.latest_event_id, "$hi_topo");

        // Equal topological ordering: the stream column is the tiebreak.
        seed_msg(&db, "$t2", 1, 20, "@alice:hs", "m.room.message").await;
        seed_msg(&db, "$eq_a", 6, 21, "@alice:hs", "m.room.message").await;
        seed_relation(&db, "$eq_a", "$t2", "m.thread", None).await;
        seed_msg(&db, "$eq_b", 6, 22, "@bob:hs", "m.room.message").await;
        seed_relation(&db, "$eq_b", "$t2", "m.thread", None).await;

        let summaries = get_thread_summaries(&db, &["$t2".to_owned()])
            .await
            .unwrap();
        let summary = summaries.get("$t2").expect("summary");
        assert_eq!(summary.count, 2);
        assert_eq!(summary.latest_event_id, "$eq_b");
    }

    #[tokio::test]
    async fn threads_participated_counts_thread_senders_only() {
        let db = test_db().await;
        seed_msg(&db, "$t1", 1, 1, "@alice:hs", "m.room.message").await;
        seed_msg(&db, "$t2", 1, 2, "@alice:hs", "m.room.message").await;
        seed_msg(&db, "$t3", 1, 3, "@alice:hs", "m.room.message").await;
        // Alice replied in $t1; bob only annotated $t1 (annotations are not
        // thread participation — relations.py:800-803 filters on
        // relation_type = m.thread).
        seed_msg(&db, "$r1", 2, 10, "@alice:hs", "m.room.message").await;
        seed_relation(&db, "$r1", "$t1", "m.thread", None).await;
        seed_msg(&db, "$a1", 2, 11, "@bob:hs", "m.reaction").await;
        seed_relation(&db, "$a1", "$t1", "m.annotation", Some("+1")).await;
        // Carol replied in $t3; $t2 has no replies at all.
        seed_msg(&db, "$r3", 2, 12, "@carol:hs", "m.room.message").await;
        seed_relation(&db, "$r3", "$t3", "m.thread", None).await;

        let all = ["$t1".to_owned(), "$t2".to_owned(), "$t3".to_owned()];
        assert_eq!(
            get_threads_participated(&db, &all, "@alice:hs")
                .await
                .unwrap(),
            HashSet::from(["$t1".to_owned()])
        );
        assert_eq!(
            get_threads_participated(&db, &all, "@carol:hs")
                .await
                .unwrap(),
            HashSet::from(["$t3".to_owned()])
        );
        assert!(
            get_threads_participated(&db, &all, "@bob:hs")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            get_threads_participated(&db, &[], "@alice:hs")
                .await
                .unwrap()
                .is_empty()
        );
    }

    // -- get_applicable_edits ----------------------------------------------

    #[tokio::test]
    async fn applicable_edits_latest_same_sender_wins() {
        let db = test_db().await;
        seed_msg(&db, "$ev", 1, 1, "@alice:hs", "m.room.message").await;
        seed_msg(&db, "$e1", 2, 2, "@alice:hs", "m.room.message").await;
        seed_relation(&db, "$e1", "$ev", "m.replace", None).await;
        seed_msg(&db, "$e2", 3, 3, "@alice:hs", "m.room.message").await;
        seed_relation(&db, "$e2", "$ev", "m.replace", None).await;

        let edits = get_applicable_edits(&db, &["$ev".to_owned()])
            .await
            .unwrap();
        assert_eq!(edits.get("$ev").map(String::as_str), Some("$e2"));

        // The edit's sender is what the bundle shows next to the replacement.
        let senders = get_event_senders(&db, &["$ev".to_owned(), "$e2".to_owned()])
            .await
            .unwrap();
        assert_eq!(senders.get("$ev").map(String::as_str), Some("@alice:hs"));
        assert_eq!(senders.get("$e2").map(String::as_str), Some("@alice:hs"));

        assert!(get_applicable_edits(&db, &[]).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn applicable_edits_ignore_other_senders() {
        // Synapse relations.py:552-560 (and the SQLite branch 566-578) joins
        // the edit to the original on
        // `edit.sender = original.sender AND edit.type = original.type AND
        // edit.room_id = original.room_id` — an edit that fails the match is
        // not an edit of that event at all, so nothing replaces it.
        let db = test_db().await;
        seed_msg(&db, "$ev", 1, 1, "@alice:hs", "m.room.message").await;
        seed_msg(&db, "$bob_edit", 2, 2, "@bob:hs", "m.room.message").await;
        seed_relation(&db, "$bob_edit", "$ev", "m.replace", None).await;

        let edits = get_applicable_edits(&db, &["$ev".to_owned()])
            .await
            .unwrap();
        assert!(!edits.contains_key("$ev"));
    }

    #[tokio::test]
    async fn applicable_edits_wrong_sender_does_not_displace_own_edit() {
        // Alice edits, then bob "edits". Bob's later event must not displace
        // alice's applicable edit: Synapse only considers same-sender edits
        // before picking the newest (relations.py:544-545 "Fetches latest edit
        // that has the same type and sender as the original").
        let db = test_db().await;
        seed_msg(&db, "$ev", 1, 1, "@alice:hs", "m.room.message").await;
        seed_msg(&db, "$e_alice", 2, 2, "@alice:hs", "m.room.message").await;
        seed_relation(&db, "$e_alice", "$ev", "m.replace", None).await;
        seed_msg(&db, "$e_bob", 3, 3, "@bob:hs", "m.room.message").await;
        seed_relation(&db, "$e_bob", "$ev", "m.replace", None).await;

        let edits = get_applicable_edits(&db, &["$ev".to_owned()])
            .await
            .unwrap();
        assert_eq!(edits.get("$ev").map(String::as_str), Some("$e_alice"));
    }

    #[tokio::test]
    async fn applicable_edits_ignore_other_types() {
        // Synapse's own `tests/rest/client/test_relations.py::test_multi_edit`
        // third edit is sent as `m.room.message.WRONG_TYPE` and never bundles.
        let db = test_db().await;
        seed_msg(&db, "$ev", 1, 1, "@alice:hs", "m.room.message").await;
        seed_msg(&db, "$e1", 2, 2, "@alice:hs", "m.room.message").await;
        seed_relation(&db, "$e1", "$ev", "m.replace", None).await;
        seed_msg(
            &db,
            "$e_wrong",
            3,
            3,
            "@alice:hs",
            "m.room.message.WRONG_TYPE",
        )
        .await;
        seed_relation(&db, "$e_wrong", "$ev", "m.replace", None).await;

        let edits = get_applicable_edits(&db, &["$ev".to_owned()])
            .await
            .unwrap();
        assert_eq!(edits.get("$ev").map(String::as_str), Some("$e1"));
    }

    // -- get_ignored_users --------------------------------------------------

    #[tokio::test]
    async fn ignored_users_denormalisation() {
        let db = test_db().await;
        for (ignorer, ignored) in [
            ("@alice:hs", "@bob:hs"),
            ("@alice:hs", "@carol:hs"),
            ("@bob:hs", "@dave:hs"),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO ignored_users (ignorer_user_id, ignored_user_id) \
                 VALUES ('{ignorer}', '{ignored}')"
            ))
            .await
            .expect("ignored_users row");
        }

        let mut alice = get_ignored_users(&db, "@alice:hs").await.unwrap();
        alice.sort();
        assert_eq!(alice, ["@bob:hs", "@carol:hs"]);
        assert_eq!(
            get_ignored_users(&db, "@bob:hs").await.unwrap(),
            ["@dave:hs"]
        );
        assert!(
            get_ignored_users(&db, "@nobody:hs")
                .await
                .unwrap()
                .is_empty()
        );
    }

    // -- get_thread_id ------------------------------------------------------

    #[tokio::test]
    async fn thread_id_walks_up_the_relations_tree_only() {
        // Port of Synapse `tests/storage/test_relations.py::test_get_thread_id`:
        //
        //     A <---[m.thread]-- B <--[m.annotation]-- C
        //     ^
        //     |--[m.reference]-- D <--[m.annotation]-- E
        //
        //     F <--[m.annotation]-- G
        let db = test_db().await;
        seed_relation(&db, "B", "A", "m.thread", None).await;
        seed_relation(&db, "C", "B", "m.annotation", None).await;
        seed_relation(&db, "D", "A", "m.reference", None).await;
        seed_relation(&db, "E", "D", "m.annotation", None).await;
        seed_relation(&db, "G", "F", "m.annotation", None).await;

        // The thread and children of it resolve to the thread root — a
        // multi-level relation lands in the thread of its parent.
        assert_eq!(get_thread_id(&db, "B").await.unwrap(), "A");
        assert_eq!(get_thread_id(&db, "C").await.unwrap(), "A");
        // The root and events related to the root do not.
        assert_eq!(get_thread_id(&db, "A").await.unwrap(), "main");
        assert_eq!(get_thread_id(&db, "D").await.unwrap(), "main");
        assert_eq!(get_thread_id(&db, "E").await.unwrap(), "main");
        // Unrelated events are on the main timeline.
        assert_eq!(get_thread_id(&db, "F").await.unwrap(), "main");
        assert_eq!(get_thread_id(&db, "G").await.unwrap(), "main");
    }

    // -- references / prev_content -----------------------------------------

    #[tokio::test]
    async fn references_for_events_group_by_parent() {
        let db = test_db().await;
        seed_msg(&db, "$p", 1, 1, "@alice:hs", "m.room.message").await;
        seed_msg(&db, "$ref1", 2, 2, "@bob:hs", "m.room.message").await;
        seed_relation(&db, "$ref1", "$p", "m.reference", None).await;
        seed_msg(&db, "$ref2", 3, 3, "@carol:hs", "m.room.message").await;
        seed_relation(&db, "$ref2", "$p", "m.reference", None).await;
        // A different relation type is not a reference.
        seed_msg(&db, "$react", 4, 4, "@bob:hs", "m.reaction").await;
        seed_relation(&db, "$react", "$p", "m.annotation", Some("+1")).await;

        let refs = get_references_for_events(&db, &["$p".to_owned(), "$other".to_owned()])
            .await
            .unwrap();
        let mut chunk = refs.get("$p").cloned().expect("reference chunk");
        chunk.sort();
        assert_eq!(chunk, ["$ref1", "$ref2"]);
        assert!(!refs.contains_key("$other"));

        assert!(
            get_references_for_events(&db, &[])
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn prev_state_event_id_is_the_latest_before_the_cut() {
        let db = test_db().await;
        let topic = "m.room.topic";
        seed_full(
            &db,
            "$s1",
            1,
            10,
            "@alice:hs",
            topic,
            "!r:hs",
            Some(""),
            false,
            None,
            None,
        )
        .await;
        // An outlier never counts (Synapse stream SQL parity:
        // `NOT outlier`).
        seed_full(
            &db,
            "$s2",
            2,
            20,
            "@alice:hs",
            topic,
            "!r:hs",
            Some(""),
            true,
            None,
            None,
        )
        .await;
        seed_full(
            &db,
            "$s3",
            3,
            30,
            "@bob:hs",
            topic,
            "!r:hs",
            Some(""),
            false,
            None,
            None,
        )
        .await;
        // A second state key: separate stream per (type, state_key).
        seed_full(
            &db,
            "$other",
            1,
            40,
            "@alice:hs",
            topic,
            "!r:hs",
            Some("other"),
            false,
            None,
            None,
        )
        .await;

        assert_eq!(
            get_prev_state_event_id(&db, "!r:hs", topic, "", 31)
                .await
                .unwrap()
                .as_deref(),
            Some("$s3")
        );
        // The outlier at stream 20 is skipped: stream 30's predecessor is 10.
        assert_eq!(
            get_prev_state_event_id(&db, "!r:hs", topic, "", 30)
                .await
                .unwrap()
                .as_deref(),
            Some("$s1")
        );
        assert_eq!(
            get_prev_state_event_id(&db, "!r:hs", topic, "", 10)
                .await
                .unwrap(),
            None
        );
        // Other rooms, types and state keys are separate streams.
        assert_eq!(
            get_prev_state_event_id(&db, "!other:hs", topic, "", 100)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            get_prev_state_event_id(&db, "!r:hs", "m.room.name", "", 100)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            get_prev_state_event_id(&db, "!r:hs", topic, "other", 100)
                .await
                .unwrap()
                .as_deref(),
            Some("$other")
        );
    }

    // -- paginate_room_events_by_topological_ordering ----------------------

    /// Four timeline events whose `(topo, stream)` pairs force the two-column
    /// predicate: `$a` and `$b` share a topological ordering.
    async fn seed_paginate_room(db: &DatabaseConnection) {
        seed_msg(db, "$a", 2, 20, "@alice:hs", "m.room.message").await;
        seed_msg(db, "$b", 2, 21, "@bob:hs", "m.room.message").await;
        seed_msg(db, "$c", 1, 5, "@alice:hs", "m.room.message").await;
        seed_msg(db, "$d", 3, 22, "@bob:hs", "m.room.member").await;
    }

    #[tokio::test]
    async fn paginate_orders_by_topological_then_stream() {
        let db = test_db().await;
        seed_paginate_room(&db).await;

        let (events, next, limited) =
            paginate_room_events_by_topological_ordering(&db, "!r:hs", None, None, true, 10, None)
                .await
                .unwrap();
        let ids: Vec<&str> = events.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(ids, ["$c", "$a", "$b", "$d"]);
        assert!(!limited);
        // The next token is always the last row's position, `stream - 1`
        // when walking backwards.
        assert_eq!(next, (Some(3), 22));

        let (events, next, limited) =
            paginate_room_events_by_topological_ordering(&db, "!r:hs", None, None, false, 10, None)
                .await
                .unwrap();
        let ids: Vec<&str> = events.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(ids, ["$d", "$b", "$a", "$c"]);
        assert!(!limited);
        assert_eq!(next, (Some(1), 4));

        // Other rooms see nothing.
        let (events, _, _) = paginate_room_events_by_topological_ordering(
            &db,
            "!other:hs",
            None,
            None,
            true,
            10,
            None,
        )
        .await
        .unwrap();
        assert!(events.is_empty());
    }

    #[tokio::test]
    async fn paginate_limit_and_tokens_match_synapse() {
        let db = test_db().await;
        seed_paginate_room(&db).await;

        // Forward limit 1: `$c` at (1, 5), next is the row verbatim.
        let (events, next, limited) =
            paginate_room_events_by_topological_ordering(&db, "!r:hs", None, None, true, 1, None)
                .await
                .unwrap();
        assert_eq!(events[0].0, "$c");
        assert!(limited);
        assert_eq!(next, (Some(1), 5));

        // Resuming is exclusive of the token's row.
        let (events, next, limited) = paginate_room_events_by_topological_ordering(
            &db,
            "!r:hs",
            Some((Some(1), 5)),
            None,
            true,
            2,
            None,
        )
        .await
        .unwrap();
        let ids: Vec<&str> = events.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(ids, ["$a", "$b"]);
        assert!(limited);
        assert_eq!(next, (Some(2), 21));

        // Backwards limit 1: `$d` at (3, 22); the token subtracts one so the
        // chunk's last row is not returned twice.
        let (events, next, limited) =
            paginate_room_events_by_topological_ordering(&db, "!r:hs", None, None, false, 1, None)
                .await
                .unwrap();
        assert_eq!(events[0].0, "$d");
        assert!(limited);
        assert_eq!(next, (Some(3), 21));

        let (events, _, _) = paginate_room_events_by_topological_ordering(
            &db,
            "!r:hs",
            Some((Some(3), 21)),
            None,
            false,
            10,
            None,
        )
        .await
        .unwrap();
        let ids: Vec<&str> = events.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(ids, ["$b", "$a", "$c"]);

        // The equal-topo row is reached through the stream column only.
        let (events, _, _) = paginate_room_events_by_topological_ordering(
            &db,
            "!r:hs",
            Some((Some(2), 20)),
            None,
            true,
            10,
            None,
        )
        .await
        .unwrap();
        let ids: Vec<&str> = events.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(ids, ["$b", "$d"]);

        // `to` bounds: inclusive forwards, exclusive backwards.
        let (events, _, _) = paginate_room_events_by_topological_ordering(
            &db,
            "!r:hs",
            Some((Some(2), 20)),
            Some((Some(2), 21)),
            true,
            10,
            None,
        )
        .await
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, "$b");

        let (events, _, _) = paginate_room_events_by_topological_ordering(
            &db,
            "!r:hs",
            Some((Some(2), 21)),
            Some((Some(2), 20)),
            false,
            10,
            None,
        )
        .await
        .unwrap();
        let ids: Vec<&str> = events.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(ids, ["$b"]);

        // Live token: stream-only bound.
        let (events, _, _) = paginate_room_events_by_topological_ordering(
            &db,
            "!r:hs",
            Some((None, 21)),
            None,
            true,
            10,
            None,
        )
        .await
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, "$d");

        // Empty page: the next token falls back to the caller's bound.
        let (events, next, limited) = paginate_room_events_by_topological_ordering(
            &db,
            "!r:hs",
            Some((Some(3), 22)),
            None,
            true,
            10,
            None,
        )
        .await
        .unwrap();
        assert!(events.is_empty());
        assert!(!limited);
        assert_eq!(next, (Some(3), 22));

        // Non-positive limits short-circuit.
        let (events, _, limited) =
            paginate_room_events_by_topological_ordering(&db, "!r:hs", None, None, true, 0, None)
                .await
                .unwrap();
        assert!(events.is_empty());
        assert!(!limited);
    }

    #[tokio::test]
    async fn paginate_skips_outliers_and_rejected_events() {
        let db = test_db().await;
        seed_msg(&db, "$ok", 1, 1, "@alice:hs", "m.room.message").await;
        seed_full(
            &db,
            "$outlier",
            2,
            2,
            "@alice:hs",
            "m.room.message",
            "!r:hs",
            None,
            true,
            None,
            None,
        )
        .await;
        seed_full(
            &db,
            "$rejected",
            3,
            3,
            "@alice:hs",
            "m.room.message",
            "!r:hs",
            None,
            false,
            Some("m.forbidden"),
            None,
        )
        .await;

        let (events, _, _) =
            paginate_room_events_by_topological_ordering(&db, "!r:hs", None, None, true, 10, None)
                .await
                .unwrap();
        let ids: Vec<&str> = events.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(ids, ["$ok"]);
    }

    #[tokio::test]
    async fn paginate_room_event_filter_sql() {
        let db = test_db().await;
        seed_full(
            &db,
            "$msg_alice",
            1,
            1,
            "@alice:hs",
            "m.room.message",
            "!r:hs",
            None,
            false,
            None,
            None,
        )
        .await;
        seed_full(
            &db,
            "$msg_bob",
            2,
            2,
            "@bob:hs",
            "m.room.message",
            "!r:hs",
            None,
            false,
            None,
            None,
        )
        .await;
        seed_full(
            &db,
            "$member",
            3,
            3,
            "@alice:hs",
            "m.room.member",
            "!r:hs",
            Some("alice"),
            false,
            None,
            None,
        )
        .await;
        seed_full(
            &db,
            "$reaction",
            4,
            4,
            "@alice:hs",
            "m.reaction",
            "!r:hs",
            None,
            false,
            None,
            None,
        )
        .await;
        seed_full(
            &db,
            "$with_url",
            5,
            5,
            "@alice:hs",
            "m.room.message",
            "!r:hs",
            None,
            false,
            None,
            Some(true),
        )
        .await;
        seed_full(
            &db,
            "$other_room",
            6,
            6,
            "@alice:hs",
            "m.room.message",
            "!r:hs2",
            None,
            false,
            None,
            None,
        )
        .await;

        async fn run(db: &DatabaseConnection, filter: &RoomEventFilterSql) -> Vec<String> {
            let (events, _, _) = paginate_room_events_by_topological_ordering(
                db,
                "!r:hs",
                None,
                None,
                true,
                10,
                Some(filter),
            )
            .await
            .unwrap();
            events.into_iter().map(|(id, _, _)| id).collect()
        }

        // Type list with a trailing `*` becomes LIKE (Synapse
        // stream.py `filter_to_clause`): `m.room.*` matches message+member
        // but not the reaction.
        let f = RoomEventFilterSql {
            types: Some(vec!["m.room.*".to_owned()]),
            ..Default::default()
        };
        assert_eq!(
            run(&db, &f).await,
            ["$msg_alice", "$msg_bob", "$member", "$with_url"]
        );

        let f = RoomEventFilterSql {
            types: Some(vec!["m.reaction".to_owned()]),
            ..Default::default()
        };
        assert_eq!(run(&db, &f).await, ["$reaction"]);

        let f = RoomEventFilterSql {
            not_types: vec!["m.room.member".to_owned(), "m.reaction".to_owned()],
            ..Default::default()
        };
        assert_eq!(run(&db, &f).await, ["$msg_alice", "$msg_bob", "$with_url"]);

        let f = RoomEventFilterSql {
            senders: Some(vec!["@bob:hs".to_owned()]),
            ..Default::default()
        };
        assert_eq!(run(&db, &f).await, ["$msg_bob"]);

        let f = RoomEventFilterSql {
            not_senders: vec!["@bob:hs".to_owned()],
            ..Default::default()
        };
        assert_eq!(
            run(&db, &f).await,
            ["$msg_alice", "$member", "$reaction", "$with_url"]
        );

        // The rooms clauses bind: without them these would not come back
        // empty (the row for `!r:hs2` is outside the page's room either way).
        let f = RoomEventFilterSql {
            rooms: Some(vec!["!r:hs2".to_owned()]),
            ..Default::default()
        };
        assert!(run(&db, &f).await.is_empty());

        let f = RoomEventFilterSql {
            rooms: Some(vec!["!r:hs".to_owned()]),
            ..Default::default()
        };
        assert_eq!(
            run(&db, &f).await,
            [
                "$msg_alice",
                "$msg_bob",
                "$member",
                "$reaction",
                "$with_url"
            ]
        );

        let f = RoomEventFilterSql {
            not_rooms: vec!["!r:hs".to_owned()],
            ..Default::default()
        };
        assert!(run(&db, &f).await.is_empty());

        // `contains_url = true` narrows to the flagged row; `Some(false)`
        // is the NULL-or-false spelling.
        let f = RoomEventFilterSql {
            contains_url: Some(true),
            ..Default::default()
        };
        assert_eq!(run(&db, &f).await, ["$with_url"]);

        let f = RoomEventFilterSql {
            contains_url: Some(false),
            ..Default::default()
        };
        assert_eq!(
            run(&db, &f).await,
            ["$msg_alice", "$msg_bob", "$member", "$reaction"]
        );

        // An empty filter restricts nothing.
        assert_eq!(
            run(&db, &RoomEventFilterSql::default()).await,
            [
                "$msg_alice",
                "$msg_bob",
                "$member",
                "$reaction",
                "$with_url"
            ]
        );

        // Labels (Synapse stream.py:536-542 + the 2305-2330 LEFT JOIN):
        // `$msg_alice` carries two labels so the multi-label OR can double
        // the row — DISTINCT keeps the page one-row-per-event.
        seed_label(&db, "$msg_alice", "work", 1).await;
        seed_label(&db, "$msg_alice", "pin", 1).await;
        seed_label(&db, "$msg_bob", "pin", 2).await;

        let f = RoomEventFilterSql {
            labels: Some(vec!["pin".to_owned()]),
            ..Default::default()
        };
        assert_eq!(run(&db, &f).await, ["$msg_alice", "$msg_bob"]);

        let f = RoomEventFilterSql {
            labels: Some(vec!["pin".to_owned(), "work".to_owned()]),
            ..Default::default()
        };
        assert_eq!(run(&db, &f).await, ["$msg_alice", "$msg_bob"]);

        // `not_labels` drops events carrying any listed label (Synapse
        // `Filter.check_fields`; folded into SQL here).
        let f = RoomEventFilterSql {
            not_labels: vec!["pin".to_owned()],
            ..Default::default()
        };
        assert_eq!(run(&db, &f).await, ["$member", "$reaction", "$with_url"]);
    }

    #[tokio::test]
    async fn threaded_messages_per_user_counts_replies_per_sender() {
        let db = test_db().await;
        seed_msg(&db, "$root", 1, 1, "@alice:hs", "m.room.message").await;
        seed_msg(&db, "$r1", 2, 2, "@bob:hs", "m.room.message").await;
        seed_relation(&db, "$r1", "$root", "m.thread", None).await;
        seed_msg(&db, "$r2", 3, 3, "@bob:hs", "m.room.message").await;
        seed_relation(&db, "$r2", "$root", "m.thread", None).await;
        seed_msg(&db, "$r3", 4, 4, "@carol:hs", "m.room.message").await;
        seed_relation(&db, "$r3", "$root", "m.thread", None).await;
        // Not a thread reply: must not be counted.
        seed_msg(&db, "$reply", 5, 5, "@bob:hs", "m.room.message").await;
        seed_relation(&db, "$reply", "$root", "m.in_reply_to", None).await;

        let counts = get_threaded_messages_per_user(
            &db,
            &["$root".to_owned()],
            &["@bob:hs".to_owned(), "@carol:hs".to_owned()],
        )
        .await
        .unwrap();
        assert_eq!(counts.len(), 2);
        assert_eq!(counts[&("$root".to_owned(), "@bob:hs".to_owned())], 2);
        assert_eq!(counts[&("$root".to_owned(), "@carol:hs".to_owned())], 1);

        // Empty user set is Synapse's early return.
        assert!(
            get_threaded_messages_per_user(&db, &["$root".to_owned()], &[])
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn events_have_relations_filters_by_sender_and_rel_type() {
        let db = test_db().await;
        seed_msg(&db, "$p", 1, 1, "@alice:hs", "m.room.message").await;
        seed_msg(&db, "$q", 2, 2, "@alice:hs", "m.room.message").await;
        seed_msg(&db, "$react", 3, 3, "@bob:hs", "m.reaction").await;
        seed_relation(&db, "$react", "$p", "m.annotation", Some("+1")).await;

        // No restrictions: every parent "has the required relations"
        // (Synapse relations.py:836-837 early return).
        let ids = vec!["$p".to_owned(), "$q".to_owned()];
        assert_eq!(
            events_have_relations(&db, &ids, &[], &[]).await.unwrap(),
            HashSet::from(["$p".to_owned(), "$q".to_owned()])
        );

        let hit = events_have_relations(
            &db,
            &ids,
            &["@bob:hs".to_owned()],
            &["m.annotation".to_owned()],
        )
        .await
        .unwrap();
        assert_eq!(hit, HashSet::from(["$p".to_owned()]));

        // Wrong sender: no parents qualify.
        let miss = events_have_relations(
            &db,
            &ids,
            &["@carol:hs".to_owned()],
            &["m.annotation".to_owned()],
        )
        .await
        .unwrap();
        assert!(miss.is_empty());

        // Wrong rel type: same.
        let miss =
            events_have_relations(&db, &ids, &["@bob:hs".to_owned()], &["m.thread".to_owned()])
                .await
                .unwrap();
        assert!(miss.is_empty());
    }
}
