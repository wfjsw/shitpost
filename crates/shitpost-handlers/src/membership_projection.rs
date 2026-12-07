//! Consume the placement projection stream into the local projection table.

use ruma::events::room::member::MembershipState;
use shitpost_core::{ApiError, Result};
use shitpost_data::repo;

use crate::Ctx;

const BATCH: u64 = 500;

/// Drain projection rows for `user_id` from local and remote placements.
/// Idempotent by event id.
pub async fn consume(ctx: &Ctx, user_id: &str) -> Result<()> {
    let Some(cluster) = &ctx.cluster else {
        return Ok(());
    };
    let mut rooms = repo::membership_projection::joined_rooms(&ctx.database, user_id)
        .await
        .map_err(db)?;
    for room in repo::rooms::get_rooms_for_user(&ctx.database, user_id)
        .await
        .map_err(db)?
    {
        if !rooms.contains(&room) {
            rooms.push(room);
        }
    }
    rooms.sort();
    for room in rooms {
        let placement = cluster
            .directory()
            .get_room(&room)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        match placement {
            Some(placement) if placement.region != cluster.self_region() => {
                consume_remote(ctx, user_id, &room, &placement).await;
            }
            _ => consume_local(ctx, user_id, &room).await?,
        }
    }
    Ok(())
}

async fn consume_local(ctx: &Ctx, user_id: &str, room_id: &str) -> Result<()> {
    let Some(cluster) = &ctx.cluster else {
        return Ok(());
    };
    let mut position =
        repo::membership_projection::consumer_position(&ctx.database, user_id, room_id)
            .await
            .map_err(db)?;
    loop {
        let rows = repo::membership_projection::stream_after(
            &ctx.database,
            room_id,
            user_id,
            position,
            BATCH,
        )
        .await
        .map_err(db)?;
        if rows.is_empty() {
            break;
        }
        let count = rows.len();
        let start = position;
        for (next, ordering, json) in rows {
            if let Err(error) =
                apply(ctx, user_id, &json, next, ordering, cluster.self_region()).await
            {
                tracing::warn!(%error, %room_id, "projection apply");
                break;
            }
            position = next;
        }
        repo::membership_projection::set_consumer_position(
            &ctx.database,
            user_id,
            room_id,
            position,
        )
        .await
        .map_err(db)?;
        if position == start || count < BATCH as usize {
            break;
        }
    }
    Ok(())
}

async fn consume_remote(
    ctx: &Ctx,
    user_id: &str,
    room_id: &str,
    placement: &shitpost_cluster::Placement,
) {
    let after =
        match repo::membership_projection::consumer_position(&ctx.database, user_id, room_id).await
        {
            Ok(value) => value,
            Err(error) => {
                tracing::warn!(%error, %room_id, "projection position");
                return;
            }
        };
    let rows = match crate::internal::call_projection(
        ctx,
        &placement.region,
        room_id,
        placement.fence,
        user_id,
        after,
    )
    .await
    {
        Ok(rows) => rows,
        Err(error) => {
            tracing::debug!(%error, %room_id, "projection fetch");
            return;
        }
    };
    let mut position = after;
    for (next, ordering, json) in rows {
        if let Err(error) = apply(ctx, user_id, &json, next, ordering, &placement.region).await {
            tracing::warn!(%error, %room_id, "projection apply");
            break;
        }
        position = next;
    }
    if position > after
        && let Err(error) = repo::membership_projection::set_consumer_position(
            &ctx.database,
            user_id,
            room_id,
            position,
        )
        .await
    {
        tracing::warn!(%error, %room_id, "projection position write");
    }
}

async fn apply(
    ctx: &Ctx,
    user_id: &str,
    json: &str,
    _position: i64,
    stream_ordering: i64,
    region: &str,
) -> Result<()> {
    let value: serde_json::Value = match serde_json::from_str(json) {
        Ok(value) => value,
        Err(error) => {
            // A poison row is skipped rather than blocking the room forever.
            tracing::warn!(%error, "projection event JSON");
            return Ok(());
        }
    };
    let (Some(event_id), Some(room_id), Some(state_key)) = (
        value["event_id"].as_str(),
        value["room_id"].as_str(),
        value["state_key"].as_str(),
    ) else {
        return Ok(());
    };
    if state_key != user_id {
        return Ok(());
    }
    let membership = value["content"]["membership"].as_str().unwrap_or("leave");
    repo::membership_projection::record(
        &ctx.database,
        event_id,
        room_id,
        state_key,
        membership,
        stream_ordering,
        json,
        region,
    )
    .await
    .map(|_| ())
    .map_err(db)
}

/// Wake remote rooms' homes: fetch new wakeup positions and touch the local
/// hint. Hints stay non-authoritative; the next poll reads real events.
pub async fn consume_wakeups(ctx: &Ctx, user_id: &str) -> Result<()> {
    let Some(cluster) = &ctx.cluster else {
        return Ok(());
    };
    for room in joined_rooms(ctx, user_id).await? {
        let placement = cluster
            .directory()
            .get_room(&room)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        let Some(placement) = placement else {
            continue;
        };
        if placement.region == cluster.self_region() {
            continue;
        }
        let after = repo::wakeup::consumer_position(&ctx.database, user_id, &room)
            .await
            .map_err(db)?;
        match crate::internal::call_wakeups(
            ctx,
            &placement.region,
            &room,
            placement.fence,
            user_id,
            after,
        )
        .await
        {
            Ok(Some(last)) if last > after => {
                repo::wakeup::set_consumer_position(&ctx.database, user_id, &room, last)
                    .await
                    .map_err(db)?;
                ctx.notify.publish("events");
            }
            Ok(_) => {}
            Err(error) => tracing::debug!(%error, %room, "wakeup fetch"),
        }
    }
    Ok(())
}

/// Current membership: projection first, local row fallback.
pub async fn membership(ctx: &Ctx, user_id: &str, room_id: &str) -> Result<Option<String>> {
    consume(ctx, user_id).await?;
    if let Some(row) =
        repo::membership_projection::current_membership(&ctx.database, user_id, room_id)
            .await
            .map_err(db)?
    {
        return Ok(Some(row.membership));
    }
    Ok(
        repo::rooms::get_local_current_membership_for_user_in_room(&ctx.database, user_id, room_id)
            .await
            .map_err(db)?
            .map(|(_, membership)| membership),
    )
}

/// Joined rooms: projection plus local rows, deduped and sorted.
pub async fn joined_rooms(ctx: &Ctx, user_id: &str) -> Result<Vec<String>> {
    consume(ctx, user_id).await?;
    let mut rooms = repo::membership_projection::joined_rooms(&ctx.database, user_id)
        .await
        .map_err(db)?;
    for room in repo::rooms::get_rooms_for_user(&ctx.database, user_id)
        .await
        .map_err(db)?
    {
        if !rooms.contains(&room) {
            rooms.push(room);
        }
    }
    rooms.sort();
    Ok(rooms)
}

/// Rooms whose newest membership for `user_id` is one of `memberships`,
/// forgetting the forgotten. Projection rows cover remote rooms; local rows
/// cover rooms this region hosts. Search uses `join|leave|ban`.
pub async fn rooms_for_user_where_membership_is(
    ctx: &Ctx,
    user_id: &str,
    memberships: &[MembershipState],
) -> Result<Vec<String>> {
    consume(ctx, user_id).await?;
    let membership_strings: Vec<String> = memberships
        .iter()
        .map(|membership| membership.as_str().to_owned())
        .collect();
    let mut rooms = repo::membership_projection::rooms_where_membership_is(
        &ctx.database,
        user_id,
        &membership_strings,
    )
    .await
    .map_err(db)?;
    for (room, _, _) in repo::rooms::get_rooms_for_local_user_where_membership_is(
        &ctx.database,
        user_id,
        memberships,
    )
    .await
    .map_err(db)?
    {
        if !rooms.contains(&room) {
            rooms.push(room);
        }
    }
    // Projection rows survive leave, so forgotten rooms would otherwise
    // reappear through this half.
    let forgotten = repo::rooms::get_forgotten_rooms_for_user(&ctx.database, user_id)
        .await
        .map_err(db)?;
    rooms.retain(|room| !forgotten.contains(room));
    rooms.sort();
    rooms.dedup();
    Ok(rooms)
}

fn db(error: shitpost_data::sea_orm::DbErr) -> ApiError {
    ApiError::internal_error(error.to_string())
}
