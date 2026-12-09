//! Fan push actions from every room placement into the user's home.

use std::collections::HashSet;
use std::sync::Arc;

use serde_json::Value;
use shitpost_core::types::{HttpPushAction, Session, StoredEvent, UserPushAction};
use shitpost_core::{ApiError, Result};

use crate::Ctx;

/// One action and the event needed to render/deliver it without a second RPC.
pub struct FanAction {
    pub action: UserPushAction,
    pub event: Value,
}

/// Return actions from the home shard and every other placement the user has
/// joined. `since` is an exclusive lower stream cursor; `before` an exclusive
/// upper cursor for `/notifications` pagination.
pub async fn for_user(
    ctx: &Ctx,
    user_id: &str,
    before: Option<i64>,
    limit: i64,
    only_highlight: bool,
    since: i64,
) -> Result<Vec<FanAction>> {
    let mut out = Vec::new();
    let rows = shitpost_data::repo::push::get_push_actions_for_user(
        &ctx.database,
        user_id,
        before,
        limit,
        only_highlight,
    )
    .await
    .map_err(|error| ApiError::internal_error(error.to_string()))?;
    for row in rows {
        if row.stream_ordering <= since {
            continue;
        }
        let Some(stored) = shitpost_data::repo::events::get_event(&ctx.database, &row.event_id)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?
        else {
            continue;
        };
        out.push(FanAction {
            action: row,
            event: crate::message::wire_stored(&stored, &Default::default())?,
        });
    }

    let Some(cluster) = &ctx.cluster else {
        return Ok(out);
    };
    let rooms = shitpost_data::repo::membership_projection::joined_rooms(&ctx.database, user_id)
        .await
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    let mut regions = std::collections::BTreeSet::new();
    for room_id in rooms {
        let placement = cluster
            .directory()
            .get_room(&room_id)
            .await
            .map_err(|error| ApiError::internal_error(error.to_string()))?;
        if let Some(placement) = placement
            && placement.region != cluster.self_region()
        {
            regions.insert(placement.region);
        }
    }
    if regions.is_empty() {
        return Ok(out);
    }
    let user = user_id
        .parse()
        .map_err(|_| ApiError::internal_error("user id"))?;
    let session = Session::user(user, "".into());
    for region in regions {
        let value =
            crate::internal::call_push_actions(ctx, &region, user_id, &session, since).await?;
        let Some(actions) = value["actions"].as_array() else {
            continue;
        };
        for entry in actions {
            let action: UserPushAction = serde_json::from_value(entry["action"].clone())
                .map_err(|error| ApiError::internal_error(error.to_string()))?;
            if action.stream_ordering <= since
                || before.is_some_and(|before| action.stream_ordering >= before)
                || (only_highlight && !action.highlight)
            {
                continue;
            }
            out.push(FanAction {
                action,
                event: entry["event"].clone(),
            });
        }
    }
    let mut seen = HashSet::new();
    out.retain(|entry| seen.insert(entry.action.event_id.clone()));
    out.sort_by(|left, right| {
        right
            .action
            .stream_ordering
            .cmp(&left.action.stream_ordering)
            .then_with(|| left.action.event_id.cmp(&right.action.event_id))
    });
    out.truncate(limit.max(1) as usize);
    Ok(out)
}

/// Convert a fan-in action into the pusher's existing local representation.
pub fn http_action(entry: &FanAction, user_id: &str) -> Result<(HttpPushAction, StoredEvent)> {
    let event: ruma::events::AnyTimelineEvent = serde_json::from_value(entry.event.clone())
        .map_err(|error| ApiError::internal_error(error.to_string()))?;
    Ok((
        HttpPushAction {
            room_id: entry.action.room_id.clone(),
            event_id: entry.action.event_id.clone(),
            stream_ordering: entry.action.stream_ordering,
            actions: entry.action.actions.clone(),
            user_id: user_id.to_owned(),
            profile_tag: entry.action.profile_tag.clone(),
        },
        StoredEvent {
            event: Arc::new(event),
            stream_ordering: entry.action.stream_ordering,
            topological_ordering: entry.action.topological_ordering,
            replaces_state: None,
        },
    ))
}
