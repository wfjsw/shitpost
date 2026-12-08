//! Client-side filter resolution for `/sync`.
//!
//! Synapse: `api/filtering.py:FilterCollection` + `Filter`. ruma already
//! models the filter JSON (`ruma::api::client::filter`), so this module is the
//! thin cut that turns a `FilterDefinition` into the handful of knobs the sync
//! builder reads, plus the filter-id lookup Synapse does in
//! `Filtering.get_user_filter`.
//!
//! An unknown filter id is `400 M_INVALID_PARAM` (Synapse
//! `Filtering.get_filter` raises `SynapseError(400, "No such filter")`). A
//! filter id that is not numeric is also `M_INVALID_PARAM`.

use ruma::UInt;
use ruma::api::client::filter::{FilterDefinition, RoomEventFilter, RoomFilter};
use serde_json::json;
use shitpost_core::{ApiError, Result};

use crate::Ctx;

/// One room section of a filter — Synapse `FilterCollection.__init__`
/// (api/filtering.py:205-212) builds one independent `Filter` for each of
/// `room.timeline`, `room.state`, `room.ephemeral` and `room.account_data`,
/// and `filter_room_state` / `filter_room_ephemeral` /
/// `filter_room_account_data` each apply *their* section's rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterSection {
    Timeline,
    State,
    Ephemeral,
    AccountData,
}

impl FilterSection {
    /// Every room section, in `FilterCollection.__init__` order.
    pub const ALL: [FilterSection; 4] = [
        FilterSection::Timeline,
        FilterSection::State,
        FilterSection::Ephemeral,
        FilterSection::AccountData,
    ];

    fn index(self) -> usize {
        match self {
            FilterSection::Timeline => 0,
            FilterSection::State => 1,
            FilterSection::Ephemeral => 2,
            FilterSection::AccountData => 3,
        }
    }

    /// The key this section is stored under inside `room`.
    fn key(self) -> &'static str {
        match self {
            FilterSection::Timeline => "timeline",
            FilterSection::State => "state",
            FilterSection::Ephemeral => "ephemeral",
            FilterSection::AccountData => "account_data",
        }
    }
}

/// MSC4429 `profile_fields` — which profile updates a `/sync` wants.
///
/// The filter object is `{changed, all, types}`: `changed` streams values that
/// changed since the token, `all` also sends the current value set for users
/// the requester shares a room with, and `types` (optional; absent means every
/// field) narrows both to named field ids. Decoded from raw JSON because
/// ruma's `FilterDefinition` does not model it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileFields {
    /// Send values that changed in the `(since, now]` window.
    pub changed: bool,
    /// Send every requested current value for room-sharing users.
    pub all: bool,
    /// Field ids to include; `None` is every field.
    pub types: Option<Vec<String>>,
}

impl ProfileFields {
    /// Whether the client opted in at all.
    pub fn is_empty(&self) -> bool {
        !self.changed && !self.all
    }

    /// Whether `field` is within the `types` restriction. An explicit empty
    /// `types` list includes nothing.
    pub fn includes(&self, field: &str) -> bool {
        self.types
            .as_ref()
            .is_none_or(|types| types.iter().any(|ty| ty == field))
    }
}

/// The MSC4429 filter key under either spelling (unstable first).
fn profile_fields_key(value: &serde_json::Value) -> Option<(&'static str, &serde_json::Value)> {
    const UNSTABLE: &str = "org.matrix.msc4429.profile_fields";
    const STABLE: &str = "profile_fields";
    [UNSTABLE, STABLE]
        .into_iter()
        .find_map(|key| value.get(key).map(|found| (key, found)))
}

/// [`ProfileFields`] out of a raw filter definition. A malformed object
/// decodes leniently here; [`validate_profile_fields_value`] reports it as a
/// 400 on the inline / stored paths.
fn profile_fields_from_value(raw: &serde_json::Value) -> ProfileFields {
    let Some(object) = profile_fields_key(raw).and_then(|(_, value)| value.as_object()) else {
        return ProfileFields::default();
    };
    let types = object
        .get("types")
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect()
        });
    ProfileFields {
        changed: object
            .get("changed")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        all: object
            .get("all")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        types,
    }
}

/// `check_valid_filter` over MSC4429's `profile_fields`: the value must be an
/// object, both flags booleans when present, and `types` an array of strings.
/// A violation is `400 M_INVALID_PARAM` like the MSC2326 labels schema.
pub fn validate_profile_fields_value(raw: &serde_json::Value) -> Result<()> {
    let Some((key, value)) = profile_fields_key(raw) else {
        return Ok(());
    };
    let object = value
        .as_object()
        .ok_or_else(|| ApiError::invalid_param(format!("{key} must be an object")))?;
    for flag in ["changed", "all"] {
        if let Some(value) = object.get(flag)
            && !value.is_boolean()
        {
            return Err(ApiError::invalid_param(format!(
                "{key}.{flag} must be a boolean"
            )));
        }
    }
    if let Some(value) = object.get("types")
        && !value
            .as_array()
            .is_some_and(|types| types.iter().all(serde_json::Value::is_string))
    {
        return Err(ApiError::invalid_param(format!(
            "{key}.types must be an array of strings"
        )));
    }
    Ok(())
}

/// The MSC2326 labels rule of one section (Synapse `Filter.labels` /
/// `Filter.not_labels`, api/filtering.py:349-350).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LabelRule {
    /// `org.matrix.labels`: keep only events carrying one of these labels.
    /// `None` is unrestricted; an explicit `Some(vec![])` matches NOTHING —
    /// Synapse `_check_fields` (api/filtering.py:453-456) evaluates
    /// `not any([])` as False for every event.
    pub labels: Option<Vec<String>>,
    /// `org.matrix.not_labels`: drop events carrying any of these labels.
    pub not_labels: Vec<String>,
}

impl LabelRule {
    /// Synapse `Filter._check_fields`' `labels` / `not_labels` matchers
    /// (api/filtering.py:422-423, 446-456) over the labels an event carries
    /// (its `content["org.matrix.labels"]`, mirrored into `event_labels`).
    pub fn matches(&self, event_labels: &[String]) -> bool {
        // "If the event matches one of the disallowed values, reject it."
        if event_labels
            .iter()
            .any(|label| self.not_labels.iter().any(|disallowed| disallowed == label))
        {
            return false;
        }
        // "Otherwise if the event does not match at least one of the allowed
        // values, reject it." An explicit empty allowlist therefore rejects
        // every event (`not any([])` is False).
        match &self.labels {
            None => true,
            Some(allowed) => event_labels
                .iter()
                .any(|label| allowed.iter().any(|a| a == label)),
        }
    }

    /// Synapse `Filter._check` (api/filtering.py:414) over a serialized event:
    /// the labels an event carries live in `content["org.matrix.labels"]`
    /// (`EventContentFields.LABELS`, api/constants.py:269). Ephemeral EDUs and
    /// account data are plain JSON dicts, so this is how
    /// `filter_room_ephemeral` / `filter_room_account_data` see their labels.
    pub fn matches_json(&self, event: &serde_json::Value) -> bool {
        let labels: Vec<String> = event
            .get("content")
            .and_then(|content| content.get("org.matrix.labels"))
            .and_then(serde_json::Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        self.matches(&labels)
    }
}

/// MSC3874 `rel_types` / `not_rel_types` (Synapse `Filter.rel_types` /
/// `Filter.not_rel_types`). ruma's filter types do not model either spelling,
/// so the rule is lifted from the raw JSON alongside [`LabelRule`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RelationTypeRule {
    /// Keep only events with one of these relation types. `None` is
    /// unrestricted; an explicit empty list matches nothing.
    rel_types: Option<Vec<String>>,
    /// Drop events with any of these relation types, taking precedence over
    /// the allowlist. Events without a relation match no denylist entry.
    not_rel_types: Vec<String>,
}

impl RelationTypeRule {
    fn from_value(value: &serde_json::Value) -> Self {
        let string_list = |key: &str| -> Option<Vec<String>> {
            value
                .get(key)
                .and_then(serde_json::Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
        };
        // Matrix's stable names and Synapse's MSC3874-gated unstable names
        // have identical matching semantics. Prefer the stable spelling when
        // a client supplies both.
        let rel_types =
            string_list("rel_types").or_else(|| string_list("org.matrix.msc3874.rel_types"));
        let not_rel_types = string_list("not_rel_types")
            .or_else(|| string_list("org.matrix.msc3874.not_rel_types"))
            .unwrap_or_default();
        Self {
            rel_types,
            not_rel_types,
        }
    }

    /// Synapse `Filter._check_fields`' exact `rel_types` / `not_rel_types`
    /// matchers (api/filtering.py:423, 446-456).
    fn matches(&self, relation_type: Option<&str>) -> bool {
        if self
            .not_rel_types
            .iter()
            .any(|disallowed| Some(disallowed.as_str()) == relation_type)
        {
            return false;
        }
        self.rel_types.as_deref().is_none_or(|allowed| {
            allowed
                .iter()
                .any(|allowed| Some(allowed.as_str()) == relation_type)
        })
    }
}

/// Synapse `Filter.filters_all_types` (api/filtering.py:362-363): an empty
/// `types` allowlist, or a `*` in `not_types` (`not_types` entries are plain
/// strings — no id format — so `"*"` is reachable here, unlike `not_senders` /
/// `not_rooms` which Synapse's `check_valid_filter` 400s).
fn filters_all_types(filter: &ruma::api::client::filter::Filter) -> bool {
    filters_all_types_of(filter.types.as_deref(), &filter.not_types)
}

/// Typed core of [`filters_all_types`], also used by the room section
/// predicates whose fields are `RoomEventFilter`s rather than `Filter`s.
fn filters_all_types_of(types: Option<&[String]>, not_types: &[String]) -> bool {
    types.is_some_and(<[_]>::is_empty) || not_types.iter().any(|ty| ty == "*")
}

/// Synapse `Filter.filters_all_senders` (api/filtering.py:365-366).
fn filters_all_senders(filter: &ruma::api::client::filter::Filter) -> bool {
    filters_all_senders_of(filter.senders.as_deref(), &filter.not_senders)
}

fn filters_all_senders_of(
    senders: Option<&[ruma::OwnedUserId]>,
    not_senders: &[ruma::OwnedUserId],
) -> bool {
    senders.is_some_and(<[_]>::is_empty) || not_senders.iter().any(|s| s.as_str() == "*")
}

/// Synapse `Filter.filters_all_rooms` (api/filtering.py:368-369).
fn filters_all_rooms(filter: &RoomFilter) -> bool {
    filters_all_rooms_of(filter.rooms.as_deref(), &filter.not_rooms)
}

fn filters_all_rooms_of(
    rooms: Option<&[ruma::OwnedRoomId]>,
    not_rooms: &[ruma::OwnedRoomId],
) -> bool {
    rooms.is_some_and(<[_]>::is_empty) || not_rooms.iter().any(|r| r.as_str() == "*")
}

/// Synapse `_matches_wildcard` (api/filtering.py:532-537) — the matcher both
/// the `types` allowlist and `not_types` denylist go through
/// (api/filtering.py:421): an exact match, or a trailing-`*` prefix match.
/// `m.room.message` does NOT match `m.room.message.extra`.
pub fn type_matches(filter_value: &str, event_type: &str) -> bool {
    match filter_value.strip_suffix('*') {
        Some(prefix) => event_type.starts_with(prefix),
        None => filter_value == event_type,
    }
}

/// Synapse `relation_from_event`: a relation has both a string `rel_type` and
/// a parent `event_id` (events/__init__.py:118-146).
pub(crate) fn relation_type_from_content(content: &serde_json::Value) -> Option<String> {
    let relation = content.get("m.relates_to")?;
    relation.get("event_id")?.as_str()?;
    relation.get("rel_type")?.as_str().map(str::to_owned)
}

/// The fields Synapse `Filter._check` reads off one event
/// (api/filtering.py:386-432), pre-extracted so the one
/// [`FilterCollection::event_matches`] helper can run over a persisted
/// timeline/state event and over a serialized EDU / account-data blob alike.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventMatchFields {
    /// `event["sender"]`, falling back to `content["user_id"]`
    /// (api/filtering.py:397-401). `None` matches no `senders` entry.
    pub sender: Option<String>,
    /// `event["type"]` (api/filtering.py:405). `None` matches no `types`
    /// entry (`_matches_wildcard` on a non-string falls through to `==`).
    pub event_type: Option<String>,
    /// `content["m.relates_to"]["rel_type"]` for a valid relation.
    pub relation_type: Option<String>,
    /// `event["room_id"]` (api/filtering.py:404) as the matcher sees it: EDUs
    /// carry it at filter time (Synapse strips it AFTER
    /// `filter_room_ephemeral`, handlers/sync.py:2847-2857), while room
    /// account-data blobs do not (handlers/sync.py:2828-2837).
    pub room_id: Option<String>,
    /// `content["org.matrix.labels"]` (`EventContentFields.LABELS`,
    /// api/constants.py:269).
    pub labels: Vec<String>,
    /// `isinstance(content.get("url"), str)` (api/filtering.py:430-432).
    pub has_url: bool,
}

impl EventMatchFields {
    /// Extract the fields off a serialized event — the `event.get(...)` reads
    /// of Synapse `Filter._check` (api/filtering.py:392-432). This is how the
    /// EDU / account-data paths see their labels (in their own `content`);
    /// persisted timeline/state events override `labels` with the durable
    /// `event_labels` rows instead.
    pub fn from_json(event: &serde_json::Value) -> Self {
        let content = event.get("content").filter(|value| value.is_object());
        let string_at = |value: Option<&serde_json::Value>| {
            value.and_then(serde_json::Value::as_str).map(str::to_owned)
        };
        let sender = string_at(event.get("sender")).or_else(|| {
            // Synapse's `content.user_id` fallback (api/filtering.py:397-401).
            string_at(content.and_then(|c| c.get("user_id")))
        });
        let labels = match content.and_then(|c| c.get("org.matrix.labels")) {
            // Synapse `_check` reads the value untyped (api/filtering.py:411):
            // an array is membership, a string is substring membership, and a
            // dict is key membership for one of the allowed values.
            Some(serde_json::Value::Array(items)) => items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect(),
            Some(serde_json::Value::String(label)) => vec![label.clone()],
            Some(serde_json::Value::Object(labels)) => labels.keys().cloned().collect(),
            _ => Vec::new(),
        };
        Self {
            sender,
            event_type: string_at(event.get("type")),
            relation_type: content.and_then(relation_type_from_content),
            room_id: string_at(event.get("room_id")),
            labels,
            has_url: content
                .and_then(|c| c.get("url"))
                .is_some_and(serde_json::Value::is_string),
        }
    }
}

/// The resolved filter for one `/sync`, exactly the knobs Synapse's
/// `FilterCollection` exposes to the sync builder.
#[derive(Clone, Debug)]
pub struct FilterCollection {
    definition: FilterDefinition,
    /// MSC2326 labels (Synapse `Filter.labels`, `api/filtering.py:349`). ruma's
    /// `RoomEventFilter` does not model these fields, so they are lifted out of
    /// the raw filter JSON here rather than being silently dropped by the ruma
    /// decode. One independent rule per room section — Synapse
    /// `FilterCollection.__init__` (api/filtering.py:205-212) reads
    /// `org.matrix.labels` / `org.matrix.not_labels` off each section's own
    /// JSON, so `room.state` labels never leak into the timeline filter.
    room_sections: [LabelRule; 4],
    /// MSC3874 relation-type rules, independent for each room section just
    /// like [`Self::room_sections`].
    room_relation_types: [RelationTypeRule; 4],
    /// MSC3440 `related_by_senders` / `related_by_rel_types` of the timeline
    /// section (ruma's `RoomEventFilter` drops them). Empty is no
    /// restriction; both are matched together through
    /// `relations::events_have_relations`.
    related_by_senders: Vec<String>,
    related_by_rel_types: Vec<String>,
    /// MSC3773's unstable filter spelling
    /// (`room.timeline.org.matrix.msc3773.unread_thread_notifications`). It is
    /// equal in meaning to the stable field; keeping which one the client used
    /// lets the response carry both spellings only to unstable clients.
    unstable_unread_thread_notifications: bool,
    /// MSC4429 profile-update selection (top-level filter JSON).
    profile_fields: ProfileFields,
    /// Whether the client used MSC4429's unstable spelling, so the response
    /// can carry the matching unstable response key.
    profile_fields_unstable: bool,
    /// Extension knobs ruma's top-level `account_data` `Filter` drops:
    /// `rooms` / `not_rooms` / `contains_url`. Synapse's `Filter._check`
    /// (api/filtering.py:404-436) still reads them for a global blob.
    account_data_rooms: Option<Vec<String>>,
    account_data_not_rooms: Vec<String>,
    account_data_url_filter: Option<ruma::api::client::filter::UrlFilter>,
    /// MSC2326 labels of the top-level `account_data` filter.
    account_data_labels: LabelRule,
    /// MSC3874 relation types of the top-level `account_data` filter.
    account_data_relation_types: RelationTypeRule,
    /// Synapse `filter_timeline_limit`: the ceiling every decoded timeline
    /// limit is clamped to. Carried per collection so
    /// [`FilterCollection::new`] keeps working without a `Ctx`.
    timeline_limit_cap: usize,
}

/// Synapse `DEFAULT_TIMELINE_LIMIT`.
const DEFAULT_TIMELINE_LIMIT: usize = 10;

impl FilterCollection {
    /// Wrap a filter definition the client sent inline or that was loaded
    /// from `user_filters`. Labels only ever come from the raw filter JSON
    /// ([`FilterCollection::resolve`]), so a programmatically built definition
    /// carries none.
    pub fn new(definition: FilterDefinition) -> Self {
        Self::from_raw_with_cap(definition, &json!({}), 100)
    }

    /// [`FilterCollection::from_raw`] with an explicit `filter_timeline_limit`.
    pub fn from_raw_with_cap(
        definition: FilterDefinition,
        raw: &serde_json::Value,
        timeline_limit_cap: usize,
    ) -> Self {
        let room = raw.get("room");
        let mut room_sections = std::array::from_fn(|_| LabelRule::default());
        let mut room_relation_types = std::array::from_fn(|_| RelationTypeRule::default());
        for section in FilterSection::ALL {
            let value = room
                .and_then(|room| room.get(section.key()))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let (labels, not_labels) = labels_from_value(&value);
            room_sections[section.index()] = LabelRule { labels, not_labels };
            room_relation_types[section.index()] = RelationTypeRule::from_value(&value);
        }
        let unstable_unread_thread_notifications = room
            .and_then(|room| room.get(FilterSection::Timeline.key()))
            .and_then(|timeline| timeline.get("org.matrix.msc3773.unread_thread_notifications"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let timeline = room.and_then(|room| room.get(FilterSection::Timeline.key()));
        let string_list = |key: &str| -> Vec<String> {
            timeline
                .and_then(|timeline| timeline.get(key))
                .and_then(serde_json::Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        let related_by_senders = string_list("related_by_senders");
        let related_by_rel_types = string_list("related_by_rel_types");
        let profile_fields = profile_fields_from_value(raw);
        let profile_fields_unstable = raw.get("org.matrix.msc4429.profile_fields").is_some();
        let account_data = raw
            .get("account_data")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let account_data_filter: RoomEventFilter =
            serde_json::from_value(account_data.clone()).unwrap_or_default();
        let (account_data_labels, account_data_not_labels) = labels_from_value(&account_data);
        Self {
            definition,
            room_sections,
            room_relation_types,
            related_by_senders,
            related_by_rel_types,
            unstable_unread_thread_notifications,
            profile_fields,
            profile_fields_unstable,
            account_data_rooms: account_data_filter
                .rooms
                .map(|rooms| rooms.into_iter().map(|room| room.to_string()).collect()),
            account_data_not_rooms: account_data_filter
                .not_rooms
                .into_iter()
                .map(|room| room.to_string())
                .collect(),
            account_data_url_filter: account_data_filter.url_filter,
            account_data_labels: LabelRule {
                labels: account_data_labels,
                not_labels: account_data_not_labels,
            },
            account_data_relation_types: RelationTypeRule::from_value(&account_data),
            timeline_limit_cap,
        }
    }

    /// Wrap a definition plus the labels fields ruma drops from the raw JSON.
    ///
    /// Synapse `FilterCollection.__init__` (api/filtering.py:205-212) builds
    /// one `Filter` per room section — `Filter(hs, room_filter_json.get(
    /// "timeline", {}))`, then the same for `"state"`, `"ephemeral"` and
    /// `"account_data"` — and `Filter.__init__` (api/filtering.py:349-350)
    /// reads `org.matrix.labels` off *that* section JSON. For a `/sync` filter
    /// definition the timeline labels therefore live at
    /// `room.timeline.org.matrix.labels`, the state labels at
    /// `room.state.org.matrix.labels`, and so on — not at the top level.
    /// (`/messages` and `/context` pass a `RoomEventFilter` JSON straight to
    /// [`labels_from_value`]; there the top level *is* the section.)
    pub fn from_raw(definition: FilterDefinition, raw: &serde_json::Value) -> Self {
        Self::from_raw_with_cap(definition, raw, 100)
    }

    /// Synapse `Filtering.get_filter` for a request's `filter=` parameter:
    /// either an inline JSON definition or a saved filter id.
    ///
    /// Synapse `check_valid_filter` (api/filtering.py:175-186) runs
    /// `USER_FILTER_SCHEMA` over an inline definition (rest/client/sync.py:222)
    /// and a schema violation is `SynapseError(400, str(e))` — so a malformed
    /// `org.matrix.labels` value 400s here rather than silently turning into a
    /// reject-everything allowlist.
    pub async fn resolve(ctx: &Ctx, user_id: &str, filter: Option<&str>) -> Result<Self> {
        let Some(raw) = filter else {
            return Ok(Self::new(FilterDefinition::default()));
        };
        let trimmed = raw.trim();
        if trimmed.starts_with('{') {
            let value: serde_json::Value = serde_json::from_str(trimmed).map_err(|error| {
                ApiError::invalid_param(format!("Invalid filter JSON: {error}"))
            })?;
            validate_sections_labels(&value)?;
            validate_profile_fields_value(&value)?;
            let definition: FilterDefinition =
                serde_json::from_value(value.clone()).map_err(|error| {
                    ApiError::invalid_param(format!("Invalid filter JSON: {error}"))
                })?;
            let filtered =
                Self::from_raw_with_cap(definition, &value, ctx.config.filter_timeline_limit);
            return Ok(filtered);
        }
        let filter_id: i64 = trimmed
            .parse()
            .map_err(|_| ApiError::invalid_param(format!("No such filter {trimmed}")))?;
        let stored =
            shitpost_data::repo::account_data::get_user_filter(&ctx.database, user_id, filter_id)
                .await
                .map_err(|error| ApiError::internal_error(format!("database error: {error}")))?
                .ok_or_else(|| ApiError::invalid_param(format!("No such filter {trimmed}")))?;
        validate_sections_labels(&stored)?;
        validate_profile_fields_value(&stored)?;
        let definition: FilterDefinition = serde_json::from_value(stored.clone())
            .map_err(|error| ApiError::invalid_param(format!("Invalid stored filter: {error}")))?;
        Ok(Self::from_raw(definition, &stored))
    }

    /// Synapse `FilterCollection.timeline_limit`: the decoded limit clamped to
    /// `filter_timeline_limit`, defaulting to Synapse's
    /// `DEFAULT_TIMELINE_LIMIT` of 10 when the filter says nothing.
    pub fn timeline_limit(&self) -> usize {
        self.room_filter()
            .timeline
            .limit
            .map(|limit| usize::try_from(limit).unwrap_or(DEFAULT_TIMELINE_LIMIT))
            .unwrap_or(DEFAULT_TIMELINE_LIMIT)
            .min(self.timeline_limit_cap)
    }

    /// Synapse `FilterCollection.state_filter`, `lazy_load_members`.
    pub fn lazy_load_members(&self) -> bool {
        matches!(
            self.room_filter().state.lazy_load_options,
            ruma::api::client::filter::LazyLoadOptions::Enabled { .. }
        )
    }

    /// Synapse `FilterCollection.state_filter`,
    /// `include_redundant_members`.
    pub fn include_redundant_members(&self) -> bool {
        matches!(
            self.room_filter().state.lazy_load_options,
            ruma::api::client::filter::LazyLoadOptions::Enabled {
                include_redundant_members: true
            }
        )
    }

    /// Synapse `FilterCollection.room_timeline_filter`'s
    /// `unread_thread_notifications`, under either the stable field or MSC3773's
    /// `org.matrix.msc3773.unread_thread_notifications` spelling.
    pub fn unread_thread_notifications(&self) -> bool {
        self.room_filter().timeline.unread_thread_notifications
            || self.unstable_unread_thread_notifications
    }

    /// Whether the client asked through the unstable MSC3773 spelling, so the
    /// response must carry that spelling as well as the stable one.
    pub fn unread_thread_notifications_unstable(&self) -> bool {
        self.unstable_unread_thread_notifications
    }

    /// The MSC2326 labels rule of one room section (Synapse builds one
    /// `Filter` per section, api/filtering.py:205-212).
    pub fn label_rule(&self, section: FilterSection) -> &LabelRule {
        &self.room_sections[section.index()]
    }

    /// Synapse `Filter.labels` (MSC2326) for one room section: keep only
    /// events carrying one of these labels. `None` is unrestricted; an
    /// explicit empty allowlist matches NOTHING (Synapse `_check_fields`,
    /// api/filtering.py:453-456).
    pub fn labels_for(&self, section: FilterSection) -> Option<&[String]> {
        self.label_rule(section).labels.as_deref()
    }

    /// Synapse `Filter.not_labels` for one room section: drop events carrying
    /// any of these labels.
    pub fn not_labels_for(&self, section: FilterSection) -> &[String] {
        &self.label_rule(section).not_labels
    }

    /// Synapse `Filter.labels` (MSC2326) for the `room.timeline` section.
    pub fn labels(&self) -> Option<&[String]> {
        self.labels_for(FilterSection::Timeline)
    }

    /// Synapse `Filter.not_labels` (MSC2326) for the `room.timeline` section.
    pub fn not_labels(&self) -> &[String] {
        self.not_labels_for(FilterSection::Timeline)
    }

    /// MSC3440 `related_by_senders` for the `room.timeline` section.
    pub fn related_by_senders(&self) -> &[String] {
        &self.related_by_senders
    }

    /// MSC3440 `related_by_rel_types` for the `room.timeline` section.
    pub fn related_by_rel_types(&self) -> &[String] {
        &self.related_by_rel_types
    }

    /// Whether the timeline has an MSC3440 relation restriction.
    pub fn has_related_by(&self) -> bool {
        !self.related_by_senders.is_empty() || !self.related_by_rel_types.is_empty()
    }

    /// Synapse `FilterCollection.filter_room_timeline`'s `include_leave`.
    pub fn include_leave(&self) -> bool {
        self.room_filter().include_leave
    }

    /// Synapse `FilterCollection.event_format`. `federation` serves the raw
    /// stored PDU; `client` serves the stripped client shape.
    pub fn event_format(&self) -> ruma::api::client::filter::EventFormat {
        self.definition.event_format.clone()
    }

    /// Synapse `FilterCollection.filter_event_fields`: an allowlist of dotted
    /// paths to keep in each event. `None` keeps the event whole.
    pub fn event_fields(&self) -> Option<&Vec<String>> {
        self.definition.event_fields.as_ref()
    }

    /// MSC4429 `profile_fields` selection.
    pub fn profile_fields(&self) -> &ProfileFields {
        &self.profile_fields
    }

    /// Whether the client used the unstable MSC4429 filter key.
    pub fn profile_fields_unstable(&self) -> bool {
        self.profile_fields_unstable
    }

    /// The raw room filter, for callers that need the per-section
    /// `RoomEventFilter` (timeline/state/ephemeral/account_data).
    pub fn room_filter(&self) -> &RoomFilter {
        &self.definition.room
    }

    /// The timeline `RoomEventFilter`, for the not-sender/not-type checks the
    /// builder applies alongside the visibility gate.
    pub fn room_timeline_filter(&self) -> &RoomEventFilter {
        &self.room_filter().timeline
    }

    /// The `RoomEventFilter` of one room section (Synapse builds one `Filter`
    /// per section, api/filtering.py:205-212).
    pub fn room_section_filter(&self, section: FilterSection) -> &RoomEventFilter {
        let room = self.room_filter();
        match section {
            FilterSection::Timeline => &room.timeline,
            FilterSection::State => &room.state,
            FilterSection::Ephemeral => &room.ephemeral,
            FilterSection::AccountData => &room.account_data,
        }
    }

    /// Synapse's `filter_room_timeline` / `filter_room_state` /
    /// `filter_room_ephemeral` / `filter_room_account_data`
    /// (api/filtering.py:254-278) over one event: `_room_filter.filter(...)`
    /// composed with the section's own `Filter._check` / `_check_fields`
    /// (api/filtering.py:371-466). THE matcher every section path runs, so
    /// the four sections cannot drift apart.
    ///
    /// Order matches Synapse: the `not_*` denylist first, then the allowlist
    /// (`_check_fields`); an explicit EMPTY allowlist therefore rejects every
    /// event (`not any([])`), while a MISSING field is unrestricted
    /// (api/filtering.py:342-347). `types` goes through [`type_matches`]
    /// (`_matches_wildcard`, api/filtering.py:532-537).
    ///
    /// MSC3874 `rel_types` / `not_rel_types` are lifted from the raw JSON and
    /// matched exactly against [`EventMatchFields::relation_type`]. An
    /// allowlist rejects events without a relation; a denylist does not.
    pub fn event_matches(&self, section: FilterSection, fields: &EventMatchFields) -> bool {
        let filter = self.room_section_filter(section);
        let room_filter = self.room_filter();
        let EventMatchFields {
            sender,
            event_type,
            relation_type,
            room_id,
            labels,
            has_url,
        } = fields;

        // `_room_filter` half (api/filtering.py:205-208) — `room.rooms` /
        // `room.not_rooms`, applied before the section rules in every
        // `filter_room_*` (filtering.py:254-278).
        if room_filter
            .not_rooms
            .iter()
            .any(|r| Some(r.as_str()) == room_id.as_deref())
        {
            return false;
        }
        if let Some(allowed) = room_filter.rooms.as_deref()
            && !allowed
                .iter()
                .any(|r| Some(r.as_str()) == room_id.as_deref())
        {
            return false;
        }

        // rooms (api/filtering.py:417) — exact match; a missing `room_id`
        // (room account-data blobs carry none, handlers/sync.py:2828-2837)
        // matches no entry, so a `rooms` allowlist rejects every blob.
        if filter
            .not_rooms
            .iter()
            .any(|r| Some(r.as_str()) == room_id.as_deref())
        {
            return false;
        }
        if let Some(allowed) = filter.rooms.as_deref()
            && !allowed
                .iter()
                .any(|r| Some(r.as_str()) == room_id.as_deref())
        {
            return false;
        }

        // senders (api/filtering.py:418) — exact match, `content.user_id`
        // fallback already folded into `fields.sender`.
        if filter
            .not_senders
            .iter()
            .any(|s| Some(s.as_str()) == sender.as_deref())
        {
            return false;
        }
        if let Some(allowed) = filter.senders.as_deref()
            && !allowed
                .iter()
                .any(|s| Some(s.as_str()) == sender.as_deref())
        {
            return false;
        }

        // types (api/filtering.py:421) through `_matches_wildcard`.
        if filter.not_types.iter().any(|t| {
            event_type
                .as_deref()
                .is_some_and(|e| type_matches(t.as_str(), e))
        }) {
            return false;
        }
        if let Some(allowed) = filter.types.as_deref()
            && !allowed.iter().any(|t| {
                event_type
                    .as_deref()
                    .is_some_and(|e| type_matches(t.as_str(), e))
            })
        {
            return false;
        }

        // labels (api/filtering.py:422-423, 446-456).
        if !self.label_rule(section).matches(labels) {
            return false;
        }

        // MSC3874 relation types (api/filtering.py:423, 446-456).
        if !self.room_relation_types[section.index()].matches(relation_type.as_deref()) {
            return false;
        }

        // contains_url (api/filtering.py:428-434).
        if let Some(url_filter) = filter.url_filter {
            let wants_url = match url_filter {
                ruma::api::client::filter::UrlFilter::EventsWithUrl => true,
                ruma::api::client::filter::UrlFilter::EventsWithoutUrl => false,
            };
            if wants_url != *has_url {
                return false;
            }
        }
        true
    }

    /// Synapse `FilterCollection.filter_presence` / `filter_account_data`.
    pub fn presence_filter(&self) -> &ruma::api::client::filter::Filter {
        &self.definition.presence
    }

    pub fn account_data_filter(&self) -> &ruma::api::client::filter::Filter {
        &self.definition.account_data
    }

    fn blocks_all_room_section(filter: &ruma::api::client::filter::RoomEventFilter) -> bool {
        filters_all_types_of(filter.types.as_deref(), &filter.not_types)
            || filters_all_senders_of(filter.senders.as_deref(), &filter.not_senders)
            || filters_all_rooms_of(filter.rooms.as_deref(), &filter.not_rooms)
    }

    /// Synapse `FilterCollection.blocks_all_room_ephemeral`
    /// (api/filtering.py:294-300): the section filters every EDU by type,
    /// sender or room. The caller emits an empty block without reading
    /// typing, receipts or the room id.
    pub fn blocks_all_room_ephemeral(&self) -> bool {
        Self::blocks_all_room_section(&self.room_filter().ephemeral)
    }

    /// Synapse `FilterCollection.blocks_all_room_account_data`
    /// (api/filtering.py:302-308), same shape as
    /// [`Self::blocks_all_room_ephemeral`].
    pub fn blocks_all_room_account_data(&self) -> bool {
        Self::blocks_all_room_section(&self.room_filter().account_data)
    }

    /// Synapse `FilterCollection.blocks_all_global_account_data`
    /// (api/filtering.py:287-292): `filters_all_types() or
    /// filters_all_senders()` on the `account_data` filter
    /// (api/filtering.py:362-366) — an empty `types` / `senders` allowlist,
    /// or a `*` in `not_types` / `not_senders`. handlers/sync.py:1758 turns
    /// that into "no global account_data block at all", so
    /// `_generate_sync_entry_for_account_data` never runs. NOTE
    /// `filters_all_rooms` is NOT part of this gate (unlike
    /// `blocks_all_room_*`); a `rooms` rule on the account-data section is
    /// only ever a per-event matcher.
    pub fn blocks_all_global_account_data(&self) -> bool {
        let filter = self.account_data_filter();
        filters_all_types(filter) || filters_all_senders(filter)
    }

    /// Synapse `FilterCollection.blocks_all_rooms` (api/filtering.py:278-279):
    /// `_room_filter.filters_all_rooms()` (api/filtering.py:368-369) — the
    /// ROOM-LEVEL `rooms == []` / `"*" in not_rooms` only, not the same fields
    /// on the per-section filters. handlers/sync.py:1784-1787 skips
    /// `_generate_sync_entry_for_rooms` entirely when this is true and neither
    /// presence nor device-list work needs the room data.
    pub fn blocks_all_rooms(&self) -> bool {
        filters_all_rooms(self.room_filter())
    }

    /// Synapse `FilterCollection.filter_global_account_data` over one blob
    /// (api/filtering.py:249-252): `_global_account_data_filter.filter`
    /// alone — NO `_room_filter` half (that chain only exists for the four
    /// room sections, filtering.py:254-278). `Filter._check` on the
    /// `{"type", "content"}` dict (api/filtering.py:392-432) runs the
    /// `senders` / `types` matchers: `senders` is exact against
    /// `sender` (falling back to `content.user_id`,
    /// [`EventMatchFields::from_json`]) and `types` goes through
    /// [`type_matches`] (`_matches_wildcard`). The extension knobs ruma's
    /// `Filter` drops (`rooms`, `labels`, `rel_types` and `contains_url`) are
    /// lifted from the raw JSON just like the room-section filters.
    pub fn global_account_data_matches(&self, fields: &EventMatchFields) -> bool {
        let filter = self.account_data_filter();
        // senders (api/filtering.py:418) — exact match; `None` matches no
        // allowlist entry, so a non-empty `senders` list drops every blob
        // that carries no `sender` / `content.user_id`.
        if filter
            .not_senders
            .iter()
            .any(|s| Some(s.as_str()) == fields.sender.as_deref())
        {
            return false;
        }
        if let Some(allowed) = filter.senders.as_deref()
            && !allowed
                .iter()
                .any(|s| Some(s.as_str()) == fields.sender.as_deref())
        {
            return false;
        }
        // types (api/filtering.py:421) through `_matches_wildcard`.
        if filter.not_types.iter().any(|t| {
            fields
                .event_type
                .as_deref()
                .is_some_and(|e| type_matches(t.as_str(), e))
        }) {
            return false;
        }
        if let Some(allowed) = filter.types.as_deref()
            && !allowed.iter().any(|t| {
                fields
                    .event_type
                    .as_deref()
                    .is_some_and(|e| type_matches(t.as_str(), e))
            })
        {
            return false;
        }
        // api/filtering.py:404-436: the same dict-path matchers as any event.
        // Global blobs carry no `room_id`, so a room allowlist rejects them.
        if self
            .account_data_not_rooms
            .iter()
            .any(|r| Some(r.as_str()) == fields.room_id.as_deref())
        {
            return false;
        }
        if let Some(allowed) = self.account_data_rooms.as_deref()
            && !allowed
                .iter()
                .any(|r| Some(r.as_str()) == fields.room_id.as_deref())
        {
            return false;
        }
        if !self.account_data_labels.matches(&fields.labels) {
            return false;
        }
        if !self
            .account_data_relation_types
            .matches(fields.relation_type.as_deref())
        {
            return false;
        }
        if let Some(url_filter) = self.account_data_url_filter {
            let wants_url = match url_filter {
                ruma::api::client::filter::UrlFilter::EventsWithUrl => true,
                ruma::api::client::filter::UrlFilter::EventsWithoutUrl => false,
            };
            if wants_url != fields.has_url {
                return false;
            }
        }
        true
    }

    /// The MSC2326 labels rule of the top-level `account_data` filter.
    pub fn account_data_label_rule(&self) -> &LabelRule {
        &self.account_data_labels
    }

    /// The definition itself, for a `defineFilter` echo.
    pub fn definition(&self) -> &FilterDefinition {
        &self.definition
    }

    /// Apply the filter's `event_fields` allowlist to one serialized event
    /// (Synapse `FilterCollection.filter_event_fields` / the `event_fields`
    /// dot-path projection in `serialize_event`).
    pub fn apply_event_fields(&self, event: &mut serde_json::Value) {
        let Some(paths) = self.event_fields() else {
            return;
        };
        if paths.is_empty() {
            // An empty allowlist strips the event to nothing but its keys;
            // Synapse's `_filter_fields` keeps whatever the paths name, so an
            // empty list keeps nothing beyond the top level.
            *event = json!({});
            return;
        }
        let mut out = serde_json::Map::new();
        for path in paths {
            let mut cursor = Some(&*event);
            for segment in path.split('.') {
                cursor = cursor.and_then(|v| v.get(segment));
            }
            if let Some(value) = cursor {
                insert_path(&mut out, path, value.clone());
            }
        }
        *event = serde_json::Value::Object(out);
    }
}

/// Insert `value` at a dotted `path` in `out`, creating the intermediate
/// objects. A path that collides with a scalar keeps the first write (Synapse's
/// `_filter_fields` builds the projection left to right).
fn insert_path(
    out: &mut serde_json::Map<String, serde_json::Value>,
    path: &str,
    value: serde_json::Value,
) {
    let mut segments = path.split('.').peekable();
    let mut cursor = out;
    while let Some(segment) = segments.next() {
        if segments.peek().is_none() {
            cursor.entry(segment.to_owned()).or_insert(value);
            return;
        }
        let entry = cursor
            .entry(segment.to_owned())
            .or_insert_with(|| serde_json::json!({}));
        match entry.as_object_mut() {
            Some(object) => cursor = object,
            None => return,
        }
    }
}

/// `UInt` helper so callers can compare a filter limit against an i64 token.
pub fn limit_as_usize(limit: Option<UInt>, default: usize) -> usize {
    limit
        .map(|limit| usize::try_from(limit).unwrap_or(default))
        .unwrap_or(default)
}

/// MSC2326 labels out of a raw *section* filter JSON object (a
/// `RoomEventFilter`: `/messages`' and `/context`'s `filter=`, or
/// `room.timeline` of a `/sync` filter definition).
///
/// Synapse reads ONLY `org.matrix.labels` / `org.matrix.not_labels`
/// (`api/filtering.py:349-350`, `Filter.__init__`) and silently ignores any
/// other key — a spec-flavoured `labels` / `not_labels` spelling is not
/// consulted at all, so it must not restrict anything here either.
pub fn labels_from_value(value: &serde_json::Value) -> (Option<Vec<String>>, Vec<String>) {
    let object = match value.as_object() {
        Some(object) => object,
        None => return (None, Vec::new()),
    };
    let string_list = |key: &str| -> Option<Vec<String>> {
        object
            .get(key)
            .and_then(serde_json::Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
    };
    let labels = string_list("org.matrix.labels");
    let not_labels = string_list("org.matrix.not_labels").unwrap_or_default();
    (labels, not_labels)
}

/// Synapse `Filtering.check_valid_filter` (api/filtering.py:175-186) over the
/// MSC2326 labels fields: `USER_FILTER_SCHEMA` declares
/// `"org.matrix.labels": {"type": "array", "items": {"type": "string"}}`
/// (api/filtering.py:98) and a violation is `SynapseError(400, str(e))` — a
/// 400, not a silently-empty allowlist that would reject every event with a
/// 200. Only the unstable keys are validated (`Filter.__init__` never reads
/// anything else).
pub fn validate_labels_value(value: &serde_json::Value) -> Result<()> {
    let Some(object) = value.as_object() else {
        return Ok(());
    };
    for key in ["org.matrix.labels", "org.matrix.not_labels"] {
        let Some(field) = object.get(key) else {
            continue;
        };
        let bad = |detail: &str| ApiError::invalid_param(format!("{key} {detail}"));
        let Some(items) = field.as_array() else {
            return Err(bad("must be an array of strings"));
        };
        if items.iter().any(|item| !item.is_string()) {
            return Err(bad("items must be strings"));
        }
    }
    Ok(())
}

/// `check_valid_filter` over the four room sections Synapse builds one
/// `Filter` for (api/filtering.py:205-208): `room.timeline`, `room.state`,
/// `room.ephemeral`, `room.account_data`.
pub(crate) fn validate_sections_labels(raw: &serde_json::Value) -> Result<()> {
    let Some(room) = raw.get("room") else {
        return Ok(());
    };
    for section in FilterSection::ALL {
        let value = room
            .get(section.key())
            .cloned()
            .unwrap_or_else(|| json!({}));
        validate_labels_value(&value)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ruma::api::OutgoingResponseExt;

    use super::*;

    fn errcode(error: &ApiError) -> String {
        let response = error.0.clone().try_into_http_response::<Vec<u8>>().unwrap();
        let value: serde_json::Value = serde_json::from_slice(response.body()).unwrap();
        value["errcode"].as_str().unwrap_or_default().to_owned()
    }

    #[test]
    fn a_filterless_sync_uses_synapses_default_timeline_limit() {
        let collection = FilterCollection::new(FilterDefinition::default());
        assert_eq!(collection.timeline_limit(), 10);
        assert!(!collection.lazy_load_members());
        assert!(!collection.include_redundant_members());
        assert!(!collection.unread_thread_notifications());
    }

    #[test]
    fn timeline_limit_is_clamped_to_the_configured_cap() {
        let mut definition = FilterDefinition::default();
        definition.room.timeline.limit = Some(UInt::from(500u32));
        let capped = FilterCollection::from_raw_with_cap(definition, &json!({}), 100);
        assert_eq!(capped.timeline_limit(), 100);
        // A limit below the cap is untouched.
        let mut small = FilterDefinition::default();
        small.room.timeline.limit = Some(UInt::from(7u32));
        let capped = FilterCollection::from_raw_with_cap(small, &json!({}), 100);
        assert_eq!(capped.timeline_limit(), 7);
        // Without a filter limit the default is still capped.
        let capped =
            FilterCollection::from_raw_with_cap(FilterDefinition::default(), &json!({}), 4);
        assert_eq!(capped.timeline_limit(), 4);
    }

    #[test]
    fn room_section_block_predicates_cover_every_blocking_spelling() {
        let filter = |section: &str, body: serde_json::Value| {
            let mut room = serde_json::Map::new();
            room.insert(section.to_owned(), body);
            let raw = json!({ "room": room });
            let definition: FilterDefinition = serde_json::from_value(raw.clone()).unwrap();
            FilterCollection::from_raw(definition, &raw)
        };
        for section in ["ephemeral", "account_data"] {
            for body in [
                json!({ "types": [] }),
                json!({ "senders": [] }),
                json!({ "rooms": [] }),
                // `not_senders` / `not_rooms` contain IDs, so `"*"` is not
                // reachable through the decoder there (check_valid_filter
                // rejects it before sync). `not_types` is plain strings.
                json!({ "not_types": ["*"] }),
            ] {
                let collection = filter(section, body.clone());
                assert!(
                    if section == "ephemeral" {
                        collection.blocks_all_room_ephemeral()
                    } else {
                        collection.blocks_all_room_account_data()
                    },
                    "{section} must be blocked by {body}"
                );
            }
            let collection = filter(section, json!({ "types": ["m.receipt"] }));
            assert!(
                !(if section == "ephemeral" {
                    collection.blocks_all_room_ephemeral()
                } else {
                    collection.blocks_all_room_account_data()
                }),
                "{section} with a narrowing allowlist is not blocked"
            );
        }
    }

    /// MSC3773's unstable filter spelling means the same as the stable field,
    /// and the collection remembers which one was used.
    #[test]
    fn msc3773_filter_accepts_the_unstable_spelling() {
        let raw = json!({
            "room": {
                "timeline": {
                    "org.matrix.msc3773.unread_thread_notifications": true,
                }
            },
        });
        let definition: FilterDefinition = serde_json::from_value(raw.clone()).unwrap();
        let collection = FilterCollection::from_raw(definition, &raw);
        assert!(collection.unread_thread_notifications());
        assert!(collection.unread_thread_notifications_unstable());

        let mut stable = FilterDefinition::default();
        stable.room.timeline.unread_thread_notifications = true;
        let collection = FilterCollection::new(stable);
        assert!(collection.unread_thread_notifications());
        assert!(!collection.unread_thread_notifications_unstable());
    }

    #[test]
    fn event_fields_projects_dotted_paths() {
        let mut event = json!({
            "event_id": "$e",
            "content": { "body": "hi", "msgtype": "m.text" },
            "unsigned": { "age": 3 },
        });
        // `FilterDefinition` is `#[non_exhaustive]`, so it cannot be built
        // with a struct expression — assign onto a `Default` instead.
        let mut definition = FilterDefinition::default();
        definition.event_fields = Some(vec![
            "event_id".to_owned(),
            "content.body".to_owned(),
            "unsigned.age".to_owned(),
        ]);
        let collection = FilterCollection::new(definition);
        collection.apply_event_fields(&mut event);
        assert_eq!(
            event,
            json!({
                "event_id": "$e",
                "content": { "body": "hi" },
                "unsigned": { "age": 3 },
            })
        );
    }

    #[test]
    fn labels_come_out_of_the_raw_filter_json() {
        // Synapse's unstable keys (api/filtering.py:349-350).
        let (labels, not_labels) = labels_from_value(&json!({
            "org.matrix.labels": ["pin"],
            "org.matrix.not_labels": ["spam"],
        }));
        assert_eq!(labels, Some(vec!["pin".to_owned()]));
        assert_eq!(not_labels, vec!["spam".to_owned()]);

        // No labels field at all: no restriction.
        let (labels, not_labels) = labels_from_value(&json!({ "types": ["m.room.message"] }));
        assert_eq!(labels, None);
        assert!(not_labels.is_empty());
    }

    /// Synapse `Filter.__init__` (api/filtering.py:349-350) reads ONLY
    /// `org.matrix.labels` / `org.matrix.not_labels`; the spec-flavoured
    /// `labels` / `not_labels` spellings are silently ignored, so they must
    /// not restrict the timeline either.
    #[test]
    fn bare_labels_keys_are_not_read_only_the_unstable_ones() {
        let (labels, not_labels) = labels_from_value(&json!({
            "labels": ["pin", "work"],
            "not_labels": ["spam"],
        }));
        assert_eq!(
            labels, None,
            "a bare `labels` key is not what Synapse reads"
        );
        assert!(
            not_labels.is_empty(),
            "a bare `not_labels` key is not what Synapse reads"
        );

        // When both spellings are present the unstable one is the only one
        // consulted — the bare one contributes nothing.
        let (labels, not_labels) = labels_from_value(&json!({
            "labels": ["wrong"],
            "not_labels": ["wrong"],
            "org.matrix.labels": ["pin"],
            "org.matrix.not_labels": ["spam"],
        }));
        assert_eq!(labels, Some(vec!["pin".to_owned()]));
        assert_eq!(not_labels, vec!["spam".to_owned()]);
    }

    /// Synapse `USER_FILTER_SCHEMA` (api/filtering.py:98) requires
    /// `org.matrix.labels` items to be strings and `check_valid_filter`
    /// (api/filtering.py:175-186) turns a violation into a 400 — it must not
    /// silently become an empty allowlist that rejects every event with a 200.
    #[test]
    fn malformed_labels_values_are_400_not_reject_everything() {
        // Non-string items.
        let error = validate_labels_value(&json!({ "org.matrix.labels": [1, 2] }))
            .expect_err("[1, 2] is not an array of strings");
        assert_eq!(
            error.0.status_code,
            http::StatusCode::BAD_REQUEST,
            "Synapse raises SynapseError(400, ...) for a schema violation"
        );
        assert_eq!(errcode(&error), "M_INVALID_PARAM");

        // A bare string instead of an array.
        let error = validate_labels_value(&json!({ "org.matrix.labels": "pin" }))
            .expect_err("a bare string is not an array");
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(errcode(&error), "M_INVALID_PARAM");

        // Same for not_labels.
        let error = validate_labels_value(&json!({ "org.matrix.not_labels": [null] }))
            .expect_err("null items are not strings");
        assert_eq!(error.0.status_code, http::StatusCode::BAD_REQUEST);
        assert_eq!(errcode(&error), "M_INVALID_PARAM");

        // Well-formed values pass, and unknown keys are ignored.
        validate_labels_value(&json!({ "org.matrix.labels": ["pin"] })).expect("strings");
        validate_labels_value(&json!({ "labels": [1, 2] })).expect("unread key");
        validate_labels_value(&json!({})).expect("no labels fields");
    }

    #[test]
    fn a_labels_filter_survives_filtercollection_resolve() {
        // Synapse `FilterCollection.__init__` reads the timeline section
        // (`api/filtering.py:205`), so a `/sync` filter keeps its labels at
        // `room.timeline.org.matrix.labels` — not at the top level.
        let raw = json!({
            "room": {
                "timeline": {
                    "types": ["m.room.message"],
                    "org.matrix.labels": ["pin"],
                    "org.matrix.not_labels": ["spam"],
                }
            },
        });
        let definition: FilterDefinition = serde_json::from_value(raw.clone()).unwrap();
        let collection = FilterCollection::from_raw(definition, &raw);
        // ruma's decode kept the typed fields...
        assert_eq!(
            collection.room_timeline_filter().types.as_deref(),
            Some(["m.room.message".to_owned()].as_slice())
        );
        // ...and the labels ruma drops are still on the collection.
        assert_eq!(collection.labels(), Some(["pin".to_owned()].as_slice()));
        assert_eq!(collection.not_labels(), ["spam".to_owned()]);
    }

    #[test]
    fn labels_are_read_from_the_timeline_section_not_the_definition_top_level() {
        // A top-level `org.matrix.labels` on a *definition* is not what
        // Synapse reads (api/filtering.py:205, 349) — it must be ignored, and
        // `room.timeline`'s copy must win.
        let raw = json!({
            "org.matrix.labels": ["wrong"],
            "org.matrix.not_labels": ["wrong"],
            "room": {
                "timeline": {
                    "org.matrix.labels": ["pin"],
                    "org.matrix.not_labels": ["spam"],
                }
            },
        });
        let definition: FilterDefinition = serde_json::from_value(raw.clone()).unwrap();
        let collection = FilterCollection::from_raw(definition, &raw);
        assert_eq!(collection.labels(), Some(["pin".to_owned()].as_slice()));
        assert_eq!(collection.not_labels(), ["spam".to_owned()]);
    }

    /// Synapse rejects a literal `"*"` in `not_senders` / `not_rooms` at
    /// `check_valid_filter` (api/filtering.py:175-186): `USER_FILTER_SCHEMA`'s
    /// `matrix_user_id` / `matrix_room_id` formats (filtering.py:108-114,
    /// 138-146) run `UserID.is_valid` / `RoomID.is_valid`
    /// (types/__init__.py:411-424, 490-497), which require the `@` / `!` sigil,
    /// and tests/api/test_filtering.py:52-64 asserts that rejection. ruma's
    /// `OwnedUserId` / `OwnedRoomId` decode validates the same way, so the
    /// `filters_all_senders` / `filters_all_rooms` star clauses
    /// (filtering.py:362-368) are unreachable via the API on BOTH servers —
    /// pin that we reject the spelling instead of silently accepting it.
    #[test]
    fn star_id_filter_entries_are_rejected_like_synapses_check_valid_filter() {
        for raw in [
            json!({ "room": { "ephemeral": { "not_senders": ["*"] } } }),
            json!({ "room": { "ephemeral": { "not_rooms": ["*"] } } }),
            json!({ "room": { "account_data": { "not_senders": ["*"] } } }),
            json!({ "room": { "account_data": { "not_rooms": ["*"] } } }),
            json!({ "room": { "not_rooms": ["*"] } }),
        ] {
            assert!(
                serde_json::from_value::<FilterDefinition>(raw.clone()).is_err(),
                "ruma must reject {raw} the way Synapse 400s it (filtering.py:175-186)"
            );
        }
        // A well-formed id in the same slot is accepted, so the rejection is
        // about the star, not about the field.
        serde_json::from_value::<FilterDefinition>(json!({
            "room": { "ephemeral": { "not_senders": ["@alice:example.org"] } }
        }))
        .expect("valid user id");
    }

    fn collection_from_raw(raw: serde_json::Value) -> FilterCollection {
        FilterCollection::from_raw(serde_json::from_value(raw.clone()).unwrap(), &raw)
    }

    fn event_with_relation(relation_type: &str) -> EventMatchFields {
        EventMatchFields::from_json(&json!({
            "type": "m.room.message",
            "content": {
                "m.relates_to": {
                    "rel_type": relation_type,
                    "event_id": "$parent:example.org",
                }
            },
        }))
    }

    fn event_without_relation() -> EventMatchFields {
        EventMatchFields::from_json(&json!({
            "type": "m.room.message",
            "content": { "body": "unrelated" },
        }))
    }

    #[test]
    fn relation_type_filters_include_and_exclude_room_section_events() {
        for key in ["rel_types", "org.matrix.msc3874.rel_types"] {
            for section in FilterSection::ALL {
                let collection = collection_from_raw(json!({
                    "room": { (section.key()): { (key): ["m.annotation"] } }
                }));
                assert!(
                    collection.event_matches(section, &event_with_relation("m.annotation")),
                    "{key} keeps a matching relation in {section:?}"
                );
                assert!(
                    !collection.event_matches(section, &event_with_relation("m.thread")),
                    "{key} drops another relation in {section:?}"
                );
                assert!(
                    !collection.event_matches(section, &event_without_relation()),
                    "{key} drops an unrelated event in {section:?}"
                );
            }
        }

        // The denylist wins when a relation appears in both lists.
        let collection = collection_from_raw(json!({
            "room": { "timeline": {
                "rel_types": ["m.annotation", "m.thread"],
                "not_rel_types": ["m.thread"],
            } }
        }));
        assert!(collection.event_matches(
            FilterSection::Timeline,
            &event_with_relation("m.annotation")
        ));
        assert!(
            !collection.event_matches(FilterSection::Timeline, &event_with_relation("m.thread"))
        );
        assert!(!collection.event_matches(FilterSection::Timeline, &event_without_relation()));

        // An exclusion-only filter keeps events without a relation.
        let collection = collection_from_raw(json!({
            "room": { "timeline": {
                "org.matrix.msc3874.not_rel_types": ["m.thread"]
            } }
        }));
        assert!(collection.event_matches(
            FilterSection::Timeline,
            &event_with_relation("m.annotation")
        ));
        assert!(
            !collection.event_matches(FilterSection::Timeline, &event_with_relation("m.thread"))
        );
        assert!(collection.event_matches(FilterSection::Timeline, &event_without_relation()));
    }

    #[test]
    fn global_account_data_uses_relation_type_filters() {
        let collection = collection_from_raw(json!({
            "account_data": {
                "rel_types": ["m.annotation", "m.thread"],
                "not_rel_types": ["m.thread"],
            }
        }));
        assert!(collection.global_account_data_matches(&event_with_relation("m.annotation")));
        assert!(!collection.global_account_data_matches(&event_with_relation("m.thread")));
        assert!(!collection.global_account_data_matches(&event_without_relation()));

        let collection = collection_from_raw(json!({
            "account_data": { "not_rel_types": ["m.thread"] }
        }));
        assert!(collection.global_account_data_matches(&event_with_relation("m.annotation")));
        assert!(!collection.global_account_data_matches(&event_with_relation("m.thread")));
        assert!(collection.global_account_data_matches(&event_without_relation()));
    }

    #[test]
    fn profile_fields_filter_reads_both_spellings_and_types() {
        let raw = json!({
            "org.matrix.msc4429.profile_fields": {
                "changed": true,
                "all": true,
                "types": ["m.tz", "displayname"],
            }
        });
        let collection =
            FilterCollection::from_raw(serde_json::from_value(raw.clone()).unwrap(), &raw);
        assert!(collection.profile_fields().changed);
        assert!(collection.profile_fields().all);
        assert!(collection.profile_fields_unstable());
        assert!(collection.profile_fields().includes("m.tz"));
        assert!(!collection.profile_fields().includes("org.example.color"));

        // The stable spelling parses too and marks the response key stable.
        let raw = json!({ "profile_fields": { "changed": true } });
        let collection =
            FilterCollection::from_raw(serde_json::from_value(raw.clone()).unwrap(), &raw);
        assert!(collection.profile_fields().changed);
        assert!(!collection.profile_fields().all);
        assert!(!collection.profile_fields_unstable());
        assert!(collection.profile_fields().types.is_none());

        // No object means the client did not opt in.
        let collection = FilterCollection::new(FilterDefinition::default());
        assert!(collection.profile_fields().is_empty());
    }

    #[test]
    fn profile_fields_filter_validation_rejects_wrong_shapes() {
        for raw in [
            json!({ "org.matrix.msc4429.profile_fields": [] }),
            json!({ "org.matrix.msc4429.profile_fields": { "changed": "yes" } }),
            json!({ "org.matrix.msc4429.profile_fields": { "all": 1 } }),
            json!({ "org.matrix.msc4429.profile_fields": { "types": "m.tz" } }),
            json!({ "org.matrix.msc4429.profile_fields": { "types": [1] } }),
        ] {
            assert!(validate_profile_fields_value(&raw).is_err(), "{raw}");
        }
        // An empty object and a full valid one pass.
        for raw in [
            json!({ "org.matrix.msc4429.profile_fields": {} }),
            json!({ "profile_fields": { "changed": true, "all": false, "types": [] } }),
        ] {
            validate_profile_fields_value(&raw).unwrap();
        }
    }
}
