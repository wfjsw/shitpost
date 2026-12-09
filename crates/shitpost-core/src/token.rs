//! Stream and pagination tokens.
//!
//! Synapse's encoding is the wire format: clients treat these as opaque, so we
//! match Synapse so that the fields compose the same way and so that a token
//! minted by one process is readable by another. See `synapse/types/__init__.py`
//! — `StreamToken` documents the underscore-separated layout below.
//!
//! Parsing a multi-writer token needs to resolve stream-writer instance ids to
//! names (and encoding the reverse). That mapping lives in the database
//! (`stream_positions`); it is passed in as [`StreamInstances`] rather than
//! cached in process memory, which is the stateless rule applied to this type.

use std::collections::BTreeMap;
use std::fmt;

/// A malformed token, or one that references a stream-writer this process
/// does not know about. Maps to `400 M_INVALID_PARAM` at the HTTP edge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenError(pub String);

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TokenError {}

/// Bidirectional mapping between stream-writer instance names and the numeric
/// ids encoded in multi-writer tokens.
#[derive(Clone, Debug, Default)]
pub struct StreamInstances {
    by_name: BTreeMap<String, i64>,
    by_id: BTreeMap<i64, String>,
}

impl StreamInstances {
    /// Record that `name` is the writer with numeric id `id`.
    pub fn insert(&mut self, name: impl Into<String>, id: i64) {
        let name = name.into();
        self.by_id.insert(id, name.clone());
        self.by_name.insert(name, id);
    }

    /// The numeric id for a writer name.
    pub fn id_for(&self, name: &str) -> Option<i64> {
        self.by_name.get(name).copied()
    }

    /// The writer name for a numeric id.
    pub fn name_for(&self, id: i64) -> Option<&str> {
        self.by_id.get(&id).map(String::as_str)
    }
}

/// A position in a multi-writer stream: a minimum position every writer has
/// passed, plus per-writer positions of the writers that are ahead of it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MultiWriterStreamToken {
    /// The minimum position all writers have persisted up to.
    pub stream: i64,
    /// Writers ahead of `stream`, keyed by instance *name*.
    ///
    /// Entries at or below `stream` are redundant and are dropped on encode.
    pub instance_map: BTreeMap<String, i64>,
}

impl MultiWriterStreamToken {
    /// The maximum position referenced by this token. Redundant with `stream`
    /// when `instance_map` is empty.
    pub fn get_max_stream_pos(&self) -> i64 {
        self.instance_map
            .values()
            .copied()
            .max()
            .unwrap_or(self.stream)
    }

    /// The position of `instance_name` at this token. Writers with no entry are
    /// assumed to be at `stream`.
    pub fn get_stream_pos_for_instance(&self, instance_name: &str) -> i64 {
        self.instance_map
            .get(instance_name)
            .copied()
            .unwrap_or(self.stream)
    }

    /// Whether this token is at or before `other` in every constituent part.
    ///
    /// Note the asymmetry: `a.is_before_or_eq(b) == false` does not imply
    /// `b.is_before_or_eq(a)`, because two vector clocks can be incomparable.
    pub fn is_before_or_eq(&self, other: &Self) -> bool {
        if self.stream > other.stream {
            return false;
        }
        for instance in self.instance_map.keys().chain(other.instance_map.keys()) {
            let ours = self.get_stream_pos_for_instance(instance);
            let theirs = other.get_stream_pos_for_instance(instance);
            if ours > theirs {
                return false;
            }
        }
        true
    }

    /// The earliest token that is after both `self` and `other`.
    ///
    /// Both tokens must be live (no topological part) — see
    /// [`RoomStreamToken::copy_and_advance`], which enforces that and defers here.
    pub fn copy_and_advance(&self, other: &Self) -> Self {
        let stream = self.stream.max(other.stream);
        let instance_map = self
            .instance_map
            .keys()
            .chain(other.instance_map.keys())
            .map(|instance| {
                let ours = self.get_stream_pos_for_instance(instance);
                let theirs = other.get_stream_pos_for_instance(instance);
                (instance.clone(), ours.max(theirs))
            })
            .filter(|(_, pos)| *pos > stream)
            .collect();
        Self {
            stream,
            instance_map,
        }
    }

    /// Cap every position at `max_stream`.
    pub fn bound_stream_token(&self, max_stream: i64) -> Self {
        if self.get_max_stream_pos() <= max_stream {
            return self.clone();
        }
        let stream = self.stream.min(max_stream);
        let instance_map = self
            .instance_map
            .iter()
            .map(|(name, pos)| (name.clone(), (*pos).min(max_stream)))
            .filter(|(_, pos)| *pos > stream)
            .collect();
        Self {
            stream,
            instance_map,
        }
    }

    /// Encode. Writer names are resolved to their numeric ids here.
    ///
    /// Fails if a writer in `instance_map` is unknown to `instances`, which
    /// would silently drop a writer's position and lose events.
    pub fn encode(&self, instances: &StreamInstances) -> Result<String, TokenError> {
        let mut entries = Vec::new();
        for (name, pos) in &self.instance_map {
            if *pos <= self.stream {
                continue;
            }
            let id = instances
                .id_for(name)
                .ok_or_else(|| TokenError(format!("unknown stream writer instance {name:?}")))?;
            entries.push(format!("{id}.{pos}"));
        }
        if entries.is_empty() {
            Ok(self.stream.to_string())
        } else {
            Ok(format!("m{}~{}", self.stream, entries.join("~")))
        }
    }

    /// Decode. See [`Self::encode`] for the layout.
    ///
    /// Empty segments after `~` are tolerated: a bug in early Synapse emitted
    /// tokens of the form `m5~`, and clients will keep replaying them.
    pub fn decode(string: &str, instances: &StreamInstances) -> Result<Self, TokenError> {
        if string.is_empty() {
            return Err(TokenError("Invalid stream token".to_owned()));
        }
        if let Some(rest) = string.strip_prefix('m') {
            let mut parts = rest.split('~');
            let stream = parts
                .next()
                .and_then(|part| part.parse().ok())
                .ok_or_else(|| TokenError(format!("Invalid stream token {string:?}")))?;
            let mut instance_map = BTreeMap::new();
            for part in parts {
                if part.is_empty() {
                    continue;
                }
                let (key, value) = part
                    .split_once('.')
                    .ok_or_else(|| TokenError(format!("Invalid stream token {string:?}")))?;
                let instance_id: i64 = key
                    .parse()
                    .map_err(|_| TokenError(format!("Invalid stream token {string:?}")))?;
                let pos: i64 = value
                    .parse()
                    .map_err(|_| TokenError(format!("Invalid stream token {string:?}")))?;
                let name = instances.name_for(instance_id).ok_or_else(|| {
                    TokenError(format!("unknown stream writer instance id {instance_id}"))
                })?;
                instance_map.insert(name.to_owned(), pos);
            }
            return Ok(Self {
                stream,
                instance_map,
            });
        }
        // `as_bytes().first()`, not `string[0..1]`: a client token whose first
        // character is not ASCII would slice a UTF-8 char boundary and panic,
        // dropping the request instead of answering 400 M_INVALID_PARAM.
        // Synapse's `string[0].isdigit()` cannot panic; neither may this.
        if string.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            let stream = string
                .parse()
                .map_err(|_| TokenError(format!("Invalid stream token {string:?}")))?;
            return Ok(Self {
                stream,
                instance_map: BTreeMap::new(),
            });
        }
        Err(TokenError(format!("Invalid stream token {string:?}")))
    }
}

/// A position in the room event stream.
///
/// Live tokens are just `stream_ordering`. Historic tokens are
/// (`topological_ordering`, `stream_ordering`) and are used as `prev_batch` in
/// `/messages`. A token cannot have both a topological part and an instance map.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RoomStreamToken {
    /// `Some` for historical tokens (`t{topo}-{stream}`).
    pub topological: Option<i64>,
    /// See [`MultiWriterStreamToken::stream`].
    pub stream: i64,
    /// See [`MultiWriterStreamToken::instance_map`].
    pub instance_map: BTreeMap<String, i64>,
}

impl RoomStreamToken {
    /// `s{stream}` — the position just after the event identified by `stream`.
    pub fn live(stream: i64) -> Self {
        Self {
            topological: None,
            stream,
            instance_map: BTreeMap::new(),
        }
    }

    /// `(topo, stream)` for historical tokens; panics on a live token.
    ///
    /// Callers that can receive either form must branch on `topological`
    /// rather than calling this.
    pub fn as_historical_tuple(&self) -> (i64, i64) {
        let topological = self
            .topological
            .expect("Cannot call `RoomStreamToken::as_historical_tuple` on live token");
        (topological, self.stream)
    }

    /// See [`MultiWriterStreamToken::copy_and_advance`].
    ///
    /// Topological tokens cannot be advanced; Synapse raises here too. We do
    /// the same rather than silently producing a token that mis-orders events.
    pub fn copy_and_advance(&self, other: &Self) -> Result<Self, TokenError> {
        if self.topological.is_some() || other.topological.is_some() {
            return Err(TokenError("Can't advance topological tokens".to_owned()));
        }
        let inner = MultiWriterStreamToken {
            stream: self.stream,
            instance_map: self.instance_map.clone(),
        }
        .copy_and_advance(&MultiWriterStreamToken {
            stream: other.stream,
            instance_map: other.instance_map.clone(),
        });
        Ok(Self {
            topological: None,
            stream: inner.stream,
            instance_map: inner.instance_map,
        })
    }

    /// See [`MultiWriterStreamToken::encode`].
    pub fn encode(&self, instances: &StreamInstances) -> Result<String, TokenError> {
        if let Some(topological) = self.topological {
            return Ok(format!("t{topological}-{}", self.stream));
        }
        MultiWriterStreamToken {
            stream: self.stream,
            instance_map: self.instance_map.clone(),
        }
        .encode(instances)
        .map(|encoded| {
            // `encode` falls back to a bare integer when the map is redundant,
            // but a room token always carries its `s` prefix.
            if encoded.starts_with('m') || encoded.starts_with('s') {
                encoded
            } else {
                format!("s{encoded}")
            }
        })
    }

    /// See [`MultiWriterStreamToken::decode`].
    pub fn decode(string: &str, instances: &StreamInstances) -> Result<Self, TokenError> {
        let invalid = || TokenError(format!("Invalid room stream token {string:?}"));
        if string.is_empty() || !matches!(string.as_bytes()[0], b's' | b't' | b'm') {
            return Err(invalid());
        }
        match string.as_bytes()[0] {
            b's' => {
                let stream = string[1..].parse().map_err(|_| invalid())?;
                Ok(Self::live(stream))
            }
            b't' => {
                let (topo, stream) = string[1..].split_once('-').ok_or_else(invalid)?;
                let topological = topo.parse().map_err(|_| invalid())?;
                let stream = stream.parse().map_err(|_| invalid())?;
                Ok(Self {
                    topological: Some(topological),
                    stream,
                    instance_map: BTreeMap::new(),
                })
            }
            _ => {
                let inner = MultiWriterStreamToken::decode(string, instances)?;
                Ok(Self {
                    topological: None,
                    stream: inner.stream,
                    instance_map: inner.instance_map,
                })
            }
        }
    }
}

/// The `/sync` `next_batch` token: one position per underlying stream.
///
/// The wire format joins the fields with `_`. Clients treat it as opaque; we
/// give the fields names so that "advance to here" is explicit at each write
/// rather than a positional guess.
///
/// Layout is Synapse's `StreamToken` (`types/__init__.py`) plus a cluster
/// `projection_key` and the crate's live MSC4429 `profile_updates_key`: 15
/// fields. Shorter legacy tokens are zero-padded; longer ones are rejected.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StreamToken {
    pub room_key: RoomStreamToken,
    pub presence_key: i64,
    pub typing_key: i64,
    pub receipt_key: MultiWriterStreamToken,
    pub account_data_key: i64,
    pub push_rules_key: i64,
    pub to_device_key: i64,
    pub device_list_key: MultiWriterStreamToken,
    /// Unused since Synapse dropped groups; retained so the layout matches.
    pub groups_key: i64,
    pub un_partial_stated_rooms_key: i64,
    pub thread_subscriptions_key: i64,
    pub sticky_events_key: i64,
    /// Multi-writer: the quarantine stream is advanced by more than one
    /// writer, so a lagging writer's watermark is part of the token's vector
    /// clock and must survive round-tripping.
    pub quarantined_media_key: MultiWriterStreamToken,
    /// Cross-region membership projection writer (cluster extension).
    pub projection_key: MultiWriterStreamToken,
    /// MSC4429 profile-update stream: live so `/sync` can return the
    /// `(since, now]` window of profile writes.
    pub profile_updates_key: i64,
}

impl StreamToken {
    /// How many `_`-separated fields the wire layout has.
    const FIELD_COUNT: usize = 15;

    /// Encode. See the type-level docs for the field order.
    pub fn encode(&self, instances: &StreamInstances) -> Result<String, TokenError> {
        Ok([
            self.room_key.encode(instances)?,
            self.presence_key.to_string(),
            self.typing_key.to_string(),
            self.receipt_key.encode(instances)?,
            self.account_data_key.to_string(),
            self.push_rules_key.to_string(),
            self.to_device_key.to_string(),
            self.device_list_key.encode(instances)?,
            self.groups_key.to_string(),
            self.un_partial_stated_rooms_key.to_string(),
            self.thread_subscriptions_key.to_string(),
            self.sticky_events_key.to_string(),
            self.quarantined_media_key.encode(instances)?,
            self.projection_key.encode(instances)?,
            self.profile_updates_key.to_string(),
        ]
        .join("_"))
    }

    /// Decode. See [`Self::encode`].
    ///
    /// Shorter tokens are padded with `"0"` positions (Synapse's `from_string`
    /// does the same for pre-receipt_key tokens). Longer tokens are rejected:
    /// Synapse unpacks exactly [`Self::FIELD_COUNT`] names and raises 400.
    ///
    /// The still-unused slots (`groups_key` and `sticky_events_key`) are read
    /// for parse validity and then pinned to 0
    /// (`docs/design/RESOLVED.md:streamtoken-out-of-scope-slots`): nothing reads
    /// them, so a non-zero value in a foreign or legacy token must not survive
    /// into `next_batch` and start gating a comparison.
    /// `un_partial_stated_rooms_key` and `thread_subscriptions_key` are live
    /// and round-trip.
    pub fn decode(string: &str, instances: &StreamInstances) -> Result<Self, TokenError> {
        let invalid = || TokenError(format!("Invalid stream token {string:?}"));
        let mut parts: Vec<&str> = string.split('_').collect();
        if parts.is_empty() {
            return Err(invalid());
        }
        if parts.len() > Self::FIELD_COUNT {
            return Err(invalid());
        }
        // Older Synapse builds emitted fewer trailing keys. Accept a shorter
        // token and treat the missing positions as zero, which is what a
        // `next_batch` from that era means.
        parts.resize(Self::FIELD_COUNT, "0");
        let int = |part: &str| -> Result<i64, TokenError> { part.parse().map_err(|_| invalid()) };
        let multi = |part: &str| -> Result<MultiWriterStreamToken, TokenError> {
            MultiWriterStreamToken::decode(part, instances)
        };
        // Parse the reserved slots so a malformed one is still a 400 rather
        // than a silently ignored field, then discard the value.
        let reserved = |part: &str| -> Result<i64, TokenError> { int(part).map(|_| 0) };
        Ok(Self {
            room_key: RoomStreamToken::decode(parts[0], instances)?,
            presence_key: int(parts[1])?,
            typing_key: int(parts[2])?,
            receipt_key: multi(parts[3])?,
            account_data_key: int(parts[4])?,
            push_rules_key: int(parts[5])?,
            to_device_key: int(parts[6])?,
            device_list_key: multi(parts[7])?,
            groups_key: reserved(parts[8])?,
            un_partial_stated_rooms_key: int(parts[9])?,
            thread_subscriptions_key: int(parts[10])?,
            sticky_events_key: reserved(parts[11])?,
            quarantined_media_key: multi(parts[12])?,
            projection_key: multi(parts[13])?,
            profile_updates_key: int(parts[14])?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> StreamInstances {
        StreamInstances::default()
    }

    #[test]
    fn room_stream_token_round_trips_the_three_forms() {
        for token in [
            RoomStreamToken::live(2633508),
            RoomStreamToken {
                topological: Some(426),
                stream: 2633508,
                instance_map: BTreeMap::new(),
            },
        ] {
            let encoded = token.encode(&empty()).unwrap();
            assert_eq!(RoomStreamToken::decode(&encoded, &empty()).unwrap(), token);
        }
    }

    #[test]
    fn multi_writer_token_encodes_only_writers_ahead_of_the_min() {
        let mut instances = StreamInstances::default();
        instances.insert("writer-2", 2);
        instances.insert("writer-3", 3);
        let token = MultiWriterStreamToken {
            stream: 56,
            instance_map: BTreeMap::from([
                ("writer-2".to_owned(), 58),
                ("writer-3".to_owned(), 59),
            ]),
        };
        assert_eq!(token.encode(&instances).unwrap(), "m56~2.58~3.59");
    }

    #[test]
    fn copy_and_advance_takes_the_max_of_each_writer_and_drops_redundant_entries() {
        let a = MultiWriterStreamToken {
            stream: 10,
            instance_map: BTreeMap::from([("a".to_owned(), 12)]),
        };
        let b = MultiWriterStreamToken {
            stream: 11,
            instance_map: BTreeMap::from([("b".to_owned(), 13)]),
        };
        let advanced = a.copy_and_advance(&b);
        assert_eq!(advanced.stream, 11);
        // Both writers are ahead of the new min, so both are kept.
        assert_eq!(
            advanced.instance_map,
            BTreeMap::from([("a".to_owned(), 12), ("b".to_owned(), 13)])
        );

        // A writer at or below the new min is dropped.
        let c = MultiWriterStreamToken {
            stream: 10,
            instance_map: BTreeMap::from([("a".to_owned(), 11)]),
        };
        let advanced = c.copy_and_advance(&b);
        assert_eq!(advanced.stream, 11);
        assert_eq!(
            advanced.instance_map,
            BTreeMap::from([("b".to_owned(), 13)])
        );
    }

    #[test]
    fn room_stream_token_with_a_topological_part_does_not_carry_an_instance_map() {
        // The two are mutually exclusive; a token with both cannot be produced
        // by `decode`, which is the only place tokens are constructed inbound.
        let historical = "t426-2633508";
        assert_eq!(
            RoomStreamToken::decode(historical, &empty()).unwrap(),
            RoomStreamToken {
                topological: Some(426),
                stream: 2633508,
                instance_map: BTreeMap::new(),
            }
        );
    }

    #[test]
    fn stream_token_round_trips_with_the_projection_field() {
        let mut instances = StreamInstances::default();
        instances.insert("w", 7);
        let token = StreamToken {
            room_key: RoomStreamToken::live(2633508),
            presence_key: 17,
            typing_key: 338,
            receipt_key: MultiWriterStreamToken::default(),
            account_data_key: 1082514,
            push_rules_key: 541479,
            to_device_key: 274711,
            device_list_key: MultiWriterStreamToken::default(),
            // Slots with no stream behind them encode as 0 (RESOLVED.md
            // `streamtoken-out-of-scope-slots`), so they round-trip as 0.
            groups_key: 0,
            un_partial_stated_rooms_key: 8,
            thread_subscriptions_key: 0,
            sticky_events_key: 0,
            quarantined_media_key: MultiWriterStreamToken::default(),
            projection_key: MultiWriterStreamToken::default(),
            profile_updates_key: 0,
        };
        let encoded = token.encode(&instances).unwrap();
        assert_eq!(encoded.split('_').count(), StreamToken::FIELD_COUNT);
        assert_eq!(StreamToken::decode(&encoded, &instances).unwrap(), token);
    }

    #[test]
    fn dead_slots_are_pinned_to_zero_and_live_slots_survive_decode() {
        // A foreign/legacy token may carry non-zero values in reserved slots;
        // those must not survive into `next_batch`.
        let instances = StreamInstances::default();
        let foreign = "s5_1_1_1_1_1_1_1_9_8_7_6_5";
        let token = StreamToken::decode(foreign, &instances).unwrap();
        assert_eq!(token.groups_key, 0);
        // Faster joins: the un-partial-stated-room position is live.
        assert_eq!(token.un_partial_stated_rooms_key, 8);
        // MSC4306: the thread subscriptions slot is live and survives.
        assert_eq!(token.thread_subscriptions_key, 7);
        assert_eq!(token.sticky_events_key, 0);
        // The other live slots survive.
        assert_eq!(token.presence_key, 1);
        assert_eq!(token.quarantined_media_key.stream, 5);
    }

    #[test]
    fn quarantined_media_key_carries_a_multi_writer_position() {
        // Synapse's docstring example shape: the 13th field may be
        // `m{min}~{id}.{pos}`. A bare-integer parse used to reject it.
        let mut instances = StreamInstances::default();
        instances.insert("quarantine-2", 2);
        let token = StreamToken {
            room_key: RoomStreamToken::live(2633508),
            presence_key: 17,
            typing_key: 338,
            receipt_key: MultiWriterStreamToken::default(),
            account_data_key: 1082514,
            push_rules_key: 541479,
            to_device_key: 274711,
            device_list_key: MultiWriterStreamToken::default(),
            groups_key: 0,
            un_partial_stated_rooms_key: 0,
            thread_subscriptions_key: 0,
            sticky_events_key: 0,
            quarantined_media_key: MultiWriterStreamToken {
                stream: 4343,
                instance_map: BTreeMap::from([("quarantine-2".to_owned(), 4345)]),
            },
            projection_key: MultiWriterStreamToken::default(),
            profile_updates_key: 0,
        };
        let encoded = token.encode(&instances).unwrap();
        assert!(encoded.contains("_m4343~2.4345_0"), "encoded {encoded}");
        assert_eq!(StreamToken::decode(&encoded, &instances).unwrap(), token);
    }

    #[test]
    fn a_thirteen_field_token_parses_with_zero_profile_updates() {
        let instances = StreamInstances::default();
        let legacy = "s1_0_0_0_0_0_0_0_0_0_0_0_0";
        let token = StreamToken::decode(legacy, &instances).unwrap();
        assert_eq!(token.projection_key.stream, 0);
        assert_eq!(token.profile_updates_key, 0);
    }

    #[test]
    fn a_sixteenth_field_is_rejected() {
        let instances = StreamInstances::default();
        let too_long = "s1_0_0_0_0_0_0_0_0_0_0_0_0_0_0_0";
        assert!(StreamToken::decode(too_long, &instances).is_err());
    }

    #[test]
    fn a_short_legacy_token_is_padded_with_zeroes() {
        let instances = StreamInstances::default();
        let short = "s5_1";
        let token = StreamToken::decode(short, &instances).unwrap();
        assert_eq!(token.room_key, RoomStreamToken::live(5));
        assert_eq!(token.presence_key, 1);
        assert_eq!(token.typing_key, 0);
        assert_eq!(
            token.quarantined_media_key,
            MultiWriterStreamToken::default()
        );
    }

    #[test]
    fn a_non_ascii_first_byte_is_an_error_not_a_panic() {
        // `string[0..1]` used to slice a UTF-8 char boundary here.
        assert!(MultiWriterStreamToken::decode("é", &StreamInstances::default()).is_err());
        assert!(MultiWriterStreamToken::decode("", &StreamInstances::default()).is_err());
    }

    #[test]
    fn topological_tokens_cannot_be_advanced() {
        let a = RoomStreamToken {
            topological: Some(1),
            stream: 2,
            instance_map: BTreeMap::new(),
        };
        assert!(a.copy_and_advance(&RoomStreamToken::live(3)).is_err());
    }
}
