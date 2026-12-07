//! Push rule evaluation — the port of Synapse `rust/src/push/evaluator.rs`
//! (+ `utils.rs`).
//!
//! A [`PushRuleEvaluator`] is built once per event from its flattened form and
//! then run against each user's merged rules (base rules + their `push_rules`
//! rows, [`super::base_rules::merged_rules`]). Evaluation is first-match-wins:
//! the first enabled rule whose conditions all hold contributes its actions,
//! minus the legacy `dont_notify` / `coalesce` values. Unknown condition kinds
//! fail their rule (they never match), exactly like Synapse's
//! `Condition::Unknown` arm.
//!
//! The condition set matches Synapse's `KnownCondition`: `event_match` (with
//! `pattern` or the `pattern_type` user forms), `event_property_is`,
//! `event_property_contains`, `contains_display_name`, `room_member_count`,
//! `sender_notification_permission`, and the experimental
//! `related_event_match` / `room_version_supports`, and (MSC4306, behind the
//! config flag) `io.element.msc4306.thread_subscription`.
//!
//! Glob semantics are Synapse's `utils.rs`: `*` / `?` wildcards,
//! case-insensitive; `content.body` is matched per *word*
//! (`(?:^|\b|\W)glob(?:\b|\W|$)`) and every other key against the whole value.

use std::collections::BTreeMap;

use serde_json::Value;

use super::base_rules::Rule;

/// Synapse `RoomVersionFeatures::ExtensibleEvents` — the only room-version
/// feature flag the evaluator knows (`KNOWN_RVER_FLAGS`).
const EXTENSIBLE_EVENTS: &str = "org.matrix.msc3932.extensible_events";

/// Synapse `SAFE_EXTENSIBLE_EVENTS_RULE_IDS`: rules MSC3932 exempts from the
/// "must declare a room_version_supports condition" gate.
const SAFE_EXTENSIBLE_EVENTS_RULE_IDS: [&str; 3] = [
    "global/override/.m.rule.master",
    "global/override/.m.rule.roomnotif",
    "global/content/.m.rule.contains_user_name",
];

/// Synapse `run()`'s legacy-mention rule ids: skipped for events carrying
/// `m.mentions` (and always, when MSC4210 is on).
const LEGACY_MENTION_RULE_IDS: [&str; 3] = [
    "global/override/.m.rule.contains_display_name",
    "global/content/.m.rule.contains_user_name",
    "global/override/.m.rule.roomnotif",
];

/// A value in the flattened event: a scalar, or an array of scalars.
/// Synapse drops everything else (nested arrays, maps inside arrays).
fn is_simple(value: &Value) -> bool {
    matches!(
        value,
        Value::Bool(_) | Value::String(_) | Value::Number(_) | Value::Null
    )
}

/// Synapse `push/bulk_push_rule_evaluator._flatten_dict`: collapse nested
/// objects into dotted keys, escaping `\` and `.` in the path components.
/// Scalars and arrays-of-scalars are kept as-is; everything else is dropped.
pub fn flatten_dict(value: &Value) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    if let Some(map) = value.as_object() {
        flatten_into(map, &[], &mut out);
    }
    out
}

fn flatten_into(
    map: &serde_json::Map<String, Value>,
    prefix: &[String],
    out: &mut BTreeMap<String, Value>,
) {
    for (key, value) in map {
        let escaped = key.replace('\\', "\\\\").replace('.', "\\.");
        let mut path = prefix.to_owned();
        path.push(escaped);
        let joined = path.join(".");
        if is_simple(value) {
            out.insert(joined, value.clone());
        } else if let Some(list) = value.as_array() {
            let kept: Vec<Value> = list.iter().filter(|v| is_simple(v)).cloned().collect();
            out.insert(joined, Value::Array(kept));
        } else if let Some(inner) = value.as_object() {
            flatten_into(inner, &path, out);
        }
    }
}

/// Which side of a glob gets the word-boundary treatment (Synapse
/// `utils.GlobMatchType`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GlobMatchType {
    /// The whole string must match (`\A…\z`).
    Whole,
    /// The glob may match a word inside the string (`(?:^|\b|\W)…(?:\b|\W|$)`).
    Word,
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn char_at(text: &[char], index: usize) -> Option<char> {
    text.get(index).copied()
}

/// `glob` (`*` = any run, `?` = any one char) against `text`, both compared
/// case-insensitively. Backtracking; push globs are tiny.
fn glob_match_at(pattern: &[char], text: &[char], start: usize) -> Vec<usize> {
    let mut ends = Vec::new();
    match_from(pattern, 0, text, start, &mut ends);
    ends
}

fn match_from(pattern: &[char], p: usize, text: &[char], t: usize, ends: &mut Vec<usize>) {
    if p == pattern.len() {
        ends.push(t);
        return;
    }
    match pattern[p] {
        '*' => {
            // Collapse `*` runs: consume `n` chars for any n >= 0.
            let mut next = p;
            while next < pattern.len() && pattern[next] == '*' {
                next += 1;
            }
            let mut n = t;
            loop {
                match_from(pattern, next, text, n, ends);
                if n >= text.len() {
                    break;
                }
                n += 1;
            }
        }
        '?' => {
            if t < text.len() {
                match_from(pattern, p + 1, text, t + 1, ends);
            }
        }
        literal => {
            if t < text.len() && text[t] == literal {
                match_from(pattern, p + 1, text, t + 1, ends);
            }
        }
    }
}

/// Synapse `utils.get_glob_matcher(…).is_match(haystack)`.
pub fn glob_match(pattern: &str, haystack: &str, match_type: GlobMatchType) -> bool {
    let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
    let text: Vec<char> = haystack.to_lowercase().chars().collect();
    match match_type {
        GlobMatchType::Whole => glob_match_at(&pattern, &text, 0).contains(&text.len()),
        GlobMatchType::Word => {
            // `(?:^|\b|\W)glob(?:\b|\W|$)`: the glob may start at `i` only when
            // the prefix alternative matches there — string start, a word
            // boundary, or a non-word char just before — and must end at `j`
            // with the suffix alternative — string end, a word boundary, or a
            // non-word char at `j`. Both fail only *inside* a word.
            let prefix_ok = |i: usize| -> bool {
                i == 0
                    || !(char_at(&text, i - 1).is_some_and(is_word_char)
                        && char_at(&text, i).is_some_and(is_word_char))
            };
            let suffix_ok = |j: usize| -> bool {
                j == text.len()
                    || !(char_at(&text, j - 1).is_some_and(is_word_char)
                        && char_at(&text, j).is_some_and(is_word_char))
            };
            for i in 0..=text.len() {
                if !prefix_ok(i) {
                    continue;
                }
                for j in glob_match_at(&pattern, &text, i) {
                    if suffix_ok(j) {
                        return true;
                    }
                }
            }
            false
        }
    }
}

/// Synapse `utils.get_localpart_from_id`: `@local:domain` → `local` (the
/// sigil is dropped whatever it is). Returns `None` for ids without a colon
/// or with an empty pre-colon part — the rule fails to match.
fn localpart_from_id(user_id: &str) -> Option<&str> {
    let (localpart, _) = user_id.split_once(':')?;
    if localpart.is_empty() {
        return None;
    }
    Some(&localpart[localpart.char_indices().nth(1).map(|(i, _)| i)?..])
}

/// Synapse `PushRuleEvaluator`: everything about the event that conditions can
/// see, computed once per event.
#[derive(Clone)]
pub struct PushRuleEvaluator {
    /// The flattened event (Synapse `flattened_keys`).
    pub flattened_keys: BTreeMap<String, Value>,
    /// `content.body`, when it is a plain string.
    pub body: String,
    /// True when `content` carries `m.mentions`.
    pub has_mentions: bool,
    pub room_member_count: u64,
    /// The `notifications` map of the room's power levels.
    pub notification_power_levels: BTreeMap<String, i64>,
    /// The sender's power level, `None` only for outliers (never here).
    pub sender_power_level: Option<i64>,
    /// MSC3664 related events, flattened per relation type. Empty unless the
    /// experiment is on.
    pub related_events_flattened: BTreeMap<String, BTreeMap<String, Value>>,
    /// MSC3664 master switch (off by default in Synapse).
    pub related_event_match_enabled: bool,
    /// MSC3931 room-version feature flags of the event's room version.
    pub room_version_feature_flags: Vec<String>,
    /// MSC3931 master switch (off by default in Synapse).
    pub msc3931_enabled: bool,
    /// MSC4210 "remove legacy mentions" (off by default in Synapse).
    pub msc4210_enabled: bool,
    /// MSC4306 master switch (config flag).
    pub msc4306_enabled: bool,
    /// Whether the event belongs to a thread (thread id is not `main`).
    pub in_thread: bool,
    /// The evaluating user's subscription state in that thread; `None` is the
    /// default (unsubscribed).
    pub thread_subscription: Option<bool>,
}

impl PushRuleEvaluator {
    /// Synapse `PushRuleEvaluator.run`: first enabled matching rule wins.
    ///
    /// Returns that rule's actions with `dont_notify` / `coalesce` filtered
    /// out — an empty result means "do not notify".
    pub fn run(
        &self,
        rules: &[(Rule, bool)],
        user_id: Option<&str>,
        display_name: Option<&str>,
    ) -> Vec<Value> {
        for (rule, enabled) in rules {
            if !enabled {
                continue;
            }
            // Synapse: the legacy mention rules are dead for events that
            // carry `m.mentions` (and always under MSC4210).
            if (self.has_mentions || self.msc4210_enabled)
                && LEGACY_MENTION_RULE_IDS.contains(&rule.rule_id.as_str())
            {
                continue;
            }

            // Every condition must hold; the first failure (including a
            // condition that cannot be parsed — Synapse logs and continues
            // the outer loop) loses the rule.
            let mut has_rver_condition = false;
            let mut matched = true;
            for condition in &rule.conditions {
                has_rver_condition |= condition.get("kind").and_then(Value::as_str)
                    == Some("org.matrix.msc3931.room_version_supports");
                if !self.match_condition(condition, user_id, display_name) {
                    matched = false;
                    break;
                }
            }
            if !matched {
                continue;
            }

            // MSC3932: rules that declare no room-version condition are
            // disabled in extensible-event room versions, unless on the safe
            // list.
            let supports_extensible_events = self
                .room_version_feature_flags
                .iter()
                .any(|flag| flag == EXTENSIBLE_EVENTS);
            if !has_rver_condition
                && !SAFE_EXTENSIBLE_EVENTS_RULE_IDS.contains(&rule.rule_id.as_str())
                && supports_extensible_events
            {
                continue;
            }

            return rule
                .actions
                .iter()
                .filter(|action| {
                    *action != &Value::String("dont_notify".to_owned())
                        && *action != &Value::String("coalesce".to_owned())
                })
                .cloned()
                .collect();
        }
        Vec::new()
    }

    /// Synapse `PushRuleEvaluator.match_condition`: one condition, `false` for
    /// anything unknown.
    pub fn match_condition(
        &self,
        condition: &Value,
        user_id: Option<&str>,
        display_name: Option<&str>,
    ) -> bool {
        let Some(kind) = condition.get("kind").and_then(Value::as_str) else {
            return false;
        };
        match kind {
            "event_match" => {
                let Some(key) = condition.get("key").and_then(Value::as_str) else {
                    return false;
                };
                if let Some(pattern_type) = condition.get("pattern_type").and_then(Value::as_str) {
                    // `event_match_type`: user_id / user_localpart patterns.
                    let Some(user_id) = user_id else {
                        return false;
                    };
                    let pattern = match pattern_type {
                        "user_id" => user_id.to_owned(),
                        "user_localpart" => match localpart_from_id(user_id) {
                            Some(localpart) => localpart.to_owned(),
                            None => return false,
                        },
                        _ => return false,
                    };
                    return self.match_key_pattern(key, &pattern);
                }
                let Some(pattern) = condition.get("pattern").and_then(Value::as_str) else {
                    return false;
                };
                self.match_key_pattern(key, pattern)
            }
            "event_property_is" => {
                let (Some(key), Some(value)) = (
                    condition.get("key").and_then(Value::as_str),
                    condition.get("value"),
                ) else {
                    return false;
                };
                match self.flattened_keys.get(key) {
                    Some(haystack) if is_simple(haystack) => haystack == value,
                    _ => false,
                }
            }
            "event_property_contains" => {
                let (Some(key), Some(value)) = (
                    condition.get("key").and_then(Value::as_str),
                    condition.get("value"),
                ) else {
                    return false;
                };
                match self.flattened_keys.get(key) {
                    Some(Value::Array(haystack)) => haystack.contains(value),
                    _ => false,
                }
            }
            "contains_display_name" => match display_name {
                Some(display_name) if !display_name.is_empty() => {
                    glob_match(display_name, &self.body, GlobMatchType::Word)
                }
                // An absent or empty display name never matches (Synapse
                // explicitly refuses to match empty names).
                _ => false,
            },
            "room_member_count" => match condition.get("is").and_then(Value::as_str) {
                Some(is) => self.match_member_count(is),
                None => false,
            },
            "sender_notification_permission" => {
                let Some(key) = condition.get("key").and_then(Value::as_str) else {
                    return false;
                };
                match self.sender_power_level {
                    Some(sender_power_level) => {
                        let required = self
                            .notification_power_levels
                            .get(key)
                            .copied()
                            .unwrap_or(50);
                        sender_power_level >= required
                    }
                    None => false,
                }
            }
            "im.nheko.msc3664.related_event_match" => {
                self.match_related_event_match(condition, user_id)
            }
            "org.matrix.msc3931.room_version_supports" => {
                if !self.msc3931_enabled {
                    return false;
                }
                let Some(feature) = condition.get("feature").and_then(Value::as_str) else {
                    return false;
                };
                feature == EXTENSIBLE_EVENTS
                    && self
                        .room_version_feature_flags
                        .iter()
                        .any(|flag| flag == feature)
            }
            "io.element.msc4306.thread_subscription" => {
                if !self.msc4306_enabled || !self.in_thread {
                    return false;
                }
                let Some(subscribed) = condition.get("subscribed").and_then(Value::as_bool) else {
                    return false;
                };
                subscribed == self.thread_subscription.unwrap_or(false)
            }
            // Unknown kinds fail their rule.
            _ => false,
        }
    }

    /// `event_match` against one flattened key (Synapse `match_event_match`):
    /// only string values match, `content.body` per word, the rest whole.
    fn match_key_pattern(&self, key: &str, pattern: &str) -> bool {
        let Some(haystack) = self.flattened_keys.get(key) else {
            return false;
        };
        let Value::String(haystack) = haystack else {
            return false;
        };
        let match_type = if key == "content.body" {
            GlobMatchType::Word
        } else {
            GlobMatchType::Whole
        };
        glob_match(pattern, haystack, match_type)
    }

    /// Synapse `match_related_event_match` (MSC3664).
    fn match_related_event_match(&self, condition: &Value, user_id: Option<&str>) -> bool {
        if !self.related_event_match_enabled {
            return false;
        }
        let Some(rel_type) = condition.get("rel_type").and_then(Value::as_str) else {
            return false;
        };
        let Some(event) = self.related_events_flattened.get(rel_type) else {
            return false;
        };
        let include_fallbacks = condition
            .get("include_fallbacks")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !include_fallbacks && event.contains_key("im.vector.is_falling_back") {
            return false;
        }
        match (
            condition.get("key").and_then(Value::as_str),
            condition
                .get("pattern")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| {
                    // `value_type` forms resolve like `event_match_type`.
                    let value_type = condition.get("value_type")?;
                    let user_id = user_id?;
                    match value_type.as_str()? {
                        "user_id" => Some(user_id.to_owned()),
                        "user_localpart" => Some(localpart_from_id(user_id)?.to_owned()),
                        _ => None,
                    }
                    // (the `?` here is inside an Option-returning closure)
                }),
        ) {
            // No key: the relation itself is the match.
            (None, _) => true,
            (Some(_), None) => false,
            (Some(key), Some(pattern)) => {
                // Related events match against the related event's keys.
                let Some(haystack) = event.get(key) else {
                    return false;
                };
                let Value::String(haystack) = haystack else {
                    return false;
                };
                let match_type = if key == "content.body" {
                    GlobMatchType::Word
                } else {
                    GlobMatchType::Whole
                };
                glob_match(&pattern, haystack, match_type)
            }
        }
    }

    /// Synapse `match_member_count`: `is` is `^([=<>]*)([0-9]+)$`.
    fn match_member_count(&self, is: &str) -> bool {
        let digits = is.trim_start_matches(['=', '<', '>']);
        let ineq = &is[..is.len() - digits.len()];
        let Ok(rhs) = digits.parse::<u64>() else {
            return false;
        };
        match ineq {
            "" | "==" => self.room_member_count == rhs,
            "<" => self.room_member_count < rhs,
            ">" => self.room_member_count > rhs,
            ">=" => self.room_member_count >= rhs,
            "<=" => self.room_member_count <= rhs,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn evaluator_with_body(body: &str) -> PushRuleEvaluator {
        let mut flattened_keys = BTreeMap::new();
        flattened_keys.insert("content.body".to_owned(), Value::String(body.to_owned()));
        flattened_keys.insert(
            "type".to_owned(),
            Value::String("m.room.message".to_owned()),
        );
        PushRuleEvaluator {
            flattened_keys,
            body: body.to_owned(),
            has_mentions: false,
            room_member_count: 10,
            notification_power_levels: BTreeMap::new(),
            sender_power_level: Some(0),
            related_events_flattened: BTreeMap::new(),
            related_event_match_enabled: false,
            room_version_feature_flags: Vec::new(),
            msc3931_enabled: false,
            msc4210_enabled: false,
            msc4306_enabled: false,
            in_thread: false,
            thread_subscription: None,
        }
    }

    fn rule(rule_id: &str, conditions: Value, actions: Value) -> (Rule, bool) {
        (
            Rule {
                rule_id: rule_id.to_owned(),
                priority_class: 1,
                conditions: conditions.as_array().cloned().unwrap_or_default(),
                actions: actions.as_array().cloned().unwrap_or_default(),
                default: false,
                default_enabled: true,
            },
            true,
        )
    }

    // Synapse `rust/src/push/utils.rs` `tset_glob` decision table.
    #[test]
    fn glob_matches_synapse_utils() {
        assert!(glob_match("simple", "simple", GlobMatchType::Whole));
        assert!(!glob_match("simple", "simples", GlobMatchType::Whole));
        assert!(glob_match("simple*", "simples", GlobMatchType::Whole));
        assert!(glob_match("simple?", "simples", GlobMatchType::Whole));
        assert!(glob_match("simple*", "simple", GlobMatchType::Whole));
        assert!(glob_match("simple???", "simpleton", GlobMatchType::Whole));
        assert!(!glob_match("escape.", "escape", GlobMatchType::Whole));
        assert!(glob_match("escape.", "escape.", GlobMatchType::Whole));

        assert!(glob_match("simple", "some simple.", GlobMatchType::Word));
        assert!(glob_match("simple", "simple", GlobMatchType::Word));
        assert!(!glob_match("simple", "simples", GlobMatchType::Word));
        assert!(glob_match(
            "@user:foo",
            "Some @user:foo test",
            GlobMatchType::Word
        ));
        assert!(glob_match("@user:foo", "@user:foo", GlobMatchType::Word));
    }

    #[test]
    fn flatten_escapes_dots_and_keeps_simple_values() {
        let event = json!({
            "type": "m.room.message",
            "content": { "body": "hi", "nested": { "a.b": 1 } },
            "list": [1, "two", {"drop": true}],
            "drop": { "deep": [[1]] },
        });
        let flat = flatten_dict(&event);
        assert_eq!(flat["type"], Value::String("m.room.message".to_owned()));
        assert_eq!(flat["content.body"], Value::String("hi".to_owned()));
        assert_eq!(flat["content.nested.a\\.b"], Value::from(1));
        assert_eq!(flat["list"], json!([1, "two"]));
        assert!(!flat.contains_key("drop"));
    }

    #[test]
    fn first_matching_rule_wins_and_dont_notify_is_filtered() {
        let evaluator = evaluator_with_body("foo bar bob hello");
        // First rule matches: its actions come back minus dont_notify.
        let rules = vec![
            rule(
                "global/underride/a",
                json!([{ "kind": "event_match", "key": "content.body", "pattern": "foo" }]),
                json!(["dont_notify"]),
            ),
            rule(
                "global/underride/b",
                json!([{ "kind": "event_match", "key": "content.body", "pattern": "foo" }]),
                json!(["notify"]),
            ),
        ];
        assert!(evaluator.run(&rules, None, None).is_empty());

        // When the first rule does not match, the second one's actions win.
        let rules = vec![
            rule(
                "global/underride/a",
                json!([{ "kind": "event_match", "key": "content.body", "pattern": "zzz" }]),
                json!(["notify"]),
            ),
            rule(
                "global/underride/b",
                json!([{ "kind": "event_match", "key": "content.body", "pattern": "hello" }]),
                json!(["notify", { "set_tweak": "highlight" }]),
            ),
        ];
        assert_eq!(
            evaluator.run(&rules, None, None),
            json!(["notify", { "set_tweak": "highlight" }])
                .as_array()
                .unwrap()
                .to_vec()
        );
    }

    #[test]
    fn disabled_and_unknown_conditions_fail_the_rule() {
        let evaluator = evaluator_with_body("hello");
        let (mut r, _) = rule(
            "global/underride/a",
            json!([{ "kind": "event_match", "key": "content.body", "pattern": "hello" }]),
            json!(["notify"]),
        );
        // Disabled rule contributes nothing.
        assert!(evaluator.run(&[(r.clone(), false)], None, None).is_empty());

        // Unknown condition kinds fail the rule.
        r.conditions = vec![json!({ "kind": "org.example.unknown" })];
        assert!(evaluator.run(&[(r, true)], None, None).is_empty());
    }

    #[test]
    fn event_match_type_and_display_name_and_member_count() {
        let mut evaluator = evaluator_with_body("foo bar bob hello");
        assert!(evaluator.match_condition(
            &json!({ "kind": "event_match", "key": "content.body", "pattern": "foo" }),
            None,
            None
        ));
        assert!(evaluator.match_condition(
            &json!({ "kind": "event_match", "key": "content.body", "pattern_type": "user_localpart" }),
            Some("@bob:example.org"),
            None
        ));
        assert!(!evaluator.match_condition(
            &json!({ "kind": "event_match", "key": "content.body", "pattern_type": "user_localpart" }),
            None,
            None
        ));

        // contains_display_name: empty / missing display names never match.
        assert!(!evaluator.match_condition(
            &json!({ "kind": "contains_display_name" }),
            None,
            None
        ));
        assert!(!evaluator.match_condition(
            &json!({ "kind": "contains_display_name" }),
            None,
            Some("")
        ));
        assert!(evaluator.match_condition(
            &json!({ "kind": "contains_display_name" }),
            None,
            Some("bob")
        ));

        // room_member_count decision table (evaluator says 10 members).
        for (is, expected) in [
            ("==10", true),
            ("10", true),
            (">9", true),
            (">10", false),
            ("<=10", true),
            ("<10", false),
            (">=10", true),
            ("nonsense", false),
        ] {
            assert_eq!(
                evaluator.match_condition(
                    &json!({ "kind": "room_member_count", "is": is }),
                    None,
                    None
                ),
                expected,
                "is = {is}"
            );
        }

        // sender_notification_permission defaults to 50.
        assert!(!evaluator.match_condition(
            &json!({ "kind": "sender_notification_permission", "key": "room" }),
            None,
            None
        ));
        evaluator.sender_power_level = Some(50);
        assert!(evaluator.match_condition(
            &json!({ "kind": "sender_notification_permission", "key": "room" }),
            None,
            None
        ));
        evaluator
            .notification_power_levels
            .insert("room".to_owned(), 100);
        assert!(!evaluator.match_condition(
            &json!({ "kind": "sender_notification_permission", "key": "room" }),
            None,
            None
        ));
    }

    #[test]
    fn legacy_mention_rules_are_skipped_for_mention_events() {
        let mut evaluator = evaluator_with_body("hello alice");
        let rules = vec![rule(
            "global/override/.m.rule.contains_display_name",
            json!([]),
            json!(["notify"]),
        )];
        // Without m.mentions the rule can fire…
        assert_eq!(
            evaluator.run(&rules, None, Some("alice")),
            json!(["notify"]).as_array().unwrap().to_vec()
        );
        // …but an event carrying m.mentions drops it (Synapse run()).
        evaluator.has_mentions = true;
        assert!(evaluator.run(&rules, None, Some("alice")).is_empty());
    }

    #[test]
    fn thread_subscription_condition_needs_flag_thread_and_exact_state() {
        let condition = |subscribed: bool| {
            json!({
                "kind": "io.element.msc4306.thread_subscription",
                "subscribed": subscribed,
            })
        };
        let mut evaluator = evaluator_with_body("hi");
        assert!(!evaluator.match_condition(&condition(false), None, None));

        evaluator.msc4306_enabled = true;
        // Outside a thread the condition never matches.
        assert!(!evaluator.match_condition(&condition(false), None, None));

        evaluator.in_thread = true;
        // No row is the default unsubscribed state.
        assert!(evaluator.match_condition(&condition(false), None, None));
        assert!(!evaluator.match_condition(&condition(true), None, None));

        evaluator.thread_subscription = Some(true);
        assert!(evaluator.match_condition(&condition(true), None, None));
        assert!(!evaluator.match_condition(&condition(false), None, None));

        evaluator.thread_subscription = Some(false);
        assert!(evaluator.match_condition(&condition(false), None, None));
        assert!(!evaluator.match_condition(&condition(true), None, None));
    }

    #[test]
    fn postcontent_rule_stops_with_empty_actions() {
        let mut evaluator = evaluator_with_body("hi");
        evaluator.msc4306_enabled = true;
        evaluator.in_thread = true;
        let rules = vec![
            rule(
                "global/postcontent/.m.rule.unsubscribed_thread",
                json!([{
                    "kind": "io.element.msc4306.thread_subscription",
                    "subscribed": false,
                }]),
                json!([]),
            ),
            rule(
                "global/underride/.m.rule.message",
                json!([{ "kind": "event_match", "key": "type", "pattern": "m.room.message" }]),
                json!(["notify"]),
            ),
        ];
        // First match wins: the empty postcontent rule suppresses the
        // underride notify for an unsubscribed thread.
        assert!(evaluator.run(&rules, None, None).is_empty());
    }
}
