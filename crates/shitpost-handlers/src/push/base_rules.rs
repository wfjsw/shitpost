//! The baked-in server-default push ruleset.
//!
//! Port of Synapse `rust/src/push/base_rules.rs` plus the `PushRules::iter` /
//! `FilteredPushRules::iter` merge from `rust/src/push/mod.rs`. The data layer
//! stores only per-user rows (`push_rules` / `push_rules_enable`) and points
//! here for the defaults (`repo::push` module docs); this module merges the two
//! in Synapse's exact execution order:
//!
//!   prepend-override base (`.m.rule.master`),
//!   user override, append-override base,
//!   user content, append-content base,
//!   user room, user sender,
//!   user underride, append-underride base.
//!
//! Within a kind, user rules run in `priority DESC` order (the order
//! `repo::push::get_push_rules_rows_for_user` returns) — an actions override of
//! a base rule (`priority_class = -1` row) never displaces the base rule from
//! its slot: it *becomes* that rule's actions, exactly as Synapse's
//! `overridden_base_rules` map does.
//!
//! Conditions and actions are the CS JSON wire form (`event_match` with
//! `pattern_type`, `set_tweak` actions, …) because that is what both
//! `clientformat` and the storage rows speak. Synapse's experimental MSC flags
//! are hard-wired at their default (`false`, see
//! `synapse/config/experimental.py`): rules gated on msc1767 / msc3664 /
//! msc3930 / msc3933 / msc4028 are therefore invisible, exactly as on a default
//! Synapse. The `postcontent` class (thread subscriptions, MSC4306) is out of
//! scope and absent, not stubbed.

use std::collections::HashMap;

use serde_json::{Value, json};
use shitpost_data::repo::push::PushRuleRow;

/// One rule in the merged, ready-to-evaluate list.
#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
    /// Namespaced id: `global/{kind}/{rule_id}` — the `push_rules.rule_id` form.
    pub rule_id: String,
    pub priority_class: i16,
    pub conditions: Vec<Value>,
    pub actions: Vec<Value>,
    /// Server-default rules report `default: true` to the client.
    pub default: bool,
    /// The rule's own enabled default (only `.m.rule.master` is `false`).
    pub default_enabled: bool,
}

impl Rule {
    /// A user-defined (or user-overridden) rule from a `push_rules` row.
    pub fn from_row(row: &PushRuleRow) -> Self {
        Self {
            rule_id: row.rule_id.clone(),
            priority_class: row.priority_class,
            conditions: as_array(&row.conditions),
            actions: as_array(&row.actions),
            default: false,
            default_enabled: true,
        }
    }
}

fn as_array(value: &Value) -> Vec<Value> {
    value.as_array().cloned().unwrap_or_default()
}

/// A baked-in rule. Ids are `&'static` so membership tests need no allocation;
/// conditions/actions are the CS JSON wire form owned by the table.
struct BaseRule {
    rule_id: &'static str,
    priority_class: i16,
    conditions: Vec<Value>,
    actions: Vec<Value>,
    default_enabled: bool,
}

impl BaseRule {
    fn into_rule(self) -> Rule {
        Rule {
            rule_id: self.rule_id.to_owned(),
            priority_class: self.priority_class,
            conditions: self.conditions,
            actions: self.actions,
            default: true,
            default_enabled: self.default_enabled,
        }
    }
}

/// Synapse `HIGHLIGHT_ACTION` / `HIGHLIGHT_FALSE_ACTION` / `SOUND_ACTION` /
/// `RING_ACTION`. `set_tweak` without `value` means `value: true` (the
/// highlight tweak's only spec-defined default).
fn highlight() -> Value {
    json!({ "set_tweak": "highlight" })
}

fn highlight_false() -> Value {
    json!({ "set_tweak": "highlight", "value": false })
}

fn sound_default() -> Value {
    json!({ "set_tweak": "sound", "value": "default" })
}

fn sound_ring() -> Value {
    json!({ "set_tweak": "sound", "value": "ring" })
}

/// Synapse `BASE_PREPEND_OVERRIDE_RULES`: runs before every user override rule.
/// `.m.rule.master` is the kill switch — disabled by default, and when enabled
/// it matches everything and stops the scan.
fn prepend_override() -> Vec<BaseRule> {
    vec![BaseRule {
        rule_id: "global/override/.m.rule.master",
        priority_class: 5,
        conditions: vec![],
        actions: vec![],
        default_enabled: false,
    }]
}

/// Synapse `BASE_APPEND_OVERRIDE_RULES`, in source order (order is evaluation
/// order within the kind).
fn append_override() -> Vec<BaseRule> {
    vec![
        BaseRule {
            // MSC4028 (off by default) — visible only when the flag is on.
            rule_id: "global/override/.org.matrix.msc4028.encrypted_event",
            priority_class: 5,
            conditions: vec![
                json!({ "kind": "event_match", "key": "type", "pattern": "m.room.encrypted" }),
            ],
            actions: vec![json!("notify")],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/override/.m.rule.suppress_notices",
            priority_class: 5,
            conditions: vec![
                json!({ "kind": "event_match", "key": "content.msgtype", "pattern": "m.notice" }),
            ],
            actions: vec![],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/override/.m.rule.invite_for_me",
            priority_class: 5,
            conditions: vec![
                json!({ "kind": "event_match", "key": "type", "pattern": "m.room.member" }),
                json!({ "kind": "event_match", "key": "content.membership", "pattern": "invite" }),
                json!({ "kind": "event_match", "key": "state_key", "pattern_type": "user_id" }),
            ],
            actions: vec![json!("notify"), highlight_false(), sound_default()],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/override/.m.rule.member_event",
            priority_class: 5,
            conditions: vec![
                json!({ "kind": "event_match", "key": "type", "pattern": "m.room.member" }),
            ],
            actions: vec![],
            default_enabled: true,
        },
        BaseRule {
            // MSC3664 (off by default).
            rule_id: "global/override/.im.nheko.msc3664.reply",
            priority_class: 5,
            conditions: vec![json!({
                "kind": "im.nheko.msc3664.related_event_match",
                "key": "sender",
                "pattern_type": "user_id",
                "rel_type": "m.in_reply_to",
            })],
            actions: vec![json!("notify"), highlight(), sound_default()],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/override/.m.rule.is_user_mention",
            priority_class: 5,
            conditions: vec![json!({
                "kind": "event_property_contains",
                "key": r"content.m\.mentions.user_ids",
                "value_type": "user_id",
            })],
            actions: vec![json!("notify"), highlight(), sound_default()],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/override/.m.rule.contains_display_name",
            priority_class: 5,
            conditions: vec![json!({ "kind": "contains_display_name" })],
            actions: vec![json!("notify"), highlight(), sound_default()],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/override/.m.rule.is_room_mention",
            priority_class: 5,
            conditions: vec![
                json!({ "kind": "event_property_is", "key": r"content.m\.mentions.room", "value": true }),
                json!({ "kind": "sender_notification_permission", "key": "room" }),
            ],
            actions: vec![json!("notify"), highlight()],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/override/.m.rule.roomnotif",
            priority_class: 5,
            conditions: vec![
                json!({ "kind": "sender_notification_permission", "key": "room" }),
                json!({ "kind": "event_match", "key": "content.body", "pattern": "@room" }),
            ],
            actions: vec![json!("notify"), highlight()],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/override/.m.rule.tombstone",
            priority_class: 5,
            conditions: vec![
                json!({ "kind": "event_match", "key": "type", "pattern": "m.room.tombstone" }),
                json!({ "kind": "event_match", "key": "state_key", "pattern": "" }),
            ],
            actions: vec![json!("notify"), highlight()],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/override/.m.rule.reaction",
            priority_class: 5,
            conditions: vec![
                json!({ "kind": "event_match", "key": "type", "pattern": "m.reaction" }),
            ],
            actions: vec![],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/override/.m.rule.room.server_acl",
            priority_class: 5,
            conditions: vec![
                json!({ "kind": "event_match", "key": "type", "pattern": "m.room.server_acl" }),
                json!({ "kind": "event_match", "key": "state_key", "pattern": "" }),
            ],
            actions: vec![],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/override/.m.rule.suppress_edits",
            priority_class: 5,
            conditions: vec![json!({
                "kind": "event_property_is",
                "key": r"content.m\.relates_to.rel_type",
                "value": "m.replace",
            })],
            actions: vec![],
            default_enabled: true,
        },
        BaseRule {
            // MSC3930 polls (off by default).
            rule_id: "global/override/.org.matrix.msc3930.rule.poll_response",
            priority_class: 5,
            conditions: vec![json!({
                "kind": "event_match",
                "key": "type",
                "pattern": "org.matrix.msc3381.poll.response",
            })],
            actions: vec![],
            default_enabled: true,
        },
    ]
}

/// Synapse `BASE_APPEND_CONTENT_RULES`.
fn append_content() -> Vec<BaseRule> {
    vec![BaseRule {
        rule_id: "global/content/.m.rule.contains_user_name",
        priority_class: 4,
        conditions: vec![json!({
            "kind": "event_match",
            "key": "content.body",
            "pattern_type": "user_localpart",
        })],
        actions: vec![json!("notify"), highlight(), sound_default()],
        default_enabled: true,
    }]
}

/// Synapse `BASE_APPEND_POSTCONTENT_RULES` (MSC4306): runs after `content`
/// (so mentions and keywords still win and trigger auto-subscription) and
/// before `room` (so `room` rules cannot defeat thread subscriptions).
///
/// The unsubscribed rule has no actions: it stops the scan with an empty
/// action list, which suppresses notification and (via the bulk evaluator)
/// unread. The subscribed rule always notifies, regardless of the room's
/// effective notification settings.
fn append_postcontent() -> Vec<BaseRule> {
    vec![
        BaseRule {
            rule_id: "global/postcontent/.io.element.msc4306.rule.unsubscribed_thread",
            priority_class: 6,
            conditions: vec![json!({
                "kind": "io.element.msc4306.thread_subscription",
                "subscribed": false,
            })],
            actions: vec![],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/postcontent/.io.element.msc4306.rule.subscribed_thread",
            priority_class: 6,
            conditions: vec![json!({
                "kind": "io.element.msc4306.thread_subscription",
                "subscribed": true,
            })],
            actions: vec![json!("notify"), sound_default()],
            default_enabled: true,
        },
    ]
}

/// Synapse `BASE_APPEND_UNDERRIDE_RULES`, in source order. The msc1767 /
/// msc3933 extensible-events rules and the msc3930 poll rules are kept in the
/// table (they are part of Synapse's set) but are invisible at Synapse's
/// default flag settings — see [`rule_visible`].
fn append_underride() -> Vec<BaseRule> {
    /// One `org.matrix.msc3933` room-one-to-one extensible-events rule.
    fn ext_one_to_one(rule_id: &'static str, type_pattern: &'static str) -> BaseRule {
        BaseRule {
            rule_id,
            priority_class: 1,
            conditions: vec![
                json!({ "kind": "event_match", "key": "type", "pattern": type_pattern }),
                json!({ "kind": "room_member_count", "is": "2" }),
                json!({
                    "kind": "org.matrix.msc3931.room_version_supports",
                    "feature": "org.matrix.msc3932.extensible_events",
                }),
            ],
            actions: vec![json!("notify"), sound_default(), highlight_false()],
            default_enabled: true,
        }
    }

    /// One `org.matrix.msc1767` extensible-events rule.
    fn ext(rule_id: &'static str, type_pattern: &'static str) -> BaseRule {
        BaseRule {
            rule_id,
            priority_class: 1,
            conditions: vec![
                json!({ "kind": "event_match", "key": "type", "pattern": type_pattern }),
                json!({
                    "kind": "org.matrix.msc3931.room_version_supports",
                    "feature": "org.matrix.msc3932.extensible_events",
                }),
            ],
            actions: vec![json!("notify"), highlight_false()],
            default_enabled: true,
        }
    }

    vec![
        BaseRule {
            rule_id: "global/underride/.m.rule.call",
            priority_class: 1,
            conditions: vec![
                json!({ "kind": "event_match", "key": "type", "pattern": "m.call.invite" }),
            ],
            actions: vec![json!("notify"), sound_ring(), highlight_false()],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/underride/.m.rule.encrypted_room_one_to_one",
            priority_class: 1,
            conditions: vec![
                json!({ "kind": "event_match", "key": "type", "pattern": "m.room.encrypted" }),
                json!({ "kind": "room_member_count", "is": "2" }),
            ],
            actions: vec![json!("notify"), sound_default(), highlight_false()],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/underride/.m.rule.room_one_to_one",
            priority_class: 1,
            conditions: vec![
                json!({ "kind": "event_match", "key": "type", "pattern": "m.room.message" }),
                json!({ "kind": "room_member_count", "is": "2" }),
            ],
            actions: vec![json!("notify"), sound_default(), highlight_false()],
            default_enabled: true,
        },
        ext_one_to_one(
            "global/underride/.org.matrix.msc3933.rule.extensible.encrypted_room_one_to_one",
            "org.matrix.msc1767.encrypted",
        ),
        ext_one_to_one(
            "global/underride/.org.matrix.msc3933.rule.extensible.message.room_one_to_one",
            "org.matrix.msc1767.message",
        ),
        ext_one_to_one(
            "global/underride/.org.matrix.msc3933.rule.extensible.file.room_one_to_one",
            "org.matrix.msc1767.file",
        ),
        ext_one_to_one(
            "global/underride/.org.matrix.msc3933.rule.extensible.image.room_one_to_one",
            "org.matrix.msc1767.image",
        ),
        ext_one_to_one(
            "global/underride/.org.matrix.msc3933.rule.extensible.video.room_one_to_one",
            "org.matrix.msc1767.video",
        ),
        ext_one_to_one(
            "global/underride/.org.matrix.msc3933.rule.extensible.audio.room_one_to_one",
            "org.matrix.msc1767.audio",
        ),
        BaseRule {
            rule_id: "global/underride/.m.rule.message",
            priority_class: 1,
            conditions: vec![
                json!({ "kind": "event_match", "key": "type", "pattern": "m.room.message" }),
            ],
            actions: vec![json!("notify"), highlight_false()],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/underride/.m.rule.encrypted",
            priority_class: 1,
            conditions: vec![
                json!({ "kind": "event_match", "key": "type", "pattern": "m.room.encrypted" }),
            ],
            actions: vec![json!("notify"), highlight_false()],
            default_enabled: true,
        },
        ext(
            "global/underride/.org.matrix.msc1767.rule.extensible.encrypted",
            "m.encrypted",
        ),
        ext(
            "global/underride/.org.matrix.msc1767.rule.extensible.message",
            "m.message",
        ),
        ext(
            "global/underride/.org.matrix.msc1767.rule.extensible.file",
            "m.file",
        ),
        ext(
            "global/underride/.org.matrix.msc1767.rule.extensible.image",
            "m.image",
        ),
        ext(
            "global/underride/.org.matrix.msc1767.rule.extensible.video",
            "m.video",
        ),
        ext(
            "global/underride/.org.matrix.msc1767.rule.extensible.audio",
            "m.audio",
        ),
        BaseRule {
            rule_id: "global/underride/.im.vector.jitsi",
            priority_class: 1,
            conditions: vec![
                json!({ "kind": "event_match", "key": "type", "pattern": "im.vector.modular.widgets" }),
                json!({ "kind": "event_match", "key": "content.type", "pattern": "jitsi" }),
                json!({ "kind": "event_match", "key": "state_key", "pattern": "*" }),
            ],
            actions: vec![json!("notify"), highlight_false()],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/underride/.org.matrix.msc3930.rule.poll_start_one_to_one",
            priority_class: 1,
            conditions: vec![
                json!({ "kind": "room_member_count", "is": "2" }),
                json!({ "kind": "event_match", "key": "type", "pattern": "org.matrix.msc3381.poll.start" }),
            ],
            actions: vec![json!("notify"), sound_default()],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/underride/.org.matrix.msc3930.rule.poll_start",
            priority_class: 1,
            conditions: vec![json!({
                "kind": "event_match",
                "key": "type",
                "pattern": "org.matrix.msc3381.poll.start",
            })],
            actions: vec![json!("notify")],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/underride/.org.matrix.msc3930.rule.poll_end_one_to_one",
            priority_class: 1,
            conditions: vec![
                json!({ "kind": "room_member_count", "is": "2" }),
                json!({ "kind": "event_match", "key": "type", "pattern": "org.matrix.msc3381.poll.end" }),
            ],
            actions: vec![json!("notify"), sound_default()],
            default_enabled: true,
        },
        BaseRule {
            rule_id: "global/underride/.org.matrix.msc3930.rule.poll_end",
            priority_class: 1,
            conditions: vec![json!({
                "kind": "event_match",
                "key": "type",
                "pattern": "org.matrix.msc3381.poll.end",
            })],
            actions: vec![json!("notify")],
            default_enabled: true,
        },
    ]
}

/// Every base rule, in evaluation order (the `BASE_RULES_BY_ID` key set).
pub fn base_rules() -> Vec<Rule> {
    let mut out: Vec<Rule> = prepend_override()
        .into_iter()
        .map(BaseRule::into_rule)
        .collect();
    out.extend(append_override().into_iter().map(BaseRule::into_rule));
    out.extend(append_content().into_iter().map(BaseRule::into_rule));
    out.extend(append_postcontent().into_iter().map(BaseRule::into_rule));
    out.extend(append_underride().into_iter().map(BaseRule::into_rule));
    out
}

/// Synapse `get_base_rule_ids` / `BASE_RULES_BY_ID`: is `rule_id` (namespaced)
/// a server-default rule? Used to tell "disable a default" from "edit a
/// missing rule" — only the former may create a `push_rules_enable` row
/// without a `push_rules` row.
pub fn is_base_rule(rule_id: &str) -> bool {
    prepend_override()
        .into_iter()
        .chain(append_override())
        .chain(append_content())
        .chain(append_postcontent())
        .chain(append_underride())
        .any(|rule| rule.rule_id == rule_id)
}

/// Synapse `FilteredPushRules::iter`'s per-rule gate with every experimental
/// flag at its default (`false` in `synapse/config/experimental.py`).
/// msc4210 is also off, so the legacy mention rules stay (their per-event
/// `m.mentions` gating is evaluator behaviour, not CS-shape behaviour).
/// msc4306 gates the whole `postcontent` class on the config flag.
fn rule_visible(rule_id: &str, msc4306_enabled: bool) -> bool {
    if rule_id.contains("/postcontent/") && !msc4306_enabled {
        return false;
    }
    if rule_id.contains("org.matrix.msc1767") || rule_id.contains("org.matrix.msc3933") {
        return false;
    }
    if rule_id == "global/override/.im.nheko.msc3664.reply" {
        return false;
    }
    if rule_id.contains("org.matrix.msc3930") {
        return false;
    }
    if rule_id == "global/override/.org.matrix.msc4028.encrypted_event" {
        return false;
    }
    true
}

/// The user's full ruleset in evaluation order: base rules merged with their
/// `push_rules` rows (Synapse `PushRules::new` + `iter`, then
/// `FilteredPushRules::iter`), each with its effective enabled flag.
///
/// `user_rows` must be in `priority_class DESC, priority DESC` order —
/// `get_push_rules_rows_for_user` returns exactly that, and the per-kind
/// buckets below preserve it.
pub fn merged_rules(
    user_rows: &[PushRuleRow],
    enabled: &HashMap<String, bool>,
    msc4306_enabled: bool,
) -> Vec<(Rule, bool)> {
    // Synapse `PushRules::new`: a row whose id names a base rule is an actions
    // override of that rule, wherever it sits in the class order.
    let mut overridden: HashMap<String, Vec<Value>> = HashMap::new();
    let mut override_rules: Vec<Rule> = Vec::new();
    let mut content_rules: Vec<Rule> = Vec::new();
    let mut postcontent_rules: Vec<Rule> = Vec::new();
    let mut room_rules: Vec<Rule> = Vec::new();
    let mut sender_rules: Vec<Rule> = Vec::new();
    let mut underride_rules: Vec<Rule> = Vec::new();

    for row in user_rows {
        if is_base_rule(&row.rule_id) {
            overridden.insert(row.rule_id.clone(), as_array(&row.actions));
            continue;
        }
        let rule = Rule::from_row(row);
        match row.priority_class {
            5 => override_rules.push(rule),
            4 => content_rules.push(rule),
            6 => postcontent_rules.push(rule),
            3 => room_rules.push(rule),
            2 => sender_rules.push(rule),
            1 => underride_rules.push(rule),
            // Unknown / `-1` classes are not evaluated (Synapse logs and skips).
            _ => {}
        }
    }

    let apply_overrides = |rule: &Rule| -> Rule {
        match overridden.get(&rule.rule_id) {
            Some(actions) => Rule {
                actions: actions.clone(),
                ..rule.clone()
            },
            None => rule.clone(),
        }
    };

    let ordered: Vec<Rule> = prepend_override()
        .into_iter()
        .map(BaseRule::into_rule)
        .chain(override_rules.iter().cloned())
        .chain(append_override().into_iter().map(BaseRule::into_rule))
        .chain(content_rules.iter().cloned())
        .chain(append_content().into_iter().map(BaseRule::into_rule))
        .chain(postcontent_rules.iter().cloned())
        .chain(append_postcontent().into_iter().map(BaseRule::into_rule))
        .chain(room_rules.iter().cloned())
        .chain(sender_rules.iter().cloned())
        .chain(underride_rules.iter().cloned())
        .chain(append_underride().into_iter().map(BaseRule::into_rule))
        .map(|rule| apply_overrides(&rule))
        .collect();

    ordered
        .into_iter()
        .filter(|rule| rule_visible(&rule.rule_id, msc4306_enabled))
        .map(|rule| {
            let is_enabled = enabled
                .get(&rule.rule_id)
                .copied()
                .unwrap_or(rule.default_enabled);
            (rule, is_enabled)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(rule_id: &str, priority_class: i16, priority: i32) -> PushRuleRow {
        PushRuleRow {
            rule_id: rule_id.to_owned(),
            priority_class,
            priority,
            conditions: json!([{ "kind": "event_match", "key": "type", "pattern": "m.room.message" }]),
            actions: json!(["notify"]),
        }
    }

    fn ids(rules: &[(Rule, bool)]) -> Vec<&str> {
        rules.iter().map(|(r, _)| r.rule_id.as_str()).collect()
    }

    #[test]
    fn base_rule_ids_are_namespaced_and_stable() {
        assert!(is_base_rule("global/override/.m.rule.master"));
        assert!(is_base_rule("global/content/.m.rule.contains_user_name"));
        assert!(!is_base_rule("global/override/.m.rule.custom"));
        // The table is complete: 1 prepend + 14 append-override + 1 content +
        // 2 postcontent + 22 underride.
        assert_eq!(base_rules().len(), 1 + 14 + 1 + 2 + 22);
    }

    #[test]
    fn merge_order_is_synapse_evaluation_order() {
        let rows = vec![
            row("global/override/my-rule", 5, 0),
            row("global/underride/my-underride", 1, 0),
        ];
        let merged = merged_rules(&rows, &HashMap::new(), true);
        let order = ids(&merged);

        // Master first, user override before the append-override defaults.
        assert_eq!(order[0], "global/override/.m.rule.master");
        let user = order
            .iter()
            .position(|id| *id == "global/override/my-rule")
            .unwrap();
        let suppress = order
            .iter()
            .position(|id| *id == "global/override/.m.rule.suppress_notices")
            .unwrap();
        assert!(user < suppress);

        // postcontent rules sit after content and before room rules.
        let content = order
            .iter()
            .position(|id| *id == "global/content/.m.rule.contains_user_name")
            .unwrap();
        let unsubscribed = order
            .iter()
            .position(|id| *id == "global/postcontent/.io.element.msc4306.rule.unsubscribed_thread")
            .unwrap();
        let subscribed = order
            .iter()
            .position(|id| *id == "global/postcontent/.io.element.msc4306.rule.subscribed_thread")
            .unwrap();
        assert!(content < unsubscribed && unsubscribed < subscribed);

        // User underride rules run before the append-underride defaults.
        let user_underride = order
            .iter()
            .position(|id| *id == "global/underride/my-underride")
            .unwrap();
        let message = order
            .iter()
            .position(|id| *id == "global/underride/.m.rule.message")
            .unwrap();
        assert!(user_underride < message);
    }

    #[test]
    fn experimental_rules_are_hidden_at_default_flags() {
        let merged = merged_rules(&[], &HashMap::new(), false);
        let order = ids(&merged);
        assert!(!order.iter().any(|id| id.contains("msc3933")));
        assert!(!order.iter().any(|id| id.contains("msc3930")));
        assert!(!order.iter().any(|id| id.contains("msc1767")));
        assert!(!order.contains(&"global/override/.org.matrix.msc4028.encrypted_event"));
        assert!(!order.contains(&"global/override/.im.nheko.msc3664.reply"));
        // The stable defaults are all present.
        assert!(order.contains(&"global/override/.m.rule.suppress_notices"));
        assert!(order.contains(&"global/underride/.m.rule.message"));
    }

    #[test]
    fn base_rule_actions_override_keeps_the_slot_and_default_flag() {
        let rows = vec![PushRuleRow {
            rule_id: "global/override/.m.rule.suppress_notices".to_owned(),
            priority_class: -1,
            priority: 1,
            conditions: json!([]),
            actions: json!(["notify"]),
        }];
        let merged = merged_rules(&rows, &HashMap::new(), false);
        let (rule, enabled) = merged
            .iter()
            .find(|(r, _)| r.rule_id == "global/override/.m.rule.suppress_notices")
            .unwrap();
        assert!(rule.default);
        assert!(enabled);
        assert_eq!(rule.actions, vec![json!("notify")]);
    }

    #[test]
    fn master_is_disabled_unless_the_enable_row_says_otherwise() {
        let merged = merged_rules(&[], &HashMap::new(), false);
        let (_, enabled) = merged
            .iter()
            .find(|(r, _)| r.rule_id == "global/override/.m.rule.master")
            .unwrap();
        assert!(!enabled);

        let mut enable = HashMap::new();
        enable.insert("global/override/.m.rule.master".to_owned(), true);
        let merged = merged_rules(&[], &enable, false);
        let (_, enabled) = merged
            .iter()
            .find(|(r, _)| r.rule_id == "global/override/.m.rule.master")
            .unwrap();
        assert!(enabled);
    }

    #[test]
    fn postcontent_rules_are_gated_and_sit_between_content_and_underride() {
        // Off: the class is hidden from the merged list.
        let hidden = merged_rules(&[], &HashMap::new(), false);
        assert!(
            hidden
                .iter()
                .all(|(rule, _)| !rule.rule_id.contains("/postcontent/"))
        );

        // On: both defaults appear, in order, after content and before the
        // underride rules. Their actions are the MSC4306 ones.
        let visible = merged_rules(&[], &HashMap::new(), true);
        let position = |id: &str| visible.iter().position(|(r, _)| r.rule_id == id).unwrap();
        let content = position("global/content/.m.rule.contains_user_name");
        let unsubscribed =
            position("global/postcontent/.io.element.msc4306.rule.unsubscribed_thread");
        let subscribed = position("global/postcontent/.io.element.msc4306.rule.subscribed_thread");
        let underride = position("global/underride/.m.rule.message");
        assert!(content < unsubscribed && unsubscribed < subscribed && subscribed < underride);

        let (unsubscribed_rule, enabled) = &visible[unsubscribed];
        assert!(enabled);
        assert!(unsubscribed_rule.default);
        assert!(unsubscribed_rule.actions.is_empty());
        assert_eq!(
            unsubscribed_rule.conditions,
            vec![json!({
                "kind": "io.element.msc4306.thread_subscription",
                "subscribed": false,
            })]
        );

        let (subscribed_rule, enabled) = &visible[subscribed];
        assert!(enabled);
        assert_eq!(
            subscribed_rule.actions,
            vec![json!("notify"), sound_default()]
        );
        assert_eq!(
            subscribed_rule.conditions,
            vec![json!({
                "kind": "io.element.msc4306.thread_subscription",
                "subscribed": true,
            })]
        );
    }

    #[test]
    fn postcontent_rule_ids_are_base_rules() {
        assert!(is_base_rule(
            "global/postcontent/.io.element.msc4306.rule.unsubscribed_thread"
        ));
        assert!(is_base_rule(
            "global/postcontent/.io.element.msc4306.rule.subscribed_thread"
        ));
    }
}
