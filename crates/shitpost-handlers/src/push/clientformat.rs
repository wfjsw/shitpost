//! Client-server formatting of a user's push rules.
//!
//! Port of Synapse `push/clientformat.py`. The merged rule list
//! (`base_rules::merged_rules`) is in evaluation order and uses the internal
//! condition vocabulary (`pattern_type` / `value_type` placeholders); this
//! module turns it into the CS `PushRuleset` object — per-kind arrays of
//! `{rule_id, default, enabled, actions[, conditions | pattern]}` — with the
//! placeholders resolved against the requesting user.
//!
//! The output is JSON rather than `ruma::push::Ruleset` because the conversion
//! is lossy for rules the typed model cannot represent (a `room` rule whose id
//! is not a `RoomId`) and ruma's `Ruleset` cannot express the wire shape at
//! all: it omits empty kinds (`skip_serializing_if = "IndexSet::is_empty"`)
//! while Synapse's `_add_empty_priority_class_arrays` always emits every
//! `PRIORITY_CLASS_MAP` key. The handlers put this JSON straight on the wire.

use serde_json::{Map, Value, json};

use super::base_rules::Rule;

/// Every `PRIORITY_CLASS_MAP` key, in Synapse's insertion order
/// (`push/rulekinds.py`) — Synapse seeds one array per key before formatting,
/// so `override`/`content`/`room`/`sender`/`underride`/`postcontent` are all
/// present even when empty. `postcontent` (MSC4306 thread subscriptions) is
/// out of scope here and therefore always empty, but the key is on the wire.
const KINDS: [&str; 6] = [
    "underride",
    "sender",
    "room",
    "postcontent",
    "content",
    "override",
];

/// `format_push_rules_for_user`: `{"global": {"override": [...], ...}}`.
///
/// `user_id` is the full Matrix ID; `localpart` is its localpart, used for
/// `pattern_type: user_localpart` substitution (Synapse `_convert_type_to_value`).
pub fn format_push_rules_for_user(user_id: &str, localpart: &str, rules: &[(Rule, bool)]) -> Value {
    let mut global = Map::new();
    for kind in KINDS {
        global.insert(kind.to_owned(), json!([]));
    }

    for (rule, enabled) in rules {
        let Some((kind, template)) = rule_to_template(rule) else {
            // Synapse skips rules it cannot format (content rules without a
            // usable pattern); a malformed row must not sink the whole list.
            continue;
        };
        let mut template = template;
        convert_type_to_value(&mut template, user_id, localpart);
        if let Some(list) = template.get_mut("conditions").and_then(Value::as_array_mut) {
            for condition in list {
                if let Some(obj) = condition.as_object_mut() {
                    obj.remove("_cache_key");
                }
                convert_type_to_value(condition, user_id, localpart);
            }
        }
        template
            .as_object_mut()
            .expect("template is an object")
            .insert("enabled".to_owned(), json!(enabled));
        global
            .get_mut(kind)
            .and_then(Value::as_array_mut)
            .expect("every kind has an array")
            .push(template);
    }

    json!({ "global": global })
}

/// Synapse `_convert_type_to_value`: `pattern_type` / `value_type` become the
/// concrete `pattern` / `value` for this user.
fn convert_type_to_value(rule_or_cond: &mut Value, user_id: &str, localpart: &str) {
    let Some(obj) = rule_or_cond.as_object_mut() else {
        return;
    };
    for type_key in ["pattern", "value"] {
        let placeholder = format!("{type_key}_type");
        let Some(type_value) = obj
            .remove(&placeholder)
            .and_then(|v| v.as_str().map(str::to_owned))
        else {
            continue;
        };
        let resolved = match type_value.as_str() {
            "user_id" => user_id.to_owned(),
            "user_localpart" => localpart.to_owned(),
            other => {
                // Unknown placeholder: put it back untouched rather than
                // silently dropping the condition's meaning.
                obj.insert(placeholder, json!(other));
                continue;
            }
        };
        obj.insert(type_key.to_owned(), json!(resolved));
    }
}

/// Synapse `_rule_to_template`: the CS shape of one rule — `(kind, template)`.
///
/// Room and sender rules carry no conditions on the wire: the kind and the
/// rule id *are* the condition, and the id shown is the condition's pattern.
/// Content rules carry `pattern` instead of conditions.
fn rule_to_template(rule: &Rule) -> Option<(&'static str, Value)> {
    let kind = match rule.priority_class {
        5 => "override",
        4 => "content",
        3 => "room",
        2 => "sender",
        6 => "postcontent",
        1 => "underride",
        _ => return None,
    };
    let unscoped = rule_id_from_namespaced(&rule.rule_id);

    let mut template = Map::new();
    match kind {
        "override" | "underride" | "postcontent" => {
            template.insert("conditions".to_owned(), json!(rule.conditions));
        }
        "room" | "sender" => {
            // Synapse reads the pattern off the synthesised `event_match`
            // condition; the id the client sees is that pattern.
            let pattern = rule
                .conditions
                .first()
                .and_then(|c| c.get("pattern"))
                .and_then(Value::as_str)?;
            template.insert("rule_id".to_owned(), json!(pattern));
            template.insert("actions".to_owned(), json!(rule.actions));
            template.insert("default".to_owned(), json!(rule.default));
            return Some((kind, Value::Object(template)));
        }
        "content" => {
            if rule.conditions.len() != 1 {
                return None;
            }
            let condition = &rule.conditions[0];
            if let Some(pattern) = condition.get("pattern").and_then(Value::as_str) {
                template.insert("pattern".to_owned(), json!(pattern));
            } else if let Some(pattern_type) = condition.get("pattern_type").and_then(Value::as_str)
            {
                template.insert("pattern_type".to_owned(), json!(pattern_type));
            } else {
                return None;
            }
            template.insert("rule_id".to_owned(), json!(unscoped));
            template.insert("actions".to_owned(), json!(rule.actions));
            template.insert("default".to_owned(), json!(rule.default));
            return Some((kind, Value::Object(template)));
        }
        _ => return None,
    }

    template.insert("rule_id".to_owned(), json!(unscoped));
    template.insert("actions".to_owned(), json!(rule.actions));
    template.insert("default".to_owned(), json!(rule.default));
    Some((kind, Value::Object(template)))
}

/// Synapse `_rule_id_from_namespaced`: `global/{kind}/{id}` -> `{id}`.
pub fn rule_id_from_namespaced(namespaced: &str) -> &str {
    namespaced.rsplit('/').next().unwrap_or(namespaced)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(rule_id: &str, priority_class: i16, conditions: Value, actions: Value) -> Rule {
        Rule {
            rule_id: rule_id.to_owned(),
            priority_class,
            conditions: conditions.as_array().cloned().unwrap_or_default(),
            actions: actions.as_array().cloned().unwrap_or_default(),
            default: true,
            default_enabled: true,
        }
    }

    #[test]
    fn every_kind_is_present_even_when_empty() {
        let out = format_push_rules_for_user("@u:e.org", "u", &[]);
        let global = &out["global"];
        for kind in KINDS {
            assert_eq!(global[kind], json!([]), "kind {kind}");
        }
    }

    #[test]
    fn pattern_type_becomes_the_users_identity() {
        let rules = [(
            rule(
                "global/override/mention",
                5,
                json!([{ "kind": "event_match", "key": "state_key", "pattern_type": "user_id" }]),
                json!(["notify"]),
            ),
            true,
        )];
        let out = format_push_rules_for_user("@u:e.org", "u", &rules);
        let cond = &out["global"]["override"][0]["conditions"][0];
        assert_eq!(cond["pattern"], json!("@u:e.org"));
        assert!(cond.get("pattern_type").is_none());
    }

    #[test]
    fn room_rules_show_the_pattern_as_rule_id_and_no_conditions() {
        let rules = [(
            rule(
                "global/room/!room:e.org",
                3,
                json!([{ "kind": "event_match", "key": "room_id", "pattern": "!room:e.org" }]),
                json!(["notify"]),
            ),
            true,
        )];
        let out = format_push_rules_for_user("@u:e.org", "u", &rules);
        let entry = &out["global"]["room"][0];
        assert_eq!(entry["rule_id"], json!("!room:e.org"));
        assert!(entry.get("conditions").is_none());
        assert_eq!(entry["enabled"], json!(true));
    }

    #[test]
    fn content_rules_carry_the_pattern() {
        let rules = [(
            rule(
                "global/content/coffee",
                4,
                json!([{ "kind": "event_match", "key": "content.body", "pattern": "coffee" }]),
                json!(["notify"]),
            ),
            false,
        )];
        let out = format_push_rules_for_user("@u:e.org", "u", &rules);
        let entry = &out["global"]["content"][0];
        assert_eq!(entry["pattern"], json!("coffee"));
        assert_eq!(entry["rule_id"], json!("coffee"));
        assert_eq!(entry["enabled"], json!(false));
    }

    #[test]
    fn content_rules_without_a_pattern_are_skipped() {
        let rules = [(
            rule(
                "global/content/broken",
                4,
                json!([{ "kind": "room_member_count", "is": "2" }]),
                json!(["notify"]),
            ),
            true,
        )];
        let out = format_push_rules_for_user("@u:e.org", "u", &rules);
        assert_eq!(out["global"]["content"], json!([]));
    }
}
