//! Repository free functions for the `appservice` domain.
//!
//! Tables: `application_services`, `application_services_state`,
//! `application_services_txns`, `appservice_stream_position` (see
//! `migrations/1500_appservice.sql`). `appservice_room_list` belongs to the
//! directory domain (CS writer `updateAppserviceRoomDirectoryVisibility`);
//! this module never touches it.
//!
//! Synapse sources ported here:
//! * `storage/databases/main/appservice.py`
//!   (`ApplicationServiceWorkerStore` / `ApplicationServiceTransactionWorkerStore`)
//! * `synapse/appservice/__init__.py` (`ApplicationService` namespace matching:
//!   `is_interested_in_user`, `is_exclusive_user`, `is_*_in_namespace`,
//!   `is_exclusive_*`, `is_interested_in_protocol`, `get_exclusive_user_regexes`)
//!
//! Shapes: free functions, no `&self`, no state, no cached handles.
//! `&impl ConnectionTrait` accepts both `&DatabaseConnection` and
//! `&DatabaseTransaction` — a caller that already holds a transaction gets
//! atomic composition for free, exactly like Synapse's `runInteraction`.
//! Nothing here allocates ids from process memory and nothing is cached
//! (the stateless contract).
//!
//! The registry table is Synapse's YAML config mirrored into SQL
//! (RESOLVED.md `overbuilt-surfaces`); the write path is the idempotent
//! config import at appservice-binary startup and every CS path only reads.

#![allow(clippy::too_many_arguments)] // signatures match the design

use crate::entity::{
    application_services, application_services_state, application_services_txns,
    appservice_stream_position,
};
use ruma::{OwnedEventId, UserId};
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ActiveValue::{NotSet, Set, Unchanged},
    ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QueryOrder, Statement, Value,
};
use shitpost_core::types::{
    ApplicationService, ApplicationServiceState, ApplicationServiceTxn, AsStreamType, JsonValue,
};

// ---------------------------------------------------------------------------
// SQL plumbing
// ---------------------------------------------------------------------------

/// Build a [`Statement`], rewriting `?` placeholders to `$n` on PostgreSQL.
///
/// Every raw query in this module writes `?` and binds positionally; the
/// helper keeps the SQL text backend-neutral (the same shim
/// `repo/directory.rs` uses). The SQL strings never contain a literal `?`.
fn stmt(db: &impl ConnectionTrait, sql: &str, values: Vec<Value>) -> Statement {
    let backend = db.get_database_backend();
    if backend == sea_orm::DbBackend::Postgres {
        let mut out = String::with_capacity(sql.len() + values.len() * 2);
        for (i, part) in sql.split('?').enumerate() {
            if i > 0 {
                out.push('$');
                out.push_str(&i.to_string());
            }
            out.push_str(part);
        }
        crate::repo::sql_stmt(backend, out, values)
    } else {
        crate::repo::sql_stmt(backend, sql.to_owned(), values)
    }
}

/// True when `err` is a unique-key / primary-key violation.
fn is_unique_violation(err: &DbErr) -> bool {
    matches!(
        err.sql_err(),
        Some(sea_orm::SqlErr::UniqueConstraintViolation(_))
    )
}

/// `application_services_txns.event_ids`: JSON array <-> `Vec<String>`
/// (Synapse `json_encoder.encode` / `db_to_json`).
fn encode_event_ids(event_ids: &[String]) -> Result<String, DbErr> {
    serde_json::to_string(event_ids).map_err(|e| DbErr::Json(format!("appservice event ids: {e}")))
}

fn decode_event_ids(raw: &str) -> Result<Vec<String>, DbErr> {
    serde_json::from_str(raw)
        .map_err(|e| DbErr::Json(format!("application_services_txns.event_ids: {e}")))
}

/// `application_services_txns.ephemeral`: JSON array of transaction EDUs, NULL
/// or `[]` when none (Synapse `json_encoder.encode` / `db_to_json`).
fn encode_ephemeral(ephemeral: &[JsonValue]) -> Result<String, DbErr> {
    serde_json::to_string(ephemeral).map_err(|e| DbErr::Json(format!("appservice ephemeral: {e}")))
}

fn decode_ephemeral(raw: Option<String>) -> Result<Vec<JsonValue>, DbErr> {
    match raw {
        None => Ok(Vec::new()),
        Some(raw) => serde_json::from_str(&raw)
            .map_err(|e| DbErr::Json(format!("application_services_txns.ephemeral: {e}"))),
    }
}

/// Decode one optional JSON-text column (`namespaces`, `protocols`).
fn decode_json_col(raw: Option<String>, what: &str) -> Result<Option<JsonValue>, DbErr> {
    raw.map(|s| {
        serde_json::from_str(&s)
            .map_err(|e| DbErr::Json(format!("application_services.{what}: {e}")))
    })
    .transpose()
}

fn row_to_service(row: application_services::Model) -> Result<ApplicationService, DbErr> {
    Ok(ApplicationService {
        id: row.id,
        token: row.token,
        sender: row.sender,
        url: row.url,
        hs_token: row.hs_token,
        namespaces: decode_json_col(row.namespaces, "namespaces")?,
        protocols: decode_json_col(row.protocols, "protocols")?,
        rate_limited: row.rate_limited,
        supports_ephemeral: row.supports_ephemeral,
        ip_range_whitelist: row.ip_range_whitelist,
    })
}

/// `'up' | 'down' | NULL` -> `Some(Up/Down)` / `None`.
///
/// Synapse parses with `ApplicationServiceState(result)` and raises on an
/// unknown string; an unknown value here reads back as `None` ("we have not
/// learned a state"), which is what a `NULL` column already means
/// (`get_appservice_state`).
fn parse_state(raw: Option<String>) -> Option<ApplicationServiceState> {
    match raw.as_deref() {
        Some("up") => Some(ApplicationServiceState::Up),
        Some("down") => Some(ApplicationServiceState::Down),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Namespace pattern matching (Synapse `re.compile(regex).match(subject)`)
// ---------------------------------------------------------------------------

/// Minimal backtracking matcher for application-service namespace patterns.
///
/// Synapse compiles each namespace `regex` with Python `re` and matches with
/// `Pattern.match` — anchored at the **start** of the subject, not at the end
/// (unless the pattern ends in `$`). The supported syntax is the subset real
/// namespace patterns use (`@irc_.*`, `!some_prefix.*some_suffix:matrix.org`):
/// literals, `.`, `*` `+` `?` `{m,n}` (with optional `?` laziness — greediness
/// only reorders the search and cannot change an existential answer),
/// `[...]` classes
/// with ranges, `\d \D \w \W \s \S`, `\n \r \t` and escaped literals, `|`,
/// groups `( )` / `(?: )` / `(?P<name> )`, anchors `^` `$` (and `\A` `\Z`).
/// `\w` / `\s` / `\d` are the ASCII definitions (Python's are Unicode-aware);
/// that is the only semantic divergence for well-formed identifiers.
///
/// Patterns with unsupported syntax (backreferences, lookaround, `\b`, inline
/// flags) fail to parse; [`ns_regex::matches`] then returns `false` and
/// [`upsert_app_service`] rejects them at the registry write boundary, exactly
/// as Synapse rejects a bad YAML regex at load time.
mod ns_regex {
    /// One parsed pattern node.
    #[derive(Clone, Debug)]
    enum Node {
        Char(char),
        /// `.` — any character except `\n` (Python default, no DOTALL).
        Any,
        Class {
            negated: bool,
            items: Vec<ClassItem>,
        },
        /// `^` / `\A` — start of subject.
        Start,
        /// `$` / `\Z` / `\z` — end of subject.
        End,
        Group(Vec<Node>),
        Alt(Vec<Vec<Node>>),
        Repeat {
            unit: Box<Node>,
            min: u32,
            max: Option<u32>,
        },
    }

    #[derive(Clone, Debug)]
    enum ClassItem {
        Char(char),
        Range(char, char),
        /// `\d` / `\D` — `true` = digit.
        Digit(bool),
        /// `\w` / `\W` — `true` = word character.
        Word(bool),
        /// `\s` / `\S` — `true` = whitespace.
        Space(bool),
    }

    /// Parse `pattern`; `Err` names the unsupported construct.
    pub fn validate(pattern: &str) -> Result<(), String> {
        parse(pattern).map(|_| ())
    }

    /// Match `subject` the way `re.compile(pattern).match(subject)` would.
    pub fn matches(pattern: &str, subject: &str) -> bool {
        let Ok(nodes) = parse(pattern) else {
            return false;
        };
        let chars: Vec<char> = subject.chars().collect();
        m(&nodes, &chars, 0, &|_| true)
    }

    fn parse(pattern: &str) -> Result<Vec<Node>, String> {
        let chars: Vec<char> = pattern.chars().collect();
        let mut p = Parser { chars, pos: 0 };
        let nodes = p.parse_alt()?;
        if p.pos != p.chars.len() {
            return Err(format!("unexpected {:?} at {}", p.chars[p.pos], p.pos));
        }
        Ok(nodes)
    }

    struct Parser {
        chars: Vec<char>,
        pos: usize,
    }

    impl Parser {
        fn peek(&self) -> Option<char> {
            self.chars.get(self.pos).copied()
        }

        fn next(&mut self) -> Option<char> {
            let c = self.peek();
            if c.is_some() {
                self.pos += 1;
            }
            c
        }

        /// `branch ('|' branch)*`
        fn parse_alt(&mut self) -> Result<Vec<Node>, String> {
            let mut branches = vec![self.parse_concat()?];
            while self.peek() == Some('|') {
                self.pos += 1;
                branches.push(self.parse_concat()?);
            }
            if branches.len() == 1 {
                Ok(branches.pop().unwrap_or_default())
            } else {
                Ok(vec![Node::Alt(branches)])
            }
        }

        /// `quantified*` until `|`, `)` or end.
        fn parse_concat(&mut self) -> Result<Vec<Node>, String> {
            let mut out = Vec::new();
            while let Some(c) = self.peek() {
                if c == '|' || c == ')' {
                    break;
                }
                out.push(self.parse_quantified()?);
            }
            Ok(out)
        }

        /// `atom quantifier*`
        fn parse_quantified(&mut self) -> Result<Node, String> {
            let mut node = self.parse_atom()?;
            loop {
                let (min, max) = match self.peek() {
                    Some('*') => {
                        self.pos += 1;
                        (0, None)
                    }
                    Some('+') => {
                        self.pos += 1;
                        (1, None)
                    }
                    Some('?') => {
                        self.pos += 1;
                        (0, Some(1))
                    }
                    Some('{') => match self.parse_brace()? {
                        Some(b) => b,
                        None => break,
                    },
                    _ => break,
                };
                // A trailing `?` marks a lazy quantifier. Greediness only
                // reorders the search; an existential match answers the same
                // either way, so the marker is consumed and dropped.
                self.eat_lazy();
                node = Node::Repeat {
                    unit: Box::new(node),
                    min,
                    max,
                };
            }
            Ok(node)
        }

        /// Consume a trailing `?` (lazy quantifier marker). Returns whether it
        /// ate one.
        fn eat_lazy(&mut self) -> bool {
            if self.peek() == Some('?') {
                self.pos += 1;
                true
            } else {
                false
            }
        }

        /// `{m}`, `{m,}`, `{m,n}` at the cursor (cursor is on `{`).
        /// `Ok(None)` when the brace is a literal (Python behaviour for a
        /// non-quantifier `{`), leaving the cursor on it.
        fn parse_brace(&mut self) -> Result<Option<(u32, Option<u32>)>, String> {
            let save = self.pos;
            self.pos += 1; // '{'
            let Some(min) = self.parse_number() else {
                self.pos = save;
                return Ok(None);
            };
            let max = match self.peek() {
                Some('}') => {
                    self.pos += 1;
                    Some(min)
                }
                Some(',') => {
                    self.pos += 1;
                    if self.peek() == Some('}') {
                        self.pos += 1;
                        None
                    } else {
                        let n = self
                            .parse_number()
                            .ok_or_else(|| format!("bad quantifier at {}", self.pos))?;
                        if self.next() != Some('}') {
                            return Err(format!("bad quantifier at {}", self.pos));
                        }
                        Some(n)
                    }
                }
                _ => {
                    self.pos = save;
                    return Ok(None);
                }
            };
            if max.is_some_and(|m| m < min) {
                return Err(format!("bad quantifier range at {save}"));
            }
            Ok(Some((min, max)))
        }

        fn parse_number(&mut self) -> Option<u32> {
            let start = self.pos;
            let mut n: u32 = 0;
            while let Some(c) = self.peek() {
                if let Some(d) = c.to_digit(10) {
                    n = n.saturating_mul(10).saturating_add(d);
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == start { None } else { Some(n) }
        }

        fn parse_atom(&mut self) -> Result<Node, String> {
            let c = self.next().ok_or_else(|| "unexpected end".to_owned())?;
            match c {
                '(' => {
                    // `(?:`, `(?P<name>`, `(?<name>` are all plain groups for
                    // matching purposes (captures do not affect the result).
                    if self.peek() == Some('?') {
                        self.pos += 1;
                        match self.peek() {
                            Some(':') => {
                                self.pos += 1;
                            }
                            Some('P') => {
                                self.pos += 1;
                                if self.next() != Some('<') {
                                    return Err("bad named group".to_owned());
                                }
                                self.skip_to_gt()?;
                            }
                            Some('<') => {
                                self.pos += 1;
                                self.skip_to_gt()?;
                            }
                            _ => return Err("unsupported group flag".to_owned()),
                        }
                    }
                    let inner = self.parse_alt()?;
                    if self.next() != Some(')') {
                        return Err("missing )".to_owned());
                    }
                    Ok(Node::Group(inner))
                }
                '[' => self.parse_class(),
                '.' => Ok(Node::Any),
                '^' => Ok(Node::Start),
                '$' => Ok(Node::End),
                '\\' => self.parse_escape(),
                _ => Ok(Node::Char(c)),
            }
        }

        fn skip_to_gt(&mut self) -> Result<(), String> {
            loop {
                match self.next() {
                    Some('>') => return Ok(()),
                    Some(_) => {}
                    None => return Err("unterminated group name".to_owned()),
                }
            }
        }

        /// `[...]` — the cursor is just past the `[`.
        fn parse_class(&mut self) -> Result<Node, String> {
            let mut negated = false;
            if self.peek() == Some('^') {
                self.pos += 1;
                negated = true;
            }
            let mut items = Vec::new();
            let mut first = true;
            loop {
                let c = self
                    .next()
                    .ok_or_else(|| "unterminated character class".to_owned())?;
                if c == ']' && !first {
                    return Ok(Node::Class { negated, items });
                }
                first = false;
                let lo = if c == '\\' {
                    match self.parse_escape_class()? {
                        ClassItem::Char(ch) => ch,
                        item => {
                            items.push(item);
                            continue;
                        }
                    }
                } else {
                    c
                };
                // `[a-z]` range. `[a-]` keeps `-` literal (Python).
                let is_range = self.peek() == Some('-')
                    && self
                        .chars
                        .get(self.pos + 1)
                        .copied()
                        .is_some_and(|n| n != ']');
                if is_range {
                    self.pos += 1; // '-'
                    let hi_c = self
                        .next()
                        .ok_or_else(|| "unterminated character class".to_owned())?;
                    let hi = if hi_c == '\\' {
                        match self.parse_escape_class()? {
                            ClassItem::Char(ch) => ch,
                            _ => return Err("bad character range".to_owned()),
                        }
                    } else {
                        hi_c
                    };
                    if hi < lo {
                        return Err("bad character range".to_owned());
                    }
                    items.push(ClassItem::Range(lo, hi));
                } else {
                    items.push(ClassItem::Char(lo));
                }
            }
        }

        /// `\`-escape outside a class (cursor is past the backslash).
        fn parse_escape(&mut self) -> Result<Node, String> {
            let mark = self.pos.saturating_sub(1);
            let c = self.next().ok_or_else(|| "trailing backslash".to_owned())?;
            Ok(match c {
                'd' => shorthand(ClassItem::Digit(true)),
                'D' => shorthand(ClassItem::Digit(false)),
                'w' => shorthand(ClassItem::Word(true)),
                'W' => shorthand(ClassItem::Word(false)),
                's' => shorthand(ClassItem::Space(true)),
                'S' => shorthand(ClassItem::Space(false)),
                'A' => Node::Start,
                'Z' | 'z' => Node::End,
                _ => Node::Char(self.escape_literal(c, mark)?),
            })
        }

        /// `\`-escape inside a class (cursor is past the backslash).
        fn parse_escape_class(&mut self) -> Result<ClassItem, String> {
            let mark = self.pos.saturating_sub(1);
            let c = self.next().ok_or_else(|| "trailing backslash".to_owned())?;
            Ok(match c {
                'd' => ClassItem::Digit(true),
                'D' => ClassItem::Digit(false),
                'w' => ClassItem::Word(true),
                'W' => ClassItem::Word(false),
                's' => ClassItem::Space(true),
                'S' => ClassItem::Space(false),
                _ => ClassItem::Char(self.escape_literal(c, mark)?),
            })
        }

        /// Literal part of an escape: `\n` and friends, `\xHH`, or the escaped
        /// character itself (permissive: `\.`, `\+`, ... are literals).
        fn escape_literal(&mut self, c: char, mark: usize) -> Result<char, String> {
            Ok(match c {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'f' => '\u{c}',
                'v' => '\u{b}',
                '0' => '\0',
                'x' => {
                    let hi = self.next().and_then(|c| c.to_digit(16));
                    let lo = self.next().and_then(|c| c.to_digit(16));
                    match (hi, lo) {
                        (Some(hi), Some(lo)) => char::from_u32(hi * 16 + lo).unwrap_or('\0'),
                        _ => return Err(format!("bad \\x escape at {mark}")),
                    }
                }
                other => other,
            })
        }
    }

    fn shorthand(item: ClassItem) -> Node {
        Node::Class {
            negated: false,
            items: vec![item],
        }
    }

    fn class_matches(items: &[ClassItem], negated: bool, c: char) -> bool {
        let hit = items.iter().any(|it| match it {
            ClassItem::Char(x) => *x == c,
            ClassItem::Range(lo, hi) => *lo <= c && c <= *hi,
            ClassItem::Digit(positive) => c.is_ascii_digit() == *positive,
            ClassItem::Word(positive) => (c.is_ascii_alphanumeric() || c == '_') == *positive,
            ClassItem::Space(positive) => c.is_whitespace() == *positive,
        });
        hit != negated
    }

    /// Match `seq` at `pos`, calling `k` with each acceptable end position.
    fn m(seq: &[Node], s: &[char], pos: usize, k: &dyn Fn(usize) -> bool) -> bool {
        let Some((head, tail)) = seq.split_first() else {
            return k(pos);
        };
        match head {
            Node::Char(c) => pos < s.len() && s[pos] == *c && m(tail, s, pos + 1, k),
            Node::Any => pos < s.len() && s[pos] != '\n' && m(tail, s, pos + 1, k),
            Node::Class { negated, items } => {
                pos < s.len() && class_matches(items, *negated, s[pos]) && m(tail, s, pos + 1, k)
            }
            Node::Start => pos == 0 && m(tail, s, pos, k),
            Node::End => pos == s.len() && m(tail, s, pos, k),
            Node::Group(inner) => m(inner, s, pos, &|p| m(tail, s, p, k)),
            Node::Alt(branches) => branches
                .iter()
                .any(|branch| m(branch, s, pos, &|p| m(tail, s, p, k))),
            Node::Repeat { unit, min, max } => {
                rep(unit, *min, *max, s, pos, 0, &|p| m(tail, s, p, k))
            }
        }
    }

    /// Backtracking repetition of `unit` starting at `pos` with `count` done.
    fn rep(
        unit: &Node,
        min: u32,
        max: Option<u32>,
        s: &[char],
        pos: usize,
        count: u32,
        k: &dyn Fn(usize) -> bool,
    ) -> bool {
        let can_more = max.is_none_or(|cap| count < cap);
        let take_more = |k: &dyn Fn(usize) -> bool| -> bool {
            if !can_more {
                return false;
            }
            m(std::slice::from_ref(unit), s, pos, &|p| {
                if p == pos {
                    // Empty match: counts as one repetition but never extends
                    // further (Python's infinite-repeat guard).
                    count + 1 >= min && k(p)
                } else {
                    rep(unit, min, max, s, p, count + 1, k)
                }
            })
        };
        // Greediness is a search-order preference only; the predicate answers
        // the same either way (`a || b` == `b || a`), so both orders collapse
        // into one disjunction.
        (count >= min && k(pos)) || take_more(k)
    }
}

// ---------------------------------------------------------------------------
// Registry — application_services
// ---------------------------------------------------------------------------

/// Directory JSON (the same shape as a registration object) to the service
/// value. Missing optional fields keep Synapse's defaults.
pub fn service_from_value(value: &JsonValue) -> Result<ApplicationService, DbErr> {
    let id = value["id"]
        .as_str()
        .ok_or_else(|| DbErr::Json("appservice directory: id".to_owned()))?;
    let token = value["as_token"]
        .as_str()
        .or_else(|| value["token"].as_str())
        .ok_or_else(|| DbErr::Json("appservice directory: as_token".to_owned()))?;
    let sender = value["sender"]
        .as_str()
        .ok_or_else(|| DbErr::Json("appservice directory: sender".to_owned()))?;
    Ok(ApplicationService {
        id: id.to_owned(),
        token: token.to_owned(),
        sender: sender.to_owned(),
        url: value["url"].as_str().map(str::to_owned),
        hs_token: value["hs_token"].as_str().map(str::to_owned),
        namespaces: value.get("namespaces").cloned(),
        protocols: value.get("protocols").cloned(),
        rate_limited: value["rate_limited"].as_bool().unwrap_or(true),
        supports_ephemeral: value["supports_ephemeral"].as_bool().unwrap_or(false),
        ip_range_whitelist: value["ip_range_whitelist"].as_str().map(str::to_owned),
    })
}

/// Resolve an AS by id. Synapse `get_app_service_by_id`.
pub async fn get_app_service_by_id(
    db: &impl ConnectionTrait,
    as_id: &str,
) -> Result<Option<ApplicationService>, DbErr> {
    let row = application_services::Entity::find_by_id(as_id.to_owned())
        .one(db)
        .await?;
    row.map(row_to_service).transpose()
}

/// Resolve an AS by `as_token`. Synapse `get_app_service_by_token`; authority
/// for `m.login.application_service` and the AS-only `/register`.
pub async fn get_app_service_by_token(
    db: &impl ConnectionTrait,
    token: &str,
) -> Result<Option<ApplicationService>, DbErr> {
    let row = application_services::Entity::find()
        .filter(application_services::Column::Token.eq(token))
        .one(db)
        .await?;
    row.map(row_to_service).transpose()
}

/// Map an MXID to the AS that owns it. Synapse `get_app_service_by_user_id`
/// (matches `ApplicationService.sender`).
pub async fn get_app_service_by_sender(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Option<ApplicationService>, DbErr> {
    let row = application_services::Entity::find()
        .filter(application_services::Column::Sender.eq(user_id))
        .one(db)
        .await?;
    row.map(row_to_service).transpose()
}

/// Enumerate registered ASes. Synapse `get_app_services`, minus the
/// process-local cache; ordered by `id` for determinism.
pub async fn list_app_services(
    db: &impl ConnectionTrait,
) -> Result<Vec<ApplicationService>, DbErr> {
    let rows = application_services::Entity::find()
        .order_by_asc(application_services::Column::Id)
        .all(db)
        .await?;
    rows.into_iter().map(row_to_service).collect()
}

/// Create/replace one registry row. Synapse has no table (the YAML load is
/// the equivalent); the conflict target is `id` and every column is
/// overwritten, matching "replace one AS definition".
///
/// `namespaces` / `protocols` must hold valid JSON and every namespace
/// `regex` must parse (see [`ns_regex`]) — Synapse rejects a bad YAML regex at
/// `load_appservices`, so the check lives at this write boundary. A unique
/// violation on `token` or `sender` propagates as [`DbErr`] (Synapse rejects
/// duplicate `as_token` / sender MXIDs at load).
pub async fn upsert_app_service(
    db: &impl ConnectionTrait,
    model: &application_services::ActiveModel,
) -> Result<(), DbErr> {
    if let Some(raw) = active_opt_str(&model.namespaces) {
        validate_namespaces_json(&raw).map_err(DbErr::Custom)?;
    }
    if let Some(raw) = active_opt_str(&model.protocols) {
        serde_json::from_str::<JsonValue>(&raw)
            .map_err(|e| DbErr::Custom(format!("application_services.protocols: {e}")))?;
    }
    application_services::Entity::insert(model.clone())
        .on_conflict(
            OnConflict::column(application_services::Column::Id)
                .update_columns([
                    application_services::Column::Token,
                    application_services::Column::Sender,
                    application_services::Column::Url,
                    application_services::Column::HsToken,
                    application_services::Column::Namespaces,
                    application_services::Column::Protocols,
                    application_services::Column::RateLimited,
                    application_services::Column::SupportsEphemeral,
                    application_services::Column::IpRangeWhitelist,
                ])
                .to_owned(),
        )
        .exec(db)
        .await?;
    Ok(())
}

/// Drop one registry row. Synapse drops ASes by restarting on a new YAML set;
/// the SQL mirror needs an explicit delete for the config import to stay
/// idempotent when an AS is removed. State / txn rows are left in place (an
/// unregistered AS is never read again).
pub async fn delete_app_service(db: &impl ConnectionTrait, as_id: &str) -> Result<(), DbErr> {
    application_services::Entity::delete_by_id(as_id.to_owned())
        .exec(db)
        .await?;
    Ok(())
}

fn active_opt_str(value: &sea_orm::ActiveValue<Option<String>>) -> Option<String> {
    match value {
        Set(v) | Unchanged(v) => v.clone(),
        NotSet => None,
    }
}

/// Synapse `_load_appservice` / `ApplicationService._check_namespaces`:
/// `namespaces` is a dict of `users` / `aliases` / `rooms` lists of
/// `{regex: str, exclusive: bool}` and every `regex` must compile.
pub fn validate_namespaces_json(raw: &str) -> Result<(), String> {
    let value: JsonValue =
        serde_json::from_str(raw).map_err(|e| format!("namespaces must be a JSON object: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "namespaces must be a JSON object".to_owned())?;
    for key in ["users", "aliases", "rooms"] {
        let Some(list) = obj.get(key) else {
            continue;
        };
        let list = list
            .as_array()
            .ok_or_else(|| format!("namespaces.{key} must be a list"))?;
        for entry in list {
            let entry = entry
                .as_object()
                .ok_or_else(|| format!("namespaces.{key} entries must be objects"))?;
            let regex = entry
                .get("regex")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("namespaces.{key} entries need a string 'regex'"))?;
            let _exclusive = entry
                .get("exclusive")
                .and_then(|v| v.as_bool())
                .ok_or_else(|| format!("namespaces.{key} entries need a bool 'exclusive'"))?;
            ns_regex::validate(regex)
                .map_err(|e| format!("namespaces.{key} regex {regex:?}: {e}"))?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Connectivity state — application_services_state
// ---------------------------------------------------------------------------

/// Read the AS connectivity state (`'up'` / `'down'` / `None`).
/// Synapse `get_appservice_state`: a missing row **and** a row whose `state`
/// is NULL both return `None` ("we do not yet know the state of this AS").
pub async fn get_appservice_state(
    db: &impl ConnectionTrait,
    as_id: &str,
) -> Result<Option<ApplicationServiceState>, DbErr> {
    let row = application_services_state::Entity::find_by_id(as_id.to_owned())
        .one(db)
        .await?;
    Ok(row.and_then(|r| parse_state(r.state)))
}

/// Upsert the AS connectivity state. Synapse `set_appservice_state`
/// (`simple_upsert` on `as_id`, updating only `state` — the per-type stream
/// cursors are preserved).
pub async fn set_appservice_state(
    db: &impl ConnectionTrait,
    as_id: &str,
    state: ApplicationServiceState,
) -> Result<(), DbErr> {
    let am = application_services_state::ActiveModel {
        as_id: Set(as_id.to_owned()),
        state: Set(Some(state.as_str().to_owned())),
        read_receipt_stream_id: NotSet,
        presence_stream_id: NotSet,
        to_device_stream_id: NotSet,
        device_list_stream_id: NotSet,
    };
    application_services_state::Entity::insert(am)
        .on_conflict(
            OnConflict::column(application_services_state::Column::AsId)
                .update_column(application_services_state::Column::State)
                .to_owned(),
        )
        .exec(db)
        .await?;
    Ok(())
}

/// List ASes currently in the given state (scheduler recovery of DOWN
/// services). Synapse `get_appservices_by_state`: select `as_id`s from
/// `application_services_state`, then join back to the registry.
pub async fn get_appservices_by_state(
    db: &impl ConnectionTrait,
    state: ApplicationServiceState,
) -> Result<Vec<ApplicationService>, DbErr> {
    let rows = application_services_state::Entity::find()
        .filter(application_services_state::Column::State.eq(state.as_str()))
        .all(db)
        .await?;
    let ids: std::collections::HashSet<String> = rows.into_iter().map(|r| r.as_id).collect();
    let services = list_app_services(db).await?;
    Ok(services
        .into_iter()
        .filter(|s| ids.contains(&s.id))
        .collect())
}

/// Last delivered stream id for `read_receipt` | `presence` | `to_device` |
/// `device_list`. Synapse `get_type_stream_id_for_appservice`: a missing row
/// or a NULL column reads back as `1` ("stream tokens always start from 1").
pub async fn get_type_stream_id_for_appservice(
    db: &impl ConnectionTrait,
    as_id: &str,
    stream_type: AsStreamType,
) -> Result<i64, DbErr> {
    let row = application_services_state::Entity::find_by_id(as_id.to_owned())
        .one(db)
        .await?;
    let value = match stream_type {
        AsStreamType::ReadReceipt => row.and_then(|r| r.read_receipt_stream_id),
        AsStreamType::Presence => row.and_then(|r| r.presence_stream_id),
        AsStreamType::ToDevice => row.and_then(|r| r.to_device_stream_id),
        AsStreamType::DeviceList => row.and_then(|r| r.device_list_stream_id),
    };
    Ok(value.unwrap_or(1))
}

/// Advance (or set) one per-type stream cursor. Synapse
/// `set_appservice_stream_type_pos` (`simple_upsert` on `as_id`, updating only
/// the one `{type}_stream_id` column; `pos: None` stores NULL). Creating the
/// row here is the first time this AS records any delivery state, so the row
/// may not exist yet — the upsert covers both.
pub async fn set_appservice_stream_type_pos(
    db: &impl ConnectionTrait,
    as_id: &str,
    stream_type: AsStreamType,
    pos: Option<i64>,
) -> Result<(), DbErr> {
    use application_services_state::Column;
    let (am, column) = {
        let mut am = application_services_state::ActiveModel {
            as_id: Set(as_id.to_owned()),
            state: NotSet,
            read_receipt_stream_id: NotSet,
            presence_stream_id: NotSet,
            to_device_stream_id: NotSet,
            device_list_stream_id: NotSet,
        };
        let column = match stream_type {
            AsStreamType::ReadReceipt => {
                am.read_receipt_stream_id = Set(pos);
                Column::ReadReceiptStreamId
            }
            AsStreamType::Presence => {
                am.presence_stream_id = Set(pos);
                Column::PresenceStreamId
            }
            AsStreamType::ToDevice => {
                am.to_device_stream_id = Set(pos);
                Column::ToDeviceStreamId
            }
            AsStreamType::DeviceList => {
                am.device_list_stream_id = Set(pos);
                Column::DeviceListStreamId
            }
        };
        (am, column)
    };
    application_services_state::Entity::insert(am)
        .on_conflict(
            OnConflict::column(Column::AsId)
                .update_column(column)
                .to_owned(),
        )
        .exec(db)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Transactions — application_services_txns
// ---------------------------------------------------------------------------

/// Bounded retries for txn id allocation. The durable counter below never
/// hands out a live id, so a retry can only fire when two allocators race the
/// `UNIQUE (as_id, txn_id)` backstop — and the loser's retry burns the next
/// counter value rather than reusing the contested one.
const TXN_ID_ALLOC_ATTEMPTS: u32 = 8;

/// Durable monotonic counter behind `application_services_txns.txn_id`.
///
/// Synapse's PostgreSQL build allocates from `application_services_txn_id_seq`
/// (`nextval`, never reused); its non-Postgres `LocalSequenceGenerator` at
/// least keeps an in-memory high-water mark. `SELECT MAX(txn_id) + 1` over the
/// deletable table is neither: once the queue drains the ids restart, and an
/// AS that de-duplicates transactions by id silently drops the next batch.
/// The mandated `IdGenerator` substitute is a `stream_sequences` row advanced
/// inside the allocating statement, seeded from `MAX(txn_id)` so ids handed
/// out before the counter existed are never reissued.
const AS_TXN_ID_SEQUENCE: &str = "application_services_txn_id";

/// One durable, never-reissued `txn_id`. Runs on any connection or
/// transaction; the caller's transaction is what makes the allocation
/// rollback-safe.
async fn allocate_as_txn_id(db: &impl ConnectionTrait) -> Result<i64, DbErr> {
    // Provision the counter row (same exception-free shape as streams.rs).
    match db.get_database_backend() {
        sea_orm::DatabaseBackend::MySql => {
            db.execute_raw(stmt(
                db,
                "INSERT IGNORE INTO stream_sequences (stream_name, last_id) VALUES (?, 0)",
                vec![Value::from(AS_TXN_ID_SEQUENCE)],
            ))
            .await?;
        }
        _ => {
            db.execute_raw(stmt(
                db,
                "INSERT INTO stream_sequences (stream_name, last_id) VALUES (?, 0) \
                 ON CONFLICT (stream_name) DO NOTHING",
                vec![Value::from(AS_TXN_ID_SEQUENCE)],
            ))
            .await?;
        }
    }
    // Seed / repair from the table so a pre-counter id is never reissued.
    let row = db
        .query_one_raw(stmt(
            db,
            "SELECT COALESCE(MAX(txn_id), 0) FROM application_services_txns",
            Vec::new(),
        ))
        .await?;
    let max_existing: i64 = match row {
        Some(row) => row.try_get_by_index(0)?,
        None => 0,
    };
    if max_existing > 0 {
        db.execute_raw(stmt(
            db,
            "UPDATE stream_sequences SET last_id = ? \
             WHERE stream_name = ? AND last_id < ?",
            vec![
                Value::from(max_existing),
                Value::from(AS_TXN_ID_SEQUENCE),
                Value::from(max_existing),
            ],
        ))
        .await?;
    }
    let ids = crate::repo::streams::allocate_ids(db, AS_TXN_ID_SEQUENCE, 1, true).await?;
    ids.into_iter().next().ok_or_else(|| {
        DbErr::Custom(format!(
            "stream_sequences: {AS_TXN_ID_SEQUENCE} allocated nothing"
        ))
    })
}

/// Serialisation point for concurrent creators / ephemeral readers of one AS:
/// takes the row lock of that AS's `application_services_state` row for the
/// caller's transaction. A `NULL`-state row is semantically inert —
/// `get_appservice_state` reads `None` and `get_type_stream_id_for_appservice`
/// reads `1` either way — so provisioning it here is safe. `ON CONFLICT DO
/// NOTHING` / `INSERT IGNORE` keeps this exception-free, like streams.rs's
/// sequence provisioning.
pub async fn lock_appservice_state(db: &impl ConnectionTrait, as_id: &str) -> Result<(), DbErr> {
    let lock = stmt(
        db,
        if db.get_database_backend() == sea_orm::DbBackend::MySql {
            "INSERT IGNORE INTO application_services_state (as_id) VALUES (?)"
        } else {
            "INSERT INTO application_services_state (as_id) VALUES (?) \
             ON CONFLICT (as_id) DO NOTHING"
        },
        vec![Value::from(as_id)],
    );
    db.execute_raw(lock).await?;
    let lock = stmt(
        db,
        "UPDATE application_services_state SET state = state WHERE as_id = ?",
        vec![Value::from(as_id)],
    );
    db.execute_raw(lock).await?;
    Ok(())
}

/// Allocate a new txn id and insert `(as_id, txn_id, event_ids, ephemeral)`.
/// Synapse `create_appservice_txn` (its `runInteraction` shape: the insert is
/// the transaction). `event_ids` / `ephemeral` may both be empty; the sender
/// skips an entirely empty transaction.
///
/// `txn_id` is globally increasing and never reused (Synapse's PostgreSQL
/// SEQUENCE; see [`allocate_as_txn_id`]). A given `(as_id, txn_id)` therefore
/// always denotes the same payload, which is the retry contract the AS
/// transaction API is built on.
///
/// Concurrent creators of one AS serialise on [`lock_appservice_state`]; on a
/// bare connection the unique constraint plus the retry is what keeps ids
/// per-`(as_id, txn_id)` unique and increasing in insert order — which is
/// exactly the order `get_oldest_unsent_txn` drains them.
pub async fn create_appservice_txn(
    db: &impl ConnectionTrait,
    as_id: &str,
    event_ids: Vec<OwnedEventId>,
    ephemeral: Vec<JsonValue>,
) -> Result<ApplicationServiceTxn, DbErr> {
    let ids: Vec<String> = event_ids.iter().map(ToString::to_string).collect();
    let encoded = encode_event_ids(&ids)?;
    let ephemeral = encode_ephemeral(&ephemeral)?;

    lock_appservice_state(db, as_id).await?;

    for _ in 0..TXN_ID_ALLOC_ATTEMPTS {
        let txn_id = allocate_as_txn_id(db).await?;
        let insert = stmt(
            db,
            "INSERT INTO application_services_txns \
             (as_id, txn_id, event_ids, ephemeral) VALUES (?, ?, ?, ?)",
            vec![
                Value::from(as_id),
                Value::from(txn_id),
                Value::from(encoded.clone()),
                Value::from(ephemeral.clone()),
            ],
        );
        match db.execute_raw(insert).await {
            Ok(_) => {
                return Ok(ApplicationServiceTxn {
                    as_id: as_id.to_owned(),
                    txn_id,
                    event_ids: ids,
                    ephemeral: decode_ephemeral(Some(ephemeral))?,
                });
            }
            Err(err) if is_unique_violation(&err) => continue,
            Err(err) => return Err(err),
        }
    }
    Err(DbErr::Custom(format!(
        "application_services_txns: could not allocate a txn_id for {as_id}"
    )))
}

/// The lowest `txn_id` still queued for `as_id` (the retry head).
/// Synapse `get_oldest_unsent_txn` — rows are deleted on completion, so the
/// minimum is the oldest unsent one. The caller hydrates events from
/// `event_ids` (Synapse fetches them here; our layering keeps the events
/// table in the events domain).
pub async fn get_oldest_unsent_txn(
    db: &impl ConnectionTrait,
    as_id: &str,
) -> Result<Option<ApplicationServiceTxn>, DbErr> {
    let row = application_services_txns::Entity::find()
        .filter(application_services_txns::Column::AsId.eq(as_id))
        .order_by_asc(application_services_txns::Column::TxnId)
        .one(db)
        .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(Some(ApplicationServiceTxn {
            as_id: row.as_id,
            txn_id: row.txn_id,
            event_ids: decode_event_ids(&row.event_ids)?,
            ephemeral: decode_ephemeral(row.ephemeral)?,
        })),
    }
}

/// Delete `(as_id, txn_id)` after the AS accepted the transaction.
/// Synapse `complete_appservice_txn` (`simple_delete_txn`); deleting a
/// missing row is a no-op.
pub async fn complete_appservice_txn(
    db: &impl ConnectionTrait,
    as_id: &str,
    txn_id: i64,
) -> Result<(), DbErr> {
    application_services_txns::Entity::delete_many()
        .filter(application_services_txns::Column::AsId.eq(as_id))
        .filter(application_services_txns::Column::TxnId.eq(txn_id))
        .exec(db)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Events cursor — appservice_stream_position
// ---------------------------------------------------------------------------

/// The singleton `appservice_stream_position.stream_ordering`.
/// Synapse `get_appservice_last_pos`; the row is seeded to 0 by
/// `migrations/1500_appservice.sql`, and a missing row degrades to that seed
/// rather than failing (Synapse's `simple_select_one_onecol` raises — the
/// seed makes that unreachable in a correctly migrated database).
pub async fn get_appservice_last_pos(db: &impl ConnectionTrait) -> Result<i64, DbErr> {
    let row = appservice_stream_position::Entity::find_by_id("X".to_owned())
        .one(db)
        .await?;
    Ok(row.and_then(|r| r.stream_ordering).unwrap_or(0))
}

/// Write the singleton cursor. Synapse `set_appservice_last_pos`
/// (`simple_update_one`); implemented as an upsert on `lock = 'X'` so a
/// missing singleton row cannot silently drop the write.
pub async fn set_appservice_last_pos(db: &impl ConnectionTrait, pos: i64) -> Result<(), DbErr> {
    let am = appservice_stream_position::ActiveModel {
        lock: Set("X".to_owned()),
        stream_ordering: Set(Some(pos)),
    };
    appservice_stream_position::Entity::insert(am)
        .on_conflict(
            OnConflict::column(appservice_stream_position::Column::Lock)
                .update_column(appservice_stream_position::Column::StreamOrdering)
                .to_owned(),
        )
        .exec(db)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Namespace predicates — pure (Synapse ApplicationService methods)
// ---------------------------------------------------------------------------

/// The `{regex, exclusive}` entries of one namespace list, in declaration
/// order. Malformed entries are skipped (Synapse rejects them at load; the
/// registry write path validates — see [`upsert_app_service`]).
fn namespace_entries(service: &ApplicationService, key: &str) -> Vec<(String, bool)> {
    let Some(list) = service
        .namespaces
        .as_ref()
        .and_then(|ns| ns.get(key))
        .and_then(|v| v.as_array())
    else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|entry| {
            let regex = entry.get("regex")?.as_str()?.to_owned();
            let exclusive = entry
                .get("exclusive")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            Some((regex, exclusive))
        })
        .collect()
}

/// Synapse `_matches_regex` + `_is_exclusive`: the **first** pattern that
/// matches decides, and its `exclusive` flag is the answer (`None` = no
/// match). Later exclusive patterns do not override an earlier
/// non-exclusive match.
fn first_namespace_match(entries: &[(String, bool)], subject: &str) -> Option<bool> {
    entries
        .iter()
        .find(|(regex, _)| ns_regex::matches(regex, subject))
        .map(|(_, exclusive)| *exclusive)
}

/// Synapse `ApplicationService.is_user_in_namespace`.
pub fn is_user_in_namespace(service: &ApplicationService, user_id: &str) -> bool {
    first_namespace_match(&namespace_entries(service, "users"), user_id).is_some()
}

/// Synapse `ApplicationService.is_room_alias_in_namespace`.
pub fn is_room_alias_in_namespace(service: &ApplicationService, alias: &str) -> bool {
    first_namespace_match(&namespace_entries(service, "aliases"), alias).is_some()
}

/// Synapse `ApplicationService.is_room_id_in_namespace`.
pub fn is_room_id_in_namespace(service: &ApplicationService, room_id: &str) -> bool {
    first_namespace_match(&namespace_entries(service, "rooms"), room_id).is_some()
}

/// Synapse `ApplicationService.is_exclusive_alias`.
pub fn is_exclusive_alias(service: &ApplicationService, alias: &str) -> bool {
    first_namespace_match(&namespace_entries(service, "aliases"), alias).unwrap_or(false)
}

/// Synapse `ApplicationService.is_exclusive_room`.
pub fn is_exclusive_room(service: &ApplicationService, room_id: &str) -> bool {
    first_namespace_match(&namespace_entries(service, "rooms"), room_id).unwrap_or(false)
}

/// Synapse `ApplicationService.is_interested_in_user`: the AS's own sender
/// or any user namespace match.
pub fn is_interested_in_user(service: &ApplicationService, user_id: &UserId) -> bool {
    is_interested_in_user_str(service, user_id.as_str())
}

/// [`is_interested_in_user`] for callers holding a plain `&str` (event
/// senders, state keys, room member lists).
pub fn is_interested_in_user_str(service: &ApplicationService, user_id: &str) -> bool {
    service.sender == user_id || is_user_in_namespace(service, user_id)
}

/// Synapse `ApplicationService.is_exclusive_user`: an exclusive user
/// namespace match **or** the AS's own sender (which is always exclusive).
pub fn is_exclusive_user(service: &ApplicationService, user_id: &UserId) -> bool {
    is_exclusive_user_str(service, user_id.as_str())
}

/// [`is_exclusive_user`] for callers holding a plain `&str`.
pub fn is_exclusive_user_str(service: &ApplicationService, user_id: &str) -> bool {
    first_namespace_match(&namespace_entries(service, "users"), user_id).unwrap_or(false)
        || service.sender == user_id
}

/// Synapse `ApplicationService.is_interested_in_protocol`.
pub fn is_interested_in_protocol(service: &ApplicationService, protocol: &str) -> bool {
    service
        .protocols
        .as_ref()
        .and_then(|p| p.as_array())
        .is_some_and(|list| list.iter().any(|v| v.as_str() == Some(protocol)))
}

/// Synapse `ApplicationService.is_rate_limited`.
pub fn is_rate_limited(service: &ApplicationService) -> bool {
    service.rate_limited
}

/// Synapse `ApplicationService.get_exclusive_user_regexes`: the patterns of
/// exclusive user namespaces, in declaration order (the pre-filter
/// `get_if_app_services_interested_in_user` is built from these).
pub fn get_exclusive_user_regexes(service: &ApplicationService) -> Vec<String> {
    namespace_entries(service, "users")
        .into_iter()
        .filter_map(|(regex, exclusive)| exclusive.then_some(regex))
        .collect()
}

// ---------------------------------------------------------------------------
// Mixed helpers (Synapse store methods that combine rows and predicates)
// ---------------------------------------------------------------------------

/// Synapse `get_if_app_services_interested_in_user`: cheap pre-filter over the
/// union of every AS's **exclusive** user regexes (registration exclusivity,
/// push-rule skipping of appservice users). The AS's sender is NOT part of
/// this check (Synapse builds it from `get_exclusive_user_regexes` only).
pub async fn get_if_app_services_interested_in_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<bool, DbErr> {
    for service in list_app_services(db).await? {
        if first_namespace_match(&namespace_entries(&service, "users"), user_id).unwrap_or(false) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Every registered AS whose user interest covers `user_id` (sender or user
/// namespace). Synapse iterates `get_app_services()` and calls
/// `is_interested_in_user` at the call site; this is that loop.
pub async fn get_app_services_interested_in_user(
    db: &impl ConnectionTrait,
    user_id: &str,
) -> Result<Vec<ApplicationService>, DbErr> {
    let services = list_app_services(db).await?;
    Ok(services
        .into_iter()
        .filter(|s| is_interested_in_user_str(s, user_id))
        .collect())
}

/// Synapse `get_app_service_users_in_room` (`@cached` there; callers here put
/// the memcached layer in front — see `shitpost-ephemeral::Cache`): the local
/// users in `room_id` this AS is interested in. Local users only, because an
/// AS can only be interested in local users (Synapse's own note).
pub async fn get_app_service_users_in_room(
    db: &impl ConnectionTrait,
    room_id: &str,
    service: &ApplicationService,
) -> Result<Vec<String>, DbErr> {
    let users = crate::repo::rooms::get_local_users_in_room(db, room_id).await?;
    Ok(filter_interested_users(service, &users))
}

/// Pure half of [`get_app_service_users_in_room`] — the `is_interested_in_user`
/// filter over an already-fetched member list.
pub fn filter_interested_users(service: &ApplicationService, users: &[String]) -> Vec<String> {
    users
        .iter()
        .filter(|user| is_interested_in_user_str(service, user))
        .cloned()
        .collect()
}

/// Synapse `ApplicationService.is_interested_in_event` +
/// `is_interested_in_room`: the event is interesting when its sender (or, for
/// `m.room.member`, its state key) falls in the AS's user namespace, or the
/// room does — by room-id namespace, alias namespace, or any local member
/// matching the user namespace. Synapse memoises this with `@cached`; callers
/// here put `shitpost-ephemeral::Cache` in front (recomputable, invalidated on
/// membership/alias writes).
pub async fn is_interested_in_event(
    db: &impl ConnectionTrait,
    service: &ApplicationService,
    event_type: &str,
    sender: &str,
    state_key: Option<&str>,
    room_id: &str,
) -> Result<bool, DbErr> {
    if is_interested_in_user_str(service, sender) {
        return Ok(true);
    }
    if event_type == "m.room.member"
        && let Some(state_key) = state_key
        && is_interested_in_user_str(service, state_key)
    {
        return Ok(true);
    }
    if is_room_id_in_namespace(service, room_id) {
        return Ok(true);
    }
    for alias in crate::repo::rooms::get_aliases_for_room(db, room_id).await? {
        if is_room_alias_in_namespace(service, &alias) {
            return Ok(true);
        }
    }
    let users = crate::repo::rooms::get_local_users_in_room(db, room_id).await?;
    Ok(!filter_interested_users(service, &users).is_empty())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseConnection};

    /// Strip `--` line comments and split on `;`.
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

    /// In-memory SQLite, one connection, with `1500_appservice.sql` applied
    /// plus two minimal fixtures: `local_current_membership`, because the AS
    /// room interest helper reads members through `repo::rooms` (the rooms
    /// domain's table), and `stream_sequences`, because txn-id allocation is
    /// the durable `IdGenerator` substitute the streams domain owns.
    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        for file in [
            include_str!("../migrations/1500_appservice.sql"),
            include_str!("../migrations/1510_appservice_ephemeral.sql"),
        ] {
            for statement in split_sql(file) {
                db.execute_unprepared(&statement).await.expect("migration");
            }
        }
        db.execute_unprepared(
            "CREATE TABLE local_current_membership (
                user_id TEXT NOT NULL,
                room_id TEXT NOT NULL,
                membership TEXT NOT NULL
            )",
        )
        .await
        .expect("membership fixture");
        db.execute_unprepared(
            "CREATE TABLE stream_sequences (
                stream_name TEXT PRIMARY KEY,
                last_id BIGINT NOT NULL
            )",
        )
        .await
        .expect("stream_sequences fixture");
        db
    }

    fn service(
        id: &str,
        token: &str,
        sender: &str,
        namespaces: Option<JsonValue>,
    ) -> ApplicationService {
        ApplicationService {
            id: id.to_owned(),
            token: token.to_owned(),
            sender: sender.to_owned(),
            url: Some("https://as.example.com".to_owned()),
            hs_token: Some("hs-tok".to_owned()),
            namespaces,
            protocols: Some(serde_json::json!(["irc", "xmpp"])),
            rate_limited: true,
            supports_ephemeral: true,
            ip_range_whitelist: Some(r#"["127.0.0.0/8"]"#.to_owned()),
        }
    }

    fn ns(entries: &[(&str, bool)]) -> JsonValue {
        let list: Vec<JsonValue> = entries
            .iter()
            .map(|(regex, exclusive)| serde_json::json!({"regex": regex, "exclusive": exclusive}))
            .collect();
        serde_json::json!({"users": list})
    }

    fn active_for(s: &ApplicationService) -> application_services::ActiveModel {
        application_services::ActiveModel {
            id: Set(s.id.clone()),
            token: Set(s.token.clone()),
            sender: Set(s.sender.clone()),
            url: Set(s.url.clone()),
            hs_token: Set(s.hs_token.clone()),
            namespaces: Set(s.namespaces.as_ref().map(|v| v.to_string())),
            protocols: Set(s.protocols.as_ref().map(|v| v.to_string())),
            rate_limited: Set(s.rate_limited),
            supports_ephemeral: Set(s.supports_ephemeral),
            ip_range_whitelist: Set(s.ip_range_whitelist.clone()),
        }
    }

    fn uid(s: &str) -> &UserId {
        <&UserId>::try_from(s).expect("user id")
    }

    // -- registry ----------------------------------------------------------

    #[tokio::test]
    async fn registry_round_trip() {
        let db = test_db().await;
        let as1 = service("as-1", "tok-1", "@as:test", Some(ns(&[("@irc_.*", true)])));
        upsert_app_service(&db, &active_for(&as1)).await.unwrap();

        let by_id = get_app_service_by_id(&db, "as-1").await.unwrap().unwrap();
        assert_eq!(by_id, as1);
        let by_token = get_app_service_by_token(&db, "tok-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_token.id, "as-1");
        let by_sender = get_app_service_by_sender(&db, "@as:test")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_sender.id, "as-1");

        assert!(get_app_service_by_id(&db, "nope").await.unwrap().is_none());
        assert!(
            get_app_service_by_token(&db, "nope")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            get_app_service_by_sender(&db, "@other:test")
                .await
                .unwrap()
                .is_none()
        );

        let all = list_app_services(&db).await.unwrap();
        assert_eq!(all.len(), 1);

        // replace: same id, new token, old token gone
        let mut replaced = as1.clone();
        replaced.token = "tok-2".to_owned();
        replaced.url = None;
        upsert_app_service(&db, &active_for(&replaced))
            .await
            .unwrap();
        let after = get_app_service_by_id(&db, "as-1").await.unwrap().unwrap();
        assert_eq!(after.token, "tok-2");
        assert_eq!(after.url, None);
        assert!(
            get_app_service_by_token(&db, "tok-1")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(list_app_services(&db).await.unwrap().len(), 1);

        delete_app_service(&db, "as-1").await.unwrap();
        assert!(get_app_service_by_id(&db, "as-1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn registry_unique_token_and_sender() {
        let db = test_db().await;
        upsert_app_service(&db, &active_for(&service("as-1", "tok", "@as:test", None)))
            .await
            .unwrap();
        // duplicate token under another id is rejected (Synapse YAML load)
        let clash = service("as-2", "tok", "@as2:test", None);
        let err = upsert_app_service(&db, &active_for(&clash)).await;
        assert!(err.is_err(), "duplicate as_token must fail");
        // duplicate sender under another id is rejected
        let clash = service("as-2", "tok-2", "@as:test", None);
        let err = upsert_app_service(&db, &active_for(&clash)).await;
        assert!(err.is_err(), "duplicate sender must fail");
    }

    #[tokio::test]
    async fn registry_rejects_bad_namespaces() {
        let db = test_db().await;
        let mut bad = service("as-1", "tok", "@as:test", None);
        bad.namespaces =
            Some(serde_json::json!({"users": [{"regex": "(unclosed", "exclusive": true}]}));
        let err = upsert_app_service(&db, &active_for(&bad)).await;
        assert!(err.is_err(), "unparseable namespace regex must fail");
        // and nothing was written
        assert!(get_app_service_by_id(&db, "as-1").await.unwrap().is_none());
    }

    // -- connectivity state ------------------------------------------------

    #[tokio::test]
    async fn state_round_trip() {
        let db = test_db().await;
        assert_eq!(get_appservice_state(&db, "as-1").await.unwrap(), None);

        set_appservice_state(&db, "as-1", ApplicationServiceState::Up)
            .await
            .unwrap();
        assert_eq!(
            get_appservice_state(&db, "as-1").await.unwrap(),
            Some(ApplicationServiceState::Up)
        );

        set_appservice_state(&db, "as-1", ApplicationServiceState::Down)
            .await
            .unwrap();
        assert_eq!(
            get_appservice_state(&db, "as-1").await.unwrap(),
            Some(ApplicationServiceState::Down)
        );

        set_appservice_state(&db, "as-2", ApplicationServiceState::Down)
            .await
            .unwrap();
        let down = get_appservices_by_state(&db, ApplicationServiceState::Down)
            .await
            .unwrap();
        assert_eq!(
            down.len(),
            0,
            "state rows without a registry row are not listed"
        );
        upsert_app_service(&db, &active_for(&service("as-1", "t1", "@as1:test", None)))
            .await
            .unwrap();
        upsert_app_service(&db, &active_for(&service("as-2", "t2", "@as2:test", None)))
            .await
            .unwrap();
        let down = get_appservices_by_state(&db, ApplicationServiceState::Down)
            .await
            .unwrap();
        assert_eq!(
            down.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
            vec!["as-1", "as-2"]
        );
        assert!(
            get_appservices_by_state(&db, ApplicationServiceState::Up)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn stream_type_positions() {
        let db = test_db().await;
        // Missing row / NULL column: Synapse starts tokens at 1.
        for ty in [
            AsStreamType::ReadReceipt,
            AsStreamType::Presence,
            AsStreamType::ToDevice,
            AsStreamType::DeviceList,
        ] {
            assert_eq!(
                get_type_stream_id_for_appservice(&db, "as-1", ty)
                    .await
                    .unwrap(),
                1
            );
        }

        set_appservice_stream_type_pos(&db, "as-1", AsStreamType::Presence, Some(7))
            .await
            .unwrap();
        assert_eq!(
            get_type_stream_id_for_appservice(&db, "as-1", AsStreamType::Presence)
                .await
                .unwrap(),
            7
        );
        // other columns untouched
        assert_eq!(
            get_type_stream_id_for_appservice(&db, "as-1", AsStreamType::ToDevice)
                .await
                .unwrap(),
            1
        );
        assert_eq!(get_appservice_state(&db, "as-1").await.unwrap(), None);

        set_appservice_stream_type_pos(&db, "as-1", AsStreamType::ToDevice, Some(42))
            .await
            .unwrap();
        set_appservice_stream_type_pos(&db, "as-1", AsStreamType::Presence, Some(9))
            .await
            .unwrap();
        assert_eq!(
            get_type_stream_id_for_appservice(&db, "as-1", AsStreamType::Presence)
                .await
                .unwrap(),
            9
        );
        assert_eq!(
            get_type_stream_id_for_appservice(&db, "as-1", AsStreamType::ToDevice)
                .await
                .unwrap(),
            42
        );

        // NULL resets to the "never sent" read-back
        set_appservice_stream_type_pos(&db, "as-1", AsStreamType::ToDevice, None)
            .await
            .unwrap();
        assert_eq!(
            get_type_stream_id_for_appservice(&db, "as-1", AsStreamType::ToDevice)
                .await
                .unwrap(),
            1
        );

        // state upsert preserves the cursors
        set_appservice_state(&db, "as-1", ApplicationServiceState::Up)
            .await
            .unwrap();
        assert_eq!(
            get_type_stream_id_for_appservice(&db, "as-1", AsStreamType::Presence)
                .await
                .unwrap(),
            9
        );
    }

    // -- transactions ------------------------------------------------------

    #[tokio::test]
    async fn txn_round_trip() {
        let db = test_db().await;
        assert!(get_oldest_unsent_txn(&db, "as-1").await.unwrap().is_none());

        let e1 = vec!["$one:test".try_into().unwrap()];
        let t1 = create_appservice_txn(&db, "as-1", e1, Vec::new())
            .await
            .unwrap();
        assert_eq!(t1.as_id, "as-1");
        assert_eq!(t1.txn_id, 1);
        assert_eq!(t1.event_ids, vec!["$one:test".to_owned()]);

        let e2: Vec<OwnedEventId> = vec![
            "$two:test".try_into().unwrap(),
            "$three:test".try_into().unwrap(),
        ];
        let t2 = create_appservice_txn(&db, "as-1", e2, Vec::new())
            .await
            .unwrap();
        assert_eq!(t2.txn_id, 2);
        assert_eq!(t2.event_ids.len(), 2);

        // a second AS gets its own queue head
        let t3 = create_appservice_txn(
            &db,
            "as-2",
            vec!["$four:test".try_into().unwrap()],
            Vec::new(),
        )
        .await
        .unwrap();
        assert_eq!(t3.as_id, "as-2");

        // oldest = lowest txn_id per as_id
        let oldest = get_oldest_unsent_txn(&db, "as-1").await.unwrap().unwrap();
        assert_eq!(oldest.txn_id, 1);
        assert_eq!(oldest.event_ids, vec!["$one:test".to_owned()]);

        complete_appservice_txn(&db, "as-1", 1).await.unwrap();
        let oldest = get_oldest_unsent_txn(&db, "as-1").await.unwrap().unwrap();
        assert_eq!(oldest.txn_id, 2);
        // as-2 unaffected
        let oldest = get_oldest_unsent_txn(&db, "as-2").await.unwrap().unwrap();
        assert_eq!(oldest.txn_id, t3.txn_id);

        // completing twice is a no-op
        complete_appservice_txn(&db, "as-1", 1).await.unwrap();
        complete_appservice_txn(&db, "as-1", 2).await.unwrap();
        assert!(get_oldest_unsent_txn(&db, "as-1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn ephemeral_payload_round_trips() {
        let db = test_db().await;
        let edu = serde_json::json!({
            "type": "m.typing",
            "room_id": "!room:test",
            "content": { "user_ids": ["@alice:test"] },
        });
        let txn = create_appservice_txn(&db, "as-1", Vec::new(), vec![edu.clone()])
            .await
            .unwrap();
        assert!(txn.event_ids.is_empty());
        assert_eq!(txn.ephemeral, vec![edu.clone()]);

        // A retry resends the same durable payload, and an event-only txn
        // (NULL column) decodes as no ephemeral data.
        let oldest = get_oldest_unsent_txn(&db, "as-1").await.unwrap().unwrap();
        assert_eq!(oldest.ephemeral, vec![edu]);
        complete_appservice_txn(&db, "as-1", txn.txn_id)
            .await
            .unwrap();

        let plain =
            create_appservice_txn(&db, "as-1", vec!["$e:test".try_into().unwrap()], Vec::new())
                .await
                .unwrap();
        let oldest = get_oldest_unsent_txn(&db, "as-1").await.unwrap().unwrap();
        assert_eq!(oldest.txn_id, plain.txn_id);
        assert!(oldest.ephemeral.is_empty());
    }

    #[tokio::test]
    async fn txn_ids_stay_monotonic() {
        let db = test_db().await;
        let mut prev = 0;
        for i in 0..5 {
            let event = OwnedEventId::try_from(format!("$ev{i}:test")).unwrap();
            let txn = create_appservice_txn(&db, "as-1", vec![event], Vec::new())
                .await
                .unwrap();
            assert!(txn.txn_id > prev, "txn ids must increase");
            prev = txn.txn_id;
        }
    }

    /// A completed (and therefore deleted) txn id must never be reissued: the
    /// AS de-duplicates transactions by id, so a reused id would silently drop
    /// the second batch. Synapse's PostgreSQL SEQUENCE never reuses; the
    /// portable counter must not either.
    #[tokio::test]
    async fn txn_ids_are_never_reissued_after_completion() {
        let db = test_db().await;
        let t1 = create_appservice_txn(
            &db,
            "as-1",
            vec!["$one:test".try_into().unwrap()],
            Vec::new(),
        )
        .await
        .unwrap();
        complete_appservice_txn(&db, "as-1", t1.txn_id)
            .await
            .unwrap();
        assert!(get_oldest_unsent_txn(&db, "as-1").await.unwrap().is_none());

        let t2 = create_appservice_txn(
            &db,
            "as-1",
            vec!["$two:test".try_into().unwrap()],
            Vec::new(),
        )
        .await
        .unwrap();
        assert!(
            t2.txn_id > t1.txn_id,
            "completed txn id {} must not be reissued as {}",
            t1.txn_id,
            t2.txn_id
        );
    }

    // -- events cursor -----------------------------------------------------

    #[tokio::test]
    async fn last_pos_round_trip() {
        let db = test_db().await;
        assert_eq!(get_appservice_last_pos(&db).await.unwrap(), 0, "seeded");
        set_appservice_last_pos(&db, 17).await.unwrap();
        assert_eq!(get_appservice_last_pos(&db).await.unwrap(), 17);
        set_appservice_last_pos(&db, 0).await.unwrap();
        assert_eq!(get_appservice_last_pos(&db).await.unwrap(), 0);
    }

    // -- namespace predicates (Synapse tests/appservice/test_appservice.py) -

    #[test]
    fn interested_in_user_matches_sender_or_namespace() {
        let svc = service("as-1", "tok", "@as:test", Some(ns(&[("@irc_.*", true)])));
        assert!(is_interested_in_user(&svc, uid("@as:test")), "sender");
        assert!(
            is_interested_in_user(&svc, uid("@irc_foobar:matrix.org")),
            "namespace"
        );
        assert!(!is_interested_in_user(
            &svc,
            uid("@someone_else:matrix.org")
        ));
        // prefix semantics: re.match is anchored at the start only
        assert!(is_interested_in_user(&svc, uid("@irc_foobar:matrix.org")));
    }

    #[test]
    fn exclusive_user_first_match_wins() {
        // Synapse `_is_exclusive` returns the FIRST matching namespace's flag.
        let non_excl_first = service(
            "as-1",
            "tok",
            "@as:test",
            Some(ns(&[("@irc_.*:matrix.org", false), ("@irc_.*", true)])),
        );
        assert!(!is_exclusive_user(
            &non_excl_first,
            uid("@irc_foobar:matrix.org")
        ));
        assert!(is_interested_in_user(
            &non_excl_first,
            uid("@irc_foobar:matrix.org")
        ));

        let excl_first = service(
            "as-1",
            "tok",
            "@as:test",
            Some(ns(&[("@irc_.*:matrix.org", true), ("@irc_.*", false)])),
        );
        assert!(is_exclusive_user(
            &excl_first,
            uid("@irc_foobar:matrix.org")
        ));

        // non-exclusive alone
        let svc = service(
            "as-1",
            "tok",
            "@as:test",
            Some(ns(&[("@irc_.*:matrix.org", false)])),
        );
        assert!(!is_exclusive_user(&svc, uid("@irc_foobar:matrix.org")));
        // the sender is always exclusive
        assert!(is_exclusive_user(&svc, uid("@as:test")));
    }

    #[test]
    fn alias_and_room_namespaces() {
        let mut svc = service("as-1", "tok", "@as:test", None);
        svc.namespaces = Some(serde_json::json!({
            "aliases": [{"regex": "#irc_.*:matrix.org", "exclusive": true}],
            "rooms": [{"regex": "!some_prefix.*some_suffix:matrix.org", "exclusive": false}],
        }));
        assert!(is_room_alias_in_namespace(&svc, "#irc_foobar:matrix.org"));
        assert!(is_exclusive_alias(&svc, "#irc_foobar:matrix.org"));
        assert!(!is_room_alias_in_namespace(&svc, "#xmpp_foobar:matrix.org"));
        assert!(!is_exclusive_alias(&svc, "#xmpp_foobar:matrix.org"));

        assert!(is_room_id_in_namespace(
            &svc,
            "!some_prefixs0m3th1nGsome_suffix:matrix.org"
        ));
        assert!(!is_exclusive_room(
            &svc,
            "!some_prefixs0m3th1nGsome_suffix:matrix.org"
        ));
        assert!(!is_room_id_in_namespace(&svc, "!other:matrix.org"));
        assert!(
            !is_room_id_in_namespace(&svc, "prefix!some_prefixs0m3th1nGsome_suffix:matrix.org"),
            "re.match anchors at the start"
        );
    }

    #[test]
    fn protocols_and_rate_limit() {
        let svc = service("as-1", "tok", "@as:test", None);
        assert!(is_interested_in_protocol(&svc, "irc"));
        assert!(is_interested_in_protocol(&svc, "xmpp"));
        assert!(!is_interested_in_protocol(&svc, "gitter"));
        assert!(is_rate_limited(&svc));
    }

    #[test]
    fn exclusive_user_regexes() {
        let svc = service(
            "as-1",
            "tok",
            "@as:test",
            Some(ns(&[("@a.*", true), ("@b.*", false), ("@c.*", true)])),
        );
        assert_eq!(get_exclusive_user_regexes(&svc), vec!["@a.*", "@c.*"]);
    }

    #[test]
    fn regex_engine_decision_table() {
        // Synapse tests/appservice/test_appservice.py patterns.
        assert!(ns_regex::matches("@irc_.*", "@irc_foobar:matrix.org"));
        assert!(!ns_regex::matches("@irc_.*", "@someone_else:matrix.org"));
        assert!(ns_regex::matches(
            "!some_prefix.*some_suffix:matrix.org",
            "!some_prefixs0m3th1nGsome_suffix:matrix.org"
        ));
        assert!(!ns_regex::matches(
            "!some_prefix.*some_suffix:matrix.org",
            "!other:matrix.org"
        ));
        assert!(ns_regex::matches(
            "#irc_.*:matrix.org",
            "#irc_foobar:matrix.org"
        ));
        // start-anchored, end-open
        assert!(ns_regex::matches("@irc_", "@irc_foobar"));
        assert!(!ns_regex::matches("@irc_", "X@irc_foo"));
        // end anchor
        assert!(ns_regex::matches(".*:matrix.org", "@a:matrix.org"));
        assert!(!ns_regex::matches("@a:matrix.org$", "@a:matrix.org.extra"));
        // classes, alternation, groups, quantifiers
        assert!(ns_regex::matches("@[a-c]+:x", "@abc:x"));
        assert!(!ns_regex::matches("@[a-c]+:x", "@abd:x"));
        assert!(ns_regex::matches("@(irc|xmpp)_.*", "@xmpp_1"));
        assert!(ns_regex::matches("^@\\w+:\\w+$", "@alice:example"));
        assert!(!ns_regex::matches("^@\\w+:\\w+$", "@alice:exa mple"));
        assert!(ns_regex::matches("!a{2,3}b", "!aab"));
        assert!(ns_regex::matches("!a{2,3}b", "!aaab"));
        assert!(!ns_regex::matches("!a{2,3}b", "!ab"));
        // dot does not cross newlines (Python default)
        assert!(!ns_regex::matches("a.*b", "a\nb"));
        // unparseable -> no match
        assert!(!ns_regex::matches("(unclosed", "@x"));
        assert!(!ns_regex::matches("a(?#unsupported)b", "ab"));
    }

    // -- mixed helpers -----------------------------------------------------

    #[tokio::test]
    async fn exclusive_interest_filter() {
        let db = test_db().await;
        upsert_app_service(
            &db,
            &active_for(&service(
                "as-1",
                "t1",
                "@as1:test",
                Some(ns(&[("@irc_.*", true)])),
            )),
        )
        .await
        .unwrap();
        upsert_app_service(
            &db,
            &active_for(&service(
                "as-2",
                "t2",
                "@as2:test",
                Some(ns(&[("@xmpp_.*", false)])),
            )),
        )
        .await
        .unwrap();

        assert!(
            get_if_app_services_interested_in_user(&db, "@irc_x:test")
                .await
                .unwrap()
        );
        assert!(
            !get_if_app_services_interested_in_user(&db, "@xmpp_x:test")
                .await
                .unwrap(),
            "non-exclusive namespaces do not count"
        );
        assert!(
            !get_if_app_services_interested_in_user(&db, "@other:test")
                .await
                .unwrap()
        );
        // senders are not part of the exclusive pre-filter (Synapse)
        assert!(
            !get_if_app_services_interested_in_user(&db, "@as1:test")
                .await
                .unwrap()
        );

        let interested = get_app_services_interested_in_user(&db, "@irc_x:test")
            .await
            .unwrap();
        assert_eq!(interested.len(), 1);
        assert_eq!(interested[0].id, "as-1");
    }

    #[tokio::test]
    async fn users_in_room_filters_by_interest() {
        let db = test_db().await;
        let insert = |user: &str| {
            let db = db.clone();
            let user = user.to_owned();
            async move {
                db.execute_unprepared(&format!(
                    "INSERT INTO local_current_membership (user_id, room_id, membership) \
                     VALUES ('{user}', '!r:test', 'join')"
                ))
                .await
                .unwrap();
            }
        };
        insert("@irc_alice:test").await;
        insert("@bob:test").await;
        insert("@as:test").await;

        let svc = service("as-1", "tok", "@as:test", Some(ns(&[("@irc_.*", true)])));
        let mut users = get_app_service_users_in_room(&db, "!r:test", &svc)
            .await
            .unwrap();
        users.sort();
        assert_eq!(users, vec!["@as:test", "@irc_alice:test"]);
    }
}
