//! Opaque access tokens.
//!
//! Access tokens are opaque random strings. Verification is a lookup in the
//! `access_tokens` table **joined to `users`** — the token row says whose
//! token it is, and the user row says what kind of user that is (Synapse
//! `storage/databases/main/registration.py::_query_for_auth`). A token is
//! valid iff its row exists, is not past its cutoff, and its user exists.
//! `logout`, `logout/all`, device deletion, and password change all revoke
//! through the `access_tokens` table.
//!
//! This crate owns issuance and verification. It must not invent a second
//! token format.

use sea_orm::{Condition, ConnectionTrait, DbErr};
use shitpost_core::Session;
use shitpost_core::ruma::{DeviceId, OwnedDeviceId, OwnedUserId, UserId};
use shitpost_data::access_tokens;
use shitpost_data::entity::users;
use shitpost_data::prelude::*;

/// An opaque access token.
///
/// Contents are opaque to the caller and to us: only the `access_tokens` row
/// says what it is. The string is the wire form — the thing a client sends as
/// `Authorization: Bearer` — and it is meaningless without its row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessToken(String);

impl AccessToken {
    /// The wire form: the opaque string the client sends.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for AccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What the `access_tokens` row joined to `users` says about a token.
///
/// Synapse `_query_for_auth` (registration.py:766): `users` INNER JOIN
/// `access_tokens` on `users.name = COALESCE(puppets_user_id,
/// access_tokens.user_id)`. Guest-ness and the owning application service are
/// properties of the **user**, not of the token row, so both are read from the
/// `users` columns here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenLookup {
    /// The effective user: `COALESCE(puppets_user_id, user_id)` of the token
    /// row, as `users.name`. Synapse `TokenLookupResult.user_id`.
    pub user_id: OwnedUserId,
    /// `access_tokens.device_id` — the device the token belongs to.
    pub device_id: Option<OwnedDeviceId>,
    /// `users.is_guest` — Synapse `TokenLookupResult.is_guest`, carried into
    /// [`Session::is_guest`].
    pub is_guest: bool,
    /// `users.appservice_id` — the application service that *registered* the
    /// account (ownership; Synapse `UserInfo.appservice_id`).
    ///
    /// This is **not** the authenticating party. An application service's own
    /// `as_token` is not an access token and never lives in `access_tokens`
    /// (Synapse `get_appservice_user`); a registered user's personal token
    /// authenticates as the user. [`TokenLookup::into_session`] therefore
    /// does not copy this field into [`Session::appservice_id`] — see that
    /// method for the Synapse cut.
    pub appservice_id: Option<String>,
}

impl TokenLookup {
    /// The [`Session`] this verified access token authenticates.
    ///
    /// [`Session::is_guest`] is carried through from `users.is_guest` (Synapse
    /// `create_requester(is_guest=user_info.is_guest)` in
    /// `api/auth/internal.py:get_user_by_access_token`).
    ///
    /// [`Session::appservice_id`] is the **authenticating** application
    /// service — Synapse's `Requester.app_service_id` — and is `None` on this
    /// path by construction: it is set only when the request carried an
    /// `as_token` (`get_appservice_user` -> `create_requester(app_service=...)`,
    /// see [`Session::appservice`]). [`TokenLookup::appservice_id`], the
    /// `users` column, records which service *owns the account*; ownership is
    /// not authentication and must not drive the MSC4190 UIAA-skip gates
    /// (Synapse `_query_for_auth` never selects `users.appservice_id` into
    /// `Requester`; `repo::auth` and the
    /// `an_as_registered_users_personal_token_still_gets_the_locked_gate`
    /// test pin the same rule).
    pub fn into_session(self) -> Session {
        Session {
            user_id: self.user_id,
            device_id: self.device_id,
            appservice_id: None,
            is_guest: self.is_guest,
        }
    }
}

/// Mint a new access token and record it in the `access_tokens` table.
///
/// The returned token is meaningless on its own — it is the row that gives it
/// power. Inserting the row is what makes the token valid, and deleting it is
/// what revokes.
pub async fn issue(
    db: &impl ConnectionTrait,
    user_id: &UserId,
    device_id: Option<&DeviceId>,
    valid_until_ms: Option<i64>,
) -> Result<AccessToken, DbErr> {
    let token = generate();
    // `access_tokens.id` is a NOT NULL surrogate PK allocated from the
    // `auth_id_seq` bump inside `repo::auth::add_access_token_to_user` —
    // never a DB-autoincrement rowid (stateless contract), and never left
    // unset.
    shitpost_data::repo::auth::add_access_token_to_user(
        db,
        user_id.as_str(),
        token.as_str(),
        device_id.map(DeviceId::as_str),
        valid_until_ms,
        None,
        None,
    )
    .await?;
    Ok(token)
}

/// Look up `token` in the `access_tokens` table joined to `users`.
///
/// Synapse `_query_for_auth`: the token's effective user is
/// `COALESCE(puppets_user_id, user_id)`, and the join to `users` is INNER — a
/// token whose owning user has no `users` row is invisible. The user row is
/// what teaches the result [`TokenLookup::is_guest`] and
/// [`TokenLookup::appservice_id`].
///
/// A token is valid iff its row exists, is not past `valid_until_ms`, and its
/// user exists. There is no signature to check and no claim to believe: the
/// two rows are the whole answer.
pub async fn verify(
    db: &impl ConnectionTrait,
    token: &str,
    now_ms: i64,
) -> Result<Option<TokenLookup>, DbErr> {
    let row = access_tokens::Entity::find()
        .filter(access_tokens::Column::Token.eq(token))
        .filter(
            Condition::any()
                .add(access_tokens::Column::ValidUntilMs.is_null())
                .add(access_tokens::Column::ValidUntilMs.gt(now_ms)),
        )
        .one(db)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let effective_user = row.puppets_user_id.as_deref().unwrap_or(&row.user_id);
    let user = users::Entity::find_by_id(effective_user.to_owned())
        .one(db)
        .await?;
    let Some(user) = user else {
        // INNER JOIN: no `users` row, no token.
        return Ok(None);
    };
    let user_id = user
        .name
        .parse()
        .map_err(|error| DbErr::Custom(format!("users.name: {error}")))?;
    Ok(Some(TokenLookup {
        user_id,
        device_id: row.device_id.map(OwnedDeviceId::from),
        is_guest: user.is_guest != 0,
        appservice_id: user.appservice_id,
    }))
}

/// Generate an opaque random token.
///
/// There is no structure here to parse and no field to believe: the format is
/// "random bytes", and everything the token means lives in the row.
fn generate() -> AccessToken {
    let mut bytes = [0u8; 24];
    // `getrandom` can only fail if the OS entropy source is broken, which is
    // not a recoverable condition for a homeserver.
    getrandom::fill(&mut bytes).expect("operating system entropy source failed");
    let mut token = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        write!(token, "{byte:02x}").expect("writing to a String cannot fail");
    }
    AccessToken(token)
}

#[cfg(test)]
mod tests {
    //! The lookup joins `access_tokens` to `users`, so the fixtures run the
    //! real `0100_accounts.sql` (the `users` table) and `0200_auth.sql` DDL.

    use super::*;
    use sea_orm::{ConnectOptions, Database, DatabaseBackend, DatabaseConnection, Statement};

    /// Strip `--` line comments and split on `;`.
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

    async fn test_db() -> DatabaseConnection {
        let mut options = ConnectOptions::new("sqlite::memory:");
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await.expect("connect");
        for statement in split_sql(include_str!(
            "../../shitpost-data/src/migrations/0100_accounts.sql"
        )) {
            db.execute_unprepared(&statement)
                .await
                .expect("accounts ddl");
        }
        for statement in split_sql(include_str!(
            "../../shitpost-data/src/migrations/0200_auth.sql"
        )) {
            db.execute_unprepared(&statement).await.expect("auth ddl");
        }
        db
    }

    async fn add_user(
        db: &DatabaseConnection,
        name: &str,
        is_guest: i16,
        appservice: Option<&str>,
    ) {
        db.execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT INTO users (name, is_guest, appservice_id) VALUES (?, ?, ?)",
            vec![
                name.into(),
                is_guest.into(),
                appservice.map(str::to_owned).into(),
            ],
        ))
        .await
        .expect("users row");
    }

    fn uid(text: &str) -> OwnedUserId {
        text.parse().expect("user id")
    }

    fn did(text: &str) -> OwnedDeviceId {
        text.into()
    }

    #[test]
    fn generate_is_hex_and_does_not_repeat_itself() {
        let (a, b) = (generate(), generate());
        assert_eq!(a.as_str().len(), 48);
        assert!(a.as_str().bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn a_guest_users_token_verifies_to_is_guest_true() {
        let db = test_db().await;
        add_user(&db, "@guest:test", 1, None).await;
        let token = issue(&db, &uid("@guest:test"), Some(&did("GUEST")), None)
            .await
            .expect("issue");

        let lookup = verify(&db, token.as_str(), 0)
            .await
            .expect("verify")
            .unwrap();
        assert!(lookup.is_guest, "users.is_guest must reach the lookup");
        assert_eq!(lookup.appservice_id, None);

        let session = lookup.into_session();
        assert!(session.is_guest, "and the session must carry it");
        assert_eq!(session.appservice_id, None);
    }

    #[tokio::test]
    async fn an_appservice_users_token_verifies_to_appservice_id_some() {
        let db = test_db().await;
        add_user(&db, "@puppet:test", 0, Some("as-1")).await;
        let token = issue(&db, &uid("@puppet:test"), Some(&did("DEV")), None)
            .await
            .expect("issue");

        let lookup = verify(&db, token.as_str(), 0)
            .await
            .expect("verify")
            .unwrap();
        // `users.appservice_id` — the service that registered the account —
        // travels with the lookup.
        assert_eq!(lookup.appservice_id.as_deref(), Some("as-1"));
        assert!(!lookup.is_guest);

        // But the session authenticates as the *user*. Synapse
        // `Requester.app_service_id` is `Some` only for an `as_token`
        // caller (`Session::appservice`), never for the account owner's
        // personal token: ownership is not authentication.
        let session = lookup.into_session();
        assert_eq!(session.appservice_id, None);
        assert!(!session.is_guest);
    }

    #[tokio::test]
    async fn a_normal_user_is_both_none_and_false() {
        let db = test_db().await;
        add_user(&db, "@alice:test", 0, None).await;
        let token = issue(&db, &uid("@alice:test"), Some(&did("DEV")), None)
            .await
            .expect("issue");

        let lookup = verify(&db, token.as_str(), 0)
            .await
            .expect("verify")
            .unwrap();
        assert_eq!(lookup.appservice_id, None);
        assert!(!lookup.is_guest);

        let session = lookup.into_session();
        assert_eq!(session.appservice_id, None);
        assert!(!session.is_guest);
        assert_eq!(session.user_id.as_str(), "@alice:test");
        assert_eq!(session.device_id, Some(did("DEV")));
    }

    #[test]
    fn an_appservice_token_carries_the_appservice_id() {
        // Synapse `get_appservice_user` -> `create_requester(app_service=...)`:
        // the as_token path is the one that names the service.
        let session = Session::appservice(uid("@as:test"), None, "as-1".to_owned());
        assert_eq!(session.appservice_id.as_deref(), Some("as-1"));
        assert!(!session.is_guest);
    }

    #[tokio::test]
    async fn a_token_whose_user_has_no_row_is_invisible() {
        let db = test_db().await;
        // INNER JOIN: no `users` row, no token (Synapse `_query_for_auth`).
        let token = issue(&db, &uid("@ghost:test"), None, None)
            .await
            .expect("issue");
        assert_eq!(verify(&db, token.as_str(), 0).await.expect("verify"), None);
    }

    #[tokio::test]
    async fn a_puppet_token_acts_as_the_puppet_user() {
        let db = test_db().await;
        add_user(&db, "@as:test", 0, Some("as-1")).await;
        add_user(&db, "@alice:test", 1, None).await;
        let token = issue(&db, &uid("@as:test"), None, None)
            .await
            .expect("issue");
        // Record the puppet target the way a puppeting request does
        // (`access_tokens.puppets_user_id`).
        db.execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "UPDATE access_tokens SET puppets_user_id = ? WHERE token = ?",
            vec!["@alice:test".into(), token.as_str().into()],
        ))
        .await
        .expect("puppet");
        let lookup = verify(&db, token.as_str(), 0)
            .await
            .expect("verify")
            .unwrap();
        assert_eq!(
            lookup.user_id.as_str(),
            "@alice:test",
            "COALESCE(puppets_user_id, user_id)"
        );
        assert!(lookup.is_guest, "the flag comes from the effective user");
        // Ownership comes from the effective user's row too.
        assert_eq!(lookup.appservice_id, None);
    }

    #[tokio::test]
    async fn an_expired_token_is_not_valid() {
        let db = test_db().await;
        add_user(&db, "@alice:test", 0, None).await;
        let token = issue(&db, &uid("@alice:test"), None, Some(100))
            .await
            .expect("issue");
        assert!(
            verify(&db, token.as_str(), 99)
                .await
                .expect("verify")
                .is_some()
        );
        assert_eq!(
            verify(&db, token.as_str(), 100).await.expect("verify"),
            None,
            "valid_until_ms is exclusive"
        );
    }
}
