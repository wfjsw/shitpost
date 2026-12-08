//! Matrix API errors.
//!
//! The Matrix error vocabulary is `errcode` plus the spec's extra fields
//! (`soft_logout`, `retry_after_ms`, admin docs). Ruma's [`RumaError`] is that
//! full set. This module adds constructors and conversions and does not invent
//! a second vocabulary — `ApiError` is a newtype so that `From` impls for
//! foreign error types are legal, and for no other reason.

use http::StatusCode;
use ruma::api::error::{
    Error as RumaError, ErrorBody, ErrorKind, FromHttpRequestError, IntoHttpError,
    LimitExceededErrorData, RetryAfter, StandardErrorBody, UnknownTokenErrorData,
};

/// The error type every operation returns.
///
/// Newtype over ruma's error. The inner error carries the status code and the
/// `errcode`/`error` body the Matrix spec requires.
#[derive(Clone, Debug)]
pub struct ApiError(pub RumaError);

/// `Result` with [`ApiError`] as the error.
pub type Result<T, E = ApiError> = std::result::Result<T, E>;

impl ApiError {
    /// Wrap a kind and message with the given status code.
    pub fn new(status_code: StatusCode, kind: ErrorKind, message: impl Into<String>) -> Self {
        Self(RumaError::new(
            status_code,
            ErrorBody::Standard(StandardErrorBody::new(kind, message.into())),
        ))
    }

    /// `400 M_BAD_JSON` — the body parsed as JSON but is malformed.
    pub fn bad_json(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, ErrorKind::BadJson, message)
    }

    /// `400 M_INVALID_PARAM` — a parameter has the wrong value.
    pub fn invalid_param(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, ErrorKind::InvalidParam, message)
    }

    /// `400 M_MISSING_PARAM` — a required parameter was absent.
    pub fn missing_param(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, ErrorKind::MissingParam, message)
    }

    /// `403 M_FORBIDDEN` — the caller is known and is not allowed.
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, ErrorKind::Forbidden, message)
    }

    /// `404 M_NOT_FOUND` — no such resource.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, ErrorKind::NotFound, message)
    }

    /// `401 M_UNKNOWN_TOKEN` — the access token is not recognised.
    ///
    /// `soft_logout` is `true` when the server wants a re-login without
    /// invalidating the session (e.g. a password change kicked the token).
    pub fn unknown_token(soft_logout: bool) -> Self {
        let mut data = UnknownTokenErrorData::new();
        data.soft_logout = soft_logout;
        Self::new(
            StatusCode::UNAUTHORIZED,
            ErrorKind::UnknownToken(data),
            "Unrecognised access token",
        )
    }

    /// `401 M_MISSING_TOKEN` — no access token was supplied where one is required.
    pub fn missing_token() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            ErrorKind::MissingToken,
            "Missing access token",
        )
    }

    /// `429 M_LIMIT_EXCEEDED` — rate limited, with the delay the client must honour.
    pub fn limit_exceeded(retry_after: Option<RetryAfter>) -> Self {
        let mut data = LimitExceededErrorData::new();
        data.retry_after = retry_after;
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorKind::LimitExceeded(data),
            "Too Many Requests",
        )
    }

    /// `404 M_UNRECOGNIZED` — no such endpoint.
    pub fn unrecognized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, ErrorKind::Unrecognized, message)
    }

    /// `501` — the operation exists in the catalog and is not implemented.
    ///
    /// `M_UNRECOGNIZED` is the spec's "the server did not understand the
    /// request", which is what a known-but-absent handler returns.
    pub fn not_implemented(operation_ids: &[&str]) -> Self {
        Self::new(
            StatusCode::NOT_IMPLEMENTED,
            ErrorKind::Unrecognized,
            format!("{} is not implemented", operation_ids.join(", ")),
        )
    }

    /// `500 M_UNKNOWN` — the request was understood and something went wrong anyway.
    pub fn internal_error(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorKind::Unknown,
            message,
        )
    }

    /// The `errcode` this error will serialise with.
    pub fn errcode(&self) -> ruma::api::error::ErrorCode {
        match self.error_kind() {
            Some(kind) => kind.errcode(),
            None => ErrorKind::Unknown.errcode(),
        }
    }

    /// The `ErrorKind`, when the body is a standard Matrix error body.
    pub fn error_kind(&self) -> Option<&ErrorKind> {
        match &self.0.body {
            ErrorBody::Standard(standard) => Some(&standard.kind),
            ErrorBody::Json(_) | ErrorBody::NotJson { .. } => None,
        }
    }
}

impl From<RumaError> for ApiError {
    fn from(value: RumaError) -> Self {
        Self(value)
    }
}

impl From<ApiError> for RumaError {
    fn from(value: ApiError) -> Self {
        value.0
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for ApiError {}

impl From<serde_json::Error> for ApiError {
    fn from(value: serde_json::Error) -> Self {
        // A body that does not parse is a client mistake, not a server fault.
        Self::new(
            StatusCode::BAD_REQUEST,
            ErrorKind::NotJson,
            value.to_string(),
        )
    }
}

impl From<FromHttpRequestError> for ApiError {
    fn from(value: FromHttpRequestError) -> Self {
        // A body or query string that does not parse is a client mistake. A
        // method mismatch means the generated route and the ruma request type
        // disagree, which the client sees as an endpoint it cannot reach.
        use ruma::api::error::DeserializationError;
        match value {
            // Path/query/header values are parameter errors, not malformed JSON.
            FromHttpRequestError::Deserialization(
                error @ (DeserializationError::Ident(_)
                | DeserializationError::Query(_)
                | DeserializationError::Header(_)),
            ) => Self::invalid_param(error.to_string()),
            FromHttpRequestError::Deserialization(error) => Self::bad_json(error.to_string()),
            FromHttpRequestError::MethodMismatch { expected, received } => {
                Self::unrecognized(format!("expected {expected}, received {received}"))
            }
            other => Self::bad_json(other.to_string()),
        }
    }
}

impl From<IntoHttpError> for ApiError {
    fn from(value: IntoHttpError) -> Self {
        // Serialising a response only fails when a header value is invalid or
        // Ruma's types disagree with the wire format — a bug on this side.
        Self::internal_error(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameter_deserialization_errors_are_invalid_param() {
        use ruma::api::error::DeserializationError;
        let error = ApiError::from(FromHttpRequestError::Deserialization(
            DeserializationError::Ident(ruma::IdParseError::MissingLeadingSigil),
        ));
        assert_eq!(error.0.status_code, StatusCode::BAD_REQUEST);
        assert_eq!(error.errcode().as_str(), "M_INVALID_PARAM");
    }

    #[test]
    fn constructors_carry_the_spec_status_and_errcode() {
        assert_eq!(
            ApiError::not_found("x").0.status_code,
            StatusCode::NOT_FOUND
        );
        assert_eq!(ApiError::forbidden("x").errcode().as_str(), "M_FORBIDDEN");
        assert_eq!(
            ApiError::unknown_token(true).errcode().as_str(),
            "M_UNKNOWN_TOKEN"
        );
    }
}
