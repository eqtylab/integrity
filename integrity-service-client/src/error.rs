use std::fmt;

use reqwest::StatusCode;

/// The most of a response body an [`Error::Status`] keeps.
const MAX_BODY_CHARS: usize = 4096;

/// Why a call to the Integrity Service failed.
///
/// Match on the variant, or use [`Error::status`] and [`Error::is_retryable`], to tell an
/// outage worth retrying from a refusal that retrying can't fix (an expired key's 401, say).
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The service answered with a status other than success. A redirect is one: the
    /// client doesn't follow it, and its body starts with where it pointed.
    Status {
        /// What the client was doing, such as "Put blob batch".
        operation: String,
        /// The status the service answered with.
        status: StatusCode,
        /// The service's response body, its error message, cut to 4096 characters.
        body: String,
    },
    /// The request didn't get an answer: a connection failure, a timeout, or a request
    /// that couldn't be built (a base URL without a scheme, a token with a newline).
    Transport {
        /// What the client was doing.
        operation: String,
        /// The underlying error; [`reqwest::Error::is_timeout`] says whether it timed out.
        source: reqwest::Error,
    },
    /// The service answered with success, but not with the body the API describes.
    Decode {
        /// What the client was doing.
        operation: String,
        /// Why the body couldn't be read.
        message: String,
    },
    /// A batch call's answer holds fewer, or more, results than the items sent, so some may
    /// not have been stored.
    ShortAnswer {
        /// What the client was doing.
        operation: String,
        /// How many items were sent.
        sent: usize,
        /// How many results the service answered with.
        answered: usize,
    },
}

impl Error {
    /// The status the service answered with, for [`Error::Status`].
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Self::Status { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// Whether the call timed out.
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Transport { source, .. } if source.is_timeout())
    }

    /// Whether the same call may succeed later: a server error, 408, 429, a connection
    /// failure, a timeout, or a short answer. A request that couldn't be built, or a
    /// redirect, fails the same way every time. Every call is safe to repeat, as the
    /// service stores content-addressed data.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Status { status, .. } => {
                status.is_server_error()
                    || *status == StatusCode::REQUEST_TIMEOUT
                    || *status == StatusCode::TOO_MANY_REQUESTS
            }
            Self::Transport { source, .. } => !(source.is_builder() || source.is_redirect()),
            Self::ShortAnswer { .. } => true,
            Self::Decode { .. } => false,
        }
    }

    pub(crate) fn status_error(operation: &str, status: StatusCode, body: String) -> Self {
        let body = match body.char_indices().nth(MAX_BODY_CHARS) {
            Some((end, _)) => format!("{}…", &body[..end]),
            None => body,
        };
        Self::Status {
            operation: operation.to_owned(),
            status,
            body,
        }
    }

    pub(crate) fn transport(operation: &str, source: reqwest::Error) -> Self {
        Self::Transport {
            operation: operation.to_owned(),
            source,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status {
                operation,
                status,
                body,
            } => write!(f, "{operation} failed with status {status}: {body}"),
            Self::Transport { operation, source } if source.is_timeout() => {
                write!(f, "{operation} timed out: {source}")
            }
            Self::Transport { operation, source } => write!(f, "{operation} failed: {source}"),
            Self::Decode { operation, message } => {
                write!(f, "Failed to parse {operation} response: {message}")
            }
            Self::ShortAnswer {
                operation,
                sent,
                answered,
            } => write!(
                f,
                "{operation} answered with {answered} results for {sent} items"
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// The result of a client call.
pub type Result<T, E = Error> = std::result::Result<T, E>;
