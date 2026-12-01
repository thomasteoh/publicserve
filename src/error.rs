//! Page errors. Anything a caller isn't allowed to see is NotFound, never 403.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::web::ui;

#[derive(Debug)]
pub enum AppError {
    NotFound,
    BadRequest(String),
    TooManyRequests,
    Internal(anyhow::Error),
}

pub type AppResult<T> = Result<T, AppError>;

impl<E: Into<anyhow::Error>> From<E> for AppError {
    fn from(e: E) -> Self {
        AppError::Internal(e.into())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, title, msg) = match self {
            AppError::NotFound => (
                StatusCode::NOT_FOUND,
                "Not found",
                "That page doesn't exist, or you don't have access to it.".to_string(),
            ),
            AppError::BadRequest(m) => (StatusCode::BAD_REQUEST, "Can't do that", m),
            AppError::TooManyRequests => (
                StatusCode::TOO_MANY_REQUESTS,
                "Slow down",
                "Too many requests. Wait a few minutes and try again.".to_string(),
            ),
            AppError::Internal(e) => {
                let id = crate::web::current_request_id();
                tracing::error!(error = ?e, request_id = %id, "internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Something went wrong",
                    format!("The error has been logged with reference {id}."),
                )
            }
        };
        (status, ui::message_page(title, &msg)).into_response()
    }
}

pub fn bad(msg: impl Into<String>) -> AppError {
    AppError::BadRequest(msg.into())
}
