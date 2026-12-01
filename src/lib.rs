// sqlx row tuples trip this lint everywhere; naming each one adds nothing.
#![allow(clippy::type_complexity)]

pub mod audit;
pub mod auth;
pub mod config;
pub mod content;
pub mod crypto;
pub mod db;
pub mod error;
pub mod governance;
pub mod jobs;
pub mod mail;
pub mod mfa;
pub mod net;
pub mod oidc;
pub mod perm;
pub mod ratelimit;
pub mod rotate;
pub mod sources;
pub mod state;
pub mod web;
