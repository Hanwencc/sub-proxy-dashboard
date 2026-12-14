use crate::AppState;
use axum::{
    Json,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
};
use rand::{Rng, distr::Alphanumeric};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

const COOKIE_NAME: &str = "sub_proxy_session";
const SESSION_SECONDS: u64 = 12 * 60 * 60;
const ATTEMPT_WINDOW: Duration = Duration::from_secs(15 * 60);

pub struct AuthState {
    sessions: Mutex<HashMap<String, Instant>>,
    attempts: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    secure_cookie: bool,
}

impl AuthState {
    pub fn new(secure_cookie: bool) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            attempts: Mutex::new(HashMap::new()),
            secure_cookie,
        }
    }

    fn cookie(&self, token: &str, max_age: u64) -> String {
        format!(
            "{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{}",
            if self.secure_cookie { "; Secure" } else { "" }
        )
    }

    async fn valid(&self, headers: &HeaderMap) -> bool {
        let Some(token) = session_token(headers) else {
            return false;
        };
        let mut sessions = self.sessions.lock().await;
        sessions.retain(|_, expires| *expires > Instant::now());
        sessions.contains_key(token)
    }
}

fn session_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|part| {
            let (key, value) = part.trim().split_once('=')?;
            (key == COOKIE_NAME && !value.is_empty()).then_some(value)
        })
}

fn same_origin_request(headers: &HeaderMap) -> bool {
    headers
        .get("x-requested-with")
        .is_some_and(|v| v == "sub-proxy-dashboard")
        && !headers
            .get("sec-fetch-site")
            .is_some_and(|v| v == "cross-site")
}

pub async fn page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if state.auth.valid(&headers).await {
        return Redirect::to("/").into_response();
    }
    let mut response = Html(include_str!("login.html")).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

#[derive(Deserialize)]
pub struct Credentials {
    username: String,
    password: String,
}

pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(credentials): Json<Credentials>,
) -> Response {
    if !same_origin_request(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "请求来源无效，请刷新登录页面。"})),
        )
            .into_response();
    }
    {
        let mut attempts = state.auth.attempts.lock().await;
        attempts.retain(|_, (started, _)| started.elapsed() < ATTEMPT_WINDOW);
        let entry = attempts.entry(peer.ip()).or_insert((Instant::now(), 0));
        if entry.1 >= 10 {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"error": "登录尝试过多，请 15 分钟后重试。"})),
            )
                .into_response();
        }
        entry.1 += 1;
    }
    if credentials.username != state.username || credentials.password != state.password {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "用户名或密码错误。"})),
        )
            .into_response();
    }
    state.auth.attempts.lock().await.remove(&peer.ip());
    let token: String = rand::rng()
        .sample_iter(&Alphanumeric)
        .take(64)
        .map(char::from)
        .collect();
    let mut sessions = state.auth.sessions.lock().await;
    sessions.retain(|_, expires| *expires > Instant::now());
    if let Some(old) = session_token(&headers) {
        sessions.remove(old);
    }
    // Bound memory use when repeated sign-ins create additional sessions.
    if sessions.len() >= 100
        && let Some(oldest) = sessions
            .iter()
            .min_by_key(|(_, expires)| *expires)
            .map(|(key, _)| key.clone())
    {
        sessions.remove(&oldest);
    }
    sessions.insert(
        token.clone(),
        Instant::now() + Duration::from_secs(SESSION_SECONDS),
    );
    let mut response = Json(json!({"ok": true})).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        state.auth.cookie(&token, SESSION_SECONDS).parse().unwrap(),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = session_token(&headers) {
        state.auth.sessions.lock().await.remove(token);
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        state.auth.cookie("", 0).parse().unwrap(),
    );
    response
}

pub async fn require_session(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let api_request = request
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or(request.uri(), |uri| &uri.0)
        .path()
        .starts_with("/api/");
    if !state.auth.valid(request.headers()).await {
        return if api_request {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "登录已过期，请重新登录。"})),
            )
                .into_response()
        } else {
            Redirect::to("/login").into_response()
        };
    }
    if !matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    ) && !same_origin_request(request.headers())
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "请求来源无效。"})),
        )
            .into_response();
    }
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn expired_and_unknown_sessions_are_rejected() {
        let auth = AuthState::new(true);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "other=x; sub_proxy_session=test".parse().unwrap(),
        );
        assert!(!auth.valid(&headers).await);
        auth.sessions
            .lock()
            .await
            .insert("test".into(), Instant::now() + Duration::from_secs(60));
        assert!(auth.valid(&headers).await);
        auth.sessions
            .lock()
            .await
            .insert("test".into(), Instant::now() - Duration::from_secs(1));
        assert!(!auth.valid(&headers).await);
        assert!(
            auth.cookie("token", 60)
                .contains("HttpOnly; SameSite=Strict; Max-Age=60; Secure")
        );
    }

    #[test]
    fn writes_need_custom_header_and_reject_cross_site_fetches() {
        let mut headers = HeaderMap::new();
        assert!(!same_origin_request(&headers));
        headers.insert("x-requested-with", "sub-proxy-dashboard".parse().unwrap());
        assert!(same_origin_request(&headers));
        headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(!same_origin_request(&headers));
    }
}
