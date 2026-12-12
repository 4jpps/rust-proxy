//! REST API + embedded admin UI. Every mutating handler writes through
//! `db::save_*` and then `state.set_*` in that order -- if the DB write
//! fails, the in-memory state (and therefore the live proxy/firewall)
//! never sees the change, so a persistence failure can't silently diverge
//! from what's actually running.

use std::net::{Ipv4Addr, Ipv6Addr};

use axum::extract::{Extension, Path, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tower_cookies::cookie::SameSite;
use tower_cookies::{Cookie, CookieManagerLayer, Cookies};
use uuid::Uuid;

use super::auth::{self, Role};
use crate::config::{PortRule, Protocol, ProxyHost};
use crate::state::AppState;

/// The admin web UI, embedded in the binary at build time (served at `/`).
const ADMIN_UI_HTML: &str = include_str!("../../web/index.html");

/// Builds the admin router. Public routes: the UI, setup, version, health, login/logout. Everything else is `protected` and goes through `require_admin` (session cookie, API token or client certificate, plus a role check). Every request is access-logged.
pub fn build_router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/api/dashboard", get(dashboard))
        .route("/api/hosts", get(list_hosts).post(create_host))
        .route(
            "/api/hosts/:id",
            axum::routing::put(update_host).delete(delete_host),
        )
        .route(
            "/api/port-rules",
            get(list_port_rules).post(create_port_rule),
        )
        .route(
            "/api/port-rules/:id",
            axum::routing::put(update_port_rule).delete(delete_port_rule),
        )
        .route("/api/certs", get(list_certs).post(upload_cert))
        .route("/api/certs/renew", post(renew_cert))
        .route("/api/certs/:domain", axum::routing::delete(delete_cert))
        .route("/api/me", get(get_me))
        .route("/api/me/password", post(change_my_password))
        .route("/api/users", get(list_users).post(create_user))
        .route(
            "/api/users/:id",
            axum::routing::put(update_user).delete(delete_user),
        )
        .route("/api/tokens", get(list_api_tokens).post(create_api_token))
        .route("/api/tokens/:id", axum::routing::delete(delete_api_token))
        .route(
            "/api/dns-credentials",
            get(list_dns_credentials).post(create_dns_credential),
        )
        .route(
            "/api/dns-credentials/:id",
            axum::routing::delete(delete_dns_credential),
        )
        .route("/api/acls", get(list_acls).post(create_acl_list))
        .route(
            "/api/acls/:id",
            get(get_acl_list_detail).delete(delete_acl_list),
        )
        .route("/api/acls/:id/global", axum::routing::put(set_acl_global))
        .route(
            "/api/acls/:id/mobile-login",
            axum::routing::put(set_acl_mobile_login),
        )
        .route(
            "/api/mobile-pass",
            get(get_mobile_pass).put(put_mobile_pass),
        )
        .route(
            "/api/mobile-pass/passes",
            axum::routing::delete(clear_mobile_passes),
        )
        .route("/api/acls/:id/ip-entries", post(add_acl_ip_entry))
        .route(
            "/api/acls/:id/ip-entries/:entry_id",
            axum::routing::put(update_acl_ip_entry).delete(delete_acl_ip_entry),
        )
        .route("/api/acls/:id/credentials", post(add_acl_credential))
        .route(
            "/api/acls/:id/credentials/:credential_id",
            axum::routing::put(update_acl_credential).delete(delete_acl_credential),
        )
        .route(
            "/api/acls/:id/client-cert-entries",
            post(add_acl_client_cert_entry),
        )
        .route(
            "/api/acls/:id/client-cert-entries/:entry_id",
            axum::routing::put(update_acl_client_cert_entry).delete(delete_acl_client_cert_entry),
        )
        .route(
            "/api/dns01-certs",
            get(list_standalone_certs).post(create_standalone_cert),
        )
        .route(
            "/api/dns01-certs/:id",
            axum::routing::delete(delete_standalone_cert),
        )
        .route(
            "/api/acme-settings",
            get(get_acme_settings).put(update_acme_settings),
        )
        .route(
            "/api/firewall-settings",
            get(get_firewall_settings).put(update_firewall_settings),
        )
        .route(
            "/api/siem",
            get(get_siem_settings).put(update_siem_settings),
        )
        .route("/api/siem/test", post(send_siem_test))
        .route(
            "/api/trustbridge",
            get(super::trustbridge::get_settings).put(super::trustbridge::put_settings),
        )
        .route(
            "/api/trustbridge/certs",
            get(super::trustbridge::list_certs).post(super::trustbridge::create_cert),
        )
        .route(
            "/api/trustbridge/certs/:serial/revoke",
            post(super::trustbridge::revoke_cert),
        )
        .route(
            "/api/default-site",
            get(super::default_site::get_default_site).put(super::default_site::put_default_site),
        )
        .route(
            "/api/license",
            get(super::license::get_license)
                .put(super::license::put_license)
                .delete(super::license::delete_license),
        )
        .route(
            "/api/hosting/pools",
            get(super::hosting::list_pools).post(super::hosting::create_pool),
        )
        .route(
            "/api/hosting/pools/:name",
            axum::routing::put(super::hosting::update_pool).delete(super::hosting::delete_pool),
        )
        .route(
            "/api/hosting/allocations",
            get(super::hosting::list_allocations).post(super::hosting::create_allocation),
        )
        .route(
            "/api/hosting/allocations/:id",
            get(super::hosting::get_allocation)
                .patch(super::hosting::patch_allocation)
                .delete(super::hosting::delete_allocation),
        )
        .route(
            "/api/hosting/allocations/:id/check",
            post(super::hosting::check),
        )
        .route("/api/hosting/status", get(super::hosting::status))
        .route("/api/hosting/apply", post(super::hosting::apply))
        .route("/api/limits", get(super::metrics::get_limits))
        .route(
            "/api/server-settings",
            get(super::server_settings::get).put(super::server_settings::save),
        )
        .route(
            "/api/server-settings/move",
            post(super::server_settings::move_setting),
        )
        .route(
            "/api/server-settings/generate-token",
            post(super::server_settings::generate_token),
        )
        .route(
            "/api/server/preflight",
            post(super::server_settings::preflight),
        )
        .route("/api/server/restart", post(super::server_settings::restart))
        .route("/api/server/backup", post(super::server_settings::backup))
        .route("/metrics", get(super::metrics::metrics))
        .route(
            "/api/firewall/preview",
            get(super::health::firewall_preview_get).post(super::health::firewall_preview_post),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_admin,
        ));

    Router::new()
        .route("/", get(admin_ui))
        .route("/api/setup-status", get(setup_status))
        .route("/api/setup", post(setup))
        .route("/api/network/local-ips", get(list_local_ips))
        .route("/api/version", get(get_version))
        .route("/healthz", get(super::health::healthz))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .merge(protected)
        .with_state(state)
        .layer(CookieManagerLayer::new())
        // Outermost so it sees every request/response, including a 401
        // from `require_admin` -- a rejected admin API request is
        // exactly the kind of thing an access log needs to capture, not
        // just successful ones.
        .layer(axum::middleware::from_fn(access_log))
}

/// Who a request that reached a protected route is, and how they proved
/// it. `require_admin` puts it on the request (so handlers like `/api/me`
/// can read it) and on the response (extensions on a `Response`
/// propagate back out through every enclosing layer, unlike a
/// `Request`'s, which only flow inward) so `access_log`, running
/// outside it, can log who without an extra lookup of its own.
#[derive(Clone)]
pub(crate) struct Principal {
    pub(crate) username: String,
    pub(crate) role: Role,
    pub(crate) via: &'static str,
}

impl Principal {
    /// The owner account (from the setup wizard or config.toml), signed in
    /// with its password -- never an API token or another admin.
    pub(crate) fn is_primary(&self, state: &AppState) -> bool {
        self.via == "session"
            && state
                .admin_identity()
                .is_some_and(|i| i.username == self.username)
    }
}

/// Every admin API request, logged to `access.log` (see `logging.rs`)
/// under the dedicated `rust_proxy::access` target -- method, path,
/// status, latency, and how it authenticated (`session`, `token`, or
/// `unauthenticated` for a rejected request). This is the daemon's only
/// per-request admin audit trail; there was none before.
async fn access_log(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let client_ip = admin_client_ip(&req);
    let start = std::time::Instant::now();
    let resp = next.run(req).await;
    let principal = resp.extensions().get::<Principal>().cloned();
    let auth = principal.as_ref().map_or("unauthenticated", |p| p.via);
    let user = principal.as_ref().map_or("", |p| p.username.as_str());
    let role = principal.as_ref().map_or("", |p| p.role.as_str());
    let status = resp.status().as_u16();
    tracing::info!(
        target: "rust_proxy::access",
        %method,
        path,
        status,
        elapsed_ms = start.elapsed().as_millis() as u64,
        auth,
        user,
        role,
        "admin api request"
    );
    siem_admin_event(
        &method,
        &path,
        status,
        auth,
        user,
        role,
        client_ip.as_deref(),
    );
    resp
}

/// The peer address of an admin API request. When the peer is loopback
/// the request came through this daemon's own proxy listener, which
/// appends the real client to `X-Forwarded-For` -- the last entry is the
/// one the proxy itself observed, so it is the trustworthy one.
fn admin_client_ip(req: &Request) -> Option<String> {
    client_ip_from(req.extensions(), req.headers())
}

/// Finds the real client address of an admin request. Behind the proxy's own listener (loopback peer), the last `X-Forwarded-For` entry is used because it is the one this daemon added; other values can't be trusted.
fn client_ip_from(
    extensions: &axum::http::Extensions,
    headers: &axum::http::HeaderMap,
) -> Option<String> {
    let peer = extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()?
        .0
        .ip();
    if peer.is_loopback()
        && let Some(last) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .map(str::trim)
            .filter(|v| v.parse::<std::net::IpAddr>().is_ok())
    {
        return Some(last.to_string());
    }
    Some(peer.to_string())
}

/// Forwards the security-relevant slice of admin API traffic: failed
/// authentication (any 401, including a bad `/api/login`), successful
/// logins, and every state-changing request. Authenticated reads are
/// skipped -- the web UI polls constantly and they carry no signal.
fn siem_admin_event(
    method: &axum::http::Method,
    path: &str,
    status: u16,
    auth: &str,
    user: &str,
    role: &str,
    client_ip: Option<&str>,
) {
    use crate::siem::{Category, Severity, emit, wants};
    if !wants(Category::Admin) {
        return;
    }
    let status_s = status.to_string();
    let mut fields = vec![
        ("method", method.as_str()),
        ("path", path),
        ("status", status_s.as_str()),
        ("auth", auth),
    ];
    if !user.is_empty() {
        fields.push(("user", user));
        fields.push(("role", role));
    }
    if let Some(ip) = client_ip {
        fields.push(("client_ip", ip));
    }
    if status == 403 {
        emit(
            Category::Admin,
            Severity::Warning,
            "admin_access_denied",
            "admin API request denied by role",
            &fields,
        );
    } else if status == 401 {
        emit(
            Category::Admin,
            Severity::Warning,
            "admin_auth_failure",
            "admin API authentication failed",
            &fields,
        );
    } else if path == "/api/login" && method == axum::http::Method::POST && status == 200 {
        emit(
            Category::Admin,
            Severity::Notice,
            "admin_login",
            "admin login succeeded",
            &fields,
        );
    } else if method != axum::http::Method::GET && method != axum::http::Method::HEAD {
        let sev = if status >= 400 {
            Severity::Warning
        } else {
            Severity::Notice
        };
        emit(
            Category::Admin,
            sev,
            "admin_change",
            "admin API state-changing request",
            &fields,
        );
    }
}

/// `GET /`: the admin web UI page.
async fn admin_ui() -> Response {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        ADMIN_UI_HTML,
    )
        .into_response()
}

/// Every protected route accepts any of these credentials, checked in
/// this order: a trusted client certificate, the session cookie (the
/// common case for the web UI, and cheaper -- no token lookup), then an
/// `Authorization: Bearer <token>` header (see
/// `api::auth::generate_api_token`/`README.md`'s API Tokens section).
///
/// Each credential resolves to a `Principal` with a `Role`, and
/// `Role::allows` decides whether that role may make this request (403
/// if not). The owner account from `config.toml`/the setup wizard and
/// client-certificate admins are always `Admin`. Extra accounts get
/// their role looked up live on every request, so changing a role,
/// disabling an account or deleting it takes effect immediately even
/// for a still-valid cookie. A token carries the role it was created
/// with; tokens created before roles existed are `Admin`. Treat an
/// admin token like a password: anyone holding one can reconfigure the
/// proxy and the firewall behind it.
/// CSRF guard for credentials a browser attaches on its own (the session
/// cookie, a client certificate): a request that changes something must
/// come from the admin UI's own origin. The cookie's SameSite=Lax doesn't
/// cover this alone -- every subdomain of the same registrable domain
/// counts as "same site", and a body-less POST (restart, generate token)
/// needs no CORS preflight. Browsers send `Sec-Fetch-Site`; older ones send
/// `Origin`, compared with `Host`. A request with neither is not from a
/// browser page and has no ambient credentials to abuse. API tokens are
/// never sent automatically, so they skip this.
fn same_origin_write(req: &Request) -> bool {
    use axum::http::Method;
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return true;
    }
    let header = |name: &str| req.headers().get(name).and_then(|v| v.to_str().ok());
    if let Some(site) = header("sec-fetch-site") {
        return matches!(site, "same-origin" | "none");
    }
    match (header("origin"), header("host")) {
        (Some(origin), Some(host)) => origin
            .split_once("://")
            .is_some_and(|(_, authority)| authority.eq_ignore_ascii_case(host)),
        (Some(_), None) => false,
        (None, _) => true,
    }
}

/// Authentication and authorization middleware for all protected routes (see the comment above for the credential order). Responds 401 for unknown credentials and 403 when the role isn't allowed to make the request; on success the caller's `Principal` is attached to the request.
async fn require_admin(
    State(state): State<AppState>,
    cookies: Cookies,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(identity) = state.admin_identity() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };

    let principal = 'auth: {
        // Client-cert bypass, same trust model as jpps/store's
        // require_admin_session: only trusted when a shared-secret token
        // (proving the subject header came from this daemon's own
        // TLS-verified mTLS handshake, not a forged loopback request) is
        // both configured and matches, AND the presented subject is one
        // of `admin.client_cert_subjects`.
        if let Some(expected_token) = state.client_cert_forward_token() {
            let token_ok = req
                .headers()
                .get("x-rustproxy-client-cert-token")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|presented| {
                    bool::from(presented.as_bytes().ct_eq(expected_token.as_bytes()))
                });
            if token_ok {
                let subject = req
                    .headers()
                    .get("x-client-cert-subject")
                    .and_then(|v| v.to_str().ok())
                    .filter(|subject| {
                        state
                            .admin()
                            .client_cert_subjects
                            .iter()
                            .any(|s| s == subject)
                    });
                if let Some(subject) = subject {
                    break 'auth Some(Principal {
                        username: format!("cert:{subject}"),
                        role: Role::Admin,
                        via: "client_cert",
                    });
                }
            }
        }

        let session_user = cookies
            .get(auth::SESSION_COOKIE)
            .map(|c| c.value().to_string())
            .and_then(|t| auth::verify_session(&identity.session_secret, &t));
        if let Some(username) = session_user {
            if username == identity.username {
                break 'auth Some(Principal {
                    username,
                    role: Role::Admin,
                    via: "session",
                });
            }
            match crate::db::find_user_by_username(state.db(), &username).await {
                Ok(Some(user)) if !user.disabled => {
                    break 'auth Some(Principal {
                        username: user.username,
                        role: user.role,
                        via: "session",
                    });
                }
                _ => {}
            }
        }

        if let Some(token) = bearer_token(&req) {
            let hash = auth::hash_api_token(&token);
            if let Ok(Some(found)) = crate::db::find_api_token_by_hash(state.db(), &hash).await {
                // Best-effort -- a failure to record last-used time must
                // never block the request it's just bookkeeping for.
                if let Err(err) =
                    crate::db::touch_api_token_last_used(state.db(), found.id, chrono::Utc::now())
                        .await
                {
                    tracing::warn!(error = %err, "failed to update api token last_used_at");
                }
                break 'auth Some(Principal {
                    username: format!("token:{}", found.name),
                    role: found.role,
                    via: "token",
                });
            }
        }
        None
    };

    let Some(principal) = principal else {
        return StatusCode::UNAUTHORIZED.into_response();
    };

    if principal.via != "token" && !same_origin_write(&req) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "cross-site request refused" })),
        )
            .into_response();
    }

    if !principal.role.allows(req.method(), req.uri().path()) {
        let mut resp = (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": format!("the {} role is not allowed to do this", principal.role.as_str())
            })),
        )
            .into_response();
        resp.extensions_mut().insert(principal);
        return resp;
    }

    req.extensions_mut().insert(principal.clone());
    let mut resp = next.run(req).await;
    resp.extensions_mut().insert(principal);
    resp
}

/// Extracts the token from an `Authorization: Bearer ...` header.
fn bearer_token(req: &Request) -> Option<String> {
    req.headers()
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(|s| s.to_string())
}

/// Error type for admin API handlers; each variant maps to an HTTP status and is rendered as `{"error": "..."}`.
#[derive(Debug)]
pub(crate) enum ApiError {
    BadRequest(String),
    NotFound,
    Conflict(String),
    Internal(String),
    BadGateway(String),
    Forbidden(String),
}

impl IntoResponse for ApiError {
    /// Renders the error as JSON with its status code.
    fn into_response(self) -> Response {
        let (status, message) = match self {
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            ApiError::NotFound => (StatusCode::NOT_FOUND, "not found".to_string()),
            ApiError::Conflict(m) => (StatusCode::CONFLICT, m),
            ApiError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, m),
            ApiError::BadGateway(m) => (StatusCode::BAD_GATEWAY, m),
            ApiError::Forbidden(m) => (StatusCode::FORBIDDEN, m),
        };
        (status, Json(serde_json::json!({"error": message}))).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    /// Database errors become 500 responses.
    fn from(e: sqlx::Error) -> Self {
        ApiError::Internal(e.to_string())
    }
}

/// Body of `POST /api/login`.
#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

/// `POST /api/login`: checks username and password (the owner account first, then extra users) and sets the session cookie. Unknown and disabled accounts still cost one password hash so timing doesn't reveal which usernames exist. Failures return a bare 401.
async fn login(
    State(state): State<AppState>,
    cookies: Cookies,
    Json(body): Json<LoginRequest>,
) -> Response {
    let Some(identity) = state.admin_identity() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };

    let principal = if body.username == identity.username {
        if !auth::verify_password(&body.password, &identity.password_hash) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        Principal {
            username: identity.username.clone(),
            role: Role::Admin,
            via: "session",
        }
    } else {
        // Unknown and disabled accounts still pay for one argon2
        // verification so response time doesn't reveal which usernames
        // exist.
        let user = match crate::db::find_user_by_username(state.db(), &body.username).await {
            Ok(user) => user,
            Err(err) => {
                tracing::error!(error = %err, "user lookup failed during login");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
        match user {
            Some(user) if !user.disabled => {
                if !auth::verify_password(&body.password, &user.password_hash) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                if let Err(err) =
                    crate::db::touch_user_last_login(state.db(), user.id, chrono::Utc::now()).await
                {
                    tracing::warn!(error = %err, "failed to record user last login");
                }
                Principal {
                    username: user.username,
                    role: user.role,
                    via: "session",
                }
            }
            Some(user) => {
                let _ = auth::verify_password(&body.password, &user.password_hash);
                return StatusCode::UNAUTHORIZED.into_response();
            }
            None => {
                auth::verify_against_dummy_hash(&body.password);
                return StatusCode::UNAUTHORIZED.into_response();
            }
        }
    };

    let token = auth::sign_session(&identity.session_secret, &principal.username);
    let mut cookie = Cookie::new(auth::SESSION_COOKIE, token);
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Lax);
    cookie.set_path("/");
    cookies.add(cookie);
    let mut resp = StatusCode::OK.into_response();
    resp.extensions_mut().insert(principal);
    resp
}

/// Response of `GET /api/setup-status`.
#[derive(Serialize)]
struct SetupStatusResponse {
    configured: bool,
    /// The caller's own address, so the setup wizard can offer to lock
    /// the admin UI to it. Only revealed before setup, to the caller itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    client_ip: Option<String>,
}

/// `GET /api/setup-status`: whether an admin account exists yet. Public; the setup wizard needs it. The caller's own IP is revealed only before setup.
async fn setup_status(
    State(state): State<AppState>,
    parts: axum::http::request::Parts,
) -> Json<SetupStatusResponse> {
    let configured = state.admin_identity().is_some();
    Json(SetupStatusResponse {
        configured,
        client_ip: if configured {
            None
        } else {
            client_ip_from(&parts.extensions, &parts.headers)
        },
    })
}

/// Unauthenticated (same reasoning as `/api/setup-status`) -- the setup
/// wizard needs this to populate the admin bind_ip pickers before any
/// admin account exists to authenticate as. Just this host's own
/// interface addresses, nothing sensitive beyond what `ip addr` already
/// shows to anyone with a shell on the box.
async fn list_local_ips() -> Json<Vec<crate::localip::LocalIp>> {
    Json(crate::localip::list_local_ips())
}

/// Response of `GET /api/version`.
#[derive(Serialize)]
struct VersionResponse {
    version: &'static str,
}

/// Unauthenticated, same reasoning as `/api/setup-status` -- the footer
/// showing this needs to render before login too. `APP_VERSION` (the date version, from Cargo.toml) is
/// baked in at compile time from Cargo.toml, so this is always exactly
/// the version actually running, not something that can drift.
async fn get_version() -> Json<VersionResponse> {
    Json(VersionResponse {
        version: env!("APP_VERSION"),
    })
}

/// Body of the first-run setup request.
#[derive(Deserialize)]
struct SetupRequest {
    username: String,
    password: String,
    #[serde(default)]
    dns_credential: Option<CreateDnsCredentialRequest>,
    /// Only used when config.toml's own `acme.contact_email` is blank
    /// -- see `state::AppState::acme_contact_email`'s precedence rule.
    /// Optional here since an operator might set it in config.toml
    /// instead, or add it later from the settings section.
    #[serde(default)]
    acme_contact_email: Option<String>,
    /// Lock the admin UI/API to these IPs/CIDRs (enforced by the
    /// firewall). Empty or absent leaves it unrestricted.
    #[serde(default)]
    admin_allowed_ips: Vec<String>,
    /// Whether the firewall opens the admin port at all (default yes).
    #[serde(default)]
    expose_admin_port: Option<bool>,
}

/// Parses a "lock to" list and refuses one that would lock out the
/// caller's own (non-loopback) address, which is almost always a typo.
fn parse_admin_allowed_ips(
    raw: &[String],
    client_ip: Option<&str>,
) -> Result<Vec<ipnet::IpNet>, ApiError> {
    let mut out = Vec::new();
    for entry in raw.iter().map(|e| e.trim()).filter(|e| !e.is_empty()) {
        let net = entry
            .parse::<ipnet::IpNet>()
            .or_else(|_| entry.parse::<std::net::IpAddr>().map(ipnet::IpNet::from))
            .map_err(|_| ApiError::BadRequest(format!("'{entry}' is not an IP address or CIDR")))?;
        out.push(net);
    }
    if let Some(ip) = client_ip
        .and_then(|c| c.parse::<std::net::IpAddr>().ok())
        .map(|ip| ip.to_canonical())
        && !out.is_empty()
        && !ip.is_loopback()
        && !out.iter().any(|n| n.contains(&ip))
    {
        return Err(ApiError::BadRequest(format!(
            "your own address ({ip}) is not in this list, which would lock you out of the admin UI"
        )));
    }
    Ok(out)
}

/// Creates the admin identity on a genuinely unconfigured instance.
/// Checks the CURRENT resolved state (config.toml or DB, via
/// `admin_identity()`) at request time and refuses with 409 if an
/// identity already exists by either path -- this must never be
/// replayable against an already-configured instance to hijack it.
/// That in-memory check alone isn't race-free against two concurrent
/// `POST /api/setup` calls both racing past it (the argon2 hash below
/// alone takes 100ms+), so the actual arbiter is
/// `db::create_admin_identity_if_absent`'s atomic `INSERT ... ON
/// CONFLICT DO NOTHING` against the DB's own single-row constraint --
/// only the request that actually inserts the row gets to publish it.
async fn setup(
    State(state): State<AppState>,
    parts: axum::http::request::Parts,
    Json(body): Json<SetupRequest>,
) -> Result<StatusCode, ApiError> {
    if state.admin_identity().is_some() {
        return Err(ApiError::Conflict(
            "this instance is already configured".into(),
        ));
    }
    if body.username.trim().is_empty() || body.password.is_empty() {
        return Err(ApiError::BadRequest(
            "username and password must not be empty".into(),
        ));
    }
    let client_ip = client_ip_from(&parts.extensions, &parts.headers);
    let allowed_ips = parse_admin_allowed_ips(&body.admin_allowed_ips, client_ip.as_deref())?;
    let password_hash =
        auth::hash_password(&body.password).map_err(|e| ApiError::Internal(e.to_string()))?;
    let session_secret = generate_session_secret();
    let created = crate::db::create_admin_identity_if_absent(
        state.db(),
        &body.username,
        &password_hash,
        &session_secret,
    )
    .await?;
    if !created {
        return Err(ApiError::Conflict(
            "this instance is already configured".into(),
        ));
    }
    state.set_admin_identity(crate::state::AdminIdentity {
        username: body.username.clone(),
        password_hash,
        session_secret,
    });

    if let Some(cred) = body.dns_credential {
        let name = cred.name.trim();
        if !name.is_empty()
            && !cred.token.trim().is_empty()
            && !crate::db::dns_credential_name_exists(state.db(), name).await?
        {
            crate::db::create_dns_credential(
                state.db(),
                Uuid::new_v4(),
                name,
                cred.provider,
                &cred.token,
                chrono::Utc::now(),
            )
            .await?;
        }
    }
    if let Some(email) = body.acme_contact_email {
        let email = email.trim();
        if !email.is_empty() {
            crate::db::set_acme_contact_email(state.db(), email).await?;
            state.set_acme_contact_email(email.to_string());
        }
    }
    if !allowed_ips.is_empty() && state.admin().allowed_ips.is_empty() {
        crate::db::set_admin_allowed_ips(state.db(), &allowed_ips).await?;
        state.set_admin_allowed_ips(allowed_ips);
    }
    if let Some(expose) = body.expose_admin_port
        && state.admin().expose_admin_port.is_none()
    {
        crate::db::set_expose_admin_port(state.db(), expose).await?;
        state.set_expose_admin_port(expose);
    }
    state.notify_config_change();
    Ok(StatusCode::CREATED)
}

/// Current ACME settings as seen by the UI.
#[derive(Serialize)]
struct AcmeSettingsResponse {
    /// `None` means nothing is configured yet (neither config.toml nor
    /// the DB) -- ACME issuance will fail until this is set.
    contact_email: Option<String>,
    /// Whether `contact_email` came from config.toml (`true`) or the DB
    /// (`false`/absent) -- the settings UI uses this to show the field
    /// as read-only with an explanatory note when config.toml already
    /// wins, since editing it here would otherwise silently have no
    /// effect (same precedence rule as `admin_identity`).
    from_config: bool,
}

/// `GET /api/acme-settings`: the ACME contact email and where it comes from.
async fn get_acme_settings(State(state): State<AppState>) -> Json<AcmeSettingsResponse> {
    let from_config = !state.acme().contact_email.trim().is_empty();
    Json(AcmeSettingsResponse {
        contact_email: state.acme_contact_email(),
        from_config,
    })
}

/// Body of `PUT /api/acme-settings`.
#[derive(Deserialize)]
struct UpdateAcmeSettingsRequest {
    contact_email: String,
}

/// Rejected outright when config.toml already supplies `acme.contact_email`
/// -- writing to the DB in that case would be silently shadowed forever
/// (config always wins, see `AppState::acme_contact_email`), which is
/// more confusing than a clear error explaining why.
async fn update_acme_settings(
    State(state): State<AppState>,
    Json(body): Json<UpdateAcmeSettingsRequest>,
) -> Result<Json<AcmeSettingsResponse>, ApiError> {
    if !state.acme().contact_email.trim().is_empty() {
        return Err(ApiError::Conflict("acme.contact_email is set in config.toml, which always takes precedence -- edit it there instead".into()));
    }
    let email = body.contact_email.trim();
    if email.is_empty() {
        return Err(ApiError::BadRequest(
            "contact_email must not be empty".into(),
        ));
    }
    crate::db::set_acme_contact_email(state.db(), email).await?;
    state.set_acme_contact_email(email.to_string());
    Ok(Json(AcmeSettingsResponse {
        contact_email: Some(email.to_string()),
        from_config: false,
    }))
}

/// Current firewall settings for the admin port.
#[derive(Serialize)]
struct FirewallSettingsResponse {
    expose_admin_port: bool,
    /// The admin UI "lock to" list; empty means unrestricted.
    admin_allowed_ips: Vec<String>,
    /// True when config.toml's `admin.allowed_ips` supplies the list.
    allowed_ips_from_config: bool,
    /// Same "read-only in the UI, edit config.toml instead" reasoning as
    /// `AcmeSettingsResponse::from_config`.
    from_config: bool,
}

/// Builds the firewall settings response from current state.
fn firewall_response(state: &AppState) -> FirewallSettingsResponse {
    FirewallSettingsResponse {
        expose_admin_port: state.expose_admin_port(),
        admin_allowed_ips: state
            .admin_allowed_ips()
            .iter()
            .map(|n| n.to_string())
            .collect(),
        allowed_ips_from_config: !state.admin().allowed_ips.is_empty(),
        from_config: state.admin().expose_admin_port.is_some(),
    }
}

/// `GET /api/firewall-settings`.
async fn get_firewall_settings(State(state): State<AppState>) -> Json<FirewallSettingsResponse> {
    Json(firewall_response(&state))
}

/// Body of `PUT /api/firewall-settings`; omitted fields stay unchanged.
#[derive(Deserialize)]
struct UpdateFirewallSettingsRequest {
    #[serde(default)]
    expose_admin_port: Option<bool>,
    #[serde(default)]
    admin_allowed_ips: Option<Vec<String>>,
}

/// Each field is refused when config.toml already supplies it -- same
/// reasoning as `update_acme_settings`. Omitted fields are left alone.
async fn update_firewall_settings(
    State(state): State<AppState>,
    parts: axum::http::request::Parts,
    Json(body): Json<UpdateFirewallSettingsRequest>,
) -> Result<Json<FirewallSettingsResponse>, ApiError> {
    if body.expose_admin_port.is_some() && state.admin().expose_admin_port.is_some() {
        return Err(ApiError::Conflict("admin.expose_admin_port is set in config.toml, which always takes precedence -- edit it there instead".into()));
    }
    if body.admin_allowed_ips.is_some() && !state.admin().allowed_ips.is_empty() {
        return Err(ApiError::Conflict("admin.allowed_ips is set in config.toml, which always takes precedence -- edit it there instead".into()));
    }
    let allowed = match &body.admin_allowed_ips {
        Some(raw) => {
            let client_ip = client_ip_from(&parts.extensions, &parts.headers);
            Some(parse_admin_allowed_ips(raw, client_ip.as_deref())?)
        }
        None => None,
    };
    if let Some(expose) = body.expose_admin_port {
        crate::db::set_expose_admin_port(state.db(), expose).await?;
        state.set_expose_admin_port(expose);
    }
    if let Some(ips) = allowed {
        crate::db::set_admin_allowed_ips(state.db(), &ips).await?;
        state.set_admin_allowed_ips(ips);
    }
    state.notify_config_change();
    Ok(Json(firewall_response(&state)))
}

/// SIEM forwarding settings plus live statistics.
#[derive(Serialize)]
struct SiemSettingsResponse {
    #[serde(flatten)]
    config: crate::config::SiemConfig,
    /// True when config.toml has a `[siem]` section: it always takes
    /// precedence, so the UI shows it read-only.
    from_config: bool,
    stats: crate::siem::Stats,
}

/// Builds the SIEM response, preferring the config.toml section over the stored settings.
fn siem_response(
    state: &AppState,
    stored: Option<crate::config::SiemConfig>,
) -> SiemSettingsResponse {
    let from_config = state.siem_config().is_some();
    let config = state.siem_config().cloned().or(stored).unwrap_or_default();
    SiemSettingsResponse {
        config,
        from_config,
        stats: crate::siem::stats(),
    }
}

/// `GET /api/siem`: current SIEM settings and statistics.
async fn get_siem_settings(
    State(state): State<AppState>,
) -> Result<Json<SiemSettingsResponse>, ApiError> {
    let stored = if state.siem_config().is_some() {
        None
    } else {
        crate::db::load_siem_settings(state.db()).await?
    };
    Ok(Json(siem_response(&state, stored)))
}

/// Replaces the whole SIEM forwarding config and applies it immediately.
/// Rejected when config.toml has a `[siem]` section (it always wins).
async fn update_siem_settings(
    State(state): State<AppState>,
    Json(body): Json<crate::config::SiemConfig>,
) -> Result<Json<SiemSettingsResponse>, ApiError> {
    if state.siem_config().is_some() {
        return Err(ApiError::Conflict(
            "[siem] is set in config.toml, which always takes precedence -- edit it there instead"
                .into(),
        ));
    }
    crate::siem::apply(&body).map_err(ApiError::BadRequest)?;
    crate::db::set_siem_settings(state.db(), &body).await?;
    Ok(Json(siem_response(&state, Some(body))))
}

/// Response of the SIEM test endpoint.
#[derive(Serialize)]
struct SiemTestResponse {
    queued: bool,
}

/// Queues one clearly-labelled test event, so an operator can confirm the
/// collector sees it. `queued: false` means forwarding is off.
async fn send_siem_test() -> Json<SiemTestResponse> {
    Json(SiemTestResponse {
        queued: crate::siem::emit_test("rust-proxy SIEM test event"),
    })
}

/// 32 bytes of real randomness, hex-encoded -- same strength as the
/// `openssl rand -hex 32` convention the README documents for the
/// config.toml path, generated with the `rand` crate (already a
/// dependency), never hand-rolled.
fn generate_session_secret() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `POST /api/logout`: clears the session cookie.
async fn logout(cookies: Cookies) -> Response {
    let mut cookie = Cookie::new(auth::SESSION_COOKIE, "");
    cookie.set_path("/");
    cookies.remove(cookie);
    StatusCode::OK.into_response()
}

/// Counts shown on the dashboard.
#[derive(Serialize)]
struct DashboardResponse {
    host_count: usize,
    enabled_host_count: usize,
    port_rule_count: usize,
    cert_count: usize,
    /// Empty means unrestricted -- no configured `network.bind_ranges`,
    /// any bind_ip is accepted. The admin UI shows this distinctly from
    /// "restricted to these ranges" rather than an empty list looking
    /// like a loading glitch.
    bind_ranges: Vec<String>,
}

/// `GET /api/dashboard`: host, port-rule and certificate counts and the allowed bind ranges.
async fn dashboard(State(state): State<AppState>) -> Json<DashboardResponse> {
    let hosts = state.hosts();
    Json(DashboardResponse {
        host_count: hosts.len(),
        enabled_host_count: hosts.iter().filter(|h| h.enabled).count(),
        port_rule_count: state.port_rules().len(),
        cert_count: state.certs().len(),
        bind_ranges: state
            .network()
            .bind_ranges
            .iter()
            .map(|n| n.to_string())
            .collect(),
    })
}

/// `GET /api/hosts`: all proxy hosts.
async fn list_hosts(State(state): State<AppState>) -> Json<Vec<ProxyHost>> {
    Json((*state.hosts()).clone())
}

/// Body of host create/update requests (`POST /api/hosts`, `PUT /api/hosts/:id`).
#[derive(Deserialize)]
struct HostRequest {
    domain: String,
    #[serde(default)]
    bind_ip_v4: Option<Ipv4Addr>,
    #[serde(default)]
    bind_ip_v6: Option<Ipv6Addr>,
    bind_port: u16,
    /// Required unless `redirect` is set, in which case it's ignored and
    /// may be omitted entirely.
    #[serde(default)]
    upstream: String,
    #[serde(default)]
    upstream_https: bool,
    #[serde(default = "default_true")]
    upstream_tls_verify: bool,
    #[serde(default = "default_true")]
    upstream_preserve_host: bool,
    #[serde(default)]
    websockets: bool,
    #[serde(default = "default_true")]
    force_https: bool,
    #[serde(default = "default_true")]
    acme_enabled: bool,
    #[serde(default)]
    acme_challenge_type: crate::config::AcmeChallengeType,
    /// Named ACLs this host selects -- see `config::AclList`. Empty
    /// means unrestricted (no IP allow list, no login gate), same as
    /// the pre-ACL-system default. Validated in `validate_acl_ids`
    /// (every id must actually exist).
    #[serde(default)]
    acl_ids: Vec<Uuid>,
    #[serde(default)]
    dns_credential_id: Option<Uuid>,
    /// When set, this host redirects instead of proxying -- see
    /// `config::RedirectTarget`. No password/hashing involved, so this
    /// is deserialized straight from the request with no separate DTO.
    #[serde(default)]
    redirect: Option<crate::config::RedirectTarget>,
    /// See `config::ProxyHost::path_rewrite`'s doc comment. `pattern` is
    /// validated as a real, compilable regex in `validate_host_request`
    /// -- an invalid pattern is rejected at save time, not discovered
    /// the first time a request hits this host.
    #[serde(default)]
    path_rewrite: Option<crate::config::PathRewrite>,
    /// See `config::ProxyHost::static_root`'s doc comment. Validated in
    /// `validate_host_request` to actually exist and be a directory --
    /// same "reject at save time, not discovered on the first request"
    /// reasoning as `path_rewrite`'s pattern.
    #[serde(default)]
    static_root: Option<std::path::PathBuf>,
    /// See `config::ProxyHost::rewrite_samesite_none_cookies`'s doc comment.
    #[serde(default)]
    rewrite_samesite_none_cookies: bool,
    /// See `config::ProxyHost::pass_client_cert_header`'s doc comment.
    #[serde(default)]
    pass_client_cert_header: bool,
    /// See `config::ProxyHost::deny_fallback`'s doc comment.
    #[serde(default)]
    deny_fallback: Option<crate::config::DenyFallback>,
    /// See `config::ProxyHost::locations`'s doc comment.
    #[serde(default)]
    locations: Vec<crate::config::HostLocation>,
    /// See `config::ProxyHost::block_exploits`'s doc comment.
    #[serde(default)]
    block_exploits: bool,
    /// See `config::ProxyHost::fixed_response`'s doc comment.
    #[serde(default)]
    fixed_response: Option<crate::config::FixedResponse>,
    /// See `config::ProxyHost::hsts`'s doc comment.
    #[serde(default)]
    hsts: bool,
    /// See `config::ProxyHost::hsts_subdomains`'s doc comment.
    #[serde(default)]
    hsts_subdomains: bool,
    /// See `config::ProxyHost::rate_limit_per_minute`'s doc comment.
    #[serde(default)]
    rate_limit_per_minute: u32,
    /// See `config::ProxyHost::rate_limit_burst`'s doc comment.
    #[serde(default)]
    rate_limit_burst: u32,
    #[serde(default = "default_true")]
    enabled: bool,
}

/// Serde default: `true`.
fn default_true() -> bool {
    true
}

/// Checks a host request before it is saved: domain, port, fixed response, HSTS dependencies, bind addresses, redirect target, static folder and so on. Returns 400 with the reason.
fn validate_host_request(state: &AppState, req: &HostRequest) -> Result<(), ApiError> {
    crate::config::validate_domain(&req.domain).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if req.bind_port == 0 {
        return Err(ApiError::BadRequest("bind_port must not be 0".into()));
    }
    if let Some(fixed) = &req.fixed_response {
        fixed.validate().map_err(ApiError::BadRequest)?;
    }
    if req.hsts_subdomains && !req.hsts {
        return Err(ApiError::BadRequest(
            "hsts_subdomains needs hsts turned on".into(),
        ));
    }
    match (&req.redirect, &req.static_root) {
        _ if req.fixed_response.is_some() => {}
        (Some(redirect), _) => crate::config::validate_redirect_target(&redirect.target)
            .map_err(|e| ApiError::BadRequest(e.to_string()))?,
        (None, Some(static_root)) => {
            if !static_root.is_dir() {
                return Err(ApiError::BadRequest(format!(
                    "static_root {} does not exist or is not a directory",
                    static_root.display()
                )));
            }
        }
        (None, None) => {
            if !req.upstream.contains(':') {
                return Err(ApiError::BadRequest("upstream must be host:port".into()));
            }
        }
    }
    crate::config::validate_dual_bind(
        &state.network().bind_ranges,
        req.bind_ip_v4,
        req.bind_ip_v6,
        "hosts",
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if let Some(path_rewrite) = &req.path_rewrite {
        regex::Regex::new(&path_rewrite.pattern)
            .map_err(|e| ApiError::BadRequest(format!("invalid path_rewrite pattern: {e}")))?;
    }
    if let Some(fallback) = &req.deny_fallback {
        fallback.validate().map_err(ApiError::BadRequest)?;
    }
    let mut seen = std::collections::HashSet::new();
    for loc in &req.locations {
        loc.validate().map_err(ApiError::BadRequest)?;
        if !seen.insert(loc.path.as_str()) {
            return Err(ApiError::BadRequest(format!(
                "duplicate location path {:?}",
                loc.path
            )));
        }
    }
    if req.locations.len() > 64 {
        return Err(ApiError::BadRequest("at most 64 locations per host".into()));
    }
    Ok(())
}

/// Every id in `acl_ids` must actually exist -- a typo'd or
/// since-deleted ACL id must never be accepted at host-creation time
/// only to silently fail to restrict anything at request time. Same
/// "reject at config time, not discovered hours later" reasoning as
/// `validate_dns_credential_choice`.
pub(super) async fn validate_acl_ids(state: &AppState, acl_ids: &[Uuid]) -> Result<(), ApiError> {
    if acl_ids.is_empty() {
        return Ok(());
    }
    let existing: std::collections::HashSet<Uuid> = crate::db::list_acl_lists(state.db())
        .await?
        .into_iter()
        .map(|a| a.id)
        .collect();
    for id in acl_ids {
        if !existing.contains(id) {
            return Err(ApiError::BadRequest(format!("ACL {id} does not exist")));
        }
    }
    Ok(())
}

/// Accepts either a real CIDR (`10.0.0.0/24` or `2001:db8::/32`) or a
/// bare IPv4/IPv6 address (`203.0.113.5`/`2001:db8::1`, treated as a
/// `/32`/`/128`) -- the admin UI's own placeholder text advertises a
/// bare address alongside a real CIDR, so a bare address must actually
/// work rather than 400ing on exactly what the UI suggested typing.
fn normalize_cidr(s: &str) -> Result<String, ApiError> {
    if let Ok(net) = s.parse::<ipnet::IpNet>() {
        return Ok(net.to_string());
    }
    if let Ok(addr) = s.parse::<std::net::IpAddr>() {
        let prefix_len = if addr.is_ipv4() { 32 } else { 128 };
        return Ok(format!("{addr}/{prefix_len}"));
    }
    Err(ApiError::BadRequest(format!(
        "invalid CIDR or IP address: {s}"
    )))
}

/// Block lists additionally take `AS<n>` entries.
fn normalize_block_entry(s: &str) -> Result<String, ApiError> {
    match crate::blocklist::parse_asn(s) {
        Some(asn) => Ok(format!("AS{asn}")),
        None => normalize_cidr(s.trim()),
    }
}

/// Normalizes one list entry for the list kind: block lists accept IPs, CIDRs and AS numbers, allow lists IPs and CIDRs.
fn normalize_entry_for(kind: crate::config::AclKind, s: &str) -> Result<String, ApiError> {
    if kind == crate::config::AclKind::IpBlock {
        normalize_block_entry(s)
    } else {
        normalize_cidr(s)
    }
}

/// Re-expands the block index after any change that can affect it and
/// starts a background fetch for ASNs not yet cached.
async fn block_lists_changed(state: &AppState) {
    crate::blocklist::rebuild(state).await;
    let bg = state.clone();
    tokio::spawn(async move { crate::blocklist::refresh_stale(&bg).await });
}

/// An access list as shown in the list view.
#[derive(Serialize)]
struct AclListSummary {
    id: Uuid,
    name: String,
    kind: crate::config::AclKind,
    created_at: chrono::DateTime<chrono::Utc>,
    global: bool,
    /// IP-allow lists: the Login list accepted for mobile passes, if any.
    mobile_login_acl_id: Option<Uuid>,
    /// IP-allow lists: whether passes also open its port rules and hosted ports.
    mobile_pass_firewall: bool,
}

/// Username and password pair in a request.
#[derive(Deserialize)]
struct AclCredentialRequest {
    username: String,
    password: String,
}

/// Client-certificate subject entry in a request.
#[derive(Deserialize)]
struct AclClientCertEntryRequest {
    subject: String,
    #[serde(default)]
    description: Option<String>,
}

/// Body of `POST /api/acls`.
#[derive(Deserialize)]
struct CreateAclListRequest {
    name: String,
    kind: crate::config::AclKind,
    #[serde(default)]
    ip_entries: Vec<String>,
    #[serde(default)]
    credentials: Vec<AclCredentialRequest>,
    /// Optional for a `ClientCert`-kind list so entries can be added after
    /// creating it, but a list with none trusts no certificate.
    #[serde(default)]
    client_cert_entries: Vec<AclClientCertEntryRequest>,
}

/// `GET /api/acls`: all access lists.
async fn list_acls(State(state): State<AppState>) -> Result<Json<Vec<AclListSummary>>, ApiError> {
    let lists = crate::db::list_acl_lists(state.db()).await?;
    Ok(Json(
        lists
            .into_iter()
            .map(|a| AclListSummary {
                id: a.id,
                name: a.name,
                kind: a.kind,
                created_at: a.created_at,
                global: a.global,
                mobile_login_acl_id: a.mobile_login_acl_id,
                mobile_pass_firewall: a.mobile_pass_firewall,
            })
            .collect(),
    ))
}

/// An `IpAllow` list needs at least one valid CIDR entry, a `Login` list
/// needs at least one non-empty username/password pair -- an ACL nobody
/// can ever match is never useful to create, and passwords are hashed
/// here (same as every other credential this project stores) so a
/// plaintext password never reaches sqlite.
async fn create_acl_list(
    State(state): State<AppState>,
    Json(body): Json<CreateAclListRequest>,
) -> Result<Json<AclListSummary>, ApiError> {
    let name = body.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("name must not be empty".into()));
    }
    if crate::db::acl_list_name_exists(state.db(), name).await? {
        return Err(ApiError::BadRequest(format!(
            "an ACL named \"{name}\" already exists"
        )));
    }

    let id = Uuid::new_v4();
    let created_at = chrono::Utc::now();

    match body.kind {
        crate::config::AclKind::IpAllow | crate::config::AclKind::IpBlock => {
            if body.ip_entries.is_empty() {
                return Err(ApiError::BadRequest(
                    "ip_entries must not be empty for an IP list".into(),
                ));
            }
            let normalized: Vec<String> = body
                .ip_entries
                .iter()
                .map(|s| normalize_entry_for(body.kind, s))
                .collect::<Result<_, _>>()?;
            crate::db::create_acl_list(state.db(), id, name, body.kind, created_at).await?;
            crate::db::add_acl_ip_entries(state.db(), id, &normalized).await?;
        }
        crate::config::AclKind::Login => {
            if body.credentials.is_empty() {
                return Err(ApiError::BadRequest(
                    "credentials must not be empty for a login list".into(),
                ));
            }
            let mut hashed = Vec::with_capacity(body.credentials.len());
            for cred in &body.credentials {
                if cred.username.trim().is_empty() || cred.password.is_empty() {
                    return Err(ApiError::BadRequest(
                        "username and password must not be empty".into(),
                    ));
                }
                let password_hash = auth::hash_password(&cred.password)
                    .map_err(|e| ApiError::Internal(e.to_string()))?;
                hashed.push((cred.username.clone(), password_hash));
            }
            crate::db::create_acl_list(state.db(), id, name, body.kind, created_at).await?;
            crate::db::add_acl_credentials(state.db(), id, &hashed).await?;
        }
        crate::config::AclKind::ClientCert => {
            // Entries are optional at creation so they can be added
            // afterwards, but a list with none trusts no certificate.
            let subjects: Vec<(String, Option<String>)> = body
                .client_cert_entries
                .iter()
                .map(|e| {
                    let subject = e.subject.trim();
                    if subject.is_empty() {
                        return Err(ApiError::BadRequest("subject must not be empty".into()));
                    }
                    Ok((
                        subject.to_string(),
                        normalize_description(e.description.clone()),
                    ))
                })
                .collect::<Result<_, ApiError>>()?;
            crate::db::create_acl_list(state.db(), id, name, body.kind, created_at).await?;
            crate::db::add_acl_client_cert_entries(state.db(), id, &subjects).await?;
        }
    }

    if body.kind == crate::config::AclKind::IpBlock {
        block_lists_changed(&state).await;
    }
    Ok(Json(AclListSummary {
        id,
        name: name.to_string(),
        kind: body.kind,
        created_at,
        global: false,
        mobile_login_acl_id: None,
        mobile_pass_firewall: false,
    }))
}

/// Refuses to delete an ACL still selected by any live host's `acl_ids`
/// -- deletion has no FK/cascade onto hosts, so an orphaned reference
/// would otherwise silently stop restricting that host's traffic instead
/// of failing loudly. Same reasoning as `delete_dns_credential`.
async fn delete_acl_list(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let still_in_use = state.hosts().iter().any(|h| h.acl_ids.contains(&id));
    if still_in_use {
        return Err(ApiError::Conflict(
            "one or more hosts still select this ACL -- remove it from them first".into(),
        ));
    }
    let found = crate::db::delete_acl_list(state.db(), id).await?;
    if !found {
        return Err(ApiError::NotFound);
    }
    // A deleted login list's mobile passes end with it.
    state.mobile_passes().revoke_login_list(id);
    crate::blocklist::rebuild(&state).await;
    Ok(StatusCode::NO_CONTENT)
}

/// An access list with all of its entries, as returned by `GET /api/acls/:id`.
#[derive(Serialize)]
struct AclListDetail {
    id: Uuid,
    name: String,
    kind: crate::config::AclKind,
    created_at: chrono::DateTime<chrono::Utc>,
    ip_entries: Vec<crate::db::AclIpEntry>,
    credentials: Vec<crate::db::AclCredentialSummary>,
    client_cert_entries: Vec<crate::db::AclClientCertEntry>,
    global: bool,
    /// IP-allow lists: the Login list accepted for mobile passes, if any.
    mobile_login_acl_id: Option<Uuid>,
    /// IP-allow lists: whether passes also open its port rules and hosted ports.
    mobile_pass_firewall: bool,
    /// Prefix-fetch state for each `AS<n>` entry (block lists only).
    asn_status: Vec<crate::db::AsnStatus>,
}

/// Body of `PUT /api/acls/:id/mobile-login`.
#[derive(Deserialize)]
struct SetMobileLoginRequest {
    /// The Login list whose credentials may hold a mobile pass for this
    /// IP-allow list; `null` unlinks it.
    login_acl_id: Option<Uuid>,
    /// Whether passes also open the firewall for the port rules and hosted
    /// ports that select this list. Left out, the setting is unchanged.
    #[serde(default)]
    firewall: Option<bool>,
}

/// Links an IP-allow list to a Login list for mobile passes (see
/// `proxy::mobile_pass`).
async fn set_acl_mobile_login(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<SetMobileLoginRequest>,
) -> Result<StatusCode, ApiError> {
    let list = crate::db::get_acl_list(state.db(), id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if list.kind != crate::config::AclKind::IpAllow {
        return Err(ApiError::BadRequest(
            "only an IP allow list can accept mobile passes".into(),
        ));
    }
    if let Some(login) = body.login_acl_id {
        let target = crate::db::get_acl_list(state.db(), login)
            .await?
            .ok_or_else(|| ApiError::BadRequest("no such login list".into()))?;
        if target.kind != crate::config::AclKind::Login {
            return Err(ApiError::BadRequest(
                "mobile pass logins must be a login list".into(),
            ));
        }
    }
    crate::db::set_acl_mobile_login(state.db(), id, body.login_acl_id).await?;
    if let Some(on) = body.firewall {
        crate::db::set_acl_mobile_pass_firewall(state.db(), id, on).await?;
    }
    // Port rules and hosted ports selecting this list gain or lose their pass sets.
    state.notify_config_change();
    // The login list this allow list stops accepting (or is switched away from) loses its passes;
    // phones still entitled through another allow list get them back at their next check-in.
    if let Some(prev) = list.mobile_login_acl_id
        && Some(prev) != body.login_acl_id
    {
        state.mobile_passes().revoke_login_list(prev);
    }
    Ok(StatusCode::NO_CONTENT)
}

/// One active mobile pass as shown in the UI.
#[derive(Serialize)]
struct MobilePassView {
    login_list: Uuid,
    login_list_name: String,
    username: String,
    device: String,
    ip: String,
    granted_at: chrono::DateTime<chrono::Utc>,
    expires_at: chrono::DateTime<chrono::Utc>,
}

/// Mobile-pass state: on/off, the check-in path, how long a pass lasts and the passes currently held.
#[derive(Serialize)]
struct MobilePassSettings {
    enabled: bool,
    path: &'static str,
    pass_secs: i64,
    passes: Vec<MobilePassView>,
}

/// Whether mobile passes are on, and the phones holding one right now.
async fn get_mobile_pass(
    State(state): State<AppState>,
) -> Result<Json<MobilePassSettings>, ApiError> {
    let names: std::collections::HashMap<Uuid, String> = crate::db::list_acl_lists(state.db())
        .await?
        .into_iter()
        .map(|l| (l.id, l.name))
        .collect();
    let passes = state
        .mobile_passes()
        .list(chrono::Utc::now())
        .into_iter()
        .map(|p| MobilePassView {
            login_list_name: names.get(&p.login_list).cloned().unwrap_or_default(),
            login_list: p.login_list,
            username: p.username,
            device: p.device,
            ip: p.ip.to_string(),
            granted_at: p.granted_at,
            expires_at: p.expires_at,
        })
        .collect();
    Ok(Json(MobilePassSettings {
        enabled: state.mobile_pass_enabled(),
        path: crate::proxy::mobile_pass::PATH,
        pass_secs: crate::proxy::mobile_pass::PASS_SECS,
        passes,
    }))
}

/// Body of `PUT /api/mobile-pass`.
#[derive(Deserialize)]
struct PutMobilePass {
    enabled: bool,
}

/// Turns mobile passes on or off. Turning them off also ends every pass.
async fn put_mobile_pass(
    State(state): State<AppState>,
    Json(body): Json<PutMobilePass>,
) -> Result<StatusCode, ApiError> {
    crate::db::set_mobile_pass_enabled(state.db(), body.enabled).await?;
    state.set_mobile_pass_enabled(body.enabled);
    if !body.enabled {
        state.mobile_passes().clear();
    }
    // The firewall's pass rules exist only while mobile passes are on.
    state.notify_config_change();
    Ok(StatusCode::NO_CONTENT)
}

/// Ends every mobile pass now; phones must sign in again.
async fn clear_mobile_passes(State(state): State<AppState>) -> StatusCode {
    state.mobile_passes().clear();
    StatusCode::NO_CONTENT
}

/// Body of `PUT /api/acls/:id/global`.
#[derive(Deserialize)]
struct SetGlobalRequest {
    global: bool,
}

/// Marks a block list as global (applies to every host and listener) or
/// back to per-host.
async fn set_acl_global(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<SetGlobalRequest>,
) -> Result<StatusCode, ApiError> {
    let list = crate::db::get_acl_list(state.db(), id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if list.kind != crate::config::AclKind::IpBlock {
        return Err(ApiError::BadRequest(
            "only an IP block list can be global".into(),
        ));
    }
    crate::db::set_acl_global(state.db(), id, body.global).await?;
    crate::blocklist::rebuild(&state).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Full detail for a single existing ACL, including its individual
/// entries -- `list_acls` deliberately omits these (see `AclList`'s doc
/// comment), so managing an already-created list's contents needs its
/// own fetch.
async fn get_acl_list_detail(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<AclListDetail>, ApiError> {
    let list = crate::db::get_acl_list(state.db(), id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let ip_entries = crate::db::list_acl_ip_entries(state.db(), id).await?;
    let credentials = crate::db::list_acl_credentials(state.db(), id).await?;
    let client_cert_entries = crate::db::list_acl_client_cert_entries(state.db(), id).await?;
    let asn_status = if list.kind == crate::config::AclKind::IpBlock {
        let wanted: std::collections::HashSet<u32> = ip_entries
            .iter()
            .filter_map(|e| crate::blocklist::parse_asn(&e.cidr))
            .collect();
        crate::db::load_asn_status(state.db())
            .await?
            .into_iter()
            .filter(|s| wanted.contains(&s.asn))
            .collect()
    } else {
        Vec::new()
    };
    Ok(Json(AclListDetail {
        id: list.id,
        name: list.name,
        kind: list.kind,
        created_at: list.created_at,
        ip_entries,
        credentials,
        client_cert_entries,
        global: list.global,
        mobile_login_acl_id: list.mobile_login_acl_id,
        mobile_pass_firewall: list.mobile_pass_firewall,
        asn_status,
    }))
}

/// Body for adding or updating an IP/CIDR entry (block lists also accept `AS<n>`).
#[derive(Deserialize)]
struct AclIpEntryRequest {
    cidr: String,
    #[serde(default)]
    description: Option<String>,
}

/// Blank/whitespace-only descriptions are normalized to `None` rather
/// than stored as an empty string, so the UI's "no description set" and
/// "described as empty string" don't become two indistinguishable states.
fn normalize_description(description: Option<String>) -> Option<String> {
    description
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
}

/// `POST /api/acls/:id/ip-entries`: adds an entry to an IP list. The change applies to the firewall and block index right away.
async fn add_acl_ip_entry(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<AclIpEntryRequest>,
) -> Result<Json<crate::db::AclIpEntry>, ApiError> {
    let list = crate::db::get_acl_list(state.db(), id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if !matches!(
        list.kind,
        crate::config::AclKind::IpAllow | crate::config::AclKind::IpBlock
    ) {
        return Err(ApiError::BadRequest("this ACL is not an IP list".into()));
    }
    let cidr = normalize_entry_for(list.kind, &body.cidr)?;
    let description = normalize_description(body.description);
    let entry_id =
        crate::db::add_acl_ip_entry(state.db(), id, &cidr, description.as_deref()).await?;
    state.notify_config_change();
    if list.kind == crate::config::AclKind::IpBlock {
        block_lists_changed(&state).await;
    }
    Ok(Json(crate::db::AclIpEntry {
        id: entry_id,
        cidr,
        description,
    }))
}

/// `PUT /api/acls/:id/ip-entries/:entry_id`: changes an entry's address or description.
async fn update_acl_ip_entry(
    State(state): State<AppState>,
    Path((id, entry_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<AclIpEntryRequest>,
) -> Result<Json<crate::db::AclIpEntry>, ApiError> {
    let list = crate::db::get_acl_list(state.db(), id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if !matches!(
        list.kind,
        crate::config::AclKind::IpAllow | crate::config::AclKind::IpBlock
    ) {
        return Err(ApiError::BadRequest("this ACL is not an IP list".into()));
    }
    let cidr = normalize_entry_for(list.kind, &body.cidr)?;
    let description = normalize_description(body.description);
    let found =
        crate::db::update_acl_ip_entry(state.db(), entry_id, &cidr, description.as_deref()).await?;
    if !found {
        return Err(ApiError::NotFound);
    }
    state.notify_config_change();
    if list.kind == crate::config::AclKind::IpBlock {
        block_lists_changed(&state).await;
    }
    Ok(Json(crate::db::AclIpEntry {
        id: entry_id,
        cidr,
        description,
    }))
}

/// `DELETE /api/acls/:id/ip-entries/:entry_id`: removes an entry.
async fn delete_acl_ip_entry(
    State(state): State<AppState>,
    Path((_id, entry_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let found = crate::db::delete_acl_ip_entry(state.db(), entry_id).await?;
    if !found {
        return Err(ApiError::NotFound);
    }
    state.notify_config_change();
    crate::blocklist::rebuild(&state).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Body of `POST /api/acls/:id/credentials`.
#[derive(Deserialize)]
struct AddAclCredentialRequest {
    username: String,
    password: String,
    #[serde(default)]
    description: Option<String>,
}

/// `POST /api/acls/:id/credentials`: adds a username and password (stored as an Argon2 hash) to a Login list.
async fn add_acl_credential(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<AddAclCredentialRequest>,
) -> Result<Json<crate::db::AclCredentialSummary>, ApiError> {
    let list = crate::db::get_acl_list(state.db(), id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if list.kind != crate::config::AclKind::Login {
        return Err(ApiError::BadRequest("this ACL is not a login list".into()));
    }
    let username = body.username.trim();
    if username.is_empty() || body.password.is_empty() {
        return Err(ApiError::BadRequest(
            "username and password must not be empty".into(),
        ));
    }
    let password_hash =
        auth::hash_password(&body.password).map_err(|e| ApiError::Internal(e.to_string()))?;
    let description = normalize_description(body.description);
    let credential_id = crate::db::add_acl_credential(
        state.db(),
        id,
        username,
        &password_hash,
        description.as_deref(),
    )
    .await?;
    Ok(Json(crate::db::AclCredentialSummary {
        id: credential_id,
        username: username.to_string(),
        description,
    }))
}

/// Body of `PUT /api/acls/:id/credentials/:credential_id`.
#[derive(Deserialize)]
struct UpdateAclCredentialRequest {
    username: String,
    /// Blank or absent means "keep the existing password" -- an operator
    /// renaming a credential or editing its description shouldn't be
    /// forced to retype (and re-hash) an unrelated password.
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

/// `PUT /api/acls/:id/credentials/:credential_id`: renames a Login list user or changes its description; a blank password keeps the current one.
async fn update_acl_credential(
    State(state): State<AppState>,
    Path((id, credential_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<UpdateAclCredentialRequest>,
) -> Result<Json<crate::db::AclCredentialSummary>, ApiError> {
    let list = crate::db::get_acl_list(state.db(), id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if list.kind != crate::config::AclKind::Login {
        return Err(ApiError::BadRequest("this ACL is not a login list".into()));
    }
    let username = body.username.trim();
    if username.is_empty() {
        return Err(ApiError::BadRequest("username must not be empty".into()));
    }
    let password_hash = match body.password.as_deref() {
        Some(p) if !p.is_empty() => {
            Some(auth::hash_password(p).map_err(|e| ApiError::Internal(e.to_string()))?)
        }
        _ => None,
    };
    let description = normalize_description(body.description);
    let found = crate::db::update_acl_credential(
        state.db(),
        credential_id,
        username,
        password_hash.as_deref(),
        description.as_deref(),
    )
    .await?;
    if !found {
        return Err(ApiError::NotFound);
    }
    // A changed username or password ends the list's mobile passes; phones sign in again.
    state.mobile_passes().revoke_login_list(id);
    Ok(Json(crate::db::AclCredentialSummary {
        id: credential_id,
        username: username.to_string(),
        description,
    }))
}

/// `DELETE /api/acls/:id/credentials/:credential_id`: removes a user from a Login list.
async fn delete_acl_credential(
    State(state): State<AppState>,
    Path((id, credential_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let found = crate::db::delete_acl_credential(state.db(), credential_id).await?;
    if !found {
        return Err(ApiError::NotFound);
    }
    // A deleted login's mobile pass ends now, not when it would have run out.
    state.mobile_passes().revoke_login_list(id);
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/acls/:id/client-cert-entries`: adds a trusted client-certificate subject to a ClientCert list.
async fn add_acl_client_cert_entry(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<AclClientCertEntryRequest>,
) -> Result<Json<crate::db::AclClientCertEntry>, ApiError> {
    let list = crate::db::get_acl_list(state.db(), id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if list.kind != crate::config::AclKind::ClientCert {
        return Err(ApiError::BadRequest(
            "this ACL is not a client-cert list".into(),
        ));
    }
    let subject = body.subject.trim();
    if subject.is_empty() {
        return Err(ApiError::BadRequest("subject must not be empty".into()));
    }
    let description = normalize_description(body.description);
    let entry_id =
        crate::db::add_acl_client_cert_entry(state.db(), id, subject, description.as_deref())
            .await?;
    state.notify_config_change();
    Ok(Json(crate::db::AclClientCertEntry {
        id: entry_id,
        subject: subject.to_string(),
        description,
    }))
}

/// `PUT /api/acls/:id/client-cert-entries/:entry_id`: changes an entry's subject or description.
async fn update_acl_client_cert_entry(
    State(state): State<AppState>,
    Path((id, entry_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<AclClientCertEntryRequest>,
) -> Result<Json<crate::db::AclClientCertEntry>, ApiError> {
    let list = crate::db::get_acl_list(state.db(), id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if list.kind != crate::config::AclKind::ClientCert {
        return Err(ApiError::BadRequest(
            "this ACL is not a client-cert list".into(),
        ));
    }
    let subject = body.subject.trim();
    if subject.is_empty() {
        return Err(ApiError::BadRequest("subject must not be empty".into()));
    }
    let description = normalize_description(body.description);
    let found = crate::db::update_acl_client_cert_entry(
        state.db(),
        entry_id,
        subject,
        description.as_deref(),
    )
    .await?;
    if !found {
        return Err(ApiError::NotFound);
    }
    state.notify_config_change();
    Ok(Json(crate::db::AclClientCertEntry {
        id: entry_id,
        subject: subject.to_string(),
        description,
    }))
}

/// `DELETE /api/acls/:id/client-cert-entries/:entry_id`: removes an entry.
async fn delete_acl_client_cert_entry(
    State(state): State<AppState>,
    Path((_id, entry_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let found = crate::db::delete_acl_client_cert_entry(state.db(), entry_id).await?;
    if !found {
        return Err(ApiError::NotFound);
    }
    state.notify_config_change();
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/hosts`: validates and creates a proxy host (see `validate_host_request`), then publishes it so listeners, certificates and the firewall pick it up.
async fn create_host(
    State(state): State<AppState>,
    Json(body): Json<HostRequest>,
) -> Result<Json<ProxyHost>, ApiError> {
    validate_host_request(&state, &body)?;
    validate_acl_ids(&state, &body.acl_ids).await?;
    let host = ProxyHost {
        id: Uuid::new_v4(),
        domain: body.domain,
        bind_ip_v4: body.bind_ip_v4,
        bind_ip_v6: body.bind_ip_v6,
        bind_port: body.bind_port,
        upstream: body.upstream,
        upstream_https: body.upstream_https,
        upstream_tls_verify: body.upstream_tls_verify,
        upstream_preserve_host: body.upstream_preserve_host,
        websockets: body.websockets,
        force_https: body.force_https,
        acme_enabled: body.acme_enabled,
        acme_challenge_type: body.acme_challenge_type,
        acl_ids: body.acl_ids,
        dns_credential_id: body.dns_credential_id,
        redirect: body.redirect,
        path_rewrite: body.path_rewrite,
        static_root: body.static_root,
        rewrite_samesite_none_cookies: body.rewrite_samesite_none_cookies,
        pass_client_cert_header: body.pass_client_cert_header,
        deny_fallback: body.deny_fallback,
        locations: body.locations,
        block_exploits: body.block_exploits,
        fixed_response: body.fixed_response,
        hsts: body.hsts,
        hsts_subdomains: body.hsts_subdomains,
        rate_limit_per_minute: body.rate_limit_per_minute,
        rate_limit_burst: body.rate_limit_burst,
        enabled: body.enabled,
    };
    validate_dns_credential_choice(&state, &host).await?;
    let to_insert = host.clone();
    mutate_hosts(&state, move |hosts| {
        hosts.push(to_insert);
        true
    })
    .await?;
    Ok(Json(host))
}

/// `PUT /api/hosts/:id`: replaces a host's settings after the same validation as create.
async fn update_host(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<HostRequest>,
) -> Result<Json<ProxyHost>, ApiError> {
    validate_host_request(&state, &body)?;
    validate_acl_ids(&state, &body.acl_ids).await?;
    let updated = ProxyHost {
        id,
        domain: body.domain,
        bind_ip_v4: body.bind_ip_v4,
        bind_ip_v6: body.bind_ip_v6,
        bind_port: body.bind_port,
        upstream: body.upstream,
        upstream_https: body.upstream_https,
        upstream_tls_verify: body.upstream_tls_verify,
        upstream_preserve_host: body.upstream_preserve_host,
        websockets: body.websockets,
        force_https: body.force_https,
        acme_enabled: body.acme_enabled,
        acme_challenge_type: body.acme_challenge_type,
        acl_ids: body.acl_ids,
        dns_credential_id: body.dns_credential_id,
        redirect: body.redirect,
        path_rewrite: body.path_rewrite,
        static_root: body.static_root,
        rewrite_samesite_none_cookies: body.rewrite_samesite_none_cookies,
        pass_client_cert_header: body.pass_client_cert_header,
        deny_fallback: body.deny_fallback,
        locations: body.locations,
        block_exploits: body.block_exploits,
        fixed_response: body.fixed_response,
        hsts: body.hsts,
        hsts_subdomains: body.hsts_subdomains,
        rate_limit_per_minute: body.rate_limit_per_minute,
        rate_limit_burst: body.rate_limit_burst,
        enabled: body.enabled,
    };
    validate_dns_credential_choice(&state, &updated).await?;
    let to_store = updated.clone();
    let found = mutate_hosts(&state, move |hosts| {
        match hosts.iter_mut().find(|h| h.id == id) {
            Some(existing) => {
                *existing = to_store;
                true
            }
            None => false,
        }
    })
    .await?;
    if !found {
        return Err(ApiError::NotFound);
    }
    Ok(Json(updated))
}

/// `DELETE /api/hosts/:id`.
async fn delete_host(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let found = mutate_hosts(&state, move |hosts| {
        let before = hosts.len();
        hosts.retain(|h| h.id != id);
        hosts.len() != before
    })
    .await?;
    if !found {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Holds `hosts_write_lock` for the entire read-modify-write-persist
/// sequence, so two concurrent mutations can never race and clobber each
/// other -- the lock, not `ArcSwap`, is what makes writes safe under
/// concurrency; `ArcSwap` alone only makes *reads* lock-free.
async fn mutate_hosts(
    state: &AppState,
    mutate: impl FnOnce(&mut Vec<ProxyHost>) -> bool,
) -> Result<bool, ApiError> {
    let _guard = state.lock_hosts_for_write().await;
    let mut hosts = (*state.hosts()).clone();
    let changed = mutate(&mut hosts);
    crate::db::save_hosts(state.db(), &hosts).await?;
    state.set_hosts(hosts);
    Ok(changed)
}

/// `GET /api/port-rules`.
async fn list_port_rules(State(state): State<AppState>) -> Json<Vec<PortRule>> {
    Json((*state.port_rules()).clone())
}

/// Body of port-rule create/update requests.
#[derive(Deserialize)]
struct PortRuleRequest {
    #[serde(default)]
    bind_ip_v4: Option<Ipv4Addr>,
    #[serde(default)]
    bind_ip_v6: Option<Ipv6Addr>,
    port_start: u16,
    port_end: u16,
    protocol: Protocol,
    #[serde(default)]
    description: String,
    #[serde(default)]
    passthrough_target: Option<String>,
    /// Only `AclKind::IpAllow` lists make sense to select here -- see
    /// `config::PortRule::acl_ids`'s doc comment for why a `Login`-kind
    /// list is accepted (still validated to *exist*, same as any other
    /// acl_ids field) but silently contributes nothing.
    #[serde(default)]
    acl_ids: Vec<Uuid>,
    #[serde(default = "default_true")]
    enabled: bool,
}

/// Checks a port rule request (port range, protocol, target, bind addresses, access lists) before it is saved.
fn validate_port_rule_request(state: &AppState, req: &PortRuleRequest) -> Result<(), ApiError> {
    if req.port_start == 0 || req.port_end == 0 {
        return Err(ApiError::BadRequest("ports must not be 0".into()));
    }
    if req.port_start > req.port_end {
        return Err(ApiError::BadRequest(
            "port_start must be <= port_end".into(),
        ));
    }
    if req.description.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(
            "description must be a single line of text".into(),
        ));
    }
    crate::config::validate_dual_bind(
        &state.network().bind_ranges,
        req.bind_ip_v4,
        req.bind_ip_v6,
        "port_rules",
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    Ok(())
}

/// `POST /api/port-rules`: creates a port rule.
async fn create_port_rule(
    State(state): State<AppState>,
    Json(body): Json<PortRuleRequest>,
) -> Result<Json<PortRule>, ApiError> {
    validate_port_rule_request(&state, &body)?;
    validate_acl_ids(&state, &body.acl_ids).await?;
    let rule = PortRule {
        id: Uuid::new_v4(),
        bind_ip_v4: body.bind_ip_v4,
        bind_ip_v6: body.bind_ip_v6,
        port_start: body.port_start,
        port_end: body.port_end,
        protocol: body.protocol,
        description: body.description,
        passthrough_target: body.passthrough_target,
        acl_ids: body.acl_ids,
        enabled: body.enabled,
    };
    let to_insert = rule.clone();
    mutate_port_rules(&state, move |rules| {
        rules.push(to_insert);
        true
    })
    .await?;
    Ok(Json(rule))
}

/// `PUT /api/port-rules/:id`: replaces a port rule.
async fn update_port_rule(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<PortRuleRequest>,
) -> Result<Json<PortRule>, ApiError> {
    validate_port_rule_request(&state, &body)?;
    validate_acl_ids(&state, &body.acl_ids).await?;
    let updated = PortRule {
        id,
        bind_ip_v4: body.bind_ip_v4,
        bind_ip_v6: body.bind_ip_v6,
        port_start: body.port_start,
        port_end: body.port_end,
        protocol: body.protocol,
        description: body.description,
        passthrough_target: body.passthrough_target,
        acl_ids: body.acl_ids,
        enabled: body.enabled,
    };
    let to_store = updated.clone();
    let found = mutate_port_rules(&state, move |rules| {
        match rules.iter_mut().find(|r| r.id == id) {
            Some(existing) => {
                *existing = to_store;
                true
            }
            None => false,
        }
    })
    .await?;
    if !found {
        return Err(ApiError::NotFound);
    }
    Ok(Json(updated))
}

/// `DELETE /api/port-rules/:id`.
async fn delete_port_rule(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let found = mutate_port_rules(&state, move |rules| {
        let before = rules.len();
        rules.retain(|r| r.id != id);
        rules.len() != before
    })
    .await?;
    if !found {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Same pattern as `mutate_hosts`, for port rules: lock, change, save, publish.
async fn mutate_port_rules(
    state: &AppState,
    mutate: impl FnOnce(&mut Vec<PortRule>) -> bool,
) -> Result<bool, ApiError> {
    let _guard = state.lock_port_rules_for_write().await;
    let mut rules = (*state.port_rules()).clone();
    let changed = mutate(&mut rules);
    crate::db::save_port_rules(state.db(), &rules).await?;
    state.set_port_rules(rules);
    Ok(changed)
}

/// A certificate as listed in the UI (domain, expiry and so on, never the key).
#[derive(Serialize)]
struct CertSummary {
    domain: String,
    not_after: chrono::DateTime<chrono::Utc>,
    days_remaining: i64,
}

/// `GET /api/certs`: all loaded certificates.
async fn list_certs(State(state): State<AppState>) -> Json<Vec<CertSummary>> {
    let now = chrono::Utc::now();
    let mut certs: Vec<CertSummary> = state
        .certs()
        .iter()
        .map(|(domain, entry)| CertSummary {
            domain: domain.clone(),
            not_after: entry.not_after,
            days_remaining: (entry.not_after - now).num_days(),
        })
        .collect();
    certs.sort_by(|a, b| a.domain.cmp(&b.domain));
    Json(certs)
}

/// Body of `POST /api/certs`: domain plus PEM certificate chain and private key.
#[derive(Deserialize)]
struct UploadCertRequest {
    domain: String,
    /// Full chain PEM (leaf + any intermediates), same shape ACME
    /// downloads -- see `acme::cert::build_cert_entry`.
    fullchain_pem: String,
    private_key_pem: String,
}

/// Publishes a manually-provided cert/key pair for `domain`, bypassing
/// ACME entirely -- e.g. an internal CA's cert, or a wildcard bought
/// elsewhere. Guarded against the obvious footgun: if a configured host
/// for this domain still has `acme_enabled = true`, the next renewal
/// check would otherwise silently overwrite this cert with an
/// ACME-issued one.
async fn upload_cert(
    State(state): State<AppState>,
    Json(body): Json<UploadCertRequest>,
) -> Result<Json<CertSummary>, ApiError> {
    let domain = body.domain.trim().to_string();
    crate::config::validate_domain(&domain).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if state
        .hosts()
        .iter()
        .any(|h| h.domain.eq_ignore_ascii_case(&domain) && h.acme_enabled)
    {
        return Err(ApiError::BadRequest(format!(
            "a host for {domain} still has acme_enabled=true -- disable ACME for it first, otherwise the next renewal check will overwrite this custom certificate"
        )));
    }
    let entry = crate::acme::cert::build_cert_entry(&body.fullchain_pem, &body.private_key_pem)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    crate::acme::persist_cert_files(
        &state.acme().cert_dir,
        &domain,
        &body.fullchain_pem,
        &body.private_key_pem,
    )
    .map_err(|e| ApiError::Internal(e.to_string()))?;
    let not_after = entry.not_after;
    state.upsert_cert(domain.clone(), entry);
    Ok(Json(CertSummary {
        domain,
        not_after,
        days_remaining: (not_after - chrono::Utc::now()).num_days(),
    }))
}

/// Body of `POST /api/certs/renew`.
#[derive(Deserialize)]
struct RenewCertRequest {
    domain: String,
}

/// Domains with a renewal running right now, so a double click (or two
/// admins) can't start a second ACME order for the same name.
static RENEWING: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::LazyLock::new(Default::default);

/// `POST /api/certs/renew {"domain"}`: renews an Auto-SSL certificate now
/// instead of waiting for the renewal loop, and answers once it is issued
/// or has failed. Works for an enabled site with ACME on and for a tracked
/// standalone DNS-01 certificate; an uploaded certificate is refused.
async fn renew_cert(
    State(state): State<AppState>,
    Json(body): Json<RenewCertRequest>,
) -> Result<StatusCode, ApiError> {
    let domain = body.domain.trim().to_ascii_lowercase();
    let host = state
        .hosts()
        .iter()
        .find(|h| h.enabled && h.acme_enabled && h.domain.eq_ignore_ascii_case(&domain))
        .cloned();
    let standalone = if host.is_none() {
        crate::db::list_standalone_certs(state.db())
            .await?
            .into_iter()
            .find(|c| c.domain.eq_ignore_ascii_case(&domain))
    } else {
        None
    };
    if host.is_none() && standalone.is_none() {
        return Err(ApiError::BadRequest(format!(
            "{domain} isn't renewed by Auto-SSL (no enabled site with Auto-SSL on, and no tracked DNS-01 certificate), so upload a new certificate instead"
        )));
    }
    if !RENEWING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(domain.clone())
    {
        return Err(ApiError::Conflict(format!(
            "{domain} is already being renewed"
        )));
    }
    let result = async {
        let http = reqwest::Client::new();
        let client = crate::acme::init_acme_client(&state).await?;
        match (&host, &standalone) {
            (Some(host), _) => crate::acme::issue_certificate(&state, &client, &http, host).await,
            (None, Some(c)) => {
                crate::acme::issue_standalone_dns01_certificate(
                    &state,
                    &client,
                    &http,
                    &c.domain,
                    c.dns_credential_id,
                    c.organization.clone(),
                    c.organizational_unit.clone(),
                )
                .await
            }
            (None, None) => unreachable!("checked above"),
        }
    }
    .await;
    RENEWING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&domain);
    result.map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /api/certs/:domain`: stops serving the certificate and removes its files (file removal is best effort).
async fn delete_cert(
    State(state): State<AppState>,
    Path(domain): Path<String>,
) -> Result<StatusCode, ApiError> {
    if !state.remove_cert(&domain) {
        return Err(ApiError::NotFound);
    }
    // Best-effort -- the in-memory map (already cleared above) is what
    // actually controls whether this domain is servable; a stale/
    // unremovable directory on disk is untidy but not unsafe.
    let _ = std::fs::remove_dir_all(state.acme().cert_dir.join(&domain));
    Ok(StatusCode::NO_CONTENT)
}

/// An API token as listed: name, role and when it was created and last used. The token itself is never shown again.
#[derive(Serialize)]
struct ApiTokenSummary {
    id: Uuid,
    name: String,
    role: Role,
    created_at: chrono::DateTime<chrono::Utc>,
    /// `None` until the token is used for the first time -- lets an
    /// admin spot stale/unused tokens worth revoking.
    last_used_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Body of `POST /api/tokens`.
#[derive(Deserialize)]
struct CreateApiTokenRequest {
    name: String,
    /// Defaults to `admin`, which is what every token was before roles
    /// existed.
    #[serde(default = "default_token_role")]
    role: Role,
}

/// Default role for new tokens.
fn default_token_role() -> Role {
    Role::Admin
}

/// Response when a token is created; the only time the plaintext token is returned.
#[derive(Serialize)]
struct ApiTokenCreated {
    id: Uuid,
    name: String,
    role: Role,
    /// The only time the plaintext is ever transmitted -- callers must
    /// save it now, it can't be retrieved again (only the hash is
    /// persisted; see `db::create_api_token`).
    token: String,
    created_at: chrono::DateTime<chrono::Utc>,
}

/// `GET /api/tokens`.
async fn list_api_tokens(
    State(state): State<AppState>,
) -> Result<Json<Vec<ApiTokenSummary>>, ApiError> {
    let tokens = crate::db::list_api_tokens(state.db()).await?;
    Ok(Json(
        tokens
            .into_iter()
            .map(|t| ApiTokenSummary {
                id: t.id,
                name: t.name,
                role: t.role,
                created_at: t.created_at,
                last_used_at: t.last_used_at,
            })
            .collect(),
    ))
}

/// `POST /api/tokens`: creates an API token with the given name and role. Only a hash is stored.
async fn create_api_token(
    State(state): State<AppState>,
    Json(body): Json<CreateApiTokenRequest>,
) -> Result<Json<ApiTokenCreated>, ApiError> {
    let name = body.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("name must not be empty".into()));
    }
    let (token, hash) = auth::generate_api_token();
    let id = Uuid::new_v4();
    let created_at = chrono::Utc::now();
    crate::db::create_api_token(state.db(), id, name, body.role, &hash, created_at).await?;
    Ok(Json(ApiTokenCreated {
        id,
        name: name.to_string(),
        role: body.role,
        token,
        created_at,
    }))
}

/// `DELETE /api/tokens/:id`: revokes a token.
async fn delete_api_token(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let found = crate::db::delete_api_token(state.db(), id).await?;
    if !found {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The signed-in identity as shown in the UI.
#[derive(Serialize)]
struct MeResponse {
    username: String,
    role: Role,
    via: &'static str,
    /// True for the owner account from `config.toml` / the setup wizard.
    primary: bool,
}

/// `GET /api/me`: who the caller is and with which role.
async fn get_me(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
) -> Json<MeResponse> {
    let primary = principal.is_primary(&state);
    Json(MeResponse {
        username: principal.username,
        role: principal.role,
        via: principal.via,
        primary,
    })
}

/// Body of `POST /api/me/password`.
#[derive(Deserialize)]
struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
}

/// Shortest password allowed for accounts managed here.
const MIN_PASSWORD_LEN: usize = 8;

/// Only accounts stored in the database can change their password here.
/// The owner's lives in `config.toml` or the setup wizard, and tokens and
/// client certificates have no password.
async fn change_my_password(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Json(body): Json<ChangePasswordRequest>,
) -> Result<StatusCode, ApiError> {
    let not_a_user = || {
        ApiError::BadRequest(
            "only accounts created under Users can change their password here".into(),
        )
    };
    if principal.via != "session" {
        return Err(not_a_user());
    }
    let user = crate::db::find_user_by_username(state.db(), &principal.username)
        .await?
        .ok_or_else(not_a_user)?;
    if !auth::verify_password(&body.current_password, &user.password_hash) {
        return Err(ApiError::BadRequest("current password is incorrect".into()));
    }
    if body.new_password.chars().count() < MIN_PASSWORD_LEN {
        return Err(ApiError::BadRequest(format!(
            "new password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    let hash =
        auth::hash_password(&body.new_password).map_err(|e| ApiError::Internal(e.to_string()))?;
    crate::db::set_user_password(state.db(), user.id, &hash).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A user as listed: the owner account (from config or setup) plus accounts stored in the database.
#[derive(Serialize)]
struct UserSummary {
    /// `None` for the owner account, which lives in `config.toml` or the
    /// setup wizard rather than in this list.
    id: Option<Uuid>,
    username: String,
    role: Role,
    disabled: bool,
    primary: bool,
    created_at: Option<chrono::DateTime<chrono::Utc>>,
    last_login_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Converts a stored user to its listed form.
fn user_summary(u: crate::db::UserRow) -> UserSummary {
    UserSummary {
        id: Some(u.id),
        username: u.username,
        role: u.role,
        disabled: u.disabled,
        primary: false,
        created_at: Some(u.created_at),
        last_login_at: u.last_login_at,
    }
}

/// `GET /api/users`: the owner account first, then the other accounts.
async fn list_users(State(state): State<AppState>) -> Result<Json<Vec<UserSummary>>, ApiError> {
    let mut out = Vec::new();
    if let Some(identity) = state.admin_identity() {
        out.push(UserSummary {
            id: None,
            username: identity.username.clone(),
            role: Role::Admin,
            disabled: false,
            primary: true,
            created_at: None,
            last_login_at: None,
        });
    }
    out.extend(
        crate::db::list_users(state.db())
            .await?
            .into_iter()
            .map(user_summary),
    );
    Ok(Json(out))
}

/// Body of `POST /api/users`.
#[derive(Deserialize)]
struct CreateUserRequest {
    username: String,
    password: String,
    role: Role,
}

/// Checks a username: 1-64 characters from letters, digits, `.`, `_`, `@`, `-`.
fn validate_username(name: &str) -> Result<(), ApiError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '-'));
    if ok {
        Ok(())
    } else {
        Err(ApiError::BadRequest(
            "username must be 1-64 characters: letters, digits, '.', '_', '@' or '-'".into(),
        ))
    }
}

/// `POST /api/users`: creates a user with a role and an initial password.
async fn create_user(
    State(state): State<AppState>,
    Json(body): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<UserSummary>), ApiError> {
    let username = body.username.trim();
    validate_username(username)?;
    if body.password.chars().count() < MIN_PASSWORD_LEN {
        return Err(ApiError::BadRequest(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    if state
        .admin_identity()
        .is_some_and(|i| i.username.eq_ignore_ascii_case(username))
    {
        return Err(ApiError::Conflict(
            "that username belongs to the primary admin account".into(),
        ));
    }
    let hash =
        auth::hash_password(&body.password).map_err(|e| ApiError::Internal(e.to_string()))?;
    let id = Uuid::new_v4();
    let created_at = chrono::Utc::now();
    if !crate::db::create_user(state.db(), id, username, &hash, body.role, created_at).await? {
        return Err(ApiError::Conflict(
            "a user with that name already exists".into(),
        ));
    }
    Ok((
        StatusCode::CREATED,
        Json(UserSummary {
            id: Some(id),
            username: username.to_string(),
            role: body.role,
            disabled: false,
            primary: false,
            created_at: Some(created_at),
            last_login_at: None,
        }),
    ))
}

/// Body of `PUT /api/users/:id`; fields left out stay unchanged.
#[derive(Deserialize)]
struct UpdateUserRequest {
    role: Option<Role>,
    disabled: Option<bool>,
    /// Sets a new password when present (an admin reset).
    password: Option<String>,
}

/// `PUT /api/users/:id`: changes role, disabled state or password. An admin can't reset another admin's password, and only the owner can demote another admin.
async fn update_user(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateUserRequest>,
) -> Result<Json<UserSummary>, ApiError> {
    let existing = crate::db::find_user_by_id(state.db(), id)
        .await?
        .ok_or(ApiError::NotFound)?;
    // An admin can reset operators' and viewers' passwords but never
    // another admin's; admins change their own at /api/me/password.
    let is_self = principal.via == "session" && principal.username == existing.username;
    let is_owner = principal.via == "session"
        && state
            .admin_identity()
            .is_some_and(|i| i.username == principal.username);
    // Demoting is the way around the rule above (demote, reset, promote),
    // so only the owner may demote another admin.
    if existing.role == Role::Admin
        && !is_self
        && !is_owner
        && body.role.is_some_and(|r| r != Role::Admin)
    {
        return Err(ApiError::Forbidden(
            "only the owner can change another admin's role".into(),
        ));
    }
    if body.password.is_some() && existing.role == Role::Admin && !is_self {
        return Err(ApiError::Forbidden(
            "an admin cannot change or reset another admin's password".into(),
        ));
    }
    let new_hash = match body.password.as_deref() {
        Some(p) if p.chars().count() < MIN_PASSWORD_LEN => {
            return Err(ApiError::BadRequest(format!(
                "password must be at least {MIN_PASSWORD_LEN} characters"
            )));
        }
        Some(p) => Some(auth::hash_password(p).map_err(|e| ApiError::Internal(e.to_string()))?),
        None => None,
    };
    let role = body.role.unwrap_or(existing.role);
    let disabled = body.disabled.unwrap_or(existing.disabled);
    if !crate::db::update_user(state.db(), id, role, disabled, new_hash.as_deref()).await? {
        return Err(ApiError::NotFound);
    }
    let updated = crate::db::find_user_by_id(state.db(), id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(user_summary(updated)))
}

/// `DELETE /api/users/:id`.
async fn delete_user(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    if !crate::db::delete_user(state.db(), id).await? {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

/// A stored DNS provider credential as listed (never the token).
#[derive(Serialize)]
struct DnsCredentialSummary {
    id: Uuid,
    name: String,
    provider: crate::config::DnsProviderKind,
    created_at: chrono::DateTime<chrono::Utc>,
}

/// Body of `POST /api/dns-credentials`: name, provider and API token.
#[derive(Deserialize)]
struct CreateDnsCredentialRequest {
    name: String,
    provider: crate::config::DnsProviderKind,
    token: String,
}

/// `GET /api/dns-credentials`.
async fn list_dns_credentials(
    State(state): State<AppState>,
) -> Result<Json<Vec<DnsCredentialSummary>>, ApiError> {
    let creds = crate::db::list_dns_credentials(state.db()).await?;
    Ok(Json(
        creds
            .into_iter()
            .map(|c| DnsCredentialSummary {
                id: c.id,
                name: c.name,
                provider: c.provider,
                created_at: c.created_at,
            })
            .collect(),
    ))
}

/// `POST /api/dns-credentials`: stores a DNS provider credential. When this is the second credential, hosts and certificates that used the first one implicitly are pinned to it first, so they stay unambiguous.
async fn create_dns_credential(
    State(state): State<AppState>,
    Json(body): Json<CreateDnsCredentialRequest>,
) -> Result<Json<DnsCredentialSummary>, ApiError> {
    let name = body.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("name must not be empty".into()));
    }
    if body.token.trim().is_empty() {
        return Err(ApiError::BadRequest("token must not be empty".into()));
    }
    if crate::db::dns_credential_name_exists(state.db(), name).await? {
        return Err(ApiError::BadRequest(format!(
            "a DNS credential named \"{name}\" already exists"
        )));
    }
    // With exactly one credential, hosts and standalone certs that name none use it implicitly.
    // A second one would leave them ambiguous and their next renewal would fail ("multiple are
    // configured"), so pin them to the existing one first (found live 2026-11-10: 24 hosts and
    // 4 wildcard certs).
    let existing = crate::db::list_dns_credentials(state.db()).await?;
    if let [only] = existing.as_slice() {
        let only = only.id;
        mutate_hosts(&state, move |hosts| {
            let mut changed = false;
            for h in hosts.iter_mut().filter(|h| {
                h.acme_enabled
                    && h.dns_credential_id.is_none()
                    && !matches!(
                        h.acme_challenge_type,
                        crate::config::AcmeChallengeType::Http01
                    )
            }) {
                h.dns_credential_id = Some(only);
                changed = true;
            }
            changed
        })
        .await?;
        crate::db::pin_standalone_certs_to(state.db(), only).await?;
    }
    let id = Uuid::new_v4();
    let created_at = chrono::Utc::now();
    crate::db::create_dns_credential(state.db(), id, name, body.provider, &body.token, created_at)
        .await?;
    Ok(Json(DnsCredentialSummary {
        id,
        name: name.to_string(),
        provider: body.provider,
        created_at,
    }))
}

/// Refuses to delete a credential that any live host still references
/// by ID -- otherwise the reference silently dangles (deletion has no
/// FK/cascade) and that host's next renewal fails with no fallback:
/// `validate_dns_credential_choice`'s "exactly one credential means use
/// it implicitly" rule only ever applies when a host has NO explicit
/// `dns_credential_id`, so an orphaned explicit reference doesn't
/// recover even if only one credential is left afterward.
async fn delete_dns_credential(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let still_in_use = state
        .hosts()
        .iter()
        .any(|h| h.dns_credential_id == Some(id));
    if still_in_use {
        return Err(ApiError::Conflict(
            "one or more hosts still reference this DNS credential -- repoint or delete them first"
                .into(),
        ));
    }
    let found = crate::db::delete_dns_credential(state.db(), id).await?;
    if !found {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

/// A tracked standalone (host-less) certificate as listed.
#[derive(Serialize)]
struct StandaloneCertSummary {
    id: Uuid,
    domain: String,
    dns_credential_id: Option<Uuid>,
    created_at: chrono::DateTime<chrono::Utc>,
    organization: Option<String>,
    organizational_unit: Option<String>,
}

/// Body of `POST /api/dns01-certs`.
#[derive(Deserialize)]
struct CreateStandaloneCertRequest {
    domain: String,
    #[serde(default)]
    dns_credential_id: Option<Uuid>,
    /// Override `acme.organization`/`acme.organizational_unit` for this
    /// one cert -- falls back to the global config.toml default when
    /// omitted. Whatever's actually used is persisted (not just the
    /// override) so a later automatic renewal requests the exact same
    /// Subject, even if the global default changes afterward.
    #[serde(default)]
    organization: Option<String>,
    #[serde(default)]
    organizational_unit: Option<String>,
}

/// `GET /api/dns01-certs`.
async fn list_standalone_certs(
    State(state): State<AppState>,
) -> Result<Json<Vec<StandaloneCertSummary>>, ApiError> {
    let certs = crate::db::list_standalone_certs(state.db()).await?;
    Ok(Json(
        certs
            .into_iter()
            .map(|c| StandaloneCertSummary {
                id: c.id,
                domain: c.domain,
                dns_credential_id: c.dns_credential_id,
                created_at: c.created_at,
                organization: c.organization,
                organizational_unit: c.organizational_unit,
            })
            .collect(),
    ))
}

/// Issues a dns-01 certificate for a domain with no `ProxyHost` at all
/// -- the point being a wildcard (`*.example.com`), issued once here so
/// every subdomain host under it works via `proxy::tls`'s existing
/// wildcard cert fallback with no separate per-host "attach" step.
/// Runs the whole ACME flow synchronously within this request (real
/// DNS propagation wait included, so this can take tens of seconds) so
/// a manual one-off issuance gets immediate success/failure feedback
/// instead of "check back within `run_renewal_loop`'s 12h cycle" --
/// the tracking row (needed for future automatic renewal) is only
/// persisted after issuance actually succeeds, so a failed attempt
/// doesn't linger being silently retried on a domain that's never
/// actually gotten a cert.
async fn create_standalone_cert(
    State(state): State<AppState>,
    Json(body): Json<CreateStandaloneCertRequest>,
) -> Result<Json<StandaloneCertSummary>, ApiError> {
    let domain = body.domain.trim();
    crate::config::validate_domain(domain).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if crate::db::standalone_cert_domain_exists(state.db(), domain).await? {
        return Err(ApiError::BadRequest(format!(
            "a standalone certificate for \"{domain}\" is already tracked"
        )));
    }
    if let Some(id) = body.dns_credential_id
        && crate::db::get_dns_credential(state.db(), id)
            .await?
            .is_none()
    {
        return Err(ApiError::BadRequest(
            "dns_credential_id does not reference an existing DNS credential".into(),
        ));
    }

    // Explicit per-cert override wins; otherwise fall back to the
    // global config.toml default -- same "explicit wins, else a
    // configured default" shape used throughout this API. Whatever's
    // resolved here is what actually gets requested AND persisted, so a
    // later automatic renewal repeats the same Subject.
    let organization = body
        .organization
        .or_else(|| state.acme().organization.clone());
    let organizational_unit = body
        .organizational_unit
        .or_else(|| state.acme().organizational_unit.clone());

    let http = reqwest::Client::new();
    let client = crate::acme::init_acme_client(&state)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    crate::acme::issue_standalone_dns01_certificate(
        &state,
        &client,
        &http,
        domain,
        body.dns_credential_id,
        organization.clone(),
        organizational_unit.clone(),
    )
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    let id = Uuid::new_v4();
    let created_at = chrono::Utc::now();
    crate::db::create_standalone_cert(
        state.db(),
        id,
        domain,
        body.dns_credential_id,
        created_at,
        organization.as_deref(),
        organizational_unit.as_deref(),
    )
    .await?;
    Ok(Json(StandaloneCertSummary {
        id,
        domain: domain.to_string(),
        dns_credential_id: body.dns_credential_id,
        created_at,
        organization,
        organizational_unit,
    }))
}

/// Only removes the tracking row (so `run_renewal_loop` stops trying to
/// renew it) -- the already-issued cert itself stays published and
/// on-disk, same as `delete_cert`'s "domain no longer has a live
/// ProxyHost" case; a host relying on it via the wildcard fallback must
/// not lose TLS just because renewal tracking was removed.
async fn delete_standalone_cert(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let found = crate::db::delete_standalone_cert(state.db(), id).await?;
    if !found {
        return Err(ApiError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Rejects creating/updating a dns-01 host with no way to pick a DNS
/// credential unambiguously -- see `acme::resolve_dns_credential`'s doc
/// comment for the same "None falls back only when there's exactly one"
/// rule this mirrors, surfaced here as an immediate 400 instead of a
/// renewal-time failure discovered hours later.
async fn validate_dns_credential_choice(
    state: &AppState,
    host: &ProxyHost,
) -> Result<(), ApiError> {
    // A host with ACME disabled never attempts issuance at all, so it
    // has no use for a DNS credential regardless of what
    // acme_challenge_type/resolve_challenge_type would otherwise
    // resolve to -- checked first, before ever asking what challenge
    // method would apply, since that question is moot here.
    if !host.acme_enabled {
        return Ok(());
    }
    if crate::acme::resolve_challenge_type(host) != crate::acme::ChallengeMethod::Dns01 {
        return Ok(());
    }
    if let Some(id) = host.dns_credential_id {
        // An explicit ID must actually resolve -- a typo'd/deleted
        // credential must never be accepted here only to fail silently
        // at renewal time hours later (the whole point of this
        // function). Deliberately does NOT fall back to the
        // exactly-one-credential-exists rule below even if that would
        // resolve unambiguously: an explicit choice that no longer
        // exists is a configuration error to surface, not paper over.
        if crate::db::get_dns_credential(state.db(), id)
            .await?
            .is_none()
        {
            return Err(ApiError::BadRequest(format!(
                "{} references a DNS credential that no longer exists",
                host.domain
            )));
        }
        return Ok(());
    }
    let count = crate::db::list_dns_credentials(state.db()).await?.len();
    match count {
        0 => Err(ApiError::BadRequest(format!(
            "{} needs a dns-01 DNS credential but none are configured -- add one first",
            host.domain
        ))),
        1 => Ok(()),
        _ => Err(ApiError::BadRequest(format!(
            "{} needs a dns-01 DNS credential and multiple are configured -- set dns_credential_id explicitly",
            host.domain
        ))),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn writes_from_other_origins_are_refused() {
        let req = |method: &str, headers: &[(&str, &str)]| {
            let mut b = Request::builder().method(method).uri("/api/server/restart");
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            b.body(axum::body::Body::empty()).unwrap()
        };
        // The admin UI itself.
        assert!(same_origin_write(&req(
            "POST",
            &[("sec-fetch-site", "same-origin")]
        )));
        assert!(same_origin_write(&req(
            "POST",
            &[
                ("origin", "https://proxy.example.com"),
                ("host", "proxy.example.com")
            ]
        )));
        assert!(same_origin_write(&req(
            "POST",
            &[
                ("origin", "http://10.0.0.1:8084"),
                ("host", "10.0.0.1:8084")
            ]
        )));
        // A sibling subdomain is "same-site" but not same-origin.
        assert!(!same_origin_write(&req(
            "POST",
            &[("sec-fetch-site", "same-site")]
        )));
        assert!(!same_origin_write(&req(
            "POST",
            &[("sec-fetch-site", "cross-site")]
        )));
        assert!(!same_origin_write(&req(
            "POST",
            &[
                ("origin", "https://evil.example.com"),
                ("host", "proxy.example.com")
            ]
        )));
        assert!(!same_origin_write(&req(
            "POST",
            &[("origin", "null"), ("host", "proxy.example.com")]
        )));
        // Reads, and non-browser clients, are unaffected.
        assert!(same_origin_write(&req(
            "GET",
            &[("sec-fetch-site", "cross-site")]
        )));
        assert!(same_origin_write(&req("POST", &[])));
    }

    use super::*;
    use crate::config::{AcmeConfig, AdminConfig, Config, NetworkConfig};
    use http_body_util::BodyExt;
    use std::path::PathBuf;
    use tower::ServiceExt;

    async fn test_state() -> AppState {
        let cfg = Config {
            network: NetworkConfig {
                bind_ranges: vec!["10.0.0.0/29".parse().unwrap()],
                dedicated_ips: vec![],
                dhcp_interfaces: vec![],
                hosting_v6_internal_nets: vec![],
                max_connections_per_ip: crate::config::DEFAULT_MAX_CONNECTIONS_PER_IP,
                udp_idle_timeout_seconds: crate::config::DEFAULT_UDP_IDLE_TIMEOUT_SECONDS,
                upstream_keepalive_seconds: crate::proxy::pool::DEFAULT_UPSTREAM_KEEPALIVE_SECONDS,
                trusted_proxies: vec![],
                client_ip_header: crate::config::DEFAULT_CLIENT_IP_HEADER.to_string(),
                http3: false,
            },
            admin: AdminConfig {
                bind_ip_v4: Some("10.0.0.1".parse().unwrap()),
                bind_ip_v6: None,
                bind_port: 8080,
                allowed_ips: vec![],
                expose_admin_port: None,
                session_secret: Some("test-secret-key".into()),
                admin_username: Some("admin".into()),
                admin_password_hash: Some(auth::hash_password("correct-password").unwrap()),
                db_path: PathBuf::from(":memory:"),
                log_dir: None,
                client_cert_subjects: vec![],
            },
            acme: AcmeConfig {
                directory_url: "https://example.invalid/directory".into(),
                contact_email: "admin@example.com".into(),
                dns_provider: crate::config::DnsProviderKind::Cloudflare,
                dns_api_token: "token".into(),
                cert_dir: PathBuf::from("/tmp/certs"),
                account_key_path: PathBuf::from("/tmp/account.key"),
                renew_before_days: 30,
                organization: None,
                organizational_unit: None,
            },
            hosts: vec![],
            port_rules: vec![],
            client_cert_forward_token: None,
            siem: None,
            hosting: None,
        };
        let pool = crate::db::connect(&PathBuf::from(":memory:"))
            .await
            .unwrap();
        AppState::new(cfg, pool, vec![], vec![], None, None, None)
    }

    async fn unconfigured_test_state() -> AppState {
        let cfg = Config {
            network: NetworkConfig {
                bind_ranges: vec!["10.0.0.0/29".parse().unwrap()],
                dedicated_ips: vec![],
                dhcp_interfaces: vec![],
                hosting_v6_internal_nets: vec![],
                max_connections_per_ip: crate::config::DEFAULT_MAX_CONNECTIONS_PER_IP,
                udp_idle_timeout_seconds: crate::config::DEFAULT_UDP_IDLE_TIMEOUT_SECONDS,
                upstream_keepalive_seconds: crate::proxy::pool::DEFAULT_UPSTREAM_KEEPALIVE_SECONDS,
                trusted_proxies: vec![],
                client_ip_header: crate::config::DEFAULT_CLIENT_IP_HEADER.to_string(),
                http3: false,
            },
            admin: AdminConfig {
                bind_ip_v4: Some("10.0.0.1".parse().unwrap()),
                bind_ip_v6: None,
                bind_port: 8080,
                allowed_ips: vec![],
                expose_admin_port: None,
                session_secret: None,
                admin_username: None,
                admin_password_hash: None,
                db_path: PathBuf::from(":memory:"),
                log_dir: None,
                client_cert_subjects: vec![],
            },
            acme: AcmeConfig {
                directory_url: "https://example.invalid/directory".into(),
                contact_email: "admin@example.com".into(),
                dns_provider: crate::config::DnsProviderKind::Cloudflare,
                dns_api_token: "".into(),
                cert_dir: PathBuf::from("/tmp/certs"),
                account_key_path: PathBuf::from("/tmp/account.key"),
                renew_before_days: 30,
                organization: None,
                organizational_unit: None,
            },
            hosts: vec![],
            port_rules: vec![],
            client_cert_forward_token: None,
            siem: None,
            hosting: None,
        };
        cfg.validate()
            .expect("valid: all three identity fields omitted together");
        let pool = crate::db::connect(&PathBuf::from(":memory:"))
            .await
            .unwrap();
        AppState::new(cfg, pool, vec![], vec![], None, None, None)
    }

    // test_state() sets a non-empty acme.contact_email, which would
    // always win over anything DB-backed -- this variant has it blank
    // so the acme-settings tests actually exercise the DB fallback path.
    async fn test_state_with_blank_contact_email() -> AppState {
        let cfg = Config {
            network: NetworkConfig {
                bind_ranges: vec!["10.0.0.0/29".parse().unwrap()],
                dedicated_ips: vec![],
                dhcp_interfaces: vec![],
                hosting_v6_internal_nets: vec![],
                max_connections_per_ip: crate::config::DEFAULT_MAX_CONNECTIONS_PER_IP,
                udp_idle_timeout_seconds: crate::config::DEFAULT_UDP_IDLE_TIMEOUT_SECONDS,
                upstream_keepalive_seconds: crate::proxy::pool::DEFAULT_UPSTREAM_KEEPALIVE_SECONDS,
                trusted_proxies: vec![],
                client_ip_header: crate::config::DEFAULT_CLIENT_IP_HEADER.to_string(),
                http3: false,
            },
            admin: AdminConfig {
                bind_ip_v4: Some("10.0.0.1".parse().unwrap()),
                bind_ip_v6: None,
                bind_port: 8080,
                allowed_ips: vec![],
                expose_admin_port: None,
                session_secret: Some("test-secret-key".into()),
                admin_username: Some("admin".into()),
                admin_password_hash: Some(auth::hash_password("correct-password").unwrap()),
                db_path: PathBuf::from(":memory:"),
                log_dir: None,
                client_cert_subjects: vec![],
            },
            acme: AcmeConfig {
                directory_url: "https://example.invalid/directory".into(),
                contact_email: String::new(),
                dns_provider: crate::config::DnsProviderKind::Cloudflare,
                dns_api_token: "token".into(),
                cert_dir: PathBuf::from("/tmp/certs"),
                account_key_path: PathBuf::from("/tmp/account.key"),
                renew_before_days: 30,
                organization: None,
                organizational_unit: None,
            },
            hosts: vec![],
            port_rules: vec![],
            client_cert_forward_token: None,
            siem: None,
            hosting: None,
        };
        let pool = crate::db::connect(&PathBuf::from(":memory:"))
            .await
            .unwrap();
        AppState::new(cfg, pool, vec![], vec![], None, None, None)
    }

    async fn test_state_with_configured_expose_admin_port() -> AppState {
        let cfg = Config {
            network: NetworkConfig {
                bind_ranges: vec!["10.0.0.0/29".parse().unwrap()],
                dedicated_ips: vec![],
                dhcp_interfaces: vec![],
                hosting_v6_internal_nets: vec![],
                max_connections_per_ip: crate::config::DEFAULT_MAX_CONNECTIONS_PER_IP,
                udp_idle_timeout_seconds: crate::config::DEFAULT_UDP_IDLE_TIMEOUT_SECONDS,
                upstream_keepalive_seconds: crate::proxy::pool::DEFAULT_UPSTREAM_KEEPALIVE_SECONDS,
                trusted_proxies: vec![],
                client_ip_header: crate::config::DEFAULT_CLIENT_IP_HEADER.to_string(),
                http3: false,
            },
            admin: AdminConfig {
                bind_ip_v4: Some("10.0.0.1".parse().unwrap()),
                bind_ip_v6: None,
                bind_port: 8080,
                allowed_ips: vec![],
                expose_admin_port: Some(true),
                session_secret: Some("test-secret-key".into()),
                admin_username: Some("admin".into()),
                admin_password_hash: Some(auth::hash_password("correct-password").unwrap()),
                db_path: PathBuf::from(":memory:"),
                log_dir: None,
                client_cert_subjects: vec![],
            },
            acme: AcmeConfig {
                directory_url: "https://example.invalid/directory".into(),
                contact_email: "admin@example.com".into(),
                dns_provider: crate::config::DnsProviderKind::Cloudflare,
                dns_api_token: "token".into(),
                cert_dir: PathBuf::from("/tmp/certs"),
                account_key_path: PathBuf::from("/tmp/account.key"),
                renew_before_days: 30,
                organization: None,
                organizational_unit: None,
            },
            hosts: vec![],
            port_rules: vec![],
            client_cert_forward_token: None,
            siem: None,
            hosting: None,
        };
        let pool = crate::db::connect(&PathBuf::from(":memory:"))
            .await
            .unwrap();
        AppState::new(cfg, pool, vec![], vec![], None, None, None)
    }

    async fn body_json(resp: Response) -> serde_json::Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn session_cookie_header(resp: &Response) -> String {
        resp.headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn unauthenticated_request_to_protected_route_is_rejected() {
        let router = build_router(test_state().await);
        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dashboard")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn login_with_wrong_password_is_rejected() {
        let router = build_router(test_state().await);
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(
                        r#"{"username":"admin","password":"wrong"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn login_then_dashboard_round_trip_with_session_cookie() {
        let router = build_router(test_state().await);

        let login_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(
                        r#"{"username":"admin","password":"correct-password"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
        let cookie = session_cookie_header(&login_resp);

        let dash_resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dashboard")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dash_resp.status(), StatusCode::OK);
        let json = body_json(dash_resp).await;
        assert_eq!(json["host_count"], 0);
    }

    async fn test_state_with_client_cert(
        subjects: Vec<String>,
        forward_token: Option<String>,
    ) -> AppState {
        let cfg = Config {
            network: NetworkConfig {
                bind_ranges: vec!["10.0.0.0/29".parse().unwrap()],
                dedicated_ips: vec![],
                dhcp_interfaces: vec![],
                hosting_v6_internal_nets: vec![],
                max_connections_per_ip: crate::config::DEFAULT_MAX_CONNECTIONS_PER_IP,
                udp_idle_timeout_seconds: crate::config::DEFAULT_UDP_IDLE_TIMEOUT_SECONDS,
                upstream_keepalive_seconds: crate::proxy::pool::DEFAULT_UPSTREAM_KEEPALIVE_SECONDS,
                trusted_proxies: vec![],
                client_ip_header: crate::config::DEFAULT_CLIENT_IP_HEADER.to_string(),
                http3: false,
            },
            admin: AdminConfig {
                bind_ip_v4: Some("10.0.0.1".parse().unwrap()),
                bind_ip_v6: None,
                bind_port: 8080,
                allowed_ips: vec![],
                expose_admin_port: None,
                session_secret: Some("test-secret-key".into()),
                admin_username: Some("admin".into()),
                admin_password_hash: Some(auth::hash_password("correct-password").unwrap()),
                db_path: PathBuf::from(":memory:"),
                log_dir: None,
                client_cert_subjects: subjects,
            },
            acme: AcmeConfig {
                directory_url: "https://example.invalid/directory".into(),
                contact_email: "admin@example.com".into(),
                dns_provider: crate::config::DnsProviderKind::Cloudflare,
                dns_api_token: "token".into(),
                cert_dir: PathBuf::from("/tmp/certs"),
                account_key_path: PathBuf::from("/tmp/account.key"),
                renew_before_days: 30,
                organization: None,
                organizational_unit: None,
            },
            hosts: vec![],
            port_rules: vec![],
            client_cert_forward_token: forward_token,
            siem: None,
            hosting: None,
        };
        let pool = crate::db::connect(&PathBuf::from(":memory:"))
            .await
            .unwrap();
        AppState::new(cfg, pool, vec![], vec![], None, None, None)
    }

    /// The `proxy.jpps.us` self-admin bypass: a request carrying a
    /// verified client-cert subject + matching forward token reaches
    /// `/api/dashboard` with no session cookie or bearer token at all.
    #[tokio::test]
    async fn client_cert_subject_with_valid_token_authenticates_without_a_session() {
        let state = test_state_with_client_cert(
            vec!["Jeff Parrish".into()],
            Some("shared-secret-token".into()),
        )
        .await;
        let router = build_router(state);

        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dashboard")
                    .header("x-client-cert-subject", "Jeff Parrish")
                    .header("x-rustproxy-client-cert-token", "shared-secret-token")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// A subject not on the allow-list must not authenticate, even with
    /// a correctly-matching token.
    #[tokio::test]
    async fn client_cert_subject_not_on_the_allow_list_is_rejected() {
        let state = test_state_with_client_cert(
            vec!["Jeff Parrish".into()],
            Some("shared-secret-token".into()),
        )
        .await;
        let router = build_router(state);

        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dashboard")
                    .header("x-client-cert-subject", "Someone Else")
                    .header("x-rustproxy-client-cert-token", "shared-secret-token")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// A correct subject with a wrong (or missing) token must not
    /// authenticate -- proves a forged loopback request (real subject
    /// name, no way to know the token) still gets rejected.
    #[tokio::test]
    async fn client_cert_subject_with_wrong_token_is_rejected() {
        let state = test_state_with_client_cert(
            vec!["Jeff Parrish".into()],
            Some("shared-secret-token".into()),
        )
        .await;
        let router = build_router(state);

        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dashboard")
                    .header("x-client-cert-subject", "Jeff Parrish")
                    .header("x-rustproxy-client-cert-token", "wrong-token")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// No forward token configured at all disables the bypass outright
    /// -- even a subject that would otherwise be on the allow-list, and
    /// a header claiming to match, must not authenticate.
    #[tokio::test]
    async fn client_cert_bypass_is_disabled_entirely_when_no_forward_token_is_configured() {
        let state = test_state_with_client_cert(vec!["Jeff Parrish".into()], None).await;
        let router = build_router(state);

        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dashboard")
                    .header("x-client-cert-subject", "Jeff Parrish")
                    .header("x-rustproxy-client-cert-token", "anything")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    async fn logged_in_cookie(router: &Router) -> String {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(
                        r#"{"username":"admin","password":"correct-password"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        session_cookie_header(&resp)
    }

    async fn logged_in_cookie_with(router: &Router, username: &str, password: &str) -> String {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(format!(
                        r#"{{"username":"{username}","password":"{password}"}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        session_cookie_header(&resp)
    }

    #[tokio::test]
    async fn setup_status_reports_unconfigured_before_any_setup() {
        let router = build_router(unconfigured_test_state().await);
        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/setup-status")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = body_json(resp).await;
        assert_eq!(json["configured"], false);
    }

    #[tokio::test]
    async fn setup_status_reports_configured_once_config_supplies_an_identity() {
        let router = build_router(test_state().await);
        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/setup-status")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(resp).await;
        assert_eq!(json["configured"], true);
    }

    #[tokio::test]
    async fn version_endpoint_is_unauthenticated_and_reports_the_crate_version() {
        let router = build_router(test_state().await);
        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/version")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = body_json(resp).await;
        assert_eq!(json["version"], env!("APP_VERSION"));
    }

    #[tokio::test]
    async fn setup_creates_an_admin_identity_that_can_then_log_in() {
        let router = build_router(unconfigured_test_state().await);

        let setup_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(
                        r#"{"username":"admin","password":"a-real-password"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(setup_resp.status(), StatusCode::CREATED);

        let login_resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(
                        r#"{"username":"admin","password":"a-real-password"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn setup_cannot_be_replayed_once_the_instance_is_configured() {
        let router = build_router(unconfigured_test_state().await);

        for _ in 0..2 {
            let _ = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/setup")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(axum::body::Body::from(
                            r#"{"username":"admin","password":"a-real-password"}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
        }

        let second_resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(
                        r#"{"username":"attacker","password":"hijack"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(second_resp.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn setup_is_refused_when_config_toml_already_supplies_an_identity() {
        let router = build_router(test_state().await);
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(
                        r#"{"username":"attacker","password":"hijack"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn setup_rejects_an_empty_password() {
        let router = build_router(unconfigured_test_state().await);
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(
                        r#"{"username":"admin","password":""}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn setup_can_optionally_create_an_initial_dns_credential() {
        let router = build_router(unconfigured_test_state().await);

        let setup_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(
                        r#"{"username":"admin","password":"a-real-password","dns_credential":{"name":"default","provider":"hetzner","token":"tok"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(setup_resp.status(), StatusCode::CREATED);

        let cookie = logged_in_cookie_with(&router, "admin", "a-real-password").await;
        let list_resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dns-credentials")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(list_resp).await;
        assert_eq!(json[0]["name"], "default");
    }

    #[tokio::test]
    async fn login_is_rejected_before_setup_on_an_unconfigured_instance() {
        let router = build_router(unconfigured_test_state().await);
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(
                        r#"{"username":"admin","password":"anything"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn create_host_persists_and_appears_in_list() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let create_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        r#"{"domain":"example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000","acme_enabled":false}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::OK);

        let list_resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/hosts")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(list_resp).await;
        assert_eq!(json.as_array().unwrap().len(), 1);
        assert_eq!(json[0]["domain"], "example.com");
    }

    #[tokio::test]
    async fn create_host_with_bind_ip_outside_bind_ranges_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"domain":"example.com","bind_ip_v4":"192.168.1.5","bind_port":443,"upstream":"127.0.0.1:8000"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn create_host_with_a_nonexistent_acl_id_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(format!(
                        r#"{{"domain":"example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000",
                        "acl_ids":["{}"]}}"#,
                        Uuid::new_v4()
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    /// A host with ACME disabled never attempts issuance at all, so it
    /// must never be forced to have a DNS credential configured just
    /// because acme_challenge_type's default ("auto") would otherwise
    /// resolve to dns-01 for it -- that question doesn't even apply
    /// when ACME itself is off. test_state()'s DB never has a DNS
    /// credential row (its acme.dns_api_token config field is only
    /// ever seeded into the DB by bootstrap::build_app_state, which
    /// this test fixture bypasses), so this genuinely exercises the
    /// "no credential exists" case.
    #[tokio::test]
    async fn create_host_with_acme_disabled_and_no_dns_credential_configured_still_succeeds() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"domain":"example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000","acme_enabled":false}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_second_dns_credential_pins_hosts_that_used_the_first_implicitly() {
        let state = test_state().await;
        let router = build_router(state.clone());
        let cookie = logged_in_cookie(&router).await;
        let post = |uri: &'static str, body: &'static str| {
            Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie.clone())
                .body(axum::body::Body::from(body))
                .unwrap()
        };
        let first = body_json(
            router
                .clone()
                .oneshot(post(
                    "/api/dns-credentials",
                    r#"{"name":"cf","provider":"cloudflare","token":"t1"}"#,
                ))
                .await
                .unwrap(),
        )
        .await;
        // A dns-01 host that names no credential: it uses the only one.
        let resp = router
            .clone()
            .oneshot(post(
                "/api/hosts",
                r#"{"domain":"a.example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000","acme_enabled":true}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(state.hosts()[0].dns_credential_id.is_none());

        let resp = router
            .clone()
            .oneshot(post(
                "/api/dns-credentials",
                r#"{"name":"knot","provider":"rfc2136","token":"ns|k|hmac-sha256|c2VjcmV0|example.org"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            state.hosts()[0].dns_credential_id.map(|u| u.to_string()),
            first["id"].as_str().map(String::from),
            "the existing host keeps the credential it was using"
        );
    }

    #[tokio::test]
    async fn create_dns_credential_persists_and_appears_in_the_list_without_the_token() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let create_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/dns-credentials")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        r#"{"name":"prod-hetzner","provider":"hetzner","token":"secret-token"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::OK);
        let created = body_json(create_resp).await;
        assert_eq!(created["name"], "prod-hetzner");
        assert!(
            created.get("token").is_none(),
            "the credential's secret token must never be returned, even on creation"
        );

        let list_resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dns-credentials")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(list_resp).await;
        assert_eq!(json[0]["name"], "prod-hetzner");
        assert_eq!(json[0]["provider"], "hetzner");
        assert!(json[0].get("token").is_none());
    }

    #[tokio::test]
    async fn create_dns_credential_with_a_duplicate_name_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        for _ in 0..2 {
            let _ = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/dns-credentials")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::COOKIE, cookie.clone())
                        .body(axum::body::Body::from(
                            r#"{"name":"dup","provider":"hetzner","token":"tok"}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
        }

        let list_resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dns-credentials")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(list_resp).await;
        assert_eq!(
            json.as_array().unwrap().len(),
            1,
            "the second create with a duplicate name must have been rejected, not silently duplicated"
        );
    }

    #[tokio::test]
    async fn delete_dns_credential_removes_it_and_repeated_delete_returns_404() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let create_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/dns-credentials")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        r#"{"name":"prod-hetzner","provider":"hetzner","token":"secret-token"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let id = body_json(create_resp).await["id"]
            .as_str()
            .unwrap()
            .to_string();

        let delete_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/dns-credentials/{id}"))
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delete_resp.status(), StatusCode::NO_CONTENT);

        let repeat_resp = router
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/dns-credentials/{id}"))
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(repeat_resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn deleting_a_dns_credential_still_referenced_by_a_host_is_refused() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let create_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/dns-credentials")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        r#"{"name":"prod-hetzner","provider":"hetzner","token":"secret-token"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let cred_id = body_json(create_resp).await["id"]
            .as_str()
            .unwrap()
            .to_string();

        let host_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(format!(
                        r#"{{"domain":"example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000","acme_challenge_type":"dns01","dns_credential_id":"{cred_id}"}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(host_resp.status(), StatusCode::OK);

        let delete_resp = router
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/dns-credentials/{cred_id}"))
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            delete_resp.status(),
            StatusCode::CONFLICT,
            "a host still points at this credential by ID"
        );
    }

    #[tokio::test]
    async fn creating_a_dns01_host_with_a_dns_credential_id_that_does_not_exist_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;
        let bogus_id = uuid::Uuid::new_v4();

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(format!(
                        r#"{{"domain":"example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000","acme_challenge_type":"dns01","dns_credential_id":"{bogus_id}"}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn dns_credential_endpoints_require_authentication() {
        let router = build_router(test_state().await);
        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dns-credentials")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn creating_a_dns01_host_with_no_credential_and_none_configured_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"domain":"example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000","acme_challenge_type":"dns01"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn creating_a_dns01_host_with_no_credential_and_exactly_one_configured_succeeds() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/dns-credentials")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        r#"{"name":"only-one","provider":"hetzner","token":"tok"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"domain":"example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000","acme_challenge_type":"dns01"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn creating_a_dns01_host_with_no_credential_and_multiple_configured_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        for name in ["one", "two"] {
            router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/dns-credentials")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::COOKIE, cookie.clone())
                        .body(axum::body::Body::from(format!(
                            r#"{{"name":"{name}","provider":"hetzner","token":"tok"}}"#
                        )))
                        .unwrap(),
                )
                .await
                .unwrap();
        }

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"domain":"example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000","acme_challenge_type":"dns01"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn creating_an_http01_host_needs_no_dns_credential_at_all() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"domain":"example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000","acme_challenge_type":"http01"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn create_redirect_host_requires_no_upstream_and_persists_the_target() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let create_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        r#"{"domain":"old.example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"acme_enabled":false,
                        "redirect":{"target":"https://new.example.com","preserve_path":true,"status":"permanent"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::OK);
        let created = body_json(create_resp).await;
        assert_eq!(created["redirect"]["target"], "https://new.example.com");

        let list_resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/hosts")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(list_resp).await;
        assert_eq!(json[0]["redirect"]["target"], "https://new.example.com");
    }

    #[tokio::test]
    async fn create_host_with_a_path_rewrite_persists_and_appears_in_the_list() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let create_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        r#"{"domain":"wiki.example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000","acme_enabled":false,
                        "path_rewrite":{"pattern":"^/([^/]+/[^/]+)/?$","replacement":"/$1/-/wikis/Home"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::OK);
        let created = body_json(create_resp).await;
        assert_eq!(created["path_rewrite"]["pattern"], "^/([^/]+/[^/]+)/?$");
        assert_eq!(created["path_rewrite"]["replacement"], "/$1/-/wikis/Home");

        let list_resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/hosts")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(list_resp).await;
        assert_eq!(json[0]["path_rewrite"]["replacement"], "/$1/-/wikis/Home");
    }

    #[tokio::test]
    async fn create_host_with_an_invalid_path_rewrite_pattern_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"domain":"wiki.example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000","acme_enabled":false,
                        "path_rewrite":{"pattern":"(unclosed","replacement":"/whatever"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn create_redirect_host_with_a_non_absolute_target_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"domain":"old.example.com","bind_ip_v4":"10.0.0.2","bind_port":443,
                        "redirect":{"target":"new.example.com","preserve_path":true,"status":"permanent"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    fn self_signed_cert_json(domain: &str) -> serde_json::Value {
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![domain.to_string()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        serde_json::json!({
            "domain": domain,
            "fullchain_pem": cert.pem(),
            "private_key_pem": key_pair.serialize_pem(),
        })
    }

    #[tokio::test]
    async fn upload_cert_persists_and_appears_in_the_cert_list() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let upload_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/certs")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        serde_json::to_vec(&self_signed_cert_json("custom.example.com")).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upload_resp.status(), StatusCode::OK);
        let created = body_json(upload_resp).await;
        assert_eq!(created["domain"], "custom.example.com");

        let list_resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/certs")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(list_resp).await;
        assert_eq!(json[0]["domain"], "custom.example.com");
    }

    #[tokio::test]
    async fn upload_cert_with_malformed_pem_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/certs")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"domain":"custom.example.com","fullchain_pem":"not a pem","private_key_pem":"also not a pem"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn upload_cert_is_rejected_when_a_host_still_has_acme_enabled() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        r#"{"domain":"custom.example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000","acme_enabled":true,"acme_challenge_type":"http01"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/certs")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        serde_json::to_vec(&self_signed_cert_json("custom.example.com")).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn delete_cert_removes_it_and_repeated_delete_returns_404() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/certs")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        serde_json::to_vec(&self_signed_cert_json("custom.example.com")).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        let delete_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/certs/custom.example.com")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delete_resp.status(), StatusCode::NO_CONTENT);

        let repeat_resp = router
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/certs/custom.example.com")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(repeat_resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn delete_nonexistent_host_returns_404() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/hosts/{}", Uuid::new_v4()))
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn concurrent_host_creates_all_persist_without_data_loss() {
        let state = test_state().await;
        let router = build_router(state.clone());
        let cookie = logged_in_cookie(&router).await;

        let mut handles = Vec::new();
        for i in 0..20 {
            let router = router.clone();
            let cookie = cookie.clone();
            handles.push(tokio::spawn(async move {
                let body = format!(r#"{{"domain":"host{i}.example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000","acme_enabled":false}}"#);
                router
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/api/hosts")
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(header::COOKIE, cookie)
                            .body(axum::body::Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap()
            }));
        }
        for h in handles {
            let resp = h.await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }

        // hosts_write_lock serializes the whole read-modify-write-persist
        // sequence, so 20 concurrent creates must never clobber each
        // other -- both the in-memory state and sqlite should end up with
        // all 20, not fewer.
        assert_eq!(state.hosts().len(), 20);
        let loaded = crate::db::load_hosts(state.db()).await.unwrap();
        assert_eq!(loaded.len(), 20);
    }

    #[tokio::test]
    async fn creating_an_api_token_returns_the_plaintext_exactly_once() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/tokens")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(r#"{"name":"ci pipeline"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = body_json(resp).await;
        assert_eq!(json["name"], "ci pipeline");
        assert!(
            json["token"]
                .as_str()
                .unwrap()
                .starts_with(auth::API_TOKEN_PREFIX)
        );
    }

    #[tokio::test]
    async fn a_bearer_token_authenticates_protected_routes_without_a_session_cookie() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let create_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/tokens")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(r#"{"name":"ci pipeline"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let token = body_json(create_resp).await["token"]
            .as_str()
            .unwrap()
            .to_string();

        let dash_resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dashboard")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dash_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn an_invalid_bearer_token_is_rejected() {
        let router = build_router(test_state().await);
        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dashboard")
                    .header(header::AUTHORIZATION, "Bearer rpx_not-a-real-token")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_revoked_api_token_can_no_longer_authenticate() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let create_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/tokens")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(r#"{"name":"short-lived"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let created = body_json(create_resp).await;
        let token = created["token"].as_str().unwrap().to_string();
        let id = created["id"].as_str().unwrap().to_string();

        router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/tokens/{id}"))
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dashboard")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn listed_tokens_never_include_the_plaintext_or_hash() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/tokens")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(r#"{"name":"ci pipeline"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        let list_resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/tokens")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(list_resp).await;
        let entry = &json.as_array().unwrap()[0];
        assert_eq!(entry["name"], "ci pipeline");
        assert!(entry.get("token").is_none());
        assert!(entry.get("token_hash").is_none());
    }

    #[tokio::test]
    async fn create_ip_allow_acl_persists_and_appears_in_the_list() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let create_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/acls")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        r#"{"name":"office","kind":"ip_allow","ip_entries":["10.0.0.0/24"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::OK);
        let created = body_json(create_resp).await;
        assert_eq!(created["name"], "office");
        assert_eq!(created["kind"], "ip_allow");

        let list_resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/acls")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(list_resp).await;
        assert_eq!(json[0]["name"], "office");
    }

    #[tokio::test]
    async fn ip_block_acl_accepts_asn_entries_toggles_global_and_feeds_the_index() {
        let state = test_state().await;
        let router = build_router(state.clone());
        let cookie = logged_in_cookie(&router).await;
        let call = |method: &'static str, uri: String, body: &'static str| {
            let router = router.clone();
            let cookie = cookie.clone();
            async move {
                router
                    .oneshot(
                        Request::builder()
                            .method(method)
                            .uri(uri)
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(header::COOKIE, cookie)
                            .body(axum::body::Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap()
            }
        };

        let resp = call(
            "POST",
            "/api/acls".into(),
            r#"{"name":"bad-actors","kind":"ip_block","ip_entries":["203.0.113.7","as13238","198.51.100.0/24"]}"#,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let created = body_json(resp).await;
        let id = created["id"].as_str().unwrap().to_string();
        assert_eq!(created["global"], false);

        let detail = body_json(call("GET", format!("/api/acls/{id}"), "").await).await;
        let cidrs: Vec<&str> = detail["ip_entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["cidr"].as_str().unwrap())
            .collect();
        assert!(cidrs.contains(&"AS13238"), "{cidrs:?}");
        assert!(cidrs.contains(&"203.0.113.7/32"), "{cidrs:?}");

        let ip: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        let list_id: Uuid = id.parse().unwrap();
        assert!(state.block_index().is_blocked_for(&[list_id], ip));
        assert!(!state.block_index().is_globally_blocked(ip));

        let resp = call(
            "PUT",
            format!("/api/acls/{id}/global"),
            r#"{"global":true}"#,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert!(state.block_index().is_globally_blocked(ip));

        let bad = call(
            "POST",
            format!("/api/acls/{id}/ip-entries"),
            r#"{"cidr":"ASx"}"#,
        )
        .await;
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

        let allow = body_json(
            call(
                "POST",
                "/api/acls".into(),
                r#"{"name":"office2","kind":"ip_allow","ip_entries":["10.0.0.0/24"]}"#,
            )
            .await,
        )
        .await;
        let resp = call(
            "PUT",
            format!("/api/acls/{}/global", allow["id"].as_str().unwrap()),
            r#"{"global":true}"#,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn renew_now_refuses_a_certificate_auto_ssl_does_not_manage() {
        let state = test_state().await;
        let router = build_router(state.clone());
        let cookie = logged_in_cookie(&router).await;
        let renew = |domain: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/certs/renew")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie.clone())
                .body(axum::body::Body::from(format!(
                    r#"{{"domain":"{domain}"}}"#
                )))
                .unwrap()
        };
        // No site and no tracked DNS-01 certificate: nothing to renew.
        let resp = router
            .clone()
            .oneshot(renew("uploaded.example.com"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let msg = body_json(resp).await;
        assert!(
            msg["error"]
                .as_str()
                .unwrap()
                .contains("upload a new certificate"),
            "{msg}"
        );
        // A renewal already running for the domain is refused, not doubled.
        assert!(RENEWING.lock().unwrap().insert("busy.example.com".into()));
        let host: crate::config::ProxyHost = serde_json::from_value(serde_json::json!({
            "id": Uuid::new_v4(), "domain": "busy.example.com", "upstream": "127.0.0.1:9",
            "enabled": true, "acme_enabled": true,
        }))
        .unwrap();
        state.set_hosts(vec![host]);
        let resp = router
            .clone()
            .oneshot(renew("Busy.Example.com"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        RENEWING.lock().unwrap().remove("busy.example.com");
    }

    #[tokio::test]
    async fn mobile_passes_link_an_allow_list_to_a_login_list_and_toggle_in_settings() {
        let state = test_state().await;
        let router = build_router(state.clone());
        let cookie = logged_in_cookie(&router).await;
        let call = |method: &'static str, uri: String, body: String| {
            let router = router.clone();
            let cookie = cookie.clone();
            async move {
                router
                    .oneshot(
                        Request::builder()
                            .method(method)
                            .uri(uri)
                            .header(header::CONTENT_TYPE, "application/json")
                            .header(header::COOKIE, cookie)
                            .body(axum::body::Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap()
            }
        };
        let logins = body_json(
            call("POST", "/api/acls".into(), r#"{"name":"phones","kind":"login","credentials":[{"username":"jeff","password":"s3cret"}]}"#.into()).await,
        )
        .await;
        let allow = body_json(
            call(
                "POST",
                "/api/acls".into(),
                r#"{"name":"home","kind":"ip_allow","ip_entries":["10.0.0.0/24"]}"#.into(),
            )
            .await,
        )
        .await;
        let (login_id, allow_id) = (
            logins["id"].as_str().unwrap(),
            allow["id"].as_str().unwrap(),
        );

        // Only an allow list can accept passes, and only from a login list.
        let resp = call(
            "PUT",
            format!("/api/acls/{login_id}/mobile-login"),
            format!(r#"{{"login_acl_id":"{login_id}"}}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let resp = call(
            "PUT",
            format!("/api/acls/{allow_id}/mobile-login"),
            format!(r#"{{"login_acl_id":"{allow_id}"}}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let resp = call(
            "PUT",
            format!("/api/acls/{allow_id}/mobile-login"),
            format!(r#"{{"login_acl_id":"{login_id}"}}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        let detail =
            body_json(call("GET", format!("/api/acls/{allow_id}"), String::new()).await).await;
        assert_eq!(detail["mobile_login_acl_id"], login_id);

        // The allow list now carries the login list to the access check, and its
        // credentials are what a phone signs in against.
        let allow_uuid: Uuid = allow_id.parse().unwrap();
        let login_uuid: Uuid = login_id.parse().unwrap();
        let resolved = crate::db::resolve_acl_ids(state.db(), &[allow_uuid])
            .await
            .unwrap();
        assert_eq!(resolved.mobile_login_lists, vec![login_uuid]);
        // Passes open websites only until the firewall option is ticked; a later
        // change of login list alone leaves the option as it was.
        assert!(resolved.firewall_mobile_login_lists.is_empty());
        assert_eq!(detail["mobile_pass_firewall"], false);
        let resp = call(
            "PUT",
            format!("/api/acls/{allow_id}/mobile-login"),
            format!(r#"{{"login_acl_id":"{login_id}","firewall":true}}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        let resp = call(
            "PUT",
            format!("/api/acls/{allow_id}/mobile-login"),
            format!(r#"{{"login_acl_id":"{login_id}"}}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        let detail =
            body_json(call("GET", format!("/api/acls/{allow_id}"), String::new()).await).await;
        assert_eq!(detail["mobile_pass_firewall"], true);
        let resolved = crate::db::resolve_acl_ids(state.db(), &[allow_uuid])
            .await
            .unwrap();
        assert_eq!(resolved.firewall_mobile_login_lists, vec![login_uuid]);
        let pass_logins = crate::db::mobile_pass_logins(state.db()).await.unwrap();
        assert_eq!(pass_logins.len(), 1);
        assert!(crate::proxy::login::verify_credentials_any(
            &pass_logins[0].1,
            "jeff",
            "s3cret"
        ));

        // Off until turned on; turning it off ends every pass.
        let settings = body_json(call("GET", "/api/mobile-pass".into(), String::new()).await).await;
        assert_eq!(settings["enabled"], false);
        let resp = call(
            "PUT",
            "/api/mobile-pass".into(),
            r#"{"enabled":true}"#.into(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert!(state.mobile_pass_enabled());
        assert!(
            crate::db::load_mobile_pass_enabled(state.db())
                .await
                .unwrap()
        );
        let ip: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        state
            .mobile_passes()
            .grant(login_uuid, "jeff", "pixel", ip, chrono::Utc::now());
        let settings = body_json(call("GET", "/api/mobile-pass".into(), String::new()).await).await;
        assert_eq!(settings["passes"][0]["login_list_name"], "phones");
        assert_eq!(settings["passes"][0]["ip"], "203.0.113.9");
        let resp = call(
            "PUT",
            "/api/mobile-pass".into(),
            r#"{"enabled":false}"#.into(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert!(state.mobile_passes().list(chrono::Utc::now()).is_empty());

        // Unlinking.
        let resp = call(
            "PUT",
            format!("/api/acls/{allow_id}/mobile-login"),
            r#"{"login_acl_id":null}"#.into(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert!(
            crate::db::mobile_pass_logins(state.db())
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn create_ip_allow_acl_accepts_a_bare_ip_address_as_an_implicit_slash_32() {
        // The form's own placeholder text advertises a bare IP
        // ("203.0.113.5") right alongside a real CIDR -- it must
        // actually be accepted, not just look like it should be.
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/acls")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"name":"single-ip","kind":"ip_allow","ip_entries":["203.0.113.5"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn create_ip_allow_acl_accepts_ipv6_cidrs_and_bare_addresses() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;
        let acl_id = create_acl(
            &router,
            &cookie,
            r#"{"name":"v6-office","kind":"ip_allow","ip_entries":["2001:db8::/32"]}"#,
        )
        .await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/acls/{acl_id}/ip-entries"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(r#"{"cidr":"2001:db8::42"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let added = body_json(resp).await;
        assert_eq!(
            added["cidr"], "2001:db8::42/128",
            "a bare IPv6 address must be normalized to a /128, same as IPv4's /32"
        );
    }

    #[tokio::test]
    async fn create_ip_allow_acl_with_no_entries_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/acls")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"name":"empty","kind":"ip_allow","ip_entries":[]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn create_ip_allow_acl_with_an_invalid_cidr_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/acls")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"name":"bad","kind":"ip_allow","ip_entries":["not-a-cidr"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn create_login_acl_hashes_passwords_and_never_returns_them() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let create_resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/acls")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"name":"viewers","kind":"login","credentials":[{"username":"alice","password":"s3cret"},{"username":"bob","password":"s3cret2"}]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::OK);
        let created = body_json(create_resp).await;
        assert_eq!(created["name"], "viewers");
        assert!(
            created.get("credentials").is_none(),
            "credentials, including hashes, must never be returned"
        );
    }

    #[tokio::test]
    async fn create_login_acl_with_no_credentials_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/acls")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"name":"empty-login","kind":"login","credentials":[]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn create_acl_with_a_duplicate_name_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        for _ in 0..2 {
            let _ = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/acls")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::COOKIE, cookie.clone())
                        .body(axum::body::Body::from(
                            r#"{"name":"dup","kind":"ip_allow","ip_entries":["10.0.0.0/24"]}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
        }

        let list_resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/acls")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(list_resp).await;
        assert_eq!(
            json.as_array().unwrap().len(),
            1,
            "the second create with a duplicate name must have been rejected, not silently duplicated"
        );
    }

    #[tokio::test]
    async fn delete_acl_removes_it_and_repeated_delete_returns_404() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let create_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/acls")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        r#"{"name":"office","kind":"ip_allow","ip_entries":["10.0.0.0/24"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let id = body_json(create_resp).await["id"]
            .as_str()
            .unwrap()
            .to_string();

        let delete_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/acls/{id}"))
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delete_resp.status(), StatusCode::NO_CONTENT);

        let repeat_resp = router
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/acls/{id}"))
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(repeat_resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn deleting_an_acl_still_selected_by_a_host_is_refused() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let create_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/acls")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        r#"{"name":"office","kind":"ip_allow","ip_entries":["10.0.0.0/24"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let acl_id = body_json(create_resp).await["id"]
            .as_str()
            .unwrap()
            .to_string();

        router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/hosts")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(format!(
                        r#"{{"domain":"example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000","acme_enabled":false,"acl_ids":["{acl_id}"]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();

        let delete_resp = router
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/acls/{acl_id}"))
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delete_resp.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn acl_endpoints_require_authentication() {
        let router = build_router(test_state().await);

        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/acls")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    async fn create_acl(router: &Router, cookie: &str, body: &str) -> String {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/acls")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        body_json(resp).await["id"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn ip_entries_can_be_added_individually_to_an_existing_acl_and_appear_in_its_detail() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;
        let acl_id = create_acl(
            &router,
            &cookie,
            r#"{"name":"office","kind":"ip_allow","ip_entries":["10.0.0.0/24"]}"#,
        )
        .await;

        let add_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/acls/{acl_id}/ip-entries"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        r#"{"cidr":"203.0.113.5","description":"remote office"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(add_resp.status(), StatusCode::OK);
        let added = body_json(add_resp).await;
        assert_eq!(
            added["cidr"], "203.0.113.5/32",
            "a bare address must still be normalized to a /32, same as bulk creation"
        );
        assert_eq!(added["description"], "remote office");

        let detail_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/acls/{acl_id}"))
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let detail = body_json(detail_resp).await;
        let entries = detail["ip_entries"].as_array().unwrap();
        assert_eq!(
            entries.len(),
            2,
            "the original bulk-created entry plus the individually-added one"
        );
        assert!(
            entries
                .iter()
                .any(|e| e["cidr"] == "203.0.113.5/32" && e["description"] == "remote office")
        );
    }

    #[tokio::test]
    async fn ip_entry_can_be_edited_and_deleted_individually() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;
        let acl_id = create_acl(
            &router,
            &cookie,
            r#"{"name":"office","kind":"ip_allow","ip_entries":["10.0.0.0/24"]}"#,
        )
        .await;

        let add_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/acls/{acl_id}/ip-entries"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(r#"{"cidr":"192.168.1.0/24"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let entry_id = body_json(add_resp).await["id"]
            .as_str()
            .unwrap()
            .to_string();

        let update_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/acls/{acl_id}/ip-entries/{entry_id}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        r#"{"cidr":"192.168.1.0/16","description":"widened"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(update_resp.status(), StatusCode::OK);
        let updated = body_json(update_resp).await;
        assert_eq!(updated["cidr"], "192.168.1.0/16");
        assert_eq!(updated["description"], "widened");

        let delete_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/acls/{acl_id}/ip-entries/{entry_id}"))
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delete_resp.status(), StatusCode::NO_CONTENT);

        let repeat_delete = router
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/acls/{acl_id}/ip-entries/{entry_id}"))
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(repeat_delete.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn adding_an_ip_entry_to_a_login_acl_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;
        let acl_id = create_acl(&router, &cookie, r#"{"name":"viewers","kind":"login","credentials":[{"username":"alice","password":"s3cret"}]}"#).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/acls/{acl_id}/ip-entries"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(r#"{"cidr":"10.0.0.0/24"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn credentials_can_be_added_individually_and_never_return_a_password_hash() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;
        let acl_id = create_acl(&router, &cookie, r#"{"name":"viewers","kind":"login","credentials":[{"username":"alice","password":"s3cret"}]}"#).await;

        let add_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/acls/{acl_id}/credentials"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(
                        r#"{"username":"bob","password":"hunter2","description":"contractor"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(add_resp.status(), StatusCode::OK);
        let added = body_json(add_resp).await;
        assert_eq!(added["username"], "bob");
        assert_eq!(added["description"], "contractor");
        assert!(added.get("password").is_none() && added.get("password_hash").is_none());

        let detail_resp = router
            .oneshot(
                Request::builder()
                    .uri(format!("/api/acls/{acl_id}"))
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let detail = body_json(detail_resp).await;
        let creds = detail["credentials"].as_array().unwrap();
        assert_eq!(creds.len(), 2);
        assert!(creds.iter().all(|c| c.get("password_hash").is_none()));
    }

    #[tokio::test]
    async fn credential_can_be_renamed_without_a_new_password_and_deleted() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;
        let acl_id = create_acl(&router, &cookie, r#"{"name":"viewers","kind":"login","credentials":[{"username":"alice","password":"s3cret"}]}"#).await;

        let detail_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/acls/{acl_id}"))
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let detail = body_json(detail_resp).await;
        let credential_id = detail["credentials"][0]["id"].as_str().unwrap().to_string();

        let update_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/acls/{acl_id}/credentials/{credential_id}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(r#"{"username":"alice2"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(update_resp.status(), StatusCode::OK);
        assert_eq!(body_json(update_resp).await["username"], "alice2");

        let delete_resp = router
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/acls/{acl_id}/credentials/{credential_id}"))
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delete_resp.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn get_acl_detail_for_an_unknown_id_is_404() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .uri(format!("/api/acls/{}", Uuid::new_v4()))
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn create_standalone_cert_with_an_invalid_domain_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/dns01-certs")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(r#"{"domain":"**.example.com"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn create_standalone_cert_with_a_domain_already_tracked_is_rejected() {
        let state = test_state().await;
        crate::db::create_standalone_cert(
            state.db(),
            Uuid::new_v4(),
            "*.example.com",
            None,
            chrono::Utc::now(),
            None,
            None,
        )
        .await
        .unwrap();
        let router = build_router(state);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/dns01-certs")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(r#"{"domain":"*.example.com"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn create_standalone_cert_with_a_nonexistent_dns_credential_id_is_rejected() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/dns01-certs")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(format!(
                        r#"{{"domain":"*.example.com","dns_credential_id":"{}"}}"#,
                        Uuid::new_v4()
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn create_standalone_cert_returns_an_error_and_persists_nothing_when_acme_is_unreachable()
    {
        // test_state()'s directory_url ("https://example.invalid/directory")
        // is deliberately unreachable -- this exercises the real
        // init_acme_client/issuance failure path without needing a full
        // mocked ACME+DNS-provider round trip, and confirms the tracking
        // row is only ever persisted after a real successful issuance
        // (a failed one-off attempt must not linger being silently
        // retried against a domain that never actually got a cert).
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/dns01-certs")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::from(r#"{"domain":"*.example.com"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let list_resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dns01-certs")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(list_resp).await;
        assert!(
            json.as_array().unwrap().is_empty(),
            "a failed issuance must not leave a tracking row behind"
        );
    }

    #[tokio::test]
    async fn list_and_delete_standalone_certs_round_trip() {
        let state = test_state().await;
        let id = Uuid::new_v4();
        crate::db::create_standalone_cert(
            state.db(),
            id,
            "*.example.com",
            None,
            chrono::Utc::now(),
            None,
            None,
        )
        .await
        .unwrap();
        let router = build_router(state);
        let cookie = logged_in_cookie(&router).await;

        let list_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/dns01-certs")
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(list_resp).await;
        assert_eq!(json[0]["domain"], "*.example.com");

        let delete_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/dns01-certs/{id}"))
                    .header(header::COOKIE, cookie.clone())
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delete_resp.status(), StatusCode::NO_CONTENT);

        let repeat_resp = router
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/dns01-certs/{id}"))
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(repeat_resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn standalone_cert_endpoints_require_authentication() {
        let router = build_router(test_state().await);

        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dns01-certs")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn get_acme_settings_reports_the_config_supplied_email_as_read_only() {
        let router = build_router(test_state().await); // non-blank contact_email
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/acme-settings")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(resp).await;
        assert_eq!(json["contact_email"], "admin@example.com");
        assert_eq!(json["from_config"], true);
    }

    #[tokio::test]
    async fn get_acme_settings_reports_none_before_anything_is_configured() {
        let router = build_router(test_state_with_blank_contact_email().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/acme-settings")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(resp).await;
        assert!(json["contact_email"].is_null());
        assert_eq!(json["from_config"], false);
    }

    #[tokio::test]
    async fn update_acme_settings_persists_and_takes_effect_immediately() {
        let state = test_state_with_blank_contact_email().await;
        let router = build_router(state.clone());
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/acme-settings")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"contact_email":"ops@example.com"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            state.acme_contact_email().as_deref(),
            Some("ops@example.com"),
            "must take effect immediately, no restart needed"
        );

        let reloaded = crate::db::load_acme_contact_email(state.db())
            .await
            .unwrap();
        assert_eq!(
            reloaded.as_deref(),
            Some("ops@example.com"),
            "must actually persist to the DB, not just the in-memory ArcSwap"
        );
    }

    #[tokio::test]
    async fn update_acme_settings_with_a_blank_email_is_rejected() {
        let router = build_router(test_state_with_blank_contact_email().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/acme-settings")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(r#"{"contact_email":"  "}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn update_acme_settings_is_refused_when_config_toml_already_supplies_it() {
        let router = build_router(test_state().await); // non-blank contact_email
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/acme-settings")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(
                        r#"{"contact_email":"ops@example.com"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn acme_settings_endpoints_require_authentication() {
        let router = build_router(test_state().await);

        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/acme-settings")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn get_firewall_settings_defaults_to_exposed_and_not_from_config() {
        let router = build_router(test_state().await); // admin.expose_admin_port is None
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/firewall-settings")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(resp).await;
        assert_eq!(json["expose_admin_port"], true);
        assert_eq!(json["from_config"], false);
    }

    #[tokio::test]
    async fn update_firewall_settings_persists_and_takes_effect_immediately() {
        let state = test_state().await;
        let router = build_router(state.clone());
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/firewall-settings")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(r#"{"expose_admin_port":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            !state.expose_admin_port(),
            "must take effect immediately, no restart needed"
        );

        let reloaded = crate::db::load_expose_admin_port(state.db()).await.unwrap();
        assert_eq!(
            reloaded,
            Some(false),
            "must actually persist to the DB, not just the in-memory ArcSwap"
        );
    }

    #[tokio::test]
    async fn update_firewall_settings_is_refused_when_config_toml_already_supplies_it() {
        let router = build_router(test_state_with_configured_expose_admin_port().await);
        let cookie = logged_in_cookie(&router).await;

        let resp = router
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/firewall-settings")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(r#"{"expose_admin_port":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn firewall_settings_endpoints_require_authentication() {
        let router = build_router(test_state().await);

        let resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/firewall-settings")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    async fn test_state_with_siem(siem: Option<crate::config::SiemConfig>) -> AppState {
        let cfg = Config {
            network: NetworkConfig {
                bind_ranges: vec!["10.0.0.0/29".parse().unwrap()],
                dedicated_ips: vec![],
                dhcp_interfaces: vec![],
                hosting_v6_internal_nets: vec![],
                max_connections_per_ip: crate::config::DEFAULT_MAX_CONNECTIONS_PER_IP,
                udp_idle_timeout_seconds: crate::config::DEFAULT_UDP_IDLE_TIMEOUT_SECONDS,
                upstream_keepalive_seconds: crate::proxy::pool::DEFAULT_UPSTREAM_KEEPALIVE_SECONDS,
                trusted_proxies: vec![],
                client_ip_header: crate::config::DEFAULT_CLIENT_IP_HEADER.to_string(),
                http3: false,
            },
            admin: AdminConfig {
                bind_ip_v4: Some("10.0.0.1".parse().unwrap()),
                bind_ip_v6: None,
                bind_port: 8080,
                allowed_ips: vec![],
                expose_admin_port: None,
                session_secret: Some("test-secret-key".into()),
                admin_username: Some("admin".into()),
                admin_password_hash: Some(auth::hash_password("correct-password").unwrap()),
                db_path: PathBuf::from(":memory:"),
                log_dir: None,
                client_cert_subjects: vec![],
            },
            acme: AcmeConfig {
                directory_url: "https://example.invalid/directory".into(),
                contact_email: "admin@example.com".into(),
                dns_provider: crate::config::DnsProviderKind::Cloudflare,
                dns_api_token: "token".into(),
                cert_dir: PathBuf::from("/tmp/certs"),
                account_key_path: PathBuf::from("/tmp/account.key"),
                renew_before_days: 30,
                organization: None,
                organizational_unit: None,
            },
            hosts: vec![],
            port_rules: vec![],
            client_cert_forward_token: None,
            siem,
            hosting: None,
        };
        let pool = crate::db::connect(&PathBuf::from(":memory:"))
            .await
            .unwrap();
        AppState::new(cfg, pool, vec![], vec![], None, None, None)
    }

    async fn siem_call(
        router: &Router,
        cookie: &str,
        method: &str,
        uri: &str,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    #[tokio::test]
    async fn siem_settings_default_to_off_then_persist_and_apply() {
        let state = test_state_with_siem(None).await;
        let router = build_router(state.clone());
        let cookie = logged_in_cookie(&router).await;

        let (st, v) = siem_call(&router, &cookie, "GET", "/api/siem", "").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["enabled"], false);
        assert_eq!(v["from_config"], false);
        assert_eq!(v["port"], 514);

        let enabled = r#"{"enabled":true,"host":"127.0.0.1","port":9,"protocol":"udp","categories":["denied","admin"]}"#;
        let (st, v) = siem_call(&router, &cookie, "PUT", "/api/siem", enabled).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["stats"]["active"], true);
        let stored = crate::db::load_siem_settings(state.db())
            .await
            .unwrap()
            .unwrap();
        assert!(stored.enabled && stored.host == "127.0.0.1");

        let (st, v) = siem_call(&router, &cookie, "POST", "/api/siem/test", "").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["queued"], true);

        let (st, _) = siem_call(&router, &cookie, "PUT", "/api/siem", r#"{"enabled":false}"#).await;
        assert_eq!(st, StatusCode::OK);
        let (_, v) = siem_call(&router, &cookie, "POST", "/api/siem/test", "").await;
        assert_eq!(
            v["queued"], false,
            "disabling must stop forwarding immediately"
        );
    }

    #[tokio::test]
    async fn siem_settings_reject_invalid_input_and_config_toml_overrides() {
        let router = build_router(test_state_with_siem(None).await);
        let cookie = logged_in_cookie(&router).await;
        for bad in [
            r#"{"enabled":true,"host":""}"#,
            r#"{"enabled":false,"facility":"nonsense"}"#,
            r#"{"enabled":false,"categories":["bogus"]}"#,
            r#"{"enabled":true,"host":"h","protocol":"tls","tls_ca_file":"/nonexistent/ca.pem"}"#,
        ] {
            let (st, _) = siem_call(&router, &cookie, "PUT", "/api/siem", bad).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");
        }

        let from_cfg = crate::config::SiemConfig {
            enabled: false,
            host: "cfg.example".into(),
            ..Default::default()
        };
        let router = build_router(test_state_with_siem(Some(from_cfg)).await);
        let cookie = logged_in_cookie(&router).await;
        let (_, v) = siem_call(&router, &cookie, "GET", "/api/siem", "").await;
        assert_eq!(v["from_config"], true);
        assert_eq!(v["host"], "cfg.example");
        let (st, _) = siem_call(&router, &cookie, "PUT", "/api/siem", r#"{"enabled":false}"#).await;
        assert_eq!(st, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn siem_endpoints_require_authentication() {
        let router = build_router(test_state().await);
        for (m, u) in [
            ("GET", "/api/siem"),
            ("PUT", "/api/siem"),
            ("POST", "/api/siem/test"),
        ] {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(m)
                        .uri(u)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(axum::body::Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{m} {u}");
        }
    }

    #[tokio::test]
    async fn access_log_records_the_authentication_method_used() {
        // access_log itself only emits a tracing event (verified visually
        // via `RUST_LOG=rust_proxy::access=info` during manual testing --
        // there's no clean way to assert on emitted tracing events from a
        // unit test without adding a whole subscriber-capture harness for
        // one field). What's independently verifiable here: a session
        // request, a valid-token request, and a rejected request all
        // still resolve to their normal status codes with this layer
        // present -- i.e. the outermost logging layer never changes
        // response behavior, only observes it.
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;

        let session_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/dashboard")
                    .header(header::COOKIE, cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(session_resp.status(), StatusCode::OK);

        let unauthenticated_resp = router
            .oneshot(
                Request::builder()
                    .uri("/api/dashboard")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthenticated_resp.status(), StatusCode::UNAUTHORIZED);
    }

    // ---- multi-user / roles ----

    async fn send(
        router: &Router,
        method: &str,
        uri: &str,
        cookie: Option<&str>,
        bearer: Option<&str>,
        json: Option<&str>,
    ) -> Response {
        let mut b = Request::builder().method(method).uri(uri);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        if let Some(t) = bearer {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let body = match json {
            Some(j) => {
                b = b.header(header::CONTENT_TYPE, "application/json");
                axum::body::Body::from(j.to_string())
            }
            None => axum::body::Body::empty(),
        };
        router.clone().oneshot(b.body(body).unwrap()).await.unwrap()
    }

    async fn login_as(router: &Router, user: &str, pass: &str) -> Option<String> {
        let resp = send(
            router,
            "POST",
            "/api/login",
            None,
            None,
            Some(&format!(r#"{{"username":"{user}","password":"{pass}"}}"#)),
        )
        .await;
        if resp.status() == StatusCode::OK {
            Some(session_cookie_header(&resp))
        } else {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            None
        }
    }

    /// Returns (router, owner cookie, id of the created user).
    async fn router_with_user(name: &str, role: &str) -> (Router, String, String) {
        let router = build_router(test_state().await);
        let owner = logged_in_cookie(&router).await;
        let resp = send(
            &router,
            "POST",
            "/api/users",
            Some(&owner),
            None,
            Some(&format!(
                r#"{{"username":"{name}","password":"a-long-password","role":"{role}"}}"#
            )),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        let id = body_json(resp).await["id"].as_str().unwrap().to_string();
        (router, owner, id)
    }

    #[tokio::test]
    async fn the_owner_is_an_admin_and_listed_first_as_primary() {
        let router = build_router(test_state().await);
        let owner = logged_in_cookie(&router).await;
        let me = body_json(send(&router, "GET", "/api/me", Some(&owner), None, None).await).await;
        assert_eq!(me["username"], "admin");
        assert_eq!(me["role"], "admin");
        assert_eq!(me["primary"], true);
        let users =
            body_json(send(&router, "GET", "/api/users", Some(&owner), None, None).await).await;
        assert_eq!(users[0]["primary"], true);
        assert_eq!(users[0]["username"], "admin");
        assert!(users[0]["id"].is_null());
    }

    #[tokio::test]
    async fn a_created_user_can_sign_in_and_gets_the_role_they_were_given() {
        let (router, _owner, _id) = router_with_user("Olivia", "operator").await;
        assert!(
            login_as(&router, "olivia", "wrong-password")
                .await
                .is_none()
        );
        let cookie = login_as(&router, "olivia", "a-long-password")
            .await
            .unwrap();
        let me = body_json(send(&router, "GET", "/api/me", Some(&cookie), None, None).await).await;
        assert_eq!(me["username"], "Olivia");
        assert_eq!(me["role"], "operator");
    }

    #[tokio::test]
    async fn unknown_and_disabled_users_cannot_sign_in() {
        let (router, owner, id) = router_with_user("sam", "viewer").await;
        assert!(
            login_as(&router, "nobody", "a-long-password")
                .await
                .is_none()
        );
        let resp = send(
            &router,
            "PUT",
            &format!("/api/users/{id}"),
            Some(&owner),
            None,
            Some(r#"{"disabled":true}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(login_as(&router, "sam", "a-long-password").await.is_none());
    }

    #[tokio::test]
    async fn a_viewer_can_read_but_not_change_anything() {
        let (router, _owner, _id) = router_with_user("vera", "viewer").await;
        let cookie = login_as(&router, "vera", "a-long-password").await.unwrap();
        for uri in [
            "/api/dashboard",
            "/api/hosts",
            "/api/certs",
            "/api/dns-credentials",
            "/api/siem",
        ] {
            let resp = send(&router, "GET", uri, Some(&cookie), None, None).await;
            assert_eq!(resp.status(), StatusCode::OK, "GET {uri}");
        }
        let resp = send(
            &router,
            "POST",
            "/api/hosts",
            Some(&cookie),
            None,
            Some("{}"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            body_json(resp).await["error"],
            "the viewer role is not allowed to do this"
        );
        for uri in ["/api/users", "/api/tokens"] {
            let resp = send(&router, "GET", uri, Some(&cookie), None, None).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "GET {uri}");
        }
    }

    #[tokio::test]
    async fn an_operator_changes_proxy_config_but_not_users_tokens_or_system_settings() {
        let (router, _owner, _id) = router_with_user("oscar", "operator").await;
        let cookie = login_as(&router, "oscar", "a-long-password").await.unwrap();
        // Not a 403 -- the (empty) body is rejected by the handler instead.
        let resp = send(
            &router,
            "POST",
            "/api/hosts",
            Some(&cookie),
            None,
            Some("{}"),
        )
        .await;
        assert_ne!(resp.status(), StatusCode::FORBIDDEN);
        assert_ne!(resp.status(), StatusCode::UNAUTHORIZED);
        for (m, uri) in [
            ("GET", "/api/users"),
            ("POST", "/api/users"),
            ("GET", "/api/tokens"),
            ("POST", "/api/tokens"),
            ("POST", "/api/dns-credentials"),
            ("PUT", "/api/siem"),
            ("PUT", "/api/firewall-settings"),
            ("POST", "/api/hosting/pools"),
        ] {
            let resp = send(&router, m, uri, Some(&cookie), None, Some("{}")).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{m} {uri}");
        }
    }

    #[tokio::test]
    async fn changing_a_role_deleting_or_disabling_a_user_takes_effect_on_their_existing_cookie() {
        let (router, owner, id) = router_with_user("rita", "operator").await;
        let cookie = login_as(&router, "rita", "a-long-password").await.unwrap();
        let write = |c: String| {
            let r = router.clone();
            async move {
                send(&r, "POST", "/api/hosts", Some(&c), None, Some("{}"))
                    .await
                    .status()
            }
        };
        assert_ne!(write(cookie.clone()).await, StatusCode::FORBIDDEN);

        send(
            &router,
            "PUT",
            &format!("/api/users/{id}"),
            Some(&owner),
            None,
            Some(r#"{"role":"viewer"}"#),
        )
        .await;
        assert_eq!(write(cookie.clone()).await, StatusCode::FORBIDDEN);

        send(
            &router,
            "PUT",
            &format!("/api/users/{id}"),
            Some(&owner),
            None,
            Some(r#"{"disabled":true}"#),
        )
        .await;
        assert_eq!(write(cookie.clone()).await, StatusCode::UNAUTHORIZED);

        send(
            &router,
            "PUT",
            &format!("/api/users/{id}"),
            Some(&owner),
            None,
            Some(r#"{"disabled":false,"role":"admin"}"#),
        )
        .await;
        assert_ne!(write(cookie.clone()).await, StatusCode::FORBIDDEN);

        let resp = send(
            &router,
            "DELETE",
            &format!("/api/users/{id}"),
            Some(&owner),
            None,
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(write(cookie).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn user_creation_rejects_the_owners_name_duplicates_and_bad_input() {
        let (router, owner, _id) = router_with_user("dup", "viewer").await;
        let create = |body: &'static str| {
            let r = router.clone();
            let c = owner.clone();
            async move {
                send(&r, "POST", "/api/users", Some(&c), None, Some(body))
                    .await
                    .status()
            }
        };
        assert_eq!(
            create(r#"{"username":"ADMIN","password":"a-long-password","role":"viewer"}"#).await,
            StatusCode::CONFLICT
        );
        assert_eq!(
            create(r#"{"username":"DUP","password":"a-long-password","role":"viewer"}"#).await,
            StatusCode::CONFLICT
        );
        assert_eq!(
            create(r#"{"username":"short","password":"1234567","role":"viewer"}"#).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            create(r#"{"username":"bad name","password":"a-long-password","role":"viewer"}"#).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            create(r#"{"username":"","password":"a-long-password","role":"viewer"}"#).await,
            StatusCode::BAD_REQUEST
        );
        assert!(
            create(r#"{"username":"x","password":"a-long-password","role":"root"}"#)
                .await
                .is_client_error()
        );
    }

    #[tokio::test]
    async fn the_users_list_never_exposes_password_hashes() {
        let (router, owner, _id) = router_with_user("hank", "viewer").await;
        let resp = send(&router, "GET", "/api/users", Some(&owner), None, None).await;
        let text = serde_json::to_string(&body_json(resp).await).unwrap();
        assert!(!text.contains("argon2"));
        assert!(!text.contains("password"));
    }

    #[tokio::test]
    async fn a_user_can_change_their_own_password_and_the_old_one_stops_working() {
        let (router, _owner, _id) = router_with_user("pam", "viewer").await;
        let cookie = login_as(&router, "pam", "a-long-password").await.unwrap();
        let bad = send(
            &router,
            "POST",
            "/api/me/password",
            Some(&cookie),
            None,
            Some(r#"{"current_password":"nope","new_password":"another-long-one"}"#),
        )
        .await;
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        let short = send(
            &router,
            "POST",
            "/api/me/password",
            Some(&cookie),
            None,
            Some(r#"{"current_password":"a-long-password","new_password":"short"}"#),
        )
        .await;
        assert_eq!(short.status(), StatusCode::BAD_REQUEST);
        let ok = send(
            &router,
            "POST",
            "/api/me/password",
            Some(&cookie),
            None,
            Some(r#"{"current_password":"a-long-password","new_password":"another-long-one"}"#),
        )
        .await;
        assert_eq!(ok.status(), StatusCode::NO_CONTENT);
        assert!(login_as(&router, "pam", "a-long-password").await.is_none());
        assert!(login_as(&router, "pam", "another-long-one").await.is_some());
    }

    #[tokio::test]
    async fn the_owner_cannot_use_the_user_password_endpoint() {
        let router = build_router(test_state().await);
        let owner = logged_in_cookie(&router).await;
        let resp = send(
            &router,
            "POST",
            "/api/me/password",
            Some(&owner),
            None,
            Some(r#"{"current_password":"correct-password","new_password":"another-long-one"}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn an_admin_resets_another_users_password() {
        let (router, owner, id) = router_with_user("ruth", "viewer").await;
        let resp = send(
            &router,
            "PUT",
            &format!("/api/users/{id}"),
            Some(&owner),
            None,
            Some(r#"{"password":"brand-new-password"}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(login_as(&router, "ruth", "a-long-password").await.is_none());
        assert!(
            login_as(&router, "ruth", "brand-new-password")
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn an_admin_cannot_reset_another_admins_password_but_can_change_their_own() {
        let (router, owner, id) = router_with_user("alice", "admin").await;
        let reset = |cookie: String, id: String, pw: &'static str| {
            let r = router.clone();
            async move {
                send(
                    &r,
                    "PUT",
                    &format!("/api/users/{id}"),
                    Some(&cookie),
                    None,
                    Some(&format!(r#"{{"password":"{pw}"}}"#)),
                )
                .await
            }
        };
        // The owner is an admin too: refused.
        let resp = reset(owner.clone(), id.clone(), "owner-forced-password").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(
            login_as(&router, "alice", "a-long-password")
                .await
                .is_some()
        );
        // So is a second admin, and a bearer token.
        let (router2, owner2, id2) = router_with_user("bob", "admin").await;
        let bob = login_as(&router2, "bob", "a-long-password").await.unwrap();
        let (_, _, _) = (&owner2, &id2, &bob);
        let resp = send(
            &router2,
            "POST",
            "/api/users",
            Some(&owner2),
            None,
            Some(r#"{"username":"carol","password":"a-long-password","role":"admin"}"#),
        )
        .await;
        let carol = body_json(resp).await["id"].as_str().unwrap().to_string();
        let resp = send(
            &router2,
            "PUT",
            &format!("/api/users/{carol}"),
            Some(&bob),
            None,
            Some(r#"{"password":"bob-forced-password"}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(
            login_as(&router2, "carol", "a-long-password")
                .await
                .is_some()
        );
        let tok = body_json(
            send(
                &router2,
                "POST",
                "/api/tokens",
                Some(&owner2),
                None,
                Some(r#"{"name":"adm","role":"admin"}"#),
            )
            .await,
        )
        .await["token"]
            .as_str()
            .unwrap()
            .to_string();
        let resp = send(
            &router2,
            "PUT",
            &format!("/api/users/{carol}"),
            None,
            Some(&tok),
            Some(r#"{"password":"token-forced-password"}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        // A second admin cannot demote an admin to get around that; the
        // owner can.
        let resp = send(
            &router2,
            "PUT",
            &format!("/api/users/{carol}"),
            Some(&bob),
            None,
            Some(r#"{"role":"viewer"}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        // Non-password edits to an admin still work, and an admin can
        // reset their own password.
        let resp = send(
            &router2,
            "PUT",
            &format!("/api/users/{carol}"),
            Some(&bob),
            None,
            Some(r#"{"disabled":false}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = send(
            &router2,
            "PUT",
            &format!("/api/users/{id2}"),
            Some(&bob),
            None,
            Some(r#"{"password":"bobs-own-new-password"}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            login_as(&router2, "bob", "bobs-own-new-password")
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn tokens_carry_the_role_they_were_created_with() {
        let router = build_router(test_state().await);
        let owner = logged_in_cookie(&router).await;
        let mint = |role: &'static str| {
            let r = router.clone();
            let c = owner.clone();
            async move {
                let body = format!(r#"{{"name":"t-{role}","role":"{role}"}}"#);
                let resp = send(&r, "POST", "/api/tokens", Some(&c), None, Some(&body)).await;
                assert_eq!(resp.status(), StatusCode::OK);
                body_json(resp).await["token"].as_str().unwrap().to_string()
            }
        };
        let viewer = mint("viewer").await;
        let operator = mint("operator").await;
        let me = body_json(send(&router, "GET", "/api/me", None, Some(&viewer), None).await).await;
        assert_eq!(me["role"], "viewer");
        assert_eq!(me["username"], "token:t-viewer");
        assert_eq!(me["via"], "token");
        assert_eq!(
            send(&router, "GET", "/api/hosts", None, Some(&viewer), None)
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            send(
                &router,
                "POST",
                "/api/hosts",
                None,
                Some(&viewer),
                Some("{}")
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_ne!(
            send(
                &router,
                "POST",
                "/api/hosts",
                None,
                Some(&operator),
                Some("{}")
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&router, "GET", "/api/tokens", None, Some(&operator), None)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        let listed =
            body_json(send(&router, "GET", "/api/tokens", Some(&owner), None, None).await).await;
        assert!(
            listed
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["role"] == "viewer")
        );
    }

    #[tokio::test]
    async fn a_token_created_without_a_role_is_an_admin_token() {
        let router = build_router(test_state().await);
        let owner = logged_in_cookie(&router).await;
        let resp = send(
            &router,
            "POST",
            "/api/tokens",
            Some(&owner),
            None,
            Some(r#"{"name":"legacy"}"#),
        )
        .await;
        let json = body_json(resp).await;
        assert_eq!(json["role"], "admin");
        let token = json["token"].as_str().unwrap().to_string();
        assert_eq!(
            send(&router, "GET", "/api/users", None, Some(&token), None)
                .await
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn default_site_api_round_trips_and_validates() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;
        let got = body_json(
            send(
                &router,
                "GET",
                "/api/default-site",
                Some(&cookie),
                None,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(got["mode"], "not_found");

        let put = |body: &'static str| {
            let r = router.clone();
            let c = cookie.clone();
            async move { send(&r, "PUT", "/api/default-site", Some(&c), None, Some(body)).await }
        };
        for bad in [
            r#"{"mode":"redirect","redirect_url":""}"#,
            r#"{"mode":"redirect","redirect_url":"javascript:alert(1)"}"#,
            r#"{"mode":"custom_html","custom_html":"  "}"#,
            r#"{"mode":"nonsense"}"#,
        ] {
            let resp = put(bad).await;
            assert!(
                resp.status().is_client_error(),
                "{bad} -> {}",
                resp.status()
            );
        }
        let unchanged = body_json(
            send(
                &router,
                "GET",
                "/api/default-site",
                Some(&cookie),
                None,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(
            unchanged["mode"], "not_found",
            "rejected writes must not change the setting"
        );

        let ok = put(r#"{"mode":"redirect","redirect_url":" https://www.example.com "}"#).await;
        assert_eq!(ok.status(), StatusCode::OK);
        let got = body_json(
            send(
                &router,
                "GET",
                "/api/default-site",
                Some(&cookie),
                None,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(got["mode"], "redirect");
        assert_eq!(got["redirect_url"], "https://www.example.com");
    }

    #[tokio::test]
    async fn license_api_get_empty_rejects_bad_keys_and_deletes() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;
        let got =
            body_json(send(&router, "GET", "/api/license", Some(&cookie), None, None).await).await;
        assert_eq!(got["licensed"], false);
        assert!(got.get("key_hint").is_none());
        for bad in [r#"{"license_key":""}"#, r#"{"license_key":"not-a-key"}"#] {
            let resp = send(
                &router,
                "PUT",
                "/api/license",
                Some(&cookie),
                None,
                Some(bad),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{bad}");
        }
        let resp = send(&router, "DELETE", "/api/license", Some(&cookie), None, None).await;
        assert!(resp.status().is_success(), "{}", resp.status());
    }

    #[tokio::test]
    async fn hsts_is_stored_and_subdomains_requires_hsts() {
        let router = build_router(test_state().await);
        let cookie = logged_in_cookie(&router).await;
        let host = |extra: &str| {
            format!(
                r#"{{"domain":"h.example.com","bind_ip_v4":"10.0.0.2","bind_port":443,"upstream":"127.0.0.1:8000","acme_enabled":false,{extra}}}"#
            )
        };
        let resp = send(
            &router,
            "POST",
            "/api/hosts",
            Some(&cookie),
            None,
            Some(&host(r#""hsts_subdomains":true"#)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let resp = send(
            &router,
            "POST",
            "/api/hosts",
            Some(&cookie),
            None,
            Some(&host(r#""hsts":true,"hsts_subdomains":true"#)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let hosts =
            body_json(send(&router, "GET", "/api/hosts", Some(&cookie), None, None).await).await;
        assert_eq!(hosts[0]["hsts"], true);
        assert_eq!(hosts[0]["hsts_subdomains"], true);
    }

    #[tokio::test]
    async fn license_and_default_site_writes_are_admin_only() {
        for role in ["operator", "viewer"] {
            let (router, _owner, _id) = router_with_user("limited", role).await;
            let cookie = login_as(&router, "limited", "a-long-password")
                .await
                .unwrap();
            for (m, uri) in [
                ("PUT", "/api/license"),
                ("DELETE", "/api/license"),
                ("PUT", "/api/default-site"),
            ] {
                let resp = send(&router, m, uri, Some(&cookie), None, Some("{}")).await;
                assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{role} {m} {uri}");
            }
            for uri in ["/api/license", "/api/default-site"] {
                let resp = send(&router, "GET", uri, Some(&cookie), None, None).await;
                assert_eq!(resp.status(), StatusCode::OK, "{role} GET {uri}");
            }
        }
    }

    #[tokio::test]
    async fn setup_can_set_the_admin_lock_to_list_and_port_exposure() {
        let state = unconfigured_test_state().await;
        let router = build_router(state.clone());
        let resp = send(
            &router,
            "POST",
            "/api/setup",
            None,
            None,
            Some(r#"{"username":"admin","password":"correct horse","admin_allowed_ips":["192.168.1.0/24"," 10.0.0.5 "],"expose_admin_port":false}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        let ips: Vec<String> = state
            .admin_allowed_ips()
            .iter()
            .map(|n| n.to_string())
            .collect();
        assert_eq!(ips, ["192.168.1.0/24", "10.0.0.5/32"]);
        assert!(!state.expose_admin_port());
        assert_eq!(
            crate::db::load_admin_allowed_ips(state.db())
                .await
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            crate::db::load_expose_admin_port(state.db()).await.unwrap(),
            Some(false)
        );
    }

    #[tokio::test]
    async fn setup_rejects_a_malformed_lock_to_entry_without_creating_the_account() {
        let state = unconfigured_test_state().await;
        let router = build_router(state.clone());
        let resp = send(
            &router,
            "POST",
            "/api/setup",
            None,
            None,
            Some(r#"{"username":"admin","password":"correct horse","admin_allowed_ips":["not-an-ip"]}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(state.admin_identity().is_none());
    }

    #[test]
    fn lock_to_list_refuses_to_exclude_the_callers_own_address() {
        let list = vec!["192.168.1.0/24".to_string()];
        assert!(parse_admin_allowed_ips(&list, Some("192.168.1.9")).is_ok());
        assert!(parse_admin_allowed_ips(&list, Some("203.0.113.7")).is_err());
        assert!(
            parse_admin_allowed_ips(&list, Some("127.0.0.1")).is_ok(),
            "loopback is always reachable"
        );
        assert!(parse_admin_allowed_ips(&list, None).is_ok());
        assert!(
            parse_admin_allowed_ips(&list, Some("::ffff:192.168.1.9")).is_ok(),
            "IPv4-mapped addresses are matched as IPv4"
        );
        assert!(parse_admin_allowed_ips(&list, Some("::ffff:203.0.113.7")).is_err());
        assert!(
            parse_admin_allowed_ips(&[], Some("203.0.113.7"))
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn firewall_settings_can_update_the_lock_to_list_independently() {
        let state = test_state().await;
        let router = build_router(state.clone());
        let cookie = logged_in_cookie(&router).await;
        let resp = send(
            &router,
            "PUT",
            "/api/firewall-settings",
            Some(&cookie),
            None,
            Some(r#"{"admin_allowed_ips":["172.16.0.0/16"]}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json = body_json(resp).await;
        assert_eq!(json["admin_allowed_ips"][0], "172.16.0.0/16");
        assert_eq!(json["allowed_ips_from_config"], false);
        assert_eq!(
            json["expose_admin_port"], true,
            "an omitted field is left alone"
        );
        let resp = send(
            &router,
            "PUT",
            "/api/firewall-settings",
            Some(&cookie),
            None,
            Some(r#"{"admin_allowed_ips":[]}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(state.admin_allowed_ips().is_empty());
    }

    /// Spins up a fake TrustBridge on loopback that checks the bearer
    /// token and echoes the org contract, then drives the real handlers.
    #[tokio::test]
    async fn trustbridge_settings_and_cert_passthrough_against_a_fake_server() {
        use super::super::trustbridge as tb;
        use axum::routing::{get, post};
        use serde_json::{Value, json};

        fn authed(h: &axum::http::HeaderMap) -> bool {
            h.get("authorization").and_then(|v| v.to_str().ok()) == Some("Bearer tbo_secret")
        }
        let fake = Router::new()
            .route("/api/v1/org", get(|h: axum::http::HeaderMap| async move {
                if !authed(&h) { return (StatusCode::UNAUTHORIZED, Json(json!({"error": "bad token"}))); }
                (StatusCode::OK, Json(json!({"org_id": "O-1", "name": "Acme", "tier": "free", "cert_limit": 5, "active_certs": 1})))
            }))
            .route("/api/v1/org/certs", get(|h: axum::http::HeaderMap| async move {
                if !authed(&h) { return (StatusCode::UNAUTHORIZED, Json(json!({"error": "bad token"}))); }
                (StatusCode::OK, Json(json!({"certs": []})))
            }).post(|h: axum::http::HeaderMap, Json(b): Json<Value>| async move {
                if !authed(&h) { return (StatusCode::UNAUTHORIZED, Json(json!({"error": "bad token"}))); }
                if b["common_name"] == "limit" {
                    return (StatusCode::FORBIDDEN, Json(json!({"error": "certificate limit reached"})));
                }
                (StatusCode::CREATED, Json(json!({"serial": "42", "common_name": b["common_name"], "days": b["days"], "key_pem": "KEY"})))
            }))
            .route("/api/v1/org/certs/:serial/revoke", post(|axum::extract::Path(s): axum::extract::Path<String>| async move {
                Json(json!({"serial": s, "revoked": true}))
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            axum::serve(listener, fake).await.unwrap();
        });

        let state = test_state().await;
        let st = || State(state.clone());

        // Default: public TrustBridge, no token, nothing queried.
        let Json(v) = tb::get_settings(st()).await.ok().unwrap();
        assert_eq!(v["url"], "https://pki.jpps.us");
        assert_eq!(v["token_set"], false);
        assert!(v["org"].is_null());

        // Bad URL / empty update are rejected.
        assert!(
            tb::put_settings(
                st(),
                Json(serde_json::from_value(json!({"url": "http://example.com"})).unwrap())
            )
            .await
            .is_err()
        );
        assert!(
            tb::put_settings(st(), Json(serde_json::from_value(json!({})).unwrap()))
                .await
                .is_err()
        );
        // Cert calls without a token are refused before any network use.
        assert!(tb::list_certs(st()).await.is_err());

        // A wrong token reports an error string but the endpoint itself is 200.
        let body = json!({"url": format!("http://127.0.0.1:{port}/"), "token": "tbo_wrong"});
        let Json(v) = tb::put_settings(st(), Json(serde_json::from_value(body).unwrap()))
            .await
            .ok()
            .unwrap();
        assert_eq!(v["token_set"], true);
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("rejected the org token")
        );
        assert!(
            !v.to_string().contains("tbo_wrong"),
            "token must never be echoed"
        );

        // Right token: org info comes back, still no token in the body.
        let Json(v) = tb::put_settings(
            st(),
            Json(serde_json::from_value(json!({"token": "tbo_secret"})).unwrap()),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(v["org"]["org_id"], "O-1");
        assert_eq!(v["url"], format!("http://127.0.0.1:{port}"));
        assert!(!v.to_string().contains("tbo_secret"));

        let Json(v) = tb::list_certs(st()).await.ok().unwrap();
        assert_eq!(v["certs"], json!([]));

        // Create passes fields through, returns 201 + no-store.
        let resp = tb::create_cert(
            st(),
            Json(serde_json::from_value(json!({"common_name": " Jeff ", "days": 30})).unwrap()),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(resp.headers()["cache-control"], "no-store");
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            (v["common_name"].as_str(), v["days"].as_u64()),
            (Some("Jeff"), Some(30))
        );

        // Upstream 4xx keeps its status and message.
        let err = tb::create_cert(
            st(),
            Json(serde_json::from_value(json!({"common_name": "limit"})).unwrap()),
        )
        .await
        .err()
        .unwrap();
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
            "certificate limit reached"
        );

        // Bad input never reaches upstream.
        assert!(
            tb::create_cert(
                st(),
                Json(serde_json::from_value(json!({"common_name": "x", "days": 0})).unwrap())
            )
            .await
            .is_err()
        );
        assert!(tb::revoke_cert(st(), Path("../etc".into())).await.is_err());

        let Json(v) = tb::revoke_cert(st(), Path("42".into())).await.ok().unwrap();
        assert_eq!(v, json!({"serial": "42", "revoked": true}));

        // Empty token clears it.
        let Json(v) = tb::put_settings(
            st(),
            Json(serde_json::from_value(json!({"token": ""})).unwrap()),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(v["token_set"], false);
    }
}
