use crate::config::AppConfig;
use crate::db::Db;
use crate::expiry;
use crate::models::{FileRecord, WebhookRecord};
use crate::security::SESSION_COOKIE;
use crate::security::{
    build_session_cookie, build_unlock_cookie, hash_password, is_unlocked, verify_password,
    AuthCtx, SessionClaims,
};
use anyhow::Result;
use askama::Template;
use axum::body::Body;
use axum::extract::multipart::{Multipart, MultipartError};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, get_service, post};
use axum::{Form, Json, Router};
use axum_extra::extract::cookie::{Cookie, CookieJar};
use oauth2::{
    basic::BasicClient, basic::BasicErrorResponseType, reqwest::Error as ReqwestError, AuthUrl,
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, RedirectUrl, RequestTokenError, Scope,
    StandardErrorResponse, TokenResponse, TokenUrl,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sqlx::types::chrono::{NaiveDateTime, Utc};
use std::fs;
use std::path::Path as FsPath;
use std::sync::Arc;
use time::OffsetDateTime;
use tokio::fs as tfs;
use tokio::fs::File as TokioFile;
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;
use tracing::info;
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub config: AppConfig,
    pub db: Db,
}

#[derive(Clone)]
struct GithubOAuth {
    client: BasicClient,
}

pub fn gen_slug(len: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| {
            let idx = rng.gen_range(0..CHARS.len());
            CHARS[idx] as char
        })
        .collect()
}

type OAuthError =
    RequestTokenError<ReqwestError<reqwest::Error>, StandardErrorResponse<BasicErrorResponseType>>;

pub fn router(state: Arc<AppState>) -> Router {
    let oauth = build_github_client(&state.config);

    let serve_dir = ServeDir::new("build").not_found_service(ServeDir::new("build/index.html"));

    Router::new()
        // auth
        .route("/auth/github/login", get(github_login))
        .route("/auth/github/callback", get(github_callback))
        .route("/auth/me", get(get_current_user))
        .route("/auth/logout", post(logout))
        .route("/", get_service(serve_dir.clone()).post(universal_upload))
        // url shortener
        .route("/s/:slug", get(resolve_url).post(open_url))
        // files
        .route("/i/:slug", get(view_handler).post(open_file))
        .route(
            "/i/:mode/:slug",
            get(serve_file_handler).post(take_file_handler),
        )
        // misc
        .route("/api/files", get(list_files))
        .route("/api/urls", get(list_urls))
        .route("/api/:kind/delete", post(delete_any))
        .route("/api/webhooks", post(create_webhook))
        .layer(DefaultBodyLimit::max(1024 * 1024 * 100))
        .with_state(state.clone())
        .fallback_service(serve_dir)
        .layer(
            TraceLayer::new_for_http()
                .on_request(|request: &Request<_>, _span: &tracing::Span| {
                    let uri = request.uri();
                    let method = request.method();
                    let ip = request
                        .headers()
                        .get(header::HOST)
                        .and_then(|h| h.to_str().ok())
                        .unwrap_or("unknown");
                    info!("Incoming request: [IP: {}] [{}] {}", ip, method, uri);
                })
                .on_response(
                    |response: &Response, latency: std::time::Duration, _span: &tracing::Span| {
                        info!(
                            "Finished with status {} in {:?}",
                            response.status(),
                            latency
                        );
                    },
                ),
        )
        .layer(axum::Extension(Arc::new(oauth)))
        .layer(axum::Extension::<Arc<AppConfig>>(Arc::new(
            state.config.clone(),
        )))
}

// Auth
fn build_github_client(config: &AppConfig) -> GithubOAuth {
    let client = BasicClient::new(
        ClientId::new(config.github_client_id.clone()),
        Some(ClientSecret::new(config.github_client_secret.clone())),
        AuthUrl::new("https://github.com/login/oauth/authorize".to_string()).unwrap(),
        Some(TokenUrl::new("https://github.com/login/oauth/access_token".to_string()).unwrap()),
    )
    .set_redirect_uri(
        RedirectUrl::new(format!("{}/auth/github/callback", config.base_url))
            .expect("invalid redirect url"),
    );

    GithubOAuth { client }
}

async fn github_login(
    axum::Extension(oauth): axum::Extension<Arc<GithubOAuth>>,
) -> impl IntoResponse {
    let (auth_url, _csrf) = oauth
        .client
        .authorize_url(CsrfToken::new_random)
        .add_scope(Scope::new("read:user".to_string()))
        .url();

    Redirect::temporary(&auth_url.to_string())
}

#[derive(Deserialize)]
struct GithubCallbackParams {
    code: String,
    //state: String,
}

async fn github_callback(
    State(state): State<Arc<AppState>>,
    axum::Extension(oauth): axum::Extension<Arc<GithubOAuth>>,
    jar: CookieJar,
    Query(params): Query<GithubCallbackParams>,
) -> Result<impl IntoResponse, (StatusCode, &'static str)> {
    // Use reqwest directly for OAuth2 token exchange
    let token_res = oauth
        .client
        .exchange_code(AuthorizationCode::new(params.code))
        .request_async(|req| {
            let client = reqwest::Client::new();
            async move {
                let method = match req.method {
                    oauth2::http::Method::GET => reqwest::Method::GET,
                    oauth2::http::Method::POST => reqwest::Method::POST,
                    _ => {
                        return Err(OAuthError::Other("invalid oauth response".to_string()));
                    }
                };
                let mut builder = client.request(method, req.url.to_string());
                for (k, v) in req.headers.iter() {
                    builder = builder.header(k.as_str(), v.as_bytes());
                }
                if !req.body.is_empty() {
                    builder = builder.body(req.body);
                }
                let resp = builder
                    .send()
                    .await
                    .map_err(|e| RequestTokenError::Other(e.to_string()))?;
                let status = resp.status();
                let headers = resp.headers().clone();
                let body = resp
                    .bytes()
                    .await
                    .map_err(|e| RequestTokenError::Other(e.to_string()))?;
                Ok(oauth2::HttpResponse {
                    status_code: oauth2::http::StatusCode::from_u16(status.as_u16()).unwrap(),
                    headers: headers
                        .iter()
                        .map(|(k, v)| {
                            (
                                oauth2::http::HeaderName::from_bytes(k.as_str().as_bytes())
                                    .unwrap(),
                                oauth2::http::HeaderValue::from_bytes(v.as_bytes()).unwrap(),
                            )
                        })
                        .collect(),
                    body: body.to_vec(),
                })
            }
        })
        .await
        .map_err(|e| {
            eprintln!("OAUTH ERROR DETAIL: {:?}", e); // This will show in your terminal
            (StatusCode::BAD_GATEWAY, "oauth error")
        })?;

    let client = reqwest::Client::new();
    let user_res = client
        .get("https://api.github.com/user")
        .bearer_auth(token_res.access_token().secret())
        .header("User-Agent", "nxs")
        .send()
        .await
        .map_err(|_| (StatusCode::BAD_GATEWAY, "github error"))?;

    let gh_user: serde_json::Value = user_res
        .json()
        .await
        .map_err(|_| (StatusCode::BAD_GATEWAY, "github parse error"))?;

    let provider = "github";
    let provider_id = gh_user
        .get("id")
        .and_then(|v| v.as_i64())
        .ok_or((StatusCode::BAD_GATEWAY, "github user missing id"))?
        .to_string();
    let username = gh_user
        .get("login")
        .and_then(|v| v.as_str())
        .unwrap_or("github-user");
    let avatar_url = gh_user
        .get("avatar_url")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let user = if let Some(user) = state
        .db
        .get_user_by_oauth(provider, &provider_id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?
    {
        user
    } else {
        state
            .db
            .insert_user(provider, &provider_id, username, avatar_url.as_deref())
            .await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?
    };

    let exp = (OffsetDateTime::now_utc() + time::Duration::days(30)).unix_timestamp() as usize;
    let claims = SessionClaims { sub: user.id, exp };
    let token = claims
        .encode(&state.config.session_secret)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "session error"))?;

    let cookie = build_session_cookie(&token);
    let jar = jar.add(cookie);
    let redirect = Redirect::temporary(&state.config.base_url);
    Ok((jar, redirect))
}

// Get user details for frontend
async fn get_current_user(
    State(state): State<Arc<AppState>>,
    auth: AuthCtx,
) -> Result<impl IntoResponse, (StatusCode, &'static str)> {
    let user = state
        .db
        .get_user_by_id(auth.user_id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?
        .ok_or((StatusCode::UNAUTHORIZED, "unknown session"))?;

    Ok(Json(user))
}

async fn logout(jar: CookieJar) -> impl IntoResponse {
    // Remove the "session" cookie by adding a removal cookie to the jar
    let cookie = Cookie::build((SESSION_COOKIE, ""))
        .path("/")
        .max_age(time::Duration::ZERO) // Expire immediately
        .http_only(true)
        .build();
    (jar.add(cookie), StatusCode::OK)
}

async fn universal_upload(
    State(state): State<Arc<AppState>>,
    auth: Option<AuthCtx>,
    multipart: Multipart,
) -> Result<Response, (StatusCode, &'static str)> {
    let owner_id = auth.map(|a| a.user_id);
    let slug = gen_slug(7);

    let res = store_upload(&state, owner_id, slug.clone(), multipart).await;
    if res.is_err() {
        // Don't keep the file of an upload that was refused
        let _ = tfs::remove_dir_all(FsPath::new(&state.config.data_dir).join(&slug)).await;
    }
    res
}

fn multipart_error(e: MultipartError) -> (StatusCode, &'static str) {
    if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
        (StatusCode::PAYLOAD_TOO_LARGE, "Uploads can be up to 100 MB")
    } else {
        (StatusCode::BAD_REQUEST, "The upload was cut off")
    }
}

async fn store_upload(
    state: &Arc<AppState>,
    owner_id: Option<Uuid>,
    slug: String,
    mut multipart: Multipart,
) -> Result<Response, (StatusCode, &'static str)> {
    // Temp storage for multipart parsing
    let mut url_val: Option<String> = None;
    let mut content_val: Option<String> = None;
    let mut title_val: Option<String> = None;
    let mut syntax_val: Option<String> = None;
    let mut password_val: Option<String> = None;
    let mut expires_val: Option<String> = None;
    let mut one_time = false;
    let mut file_data: Option<(String, String, String, i64)> = None; // (Name, Path, Mime, Size)

    while let Some(mut field) = multipart.next_field().await.map_err(multipart_error)? {
        let name = field.name().unwrap_or("").to_string();

        match name.as_str() {
            "url" => url_val = Some(field.text().await.map_err(multipart_error)?),
            "content" => content_val = Some(field.text().await.map_err(multipart_error)?),
            "title" => title_val = Some(field.text().await.map_err(multipart_error)?),
            "syntax" => syntax_val = Some(field.text().await.map_err(multipart_error)?),
            "password" => password_val = Some(field.text().await.map_err(multipart_error)?),
            "one_time" => {
                let val = field.text().await.map_err(multipart_error)?;
                one_time = matches!(val.trim(), "true" | "1" | "on");
            }
            "expires_at" => expires_val = Some(field.text().await.map_err(multipart_error)?),
            "file" => {
                // Only keep the last part, the client controls this name
                let fname = field
                    .file_name()
                    .and_then(|n| FsPath::new(n).file_name())
                    .and_then(|n| n.to_str())
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| slug.clone());
                let mime = field
                    .content_type()
                    .unwrap_or("application/octet-stream")
                    .to_string();
                let dir = FsPath::new(&state.config.data_dir).join(&slug);
                tfs::create_dir_all(&dir)
                    .await
                    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "fs error"))?;

                let full_path = dir.join(&fname);
                let mut f = TokioFile::create(&full_path)
                    .await
                    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "fs error"))?;

                let mut size_bytes = 0;
                while let Some(chunk) = field.chunk().await.map_err(multipart_error)? {
                    f.write_all(&chunk)
                        .await
                        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "write error"))?;
                    size_bytes += chunk.len() as i64;
                }
                f.flush()
                    .await
                    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "write error"))?;
                file_data = Some((
                    fname,
                    full_path.to_string_lossy().to_string(),
                    mime,
                    size_bytes,
                ));
            }
            _ => {}
        }
    }

    let expires_at = expiry::parse(
        expires_val.as_deref(),
        owner_id.is_some(),
        Utc::now().naive_utc(),
    )?;

    let password_hash = password_val
        .filter(|p| !p.trim().is_empty()) // Don't hash empty strings
        .map(|p| hash_password(&p).unwrap_or_default());

    // URL Shortener
    if let Some(target) = url_val {
        let target = reqwest::Url::parse(target.trim())
            .ok()
            .filter(|u| matches!(u.scheme(), "http" | "https"))
            .map(|u| u.to_string())
            .ok_or((
                StatusCode::BAD_REQUEST,
                "Only http and https links can be shortened",
            ))?;

        let rec = state
            .db
            .insert_url(
                owner_id,
                &slug,
                &target,
                password_hash.as_deref(),
                expires_at,
                one_time,
            )
            .await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;

        let msg = format!(
            "New url: {}/s/{} => {}",
            state.config.base_url, rec.slug, target
        );
        dispatch_webhooks(state, owner_id, "url.created", rec, msg).await;

        return Ok((
            StatusCode::CREATED,
            Json(serde_json::json!({
                "id": slug,
                "url": format!("{}/s/{}", state.config.base_url, slug),
                "expires_at": expires_at,
                "one_time": one_time,
            })),
        )
            .into_response());
    }

    let title_val = title_val.filter(|t| !t.trim().is_empty());

    let final_rec = if let Some((fname, path, mime, size)) = file_data {
        // It was a real file
        Some(FileRecord {
            id: Uuid::new_v4(),
            owner_id,
            slug: slug.clone(),
            path,
            mime_type: mime.clone(),
            size_bytes: size,
            title: title_val.or(Some(fname)),
            syntax: Some(syntax_val.clone().unwrap_or_default()),
            password_hash: password_hash.clone(),
            delete_at: expires_at,
            one_time,
            created_at: Utc::now(),
        })
    } else if let Some(content) = content_val {
        // It was a paste, so we make it a file
        let dir = FsPath::new(&state.config.data_dir).join(&slug);
        fs::create_dir_all(&dir).map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "fs error"))?;
        let full_path = dir.join(format!("{}.txt", slug));

        fs::write(&full_path, &content)
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "write error"))?;
        Some(FileRecord {
            id: Uuid::new_v4(),
            owner_id,
            slug: slug.clone(),
            path: full_path.to_string_lossy().to_string(),
            mime_type: "text/plain".to_string(),
            size_bytes: content.len() as i64,
            title: title_val.or_else(|| Some(paste_title(&content, &slug))),
            syntax: Some(syntax_val.clone().unwrap_or_default()),
            password_hash: password_hash.clone(),
            delete_at: expires_at,
            one_time,
            created_at: Utc::now(),
        })
    } else {
        None
    };

    if let Some(rec) = final_rec {
        let rec = state.db.insert_file(&rec).await.map_err(|e| {
            eprintln!("❌ DATABASE ERROR: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "db error")
        })?;

        let msg = format!("New file: {}/i/{}", state.config.base_url, rec.slug);
        dispatch_webhooks(state, owner_id, "file.created", rec.clone(), msg).await;

        return Ok((
            StatusCode::CREATED,
            Json(UploadResponse {
                id: slug.clone(),
                title: rec.title,
                url: format!("{}/i/{}", state.config.base_url, slug),
                raw_url: format!("{}/i/raw/{}", state.config.base_url, slug),
                bin_url: format!("{}/i/bin/{}", state.config.base_url, slug),
                expires_at,
                one_time,
            }),
        )
            .into_response());
    }

    Err((
        StatusCode::BAD_REQUEST,
        "Empty request: provide 'url', 'file', or 'content'",
    ))
}

// A paste without a title is named after its first line
fn paste_title(content: &str, slug: &str) -> String {
    content
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| line.chars().filter(|c| !c.is_control()).take(40).collect())
        .unwrap_or_else(|| slug.to_string())
}

// Helper to keep the main logic clean
async fn dispatch_webhooks<T: Serialize + Clone + Send + 'static>(
    state: &Arc<AppState>,
    owner: Option<Uuid>,
    event: &str,
    data: T,
    msg: String,
) {
    if let Ok(hooks) = state.db.get_active_webhooks_for_event(owner, event).await {
        crate::webhooks::dispatch(hooks, event.to_string(), data, msg);
    }
}

// Page shown instead of a link that can't be opened straight away
#[derive(Template)]
#[template(path = "gate.html")]
struct GateTemplate {
    heading: &'static str,
    text: &'static str,
    button: Option<&'static str>,
    ask_password: bool,
    wrong_password: bool,
}

fn gone_page() -> Response {
    let page = GateTemplate {
        heading: "This link doesn't work",
        text: "It has expired, was deleted, or never existed.",
        button: None,
        ask_password: false,
        wrong_password: false,
    };
    (StatusCode::NOT_FOUND, page).into_response()
}

// One-time links are only used up by the POST from this page. Chat apps that
// fetch links to preview them send a GET, so they can't use one up
fn one_time_page(ask_password: bool, wrong_password: bool) -> Response {
    let page = GateTemplate {
        heading: "This link works once",
        text: "Opening it uses it up. Nobody can open it again after that, including you.",
        button: Some("Open it"),
        ask_password,
        wrong_password,
    };
    let status = if ask_password {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::OK
    };
    (status, page).into_response()
}

fn password_page(wrong_password: bool) -> Response {
    let page = GateTemplate {
        heading: "This link needs a password",
        text: "Ask whoever sent it to you if you don't have it.",
        button: Some("Open"),
        ask_password: true,
        wrong_password,
    };
    (StatusCode::UNAUTHORIZED, page).into_response()
}

// The password comes from ?password= on GET and from the form above on POST
#[derive(Deserialize)]
struct Password {
    password: Option<String>,
}

fn form_password(form: Option<Form<Password>>) -> Option<String> {
    form.and_then(|Form(f)| f.password)
}

// URL Shortener
async fn resolve_url(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
    Query(q): Query<Password>,
) -> Result<Response, (StatusCode, &'static str)> {
    let Some(rec) = state
        .db
        .get_url_by_slug(&slug)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?
    else {
        return Ok(gone_page());
    };

    if rec.one_time {
        return Ok(one_time_page(rec.password_hash.is_some(), false));
    }
    if access_verify(rec.password_hash.as_deref(), q.password.as_deref()).is_err() {
        return Ok(password_page(q.password.is_some()));
    }

    Ok(Redirect::temporary(&rec.target_url).into_response())
}

async fn open_url(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
    form: Option<Form<Password>>,
) -> Result<Response, (StatusCode, &'static str)> {
    let Some(rec) = state
        .db
        .get_url_by_slug(&slug)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?
    else {
        return Ok(gone_page());
    };

    let password = form_password(form);
    if access_verify(rec.password_hash.as_deref(), password.as_deref()).is_err() {
        return Ok(if rec.one_time {
            one_time_page(true, password.is_some())
        } else {
            password_page(password.is_some())
        });
    }

    if rec.one_time {
        // Whoever deletes the row gets to use the link
        let taken = state
            .db
            .delete_url_by_slug(&slug)
            .await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        if taken.is_none() {
            return Ok(gone_page());
        }
    }

    // Must be 303, a 307 would send the password on to the target
    Ok(Redirect::to(&rec.target_url).into_response())
}

// Pastebin

fn access_verify(
    password_hash: Option<&str>,
    provided_password: Option<&str>,
) -> Result<(), (StatusCode, &'static str)> {
    let Some(hash) = password_hash else {
        return Ok(());
    };

    let Some(pass) = provided_password else {
        return Err((StatusCode::UNAUTHORIZED, "missing password"));
    };

    let ok = verify_password(pass, hash)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "verify error"))?;
    if !ok {
        return Err((StatusCode::UNAUTHORIZED, "bad password"));
    }

    Ok(())
}

// Text bigger than this is not shown in the viewer
const MAX_PREVIEW: i64 = 1024 * 1024;

#[derive(Template)]
#[template(path = "view.html")]
struct ViewTemplate {
    title: String,
    size: String,
    created_at: String,
    expires_at: Option<String>,
    syntax: String,
    preview: &'static str,
    content: String,
    slug: String,
    one_time: bool,
}

async fn view_handler(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
    Query(q): Query<Password>,
    jar: CookieJar,
) -> Result<Response, (StatusCode, &'static str)> {
    let Some(rec) = state
        .db
        .get_file_by_slug(&slug)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?
    else {
        return Ok(gone_page());
    };

    if rec.one_time {
        return Ok(one_time_page(rec.password_hash.is_some(), false));
    }
    if rec.password_hash.is_some() && !is_unlocked(&jar, &slug, &state.config.session_secret) {
        return unlock(&state, &rec, jar, q.password.as_deref());
    }

    let (preview, content) = read_preview(&rec).await;
    Ok(render_view(rec, preview, content).into_response())
}

async fn open_file(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
    jar: CookieJar,
    form: Option<Form<Password>>,
) -> Result<Response, (StatusCode, &'static str)> {
    let Some(rec) = state
        .db
        .get_file_by_slug(&slug)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?
    else {
        return Ok(gone_page());
    };

    let password = form_password(form);
    if !rec.one_time {
        return unlock(&state, &rec, jar, password.as_deref());
    }
    if access_verify(rec.password_hash.as_deref(), password.as_deref()).is_err() {
        return Ok(one_time_page(true, password.is_some()));
    }

    // The raw file is gone once this is sent, so text goes into the page and
    // anything else is sent as the file itself
    let (preview, content) = read_preview(&rec).await;
    let res = if preview == "text" {
        render_view(rec.clone(), preview, content).into_response()
    } else {
        serve_file(&rec.path, &rec.mime_type, preview != "image").await?
    };
    take_file(&state, &rec, res).await
}

// Sends `res` if this request is the one that gets to delete the file.
// `res` has to be made first, an open file can still be read after deleting it
async fn take_file(
    state: &AppState,
    rec: &FileRecord,
    mut res: Response,
) -> Result<Response, (StatusCode, &'static str)> {
    let taken = state
        .db
        .delete_file_by_slug(&rec.slug)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    if taken.is_none() {
        return Ok(gone_page());
    }
    expiry::remove_stored(&rec.path).await;

    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(res)
}

// Remember the password in a cookie, as the viewer also has to load the raw file
fn unlock(
    state: &AppState,
    rec: &FileRecord,
    jar: CookieJar,
    password: Option<&str>,
) -> Result<Response, (StatusCode, &'static str)> {
    if access_verify(rec.password_hash.as_deref(), password).is_err() {
        return Ok(password_page(password.is_some()));
    }

    let cookie = build_unlock_cookie(&rec.slug, &state.config.session_secret)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "session error"))?;
    Ok((jar.add(cookie), Redirect::to(&format!("/i/{}", rec.slug))).into_response())
}

// How the viewer should show a file, and its content if that is text
async fn read_preview(rec: &FileRecord) -> (&'static str, String) {
    let mime = rec.mime_type.to_ascii_lowercase();
    for kind in ["image", "video", "audio"] {
        if mime.starts_with(kind) {
            return (kind, String::new());
        }
    }
    if mime.starts_with("application/pdf") {
        return ("pdf", String::new());
    }

    // Source files often come without a text type, so look at the content
    if rec.size_bytes <= MAX_PREVIEW {
        if let Ok(text) = tfs::read_to_string(&rec.path).await {
            if !text.contains('\0') {
                return ("text", text);
            }
        }
    }
    ("none", String::new())
}

fn render_view(rec: FileRecord, preview: &'static str, content: String) -> ViewTemplate {
    let title = rec.title.unwrap_or_else(|| rec.slug.clone());
    // Without a language, highlight by file extension
    let syntax = rec
        .syntax
        .filter(|s| !s.is_empty())
        .or_else(|| {
            FsPath::new(&title)
                .extension()
                .and_then(|e| e.to_str())
                .filter(|e| e.chars().all(|c| c.is_ascii_alphanumeric()))
                .map(|e| e.to_string())
        })
        .unwrap_or_default();

    ViewTemplate {
        size: format_size(rec.size_bytes),
        created_at: rec.created_at.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        expires_at: rec
            .delete_at
            .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
        slug: rec.slug,
        one_time: rec.one_time,
        title,
        syntax,
        preview,
        content,
    }
}

fn format_size(bytes: i64) -> String {
    match bytes {
        0..=1023 => format!("{} B", bytes),
        1024..=1048575 => format!("{:.0} KB", bytes as f64 / 1024.0),
        _ => format!("{:.1} MB", bytes as f64 / 1048576.0),
    }
}

// Files

#[derive(Serialize)]
struct UploadResponse {
    id: String,
    title: Option<String>,
    url: String,
    raw_url: String,
    bin_url: String,
    expires_at: Option<NaiveDateTime>,
    one_time: bool,
}

async fn serve_file_handler(
    State(state): State<Arc<AppState>>,
    Path((mode, slug)): Path<(String, String)>, // mode is "raw" or "bin"
    Query(q): Query<Password>,
    jar: CookieJar,
) -> Result<Response, (StatusCode, &'static str)> {
    let rec = state
        .db
        .get_file_by_slug(&slug)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?
        .ok_or((StatusCode::NOT_FOUND, "not found"))?;

    if rec.one_time {
        return Ok(Redirect::to(&format!("/i/{}", slug)).into_response());
    }
    if !is_unlocked(&jar, &slug, &state.config.session_secret) {
        access_verify(rec.password_hash.as_deref(), q.password.as_deref())?;
    }

    let as_attachment = mode == "bin";
    serve_file(&rec.path, &rec.mime_type, as_attachment).await
}

// Lets scripts open one-time files, as a GET never uses them up
async fn take_file_handler(
    State(state): State<Arc<AppState>>,
    Path((mode, slug)): Path<(String, String)>,
    form: Option<Form<Password>>,
) -> Result<Response, (StatusCode, &'static str)> {
    let rec = state
        .db
        .get_file_by_slug(&slug)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?
        .ok_or((StatusCode::NOT_FOUND, "not found"))?;

    access_verify(rec.password_hash.as_deref(), form_password(form).as_deref())?;

    let res = serve_file(&rec.path, &rec.mime_type, mode == "bin").await?;
    if rec.one_time {
        take_file(&state, &rec, res).await
    } else {
        Ok(res)
    }
}

async fn serve_file(
    path: &str,
    mime_type: &str,
    as_attachment: bool,
) -> Result<Response, (StatusCode, &'static str)> {
    let file = TokioFile::open(path)
        .await
        .map_err(|_| (StatusCode::NOT_FOUND, "file missing"))?;
    let stream = ReaderStream::new(file);
    let body = Body::from_stream(stream);

    // Browsers don't assume UTF-8 for plain text
    let mime_type = match mime_type {
        "text/plain" => "text/plain; charset=utf-8",
        other => other,
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(mime_type)
            .unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    if as_attachment {
        headers.insert(header::CONTENT_DISPOSITION, attachment(path));
    }

    Ok((headers, body).into_response())
}

// Download under the original name instead of the slug
fn attachment(path: &str) -> HeaderValue {
    let name = FsPath::new(path)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy();
    let mut value = String::from("attachment; filename*=UTF-8''");
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            value.push(b as char);
        } else {
            value.push_str(&format!("%{:02X}", b));
        }
    }
    HeaderValue::from_str(&value).unwrap_or(HeaderValue::from_static("attachment"))
}

// List files

async fn list_files(
    State(state): State<Arc<AppState>>,
    auth: Option<AuthCtx>,
) -> Result<impl IntoResponse, (StatusCode, &'static str)> {
    let owner = auth.map(|a| a.user_id);
    let files = state
        .db
        .list_files(owner)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;

    Ok(Json(files))
}

async fn list_urls(
    State(state): State<Arc<AppState>>,
    auth: Option<AuthCtx>,
) -> Result<impl IntoResponse, (StatusCode, &'static str)> {
    let owner = auth.map(|a| a.user_id);
    let urls = state
        .db
        .list_urls(owner)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;

    Ok(Json(urls))
}

// Delete

#[derive(Deserialize)]
struct DeleteBody {
    id: String,
}

async fn delete_any(
    State(state): State<Arc<AppState>>,
    auth: AuthCtx,
    Path(kind): Path<String>,
    Json(body): Json<DeleteBody>,
) -> Result<impl IntoResponse, (StatusCode, &'static str)> {
    let user_id = auth.user_id;

    match kind.as_str() {
        "file" => {
            let rec = state
                .db
                .get_file_by_slug(&body.id)
                .await
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?
                .ok_or((StatusCode::NOT_FOUND, "not found"))?;

            if rec.owner_id != Some(user_id) {
                return Err((StatusCode::FORBIDDEN, "denied"));
            }

            state
                .db
                .delete_file_by_slug(&body.id)
                .await
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
            expiry::remove_stored(&rec.path).await;
        }
        "url" => {
            let rec = state
                .db
                .get_url_by_slug(&body.id)
                .await
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?
                .ok_or((StatusCode::NOT_FOUND, "not found"))?;

            if rec.owner_id != Some(user_id) {
                return Err((StatusCode::FORBIDDEN, "denied"));
            }

            state
                .db
                .delete_url_by_slug(&body.id)
                .await
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        }
        _ => return Err((StatusCode::BAD_REQUEST, "unknown kind")),
    }

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct CreateWebhookBody {
    pub target_url: String,
}

pub async fn create_webhook(
    State(state): State<Arc<AppState>>,
    auth: AuthCtx,
    Json(body): Json<CreateWebhookBody>,
) -> Result<impl IntoResponse, (StatusCode, &'static str)> {
    let user_id = auth.user_id;

    if !body
        .target_url
        .starts_with("https://discord.com/api/webhooks/")
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "Only Discord webhooks are supported for now",
        ));
    }

    let new_hook = WebhookRecord {
        id: uuid::Uuid::new_v4(),
        owner_id: user_id,
        target_url: body.target_url,
        secret: gen_slug(32),
        events: vec!["url.created".to_string(), "file.created".to_string()],
        active: true,
        created_at: chrono::Utc::now(),
    };

    state
        .db
        .insert_webhook(&new_hook)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Failed to save webhook"))?;

    Ok(StatusCode::CREATED)
}
