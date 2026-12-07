pub mod auth;
pub mod config;
pub mod db;
pub mod http_admin;
pub mod http_api;
pub mod integrity;
pub mod netaddr;
pub mod plugin_builder;
pub mod policy;
pub mod risk;
pub mod ws;

use axum::extract::DefaultBodyLimit;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::Router;
use config::{load_config, ServerConfig, ServerOverrides};
use db::DbPool;
use http_admin::{create_admin_router, AdminState};
use http_api::{create_api_router, ApiState};
use integrity::{compute_self_integrity, discover_client_checksums, ServerIntegrity};
use netaddr::{pick_public_host, PublicHost};
use policy::PolicyStore;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use ws::WsHub;

const ADMIN_INDEX_HTML: &str = include_str!("../public/admin/index.html");
const ADMIN_STYLE_CSS: &str = include_str!("../public/admin/style.css");
const ADMIN_APP_JS: &str = include_str!("../public/admin/app.js");
const ADMIN_LOGO_PNG: &[u8] = include_bytes!("../public/admin/logo.png");

pub struct ServerHandle {
    pub http_port: u16,
    pub ws_port: u16,
    pub public_host: PublicHost,
    pub config: ServerConfig,
    pub server_integrity: ServerIntegrity,
    pub auto_loaded_checksums: usize,
    pub db: DbPool,
    pub policy_store: PolicyStore,
    pub ws_hub: WsHub,
    http_shutdown: Option<oneshot::Sender<()>>,
    http_task: Option<tokio::task::JoinHandle<()>>,
}

impl ServerHandle {
    pub async fn close(mut self) {
        self.ws_hub.close();
        if let Some(tx) = self.http_shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.http_task.take() {
            let _ = task.await;
        }
    }
}

fn static_asset(content_type: &'static str, body: &'static str) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}

fn static_bytes(content_type: &'static str, body: &'static [u8]) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400"),
    );
    resp
}

pub async fn create_server(overrides: ServerOverrides) -> Result<ServerHandle, String> {
    let cfg = load_config(overrides)?;
    let server_integrity = compute_self_integrity();
    let db = DbPool::open(&cfg.db_file)?;
    let policy_store = PolicyStore::load_or_create(&cfg.policy_file)?;
    let advertised = pick_public_host(&cfg.public_host);

    // Auto-discover SHA256SUMS.txt client checksums beside server binary / data_dir / dist
    let discovered = discover_client_checksums(&cfg.data_dir, &server_integrity.sha256);
    let auto_loaded_checksums = discovered.len();
    let now = config::now_ms();
    db.clear_baselines_by_source("sha256sums_file");
    for item in discovered {
        db.upsert_checksum_baseline(
            &item.platform,
            &item.sha256,
            "sha256sums_file",
            &item.label,
            now,
        );
    }

    let (admin_events_tx, _) = tokio::sync::broadcast::channel::<String>(256);

    let (ws_hub, actual_ws_port) = WsHub::bind(
        db.clone(),
        policy_store.clone(),
        cfg.screenshots_dir.clone(),
        admin_events_tx.clone(),
        &cfg.host,
        cfg.ws_port,
    )
    .await?;

    let listener = TcpListener::bind((cfg.host.as_str(), cfg.http_port))
        .await
        .map_err(|e| format!("Failed to bind HTTP server on {}:{}: {e}", cfg.host, cfg.http_port))?;
    let actual_http_port = listener
        .local_addr()
        .map_err(|e| format!("Failed to read HTTP local_addr: {e}"))?
        .port();

    let http_port_arc = Arc::new(Mutex::new(actual_http_port));

    let api_router = create_api_router(ApiState {
        db: db.clone(),
        policy_store: policy_store.clone(),
        server_integrity: server_integrity.clone(),
        admin_events_tx: admin_events_tx.clone(),
    });

    let admin_router = create_admin_router(AdminState::new(
        db.clone(),
        policy_store.clone(),
        ws_hub.clone(),
        cfg.data_dir.clone(),
        cfg.screenshots_dir.clone(),
        cfg.db_file.clone(),
        cfg.admin_password.clone(),
        actual_ws_port,
        http_port_arc,
        advertised.clone(),
        cfg.plugin_template_dir.clone(),
        server_integrity.clone(),
        admin_events_tx,
    ));

    let app = Router::new()
        .route("/", get(|| async { Redirect::temporary("/admin/") }))
        .route("/admin", get(|| async { Redirect::temporary("/admin/") }))
        .route(
            "/admin/",
            get(|| async { static_asset("text/html; charset=utf-8", ADMIN_INDEX_HTML) }),
        )
        .route(
            "/admin/index.html",
            get(|| async { static_asset("text/html; charset=utf-8", ADMIN_INDEX_HTML) }),
        )
        .route(
            "/admin/style.css",
            get(|| async { static_asset("text/css; charset=utf-8", ADMIN_STYLE_CSS) }),
        )
        .route(
            "/admin/app.js",
            get(|| async {
                static_asset("application/javascript; charset=utf-8", ADMIN_APP_JS)
            }),
        )
        .route(
            "/admin/logo.png",
            get(|| async { static_bytes("image/png", ADMIN_LOGO_PNG) }),
        )
        .route(
            "/favicon.ico",
            get(|| async { static_bytes("image/png", ADMIN_LOGO_PNG) }),
        )
        .nest("/api", api_router)
        .nest("/admin/api", admin_router)
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024));

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let make_svc = app.into_make_service_with_connect_info::<SocketAddr>();
    let http_task = tokio::spawn(async move {
        let _ = axum::serve(listener, make_svc)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    Ok(ServerHandle {
        http_port: actual_http_port,
        ws_port: actual_ws_port,
        public_host: advertised,
        config: cfg,
        server_integrity,
        auto_loaded_checksums,
        db,
        policy_store,
        ws_hub,
        http_shutdown: Some(shutdown_tx),
        http_task: Some(http_task),
    })
}
