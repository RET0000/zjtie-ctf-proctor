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
use integrity::{
    compute_self_integrity, discover_client_checksums, ClientReferenceStore, ServerIntegrity,
};
use netaddr::{pick_public_host, PublicHost};
use policy::PolicyStore;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use ws::{axum_ws_handler, WsHub};

const ADMIN_INDEX_HTML: &str = include_str!("../public/admin/index.html");
const ADMIN_STYLE_CSS: &str = include_str!("../public/admin/style.css");
const ADMIN_APP_JS: &str = include_str!("../public/admin/app.js");
const ADMIN_LOGO_PNG: &[u8] = include_bytes!("../public/admin/logo.png");
const JS_CONTENT_TYPE: &str = "application/javascript; charset=utf-8";

const ADMIN_JS_MODULES: &[(&str, &str)] = &[
    ("/admin/js/api.js", include_str!("../public/admin/js/api.js")),
    ("/admin/js/ui.js", include_str!("../public/admin/js/ui.js")),
    ("/admin/js/lightbox.js", include_str!("../public/admin/js/lightbox.js")),
    ("/admin/js/alerts.js", include_str!("../public/admin/js/alerts.js")),
    ("/admin/js/live.js", include_str!("../public/admin/js/live.js")),
    ("/admin/js/views/login.js", include_str!("../public/admin/js/views/login.js")),
    ("/admin/js/views/sessions.js", include_str!("../public/admin/js/views/sessions.js")),
    ("/admin/js/views/detail.js", include_str!("../public/admin/js/views/detail.js")),
    ("/admin/js/views/settings.js", include_str!("../public/admin/js/views/settings.js")),
    ("/admin/js/views/maintenance.js", include_str!("../public/admin/js/views/maintenance.js")),
];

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

fn load_discovered_baselines(db: &DbPool, data_dir: &std::path::Path, server_sha256: &str) -> usize {
    let discovered = discover_client_checksums(data_dir, server_sha256);
    let loaded_count = discovered.len();
    let now = config::now_ms();
    db.clear_baselines_by_source("sha256sums_file");
    for item in discovered {
        db.upsert_checksum_baseline(&item.platform, &item.sha256, "sha256sums_file", &item.label, now);
    }
    loaded_count
}

fn build_admin_static_router() -> Router {
    let mut router = Router::new()
        .route("/", get(|| async { Redirect::temporary("/admin/") }))
        .route("/admin", get(|| async { Redirect::temporary("/admin/") }))
        .route("/admin/", get(|| async { static_asset("text/html; charset=utf-8", ADMIN_INDEX_HTML) }))
        .route("/admin/index.html", get(|| async { static_asset("text/html; charset=utf-8", ADMIN_INDEX_HTML) }))
        .route("/admin/style.css", get(|| async { static_asset("text/css; charset=utf-8", ADMIN_STYLE_CSS) }))
        .route("/admin/app.js", get(|| async { static_asset(JS_CONTENT_TYPE, ADMIN_APP_JS) }))
        .route("/admin/logo.png", get(|| async { static_bytes("image/png", ADMIN_LOGO_PNG) }))
        .route("/favicon.ico", get(|| async { static_bytes("image/png", ADMIN_LOGO_PNG) }));
    for &(route_path, source_body) in ADMIN_JS_MODULES {
        router = router.route(route_path, get(move || async move { static_asset(JS_CONTENT_TYPE, source_body) }));
    }
    router
}

fn build_http_app(api_router: Router, admin_router: Router, ws_hub: WsHub) -> Router {
    let ws_router = Router::new()
        .route("/ws", get(axum_ws_handler))
        .with_state(ws_hub);
    build_admin_static_router()
        .merge(ws_router)
        .nest("/api", api_router)
        .nest("/admin/api", admin_router)
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
}

fn build_admin_router_for_server(
    server_config: &ServerConfig,
    db: &DbPool,
    policy_store: &PolicyStore,
    ws_hub: &WsHub,
    actual_ws_port: u16,
    actual_http_port: u16,
    advertised_host: &PublicHost,
    server_integrity: &ServerIntegrity,
    admin_events_tx: tokio::sync::broadcast::Sender<String>,
) -> Router {
    create_admin_router(AdminState::new(
        db.clone(),
        policy_store.clone(),
        ws_hub.clone(),
        server_config.data_dir.clone(),
        server_config.screenshots_dir.clone(),
        server_config.db_file.clone(),
        server_config.admin_password.clone(),
        actual_ws_port,
        Arc::new(Mutex::new(actual_http_port)),
        advertised_host.clone(),
        server_config.plugin_template_dir.clone(),
        server_integrity.clone(),
        admin_events_tx,
    ))
}

fn spawn_http_server(
    listener: TcpListener,
    app: Router,
) -> (oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let connect_service = app.into_make_service_with_connect_info::<SocketAddr>();
    let http_task = tokio::spawn(async move {
        let _ = axum::serve(listener, connect_service)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });
    (shutdown_tx, http_task)
}

async fn bind_http_listener(host: &str, port: u16) -> Result<(TcpListener, u16), String> {
    let listener = TcpListener::bind((host, port))
        .await
        .map_err(|err| format!("Failed to bind HTTP server on {host}:{port}: {err}"))?;
    let actual_port = listener
        .local_addr()
        .map_err(|err| format!("Failed to read HTTP local_addr: {err}"))?
        .port();
    Ok((listener, actual_port))
}

pub async fn create_server(overrides: ServerOverrides) -> Result<ServerHandle, String> {
    let server_config = load_config(overrides)?;
    let server_integrity = compute_self_integrity();
    let db = DbPool::open(&server_config.db_file)?;
    let policy_store = PolicyStore::load_or_create(&server_config.policy_file)?;
    let advertised_host = pick_public_host(&server_config.public_host);
    let auto_loaded_checksums =
        load_discovered_baselines(&db, &server_config.data_dir, &server_integrity.sha256);

    let (admin_events_tx, _) = tokio::sync::broadcast::channel::<String>(256);
    let reference_store = Arc::new(ClientReferenceStore::discover(
        &server_config.data_dir,
        &server_integrity.sha256,
    ));
    let (ws_hub, actual_ws_port) = WsHub::bind(
        db.clone(),
        policy_store.clone(),
        server_config.screenshots_dir.clone(),
        reference_store,
        admin_events_tx.clone(),
        &server_config.host,
        server_config.ws_port,
    )
    .await?;
    let (listener, actual_http_port) =
        bind_http_listener(&server_config.host, server_config.http_port).await?;

    let api_router = create_api_router(ApiState {
        db: db.clone(), policy_store: policy_store.clone(),
        server_integrity: server_integrity.clone(), admin_events_tx: admin_events_tx.clone(),
    });
    let admin_router = build_admin_router_for_server(
        &server_config, &db, &policy_store, &ws_hub, actual_ws_port, actual_http_port,
        &advertised_host, &server_integrity, admin_events_tx,
    );
    let (shutdown_tx, http_task) = spawn_http_server(
        listener,
        build_http_app(api_router, admin_router, ws_hub.clone()),
    );

    Ok(ServerHandle {
        http_port: actual_http_port, ws_port: actual_ws_port, public_host: advertised_host,
        config: server_config, server_integrity, auto_loaded_checksums, db, policy_store, ws_hub,
        http_shutdown: Some(shutdown_tx), http_task: Some(http_task),
    })
}
