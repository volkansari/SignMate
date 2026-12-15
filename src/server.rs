//! 127.0.0.1 üzerinde HTTP / WebSocket API. Üretici kütüphanesi yüklemez; PIN görmez.

use crate::{
    config::{self, Audit, Config},
    proto::*,
    token,
};
use axum::{
    Router,
    body::Bytes,
    extract::{
        DefaultBodyLimit, Path, Request, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, SocketAddr},
    process::Stdio,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    sync::broadcast,
};

/// Alt süreç yanıtını, üretici DLL'lerinin stdout'a yazabileceği metinlerden ayırır.
pub const REPLY_MARK: &str = "\u{1}SIGNMATE:";
const DENY_COOLDOWN: Duration = Duration::from_secs(30);

pub struct App {
    cfg: RwLock<Config>,
    /// Yalnızca ajan kapanana dek izinli siteler.
    session_sites: Mutex<HashSet<String>>,
    denied: Mutex<HashMap<String, Instant>>,
    /// Aynı anda tek pencere / tek token işlemi.
    busy: tokio::sync::Mutex<()>,
    events: broadcast::Sender<()>,
}

type Shared = Arc<App>;
type ApiResult = Result<Value, ApiError>;

impl App {
    pub fn new(cfg: Config) -> Shared {
        Arc::new(Self {
            cfg: RwLock::new(cfg),
            session_sites: Default::default(),
            denied: Default::default(),
            busy: Default::default(),
            events: broadcast::channel(16).0,
        })
    }

    fn config(&self) -> Config {
        self.cfg.read().unwrap().clone()
    }

    fn allowed(&self, origin: &str) -> Option<bool> {
        let saved = self.cfg.read().unwrap().site(origin);
        saved.or_else(|| self.session_sites.lock().unwrap().contains(origin).then_some(true))
    }
}

fn net(c: &Config) -> (u16, bool, u16, u32) {
    (c.http_port, c.https_enabled, c.https_port, c.max_request_mb)
}

/// Sunucuları çalıştırır, ayar değişince yeniden başlatır. `status`: `None` = çalışıyor.
pub async fn run(app: Shared, status: impl Fn(Option<String>)) {
    let events = app.events.clone();
    std::thread::spawn(move || watch_readers(events));
    let mut stamp = config::mtime();
    loop {
        let cfg = app.config();
        let handle = axum_server::Handle::new();
        let mut error = None;
        if let Err(e) = start(&app, &cfg, cfg.http_port, false, handle.clone()).await {
            error = Some(format!("port {}: {e}", cfg.http_port));
        }
        if cfg.https_enabled
            && let Err(e) = start(&app, &cfg, cfg.https_port, true, handle.clone()).await
        {
            error = Some(format!("port {}: {e}", cfg.https_port));
        }
        let failed = error.is_some();
        status(error);

        for tick in 1.. {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let m = config::mtime();
            if m != stamp {
                stamp = m;
                let new = Config::load();
                let restart = net(&new) != net(&cfg);
                *app.cfg.write().unwrap() = new;
                if restart {
                    break;
                }
            }
            if failed && tick >= 10 {
                break; // port boşalmış olabilir, yeniden dene
            }
        }
        handle.graceful_shutdown(Some(Duration::from_millis(500)));
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
}

async fn start(
    app: &Shared,
    cfg: &Config,
    port: u16,
    tls: bool,
    handle: axum_server::Handle<SocketAddr>,
) -> Result<(), String> {
    let l = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map_err(|e| e.to_string())?;
    l.set_nonblocking(true).map_err(|e| e.to_string())?;
    let limit = cfg.max_request_mb as usize * 1024 * 1024;
    let svc = router(app.clone(), port, limit).into_make_service();
    if tls {
        let (cert, key) = crate::tls::ensure()?;
        let conf = axum_server::tls_rustls::RustlsConfig::from_pem(cert, key)
            .await
            .map_err(|e| e.to_string())?;
        let s = axum_server::from_tcp_rustls(l, conf).map_err(|e| e.to_string())?;
        tokio::spawn(s.handle(handle).serve(svc));
    } else {
        let s = axum_server::from_tcp(l).map_err(|e| e.to_string())?;
        tokio::spawn(s.handle(handle).serve(svc));
    }
    Ok(())
}

fn router(app: Shared, port: u16, limit: usize) -> Router {
    let js = [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")];
    Router::new()
        .route("/", get(|| async { Html(include_str!("../sdk/demo.html")) }))
        .route("/signmate.js", get(move || async move { (js, include_str!("../sdk/signmate.js")) }))
        .route("/v1/status", get(|| async { axum::Json(status_json()) }))
        .route("/v1/ws", get(move |s, h, w| ws(s, h, w, limit)))
        .route("/v1/{method}", post(http))
        .layer(DefaultBodyLimit::max(limit))
        .layer(middleware::from_fn(move |r, n| guard(port, r, n)))
        .with_state(app)
}

fn status_json() -> Value {
    json!({"name": config::APP, "version": env!("CARGO_PKG_VERSION"), "api": 1})
}

/// DNS rebinding koruması (Host) ve CORS.
async fn guard(port: u16, req: Request, next: Next) -> Response {
    let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    if host != format!("127.0.0.1:{port}") && host != format!("localhost:{port}") {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    let origin = req.headers().get(header::ORIGIN).cloned();
    let mut res = if req.method() == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    let h = res.headers_mut();
    let fixed = HeaderValue::from_static;
    h.insert(header::VARY, fixed("Origin"));
    h.insert(header::CACHE_CONTROL, fixed("no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, fixed("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, fixed("DENY"));
    if let Some(o) = origin {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
        h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, fixed("GET, POST"));
        h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, fixed("content-type"));
        h.insert("access-control-allow-private-network", fixed("true"));
    }
    res
}

/// Tarayıcının eklediği kaynak. Sandbox/file sayfaları ("null") kimliklendirilemez.
fn origin(h: &HeaderMap) -> Result<String, ApiError> {
    h.get(header::ORIGIN)
        .and_then(|o| o.to_str().ok())
        .filter(|o| o.contains("://") && o.len() <= 300)
        .map(str::to_owned)
        .ok_or_else(|| ApiError::new("origin_required", "Geçerli bir Origin başlığı gerekli"))
}

async fn http(
    State(app): State<Shared>,
    Path(method): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match http_call(&app, &method, &headers, &body).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => {
            let code = match e.code.as_str() {
                "invalid_request" => StatusCode::BAD_REQUEST,
                "unknown_method" => StatusCode::NOT_FOUND,
                "busy" => StatusCode::CONFLICT,
                "denied" | "origin_required" | "cancelled" => StatusCode::FORBIDDEN,
                "timeout" => StatusCode::GATEWAY_TIMEOUT,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (code, axum::Json(json!({"error": e}))).into_response()
        }
    }
}

async fn http_call(app: &Shared, method: &str, headers: &HeaderMap, body: &[u8]) -> ApiResult {
    let origin = origin(headers)?;
    let invalid = |m: String| ApiError::new("invalid_request", m);
    // JSON türü zorunluluğu, tarayıcıyı CORS ön denetimine mecbur bırakır.
    let ct = headers.get(header::CONTENT_TYPE).and_then(|c| c.to_str().ok()).unwrap_or("");
    if !ct.starts_with("application/json") {
        return Err(invalid("Content-Type: application/json olmalı".into()));
    }
    let params = match body {
        [] => Value::Null,
        b => serde_json::from_slice(b).map_err(|e| invalid(e.to_string()))?,
    };
    dispatch(app, &origin, method, params).await
}

async fn ws(
    State(app): State<Shared>,
    headers: HeaderMap,
    up: WebSocketUpgrade,
    limit: usize,
) -> Response {
    match origin(&headers) {
        Ok(o) => up
            .max_message_size(limit)
            .max_frame_size(limit)
            .on_upgrade(move |s| ws_loop(app, o, s)),
        Err(_) => StatusCode::FORBIDDEN.into_response(),
    }
}

async fn ws_loop(app: Shared, origin: String, mut s: WebSocket) {
    let mut events = app.events.subscribe();
    loop {
        let out = tokio::select! {
            _ = events.recv() => {
                if app.allowed(&origin) != Some(true) { continue }
                json!({"event": "tokensChanged"})
            }
            m = s.recv() => match m {
                Some(Ok(Message::Text(t))) => {
                    let mut req: Value = serde_json::from_str(&t).unwrap_or_default();
                    if !req.is_object() { break }
                    let (id, params) = (req["id"].take(), req["params"].take());
                    let method = req["method"].as_str().unwrap_or("");
                    match dispatch(&app, &origin, method, params).await {
                        Ok(v) => json!({"id": id, "result": v}),
                        Err(e) => json!({"id": id, "error": e}),
                    }
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                _ => break,
            }
        };
        if s.send(Message::Text(out.to_string().into())).await.is_err() {
            break;
        }
    }
}

async fn dispatch(app: &Shared, origin: &str, method: &str, params: Value) -> ApiResult {
    match method {
        "status" => Ok(status_json()),
        "certificates" => {
            let _busy = lock(app)?;
            consent(app, origin).await?;
            match run_job(&Job::Certs, Duration::from_secs(60)).await? {
                Reply::Certs(c) => Ok(json!({"certificates": c})),
                r => Err(unexpected(r)),
            }
        }
        "sign" => {
            let params: SignParams = serde_json::from_value(params)
                .map_err(|e| ApiError::new("invalid_request", e.to_string()))?;
            token::prepare(&params)?;
            let _busy = lock(app)?;
            consent(app, origin).await?;
            sign(app, origin, params).await
        }
        _ => Err(ApiError::new("unknown_method", format!("Bilinmeyen yöntem: {method}"))),
    }
}

fn lock(app: &Shared) -> Result<tokio::sync::MutexGuard<'_, ()>, ApiError> {
    app.busy.try_lock().map_err(|_| ApiError::new("busy", "Başka bir işlem sürüyor"))
}

fn unexpected(r: Reply) -> ApiError {
    match r {
        Reply::Error(e) => e,
        _ => ApiError::new("internal", "Beklenmeyen yanıt"),
    }
}

async fn consent(app: &Shared, origin: &str) -> Result<(), ApiError> {
    let denied = || ApiError::new("denied", "Bu siteye izin verilmedi");
    match app.allowed(origin) {
        Some(true) => return Ok(()),
        Some(false) => return Err(denied()),
        None => {}
    }
    // Reddedilen site pencereyi art arda açtıramasın.
    if app.denied.lock().unwrap().get(origin).is_some_and(|t| t.elapsed() < DENY_COOLDOWN) {
        return Err(denied());
    }
    let limit = Duration::from_secs(app.config().prompt_timeout_secs);
    let answer = match run_job(&Job::Consent { origin: origin.into() }, limit).await {
        Ok(Reply::Consent(c)) => c,
        _ => Consent::Deny,
    };
    match answer {
        Consent::Session => {
            app.session_sites.lock().unwrap().insert(origin.into());
            Ok(())
        }
        Consent::Always | Consent::Block => {
            let ok = answer == Consent::Always;
            // Ayarlar penceresi de yazmış olabilir: diskteki son hal üzerine ekle.
            let mut c = Config::load();
            c.set_site(origin, ok);
            c.save().map_err(|e| ApiError::new("internal", e.to_string()))?;
            app.cfg.write().unwrap().set_site(origin, ok);
            if ok { Ok(()) } else { Err(denied()) }
        }
        Consent::Deny => {
            app.denied.lock().unwrap().insert(origin.into(), Instant::now());
            Err(denied())
        }
    }
}

/// Site bağlantıyı yarıda kesse bile günlüğe yazılması için düşerken kaydeder.
struct AuditOnDrop(Option<Audit>);

impl Drop for AuditOnDrop {
    fn drop(&mut self) {
        if let Some(a) = &self.0 {
            let _ = config::audit_append(a);
        }
    }
}

async fn sign(app: &Shared, origin: &str, params: SignParams) -> ApiResult {
    let cfg = app.config();
    let mut audit = AuditOnDrop(cfg.audit_log.then(|| Audit {
        time: config::now(),
        origin: origin.into(),
        documents: params.documents.iter().map(|d| token::clean(&d.name)).collect(),
        certificate: String::new(),
        result: "aborted".into(),
    }));
    let limit = Duration::from_secs(cfg.prompt_timeout_secs);
    let res = match run_job(&Job::Sign { origin: origin.into(), params }, limit).await {
        Ok(Reply::Signed(s)) => Ok(s),
        Ok(r) => Err(unexpected(r)),
        Err(e) => Err(e),
    };
    if let Some(a) = &mut audit.0 {
        match &res {
            Ok(s) => {
                a.certificate = s.certificate.subject.clone();
                a.result = "ok".into();
            }
            Err(e) => a.result = e.code.clone(),
        }
    }
    res.map(|s| json!(s))
}

/// İşi ayrı süreçte yürütür: üretici sürücüsü çökse ya da donsa bile ajan ayakta kalır.
async fn run_job(job: &Job, limit: Duration) -> Result<Reply, ApiError> {
    let fail = |e: std::io::Error| ApiError::new("internal", e.to_string());
    let mut child = tokio::process::Command::new(std::env::current_exe().map_err(fail)?)
        .arg("job")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(fail)?;
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let talk = async {
        stdin.write_all(json!(job).to_string().as_bytes()).await.map_err(fail)?;
        drop(stdin);
        let mut line = vec![];
        loop {
            line.clear();
            if out.read_until(b'\n', &mut line).await.unwrap_or(0) == 0 {
                let m = "Token sürücüsü beklenmedik biçimde kapandı";
                return Err(ApiError::new("driver_crashed", m));
            }
            if let Some((_, j)) = String::from_utf8_lossy(&line).split_once(REPLY_MARK) {
                return serde_json::from_str(j)
                    .map_err(|e| ApiError::new("internal", e.to_string()));
            }
        }
    };
    let reply = tokio::time::timeout(limit, talk)
        .await
        .unwrap_or_else(|_| Err(ApiError::new("timeout", "Süre doldu")));
    // Çıkışını bekle ki sıradaki iş token'ı meşgul bulmasın; takılırsa kill_on_drop öldürür.
    if reply.is_ok() {
        let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
    }
    reply
}

/// Token takılıp çıkarıldığında bağlı sayfalara haber verir.
fn watch_readers(tx: broadcast::Sender<()>) {
    let mut last = token::readers().unwrap_or_default();
    loop {
        std::thread::sleep(Duration::from_millis(1500));
        let now = token::readers().unwrap_or_default();
        if now != last {
            last = now;
            let _ = tx.send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    async fn call(app: &Shared, raw: &str) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        let svc = router(app.clone(), 5555, 1024);
        let t = tokio::spawn(async move { axum::serve(l, svc).await });
        let mut s = tokio::net::TcpStream::connect(a).await.unwrap();
        s.write_all(raw.replace('\n', "\r\n").as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        t.abort();
        out
    }

    fn post(host: &str, origin: &str, method: &str, body: &str) -> String {
        format!(
            "POST /v1/{method} HTTP/1.1\nHost: {host}\n{origin}Content-Type: application/json\n\
             Connection: close\nContent-Length: {}\n\n{body}",
            body.len()
        )
    }

    #[tokio::test]
    async fn access_rules() {
        let mut cfg = Config::default();
        cfg.set_site("https://kotu.example", false);
        let app = App::new(cfg);
        let host = "127.0.0.1:5555";
        let bad = "Origin: https://kotu.example\n";

        let r = call(&app, &post("evil.example:5555", bad, "certificates", "")).await;
        assert!(r.starts_with("HTTP/1.1 421"), "rebinding: {r}");
        let r = call(&app, &post(host, "", "certificates", "")).await;
        assert!(r.contains("origin_required"), "{r}");
        let r = call(&app, &post(host, "Origin: null\n", "certificates", "")).await;
        assert!(r.contains("origin_required"), "{r}");
        let r = call(&app, &post(host, bad, "certificates", "")).await;
        assert!(r.contains("403") && r.contains("\"denied\""), "{r}");
        let r = call(&app, &post(host, bad, "sign", "{\"documents\":[]}")).await;
        assert!(r.contains("invalid_request"), "{r}");
        let r = call(&app, &post(host, bad, "sign", &"x".repeat(2000))).await;
        assert!(r.starts_with("HTTP/1.1 413"), "{r}");
        let r = call(&app, &post(host, bad, "yok", "")).await;
        assert!(r.contains("unknown_method"), "{r}");
    }
}
