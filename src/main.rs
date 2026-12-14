use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    middleware,
    response::{Html, IntoResponse, Response},
    routing::{get, patch, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use rand::{Rng, distr::Alphanumeric};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{env, sync::Arc};
use tokio::sync::Mutex;
use url::Url;
mod auth;

#[derive(Clone)]
struct AppState {
    db: Arc<Mutex<Connection>>,
    username: String,
    password: String,
    sub_token: String,
    auth: Arc<auth::AuthState>,
}
#[derive(Debug, Serialize)]
struct Node {
    id: i64,
    name: String,
    uri: String,
    enabled: bool,
}
#[derive(Deserialize)]
struct NewNode {
    name: Option<String>,
    uri: String,
}
#[derive(Deserialize)]
struct ImportNodes {
    text: String,
}
#[derive(Deserialize)]
struct EnabledPatch {
    enabled: bool,
}
#[derive(Deserialize)]
struct SubQuery {
    format: Option<String>,
}

#[derive(Deserialize)]
struct QrQuery {
    origin: String,
}

#[tokio::main]
async fn main() {
    let db_path = env::var("DATABASE_PATH").unwrap_or_else(|_| "./data/nodes.db".into());
    if let Some(parent) = std::path::Path::new(&db_path).parent() {
        std::fs::create_dir_all(parent).expect("create database directory");
    }
    let conn = Connection::open(&db_path).expect("open database");
    conn.execute_batch("CREATE TABLE IF NOT EXISTS nodes (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, uri TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1);").expect("initialize database");
    let state = AppState {
        auth: Arc::new(auth::AuthState::new(
            env::var("COOKIE_SECURE").is_ok_and(|v| v == "true"),
        )),
        db: Arc::new(Mutex::new(conn)),
        username: env::var("ADMIN_USER").unwrap_or_else(|_| "admin".into()),
        password: env::var("ADMIN_PASSWORD")
            .expect("ADMIN_PASSWORD must be set to a strong administrator password"),
        sub_token: env::var("SUB_TOKEN").unwrap_or_else(|_| {
            rand::rng()
                .sample_iter(&Alphanumeric)
                .take(40)
                .map(char::from)
                .collect()
        }),
    };
    let admin_ui = Router::new()
        .route("/", get(index))
        .route("/node-form.js", get(node_form_script))
        .route("/shadowrocket-qr", get(shadowrocket_qr))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_session,
        ));
    let admin_api = Router::new()
        .route("/nodes", get(list_nodes).post(add_node_handler))
        .route("/nodes/import", post(import_nodes))
        .route("/nodes/{id}", patch(set_enabled).delete(delete_node))
        .route("/logout", post(auth::logout))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_session,
        ));
    let app = Router::new()
        .merge(admin_ui)
        .nest("/api", admin_api)
        .route("/login", get(auth::page))
        .route("/api/login", post(auth::login))
        .route("/sub/{token}", get(subscription))
        .with_state(state.clone());
    let address = env::var("BIND_ADDRESS").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let listener = tokio::net::TcpListener::bind(&address)
        .await
        .expect("bind server address");
    println!("Dashboard: http://{address}/");
    println!("Subscription token: {}", state.sub_token);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .expect("serve HTTP");
}

async fn index(State(state): State<AppState>) -> Html<String> {
    Html(include_str!("index.html").replace("__SUB_TOKEN__", &state.sub_token))
}

async fn node_form_script() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("node-form.js"),
    )
}

fn shadowrocket_link(origin: &str, token: &str) -> Result<String, ApiError> {
    let mut url = Url::parse(origin).map_err(|_| ApiError("订阅域名无效".into()))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ApiError("订阅域名必须是 HTTP(S) 来源地址".into()));
    }
    url.path_segments_mut()
        .map_err(|_| ApiError("订阅域名无效".into()))?
        .clear()
        .push("sub")
        .push(token);
    url.set_query(Some("format=base64"));
    Ok(format!("sub://{}", STANDARD.encode(url.as_str())))
}

async fn shadowrocket_qr(
    State(state): State<AppState>,
    Query(query): Query<QrQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let link = shadowrocket_link(&query.origin, &state.sub_token)?;
    let code = qrcode::QrCode::new(link.as_bytes())
        .map_err(|_| ApiError("订阅地址过长，无法生成二维码，请复制订阅地址手动导入".into()))?;
    let svg = code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(256, 256)
        .build();
    Ok((
        [
            (header::CONTENT_TYPE, "image/svg+xml"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        svg,
    ))
}

async fn list_nodes(State(state): State<AppState>) -> Result<Json<Vec<Node>>, ApiError> {
    let db = state.db.lock().await;
    let mut stmt = db.prepare("SELECT id, name, uri, enabled FROM nodes ORDER BY id DESC")?;
    let rows = stmt.query_map([], |row| {
        Ok(Node {
            id: row.get(0)?,
            name: row.get(1)?,
            uri: row.get(2)?,
            enabled: row.get::<_, i64>(3)? != 0,
        })
    })?;
    Ok(Json(rows.collect::<Result<Vec<_>, _>>()?))
}

async fn add_node_handler(
    State(state): State<AppState>,
    Json(input): Json<NewNode>,
) -> Result<Json<Node>, ApiError> {
    let uri = input.uri.trim().to_string();
    let (name, _) = parse_node(&uri, input.name.as_deref())?;
    let db = state.db.lock().await;
    db.execute(
        "INSERT INTO nodes(name, uri, enabled) VALUES (?1, ?2, 1)",
        params![name, uri],
    )?;
    Ok(Json(Node {
        id: db.last_insert_rowid(),
        name,
        uri,
        enabled: true,
    }))
}

async fn import_nodes(
    State(state): State<AppState>,
    Json(input): Json<ImportNodes>,
) -> Result<Json<Value>, ApiError> {
    let db = state.db.lock().await;
    let tx = db.unchecked_transaction()?;
    let mut added = 0usize;
    let mut errors = Vec::new();
    for (index, line) in input.text.lines().enumerate() {
        let uri = line.trim();
        if uri.is_empty() || uri.starts_with('#') {
            continue;
        }
        match parse_node(uri, None) {
            Ok((name, _)) => {
                tx.execute(
                    "INSERT INTO nodes(name, uri, enabled) VALUES (?1, ?2, 1)",
                    params![name, uri],
                )?;
                added += 1;
            }
            Err(err) => errors.push(json!({ "line": index + 1, "error": err.0 })),
        }
    }
    tx.commit()?;
    Ok(Json(json!({ "added": added, "errors": errors })))
}

async fn set_enabled(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(input): Json<EnabledPatch>,
) -> Result<StatusCode, ApiError> {
    let db = state.db.lock().await;
    if db.execute(
        "UPDATE nodes SET enabled = ?1 WHERE id = ?2",
        params![input.enabled as i64, id],
    )? == 0
    {
        return Err(ApiError("Node not found".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_node(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    let db = state.db.lock().await;
    if db.execute("DELETE FROM nodes WHERE id = ?1", [id])? == 0 {
        return Err(ApiError("Node not found".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn subscription(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Query(query): Query<SubQuery>,
) -> Result<Response, ApiError> {
    if token != state.sub_token {
        return Err(ApiError("Subscription not found".into()));
    }
    let db = state.db.lock().await;
    let mut stmt = db.prepare("SELECT name, uri FROM nodes WHERE enabled = 1 ORDER BY id")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let nodes = rows.collect::<Result<Vec<_>, _>>()?;
    let (body, content_type) = match query.format.as_deref().unwrap_or("base64") {
        "raw" => (
            nodes
                .iter()
                .map(|(_, uri)| uri.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
            "text/plain; charset=utf-8",
        ),
        "base64" | "v2ray" => (
            STANDARD.encode(
                nodes
                    .iter()
                    .map(|(_, uri)| uri.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            "text/plain; charset=utf-8",
        ),
        "clash" | "mihomo" => (clash_yaml(&nodes)?, "text/yaml; charset=utf-8"),
        "singbox" => (singbox_json(&nodes)?, "application/json; charset=utf-8"),
        _ => {
            return Err(ApiError(
                "format must be base64, raw, clash, or singbox".into(),
            ));
        }
    };
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, content_type.parse().unwrap());
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    Ok(response)
}

fn parse_node(uri: &str, name_override: Option<&str>) -> Result<(String, String), ApiError> {
    let scheme = uri
        .split_once("://")
        .map(|x| x.0.to_ascii_lowercase())
        .ok_or_else(|| ApiError("Expected a proxy URI such as socks5:// or vless://".into()))?;
    if ![
        "socks", "socks5", "http", "https", "ss", "vmess", "vless", "trojan",
    ]
    .contains(&scheme.as_str())
    {
        return Err(ApiError(format!("Unsupported URI scheme: {scheme}")));
    }
    if scheme == "vmess" {
        let bytes = STANDARD
            .decode(uri.trim_start_matches("vmess://"))
            .map_err(|_| ApiError("Invalid VMess base64".into()))?;
        let value: Value =
            serde_json::from_slice(&bytes).map_err(|_| ApiError("Invalid VMess JSON".into()))?;
        let inferred = value.get("ps").and_then(Value::as_str).unwrap_or("VMess");
        return Ok((name_override.unwrap_or(inferred).to_owned(), uri.to_owned()));
    }
    let url = Url::parse(uri).map_err(|e| ApiError(format!("Invalid proxy URI: {e}")))?;
    if url.host_str().is_none() || url.port_or_known_default().is_none_or(|port| port == 0) {
        return Err(ApiError("Proxy URI must include server and port".into()));
    }
    let inferred = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            format!(
                "{}-{}",
                scheme.to_uppercase(),
                url.host_str().unwrap_or("node")
            )
        });
    Ok((
        name_override.unwrap_or(&inferred).to_owned(),
        uri.to_owned(),
    ))
}

fn percent_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

fn clash_yaml(nodes: &[(String, String)]) -> Result<String, ApiError> {
    let mut proxies = Vec::<Value>::new();
    for (name, uri) in nodes {
        let scheme = uri
            .split_once("://")
            .map(|x| x.0.to_ascii_lowercase())
            .unwrap_or_default();
        let mut item = match scheme.as_str() {
            "vmess" => vmess_proxy(name, uri)?,
            "ss" => shadowsocks_proxy(name, uri)?,
            "vless" | "trojan" | "socks" | "socks5" | "http" | "https" => url_proxy(name, uri)?,
            _ => continue,
        };
        if let Some(object) = item.as_object_mut() {
            object.insert("name".into(), json!(name));
        }
        proxies.push(item);
    }
    let names: Vec<String> = proxies
        .iter()
        .filter_map(|p| p.get("name")?.as_str().map(str::to_owned))
        .collect();
    let mut root = Map::new();
    root.insert("mixed-port".into(), json!(7890));
    root.insert("allow-lan".into(), json!(false));
    root.insert("mode".into(), json!("rule"));
    root.insert("log-level".into(), json!("info"));
    root.insert("proxies".into(), json!(proxies));
    root.insert(
        "proxy-groups".into(),
        json!([{ "name": "PROXY", "type": "select", "proxies": names }]),
    );
    root.insert("rules".into(), json!(["MATCH,PROXY"]));
    serde_yaml::to_string(&Value::Object(root)).map_err(|e| ApiError(format!("YAML error: {e}")))
}

fn singbox_json(nodes: &[(String, String)]) -> Result<String, ApiError> {
    let mut outbounds = Vec::<Value>::new();
    let mut tags = Vec::<String>::new();
    for (index, (name, uri)) in nodes.iter().enumerate() {
        let mut outbound = singbox_outbound(name, uri)?;
        let tag = format!("{}-{}", name, index + 1);
        outbound["tag"] = json!(tag);
        tags.push(tag);
        outbounds.push(outbound);
    }
    if tags.is_empty() {
        outbounds.push(json!({ "type": "direct", "tag": "direct" }));
        return serde_json::to_string_pretty(
            &json!({ "outbounds": outbounds, "route": { "final": "direct" } }),
        )
        .map_err(ApiError::from);
    }
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    outbounds
        .push(json!({ "type": "selector", "tag": "proxy", "outbounds": tags, "default": tags[0] }));
    serde_json::to_string_pretty(&json!({ "outbounds": outbounds, "route": { "final": "proxy" } }))
        .map_err(ApiError::from)
}

fn singbox_outbound(name: &str, uri: &str) -> Result<Value, ApiError> {
    let scheme = uri
        .split_once("://")
        .map(|x| x.0.to_ascii_lowercase())
        .unwrap_or_default();
    if scheme == "vmess" {
        let bytes = STANDARD
            .decode(uri.trim_start_matches("vmess://"))
            .map_err(|_| ApiError("Invalid VMess base64".into()))?;
        let v: Value =
            serde_json::from_slice(&bytes).map_err(|_| ApiError("Invalid VMess JSON".into()))?;
        let mut out = json!({ "type": "vmess", "tag": name, "server": v["add"], "server_port": v["port"].as_str().and_then(|s| s.parse::<u16>().ok()).or_else(|| v["port"].as_u64().map(|n| n as u16)).unwrap_or(0), "uuid": v["id"], "security": v["scy"].as_str().unwrap_or("auto"), "alter_id": v["aid"].as_str().and_then(|s| s.parse::<u16>().ok()).or_else(|| v["aid"].as_u64().map(|n| n as u16)).unwrap_or(0) });
        if v["tls"].as_str().is_some_and(|s| s == "tls") {
            out["tls"] = json!({ "enabled": true, "server_name": v["sni"] });
        }
        match v["net"].as_str().unwrap_or("tcp") {
            "ws" => {
                out["transport"] =
                    json!({ "type": "ws", "path": v["path"], "headers": { "Host": v["host"] } })
            }
            "grpc" => out["transport"] = json!({ "type": "grpc", "service_name": v["path"] }),
            _ => {}
        }
        return Ok(out);
    }
    if scheme == "ss" {
        let proxy = shadowsocks_proxy(name, uri)?;
        return Ok(
            json!({ "type": "shadowsocks", "tag": name, "server": proxy["server"], "server_port": proxy["port"], "method": proxy["cipher"], "password": proxy["password"] }),
        );
    }
    let url = Url::parse(uri).map_err(|e| ApiError(format!("Invalid URI for {name}: {e}")))?;
    let kind = match scheme.as_str() {
        "socks" | "socks5" => "socks",
        "http" | "https" => "http",
        "vless" => "vless",
        "trojan" => "trojan",
        _ => return Err(ApiError(format!("Unsupported sing-box protocol: {scheme}"))),
    };
    let mut out = json!({ "type": kind, "tag": name, "server": url.host_str().unwrap_or("").trim_matches(['[', ']']), "server_port": url.port_or_known_default().unwrap_or(0) });
    if !url.username().is_empty() {
        let user = percent_decode(url.username());
        if scheme == "vless" {
            out["uuid"] = json!(user);
        } else if scheme == "trojan" {
            out["password"] = json!(user);
        } else {
            out["username"] = json!(user);
        }
    }
    if let Some(password) = url.password() {
        out["password"] = json!(percent_decode(password));
    }
    let q: std::collections::HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if scheme == "vless"
        && let Some(flow) = q.get("flow")
    {
        out["flow"] = json!(flow);
    }
    if scheme == "trojan"
        || scheme == "https"
        || (scheme == "vless"
            && q.get("security")
                .is_some_and(|s| s == "tls" || s == "reality"))
    {
        let mut tls = json!({ "enabled": true });
        if let Some(sni) = q.get("sni") {
            tls["server_name"] = json!(sni);
        }
        if let Some(fp) = q.get("fp") {
            tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
        }
        if q.get("security").is_some_and(|v| v == "reality") {
            let mut reality = json!({ "enabled": true });
            if let Some(pbk) = q.get("pbk") {
                reality["public_key"] = json!(pbk);
            }
            if let Some(sid) = q.get("sid") {
                reality["short_id"] = json!(sid);
            }
            tls["reality"] = reality;
        }
        out["tls"] = tls;
    }
    match q.get("type").map(String::as_str).unwrap_or("tcp") {
        "ws" => {
            let mut transport = json!({ "type": "ws" });
            if let Some(path) = q.get("path") {
                transport["path"] = json!(path);
            }
            if let Some(host) = q.get("host") {
                transport["headers"] = json!({ "Host": host });
            }
            out["transport"] = transport;
        }
        "grpc" => {
            let mut transport = json!({ "type": "grpc" });
            if let Some(service) = q.get("serviceName") {
                transport["service_name"] = json!(service);
            }
            out["transport"] = transport;
        }
        "http" | "h2" => {
            let mut transport = json!({ "type": "http" });
            if let Some(path) = q.get("path") {
                transport["path"] = json!(path);
            }
            if let Some(host) = q.get("host") {
                transport["host"] = json!([host]);
            }
            out["transport"] = transport;
        }
        _ => {}
    }
    Ok(out)
}

fn url_proxy(name: &str, uri: &str) -> Result<Value, ApiError> {
    let url = Url::parse(uri).map_err(|e| ApiError(format!("Invalid URI for {name}: {e}")))?;
    let kind = match url.scheme() {
        "socks" | "socks5" => "socks5",
        "http" | "https" => "http",
        "vless" => "vless",
        "trojan" => "trojan",
        _ => return Err(ApiError("Unsupported protocol".into())),
    };
    let mut out = json!({ "name": name, "type": kind, "server": url.host_str().unwrap_or("").trim_matches(['[', ']']), "port": url.port_or_known_default().unwrap_or(0) });
    if !url.username().is_empty() {
        match url.scheme() {
            "trojan" => out["password"] = json!(percent_decode(url.username())),
            "vless" => {}
            _ => out["username"] = json!(percent_decode(url.username())),
        }
    }
    if let Some(pass) = url.password() {
        out["password"] = json!(percent_decode(pass));
    }
    let q: std::collections::HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    match url.scheme() {
        "vless" => {
            if !url.username().is_empty() {
                out["uuid"] = json!(percent_decode(url.username()));
            }
            out["tls"] = json!(
                q.get("security")
                    .is_some_and(|v| v == "tls" || v == "reality")
            );
            if let Some(s) = q.get("sni") {
                out["servername"] = json!(s);
            }
            if let Some(fp) = q.get("fp") {
                out["client-fingerprint"] = json!(fp);
            }
            if let Some(flow) = q.get("flow") {
                out["flow"] = json!(flow);
            }
            if q.get("security").is_some_and(|v| v == "reality") {
                let mut reality = json!({});
                if let Some(pbk) = q.get("pbk") {
                    reality["public-key"] = json!(pbk);
                }
                if let Some(sid) = q.get("sid") {
                    reality["short-id"] = json!(sid);
                }
                out["reality-opts"] = reality;
            }
            add_transport(&mut out, &q);
        }
        "trojan" => {
            if let Some(s) = q.get("sni") {
                out["sni"] = json!(s);
            }
            out["tls"] = json!(true);
            add_transport(&mut out, &q);
        }
        "https" => out["tls"] = json!(true),
        _ => {}
    }
    Ok(out)
}

fn add_transport(out: &mut Value, q: &std::collections::HashMap<String, String>) {
    match q.get("type").map(String::as_str).unwrap_or("tcp") {
        "ws" => {
            let mut ws = json!({});
            if let Some(p) = q.get("path") {
                ws["path"] = json!(p);
            }
            if let Some(h) = q.get("host") {
                ws["headers"] = json!({ "Host": h });
            }
            out["network"] = json!("ws");
            out["ws-opts"] = ws;
        }
        "grpc" => {
            out["network"] = json!("grpc");
            if let Some(s) = q.get("serviceName") {
                out["grpc-opts"] = json!({ "grpc-service-name": s });
            }
        }
        "http" | "h2" => {
            out["network"] = json!("h2");
            if let Some(h) = q.get("host") {
                out["h2-opts"] = json!({ "host": [h] });
            }
        }
        _ => {}
    }
}

fn vmess_proxy(name: &str, uri: &str) -> Result<Value, ApiError> {
    let bytes = STANDARD
        .decode(uri.trim_start_matches("vmess://"))
        .map_err(|_| ApiError("Invalid VMess base64".into()))?;
    let v: Value =
        serde_json::from_slice(&bytes).map_err(|_| ApiError("Invalid VMess JSON".into()))?;
    let number = |key: &str| {
        v[key]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok())
            .or_else(|| v[key].as_u64())
            .unwrap_or(0)
    };
    let mut out = json!({ "name": name, "type": "vmess", "server": v["add"], "port": number("port"), "uuid": v["id"], "alterId": number("aid"), "cipher": v["scy"].as_str().unwrap_or("auto") });
    if v["tls"].as_str().is_some_and(|s| s == "tls") {
        out["tls"] = json!(true);
        if !v["sni"].is_null() {
            out["servername"] = v["sni"].clone();
        }
    }
    match v["net"].as_str().unwrap_or("tcp") {
        "ws" => {
            out["network"] = json!("ws");
            out["ws-opts"] = json!({ "path": v["path"], "headers": { "Host": v["host"] } });
        }
        "grpc" => {
            out["network"] = json!("grpc");
            out["grpc-opts"] = json!({ "grpc-service-name": v["path"] });
        }
        _ => {}
    }
    Ok(out)
}

fn shadowsocks_proxy(name: &str, uri: &str) -> Result<Value, ApiError> {
    let url = Url::parse(uri).map_err(|e| ApiError(format!("Invalid Shadowsocks URI: {e}")))?;
    let raw = url.username();
    let decoded = if let Some(password) = url.password() {
        format!("{}:{}", percent_decode(raw), percent_decode(password))
    } else {
        let raw = percent_decode(raw);
        [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
            .iter()
            .find_map(|engine| engine.decode(&raw).ok())
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or(raw)
    };
    let (method, password) = decoded
        .split_once(':')
        .ok_or_else(|| ApiError("SS URI should encode method:password before @host:port".into()))?;
    Ok(
        json!({ "name": name, "type": "ss", "server": url.host_str().unwrap_or("").trim_matches(['[', ']']), "port": url.port().unwrap_or(0), "cipher": method, "password": password }),
    )
}

#[derive(Debug)]
struct ApiError(String);
impl<E: std::fmt::Display> From<E> for ApiError {
    fn from(value: E) -> Self {
        Self(value.to_string())
    }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (StatusCode::BAD_REQUEST, Json(json!({ "error": self.0 }))).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadowrocket_qr_decodes_to_the_base64_subscription() {
        for origin in [
            "https://example.test",
            "http://192.168.1.2:8080",
            "http://[::1]:8080",
        ] {
            let link = shadowrocket_link(origin, "test-token").unwrap();
            let code = qrcode::QrCode::new(link.as_bytes()).unwrap();
            let scale = 8;
            let width = (code.width() + 8) * scale;
            let mut pixels = vec![255u8; width * width];
            for y in 0..code.width() {
                for x in 0..code.width() {
                    if code[(x, y)] == qrcode::Color::Dark {
                        for dy in 0..scale {
                            for dx in 0..scale {
                                pixels[((y + 4) * scale + dy) * width + (x + 4) * scale + dx] = 0;
                            }
                        }
                    }
                }
            }
            let mut decoder = quircs::Quirc::default();
            let decoded = decoder
                .identify(width, width, &pixels)
                .next()
                .unwrap()
                .unwrap()
                .decode()
                .unwrap();
            let payload = String::from_utf8(decoded.payload).unwrap();
            let url = STANDARD
                .decode(payload.strip_prefix("sub://").unwrap())
                .unwrap();
            assert_eq!(
                String::from_utf8(url).unwrap(),
                format!("{origin}/sub/test-token?format=base64")
            );
        }
    }

    #[test]
    fn shadowrocket_link_rejects_invalid_origins_and_encodes_token() {
        for origin in [
            "file:///tmp",
            "https://user:pass@example.test",
            "https://example.test/path",
            "https://example.test/?q=1",
            "https://example.test/#fragment",
            "not a URL",
        ] {
            assert!(shadowrocket_link(origin, "token").is_err(), "{origin}");
        }
        let link = shadowrocket_link("https://example.test", "token/?#").unwrap();
        let url = STANDARD
            .decode(link.strip_prefix("sub://").unwrap())
            .unwrap();
        assert_eq!(
            String::from_utf8(url).unwrap(),
            "https://example.test/sub/token%2F%3F%23?format=base64"
        );
    }

    #[test]
    fn trojan_password_is_decoded_for_both_clients() {
        let uri =
            "trojan://p%40ss%3Aword@example.test:443?security=tls&type=ws&path=%2Fsocket#Test";
        let clash = url_proxy("Test", uri).unwrap();
        let singbox = singbox_outbound("Test", uri).unwrap();
        assert_eq!(clash["password"], "p@ss:word");
        assert_eq!(singbox["password"], "p@ss:word");
        assert!(clash.get("username").is_none());
        assert_eq!(singbox["transport"]["path"], "/socket");
    }

    #[test]
    fn shadowsocks_fields_have_correct_output_schema() {
        let encoded = URL_SAFE_NO_PAD.encode("aes-128-gcm:p@ss:密码");
        let uri = format!("ss://{encoded}@example.test:8388#Test");
        parse_node(&uri, None).unwrap();
        let clash = shadowsocks_proxy("Test", &uri).unwrap();
        let singbox = singbox_outbound("Test", &uri).unwrap();
        assert_eq!(clash["password"], "p@ss:密码");
        assert_eq!(singbox["method"], "aes-128-gcm");
        assert_eq!(singbox["server_port"], 8388);
        assert!(singbox.get("cipher").is_none());
        assert!(singbox.get("port").is_none());
    }

    #[test]
    fn plain_vless_does_not_enable_tls_and_http_default_port_works() {
        let vless =
            "vless://00000000-0000-0000-0000-000000000001@example.test:80?security=none&type=tcp";
        assert!(
            singbox_outbound("plain", vless)
                .unwrap()
                .get("tls")
                .is_none()
        );
        let https = "https://user:pass@example.test:443#Test";
        parse_node(https, None).unwrap();
        assert_eq!(url_proxy("Test", https).unwrap()["port"], 443);
    }
}
