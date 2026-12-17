use axum::{extract::{Path, Query, State}, http::{HeaderMap, StatusCode}, response::{Html, IntoResponse, Response}, routing::{delete, get, post, put}, Json, Router};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{aead::{Aead, KeyInit}, ChaCha20Poly1305, Nonce};
use futures_util::StreamExt;
use pbkdf2::pbkdf2_hmac;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, env, net::SocketAddr, path::PathBuf, sync::{atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering}, Arc, Mutex}, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};
use tokio::net::TcpListener;
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};
use tracing_subscriber::EnvFilter;

const PBKDF2_ROUNDS: u32 = 100_000;
const ROLE_USER: i64 = 0;
const ROLE_ADMIN: i64 = 1;
const SESSION_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
const CAPTCHA_TTL: Duration = Duration::from_secs(300);
const FEE_PERCENT: i64 = 20;
const FREE_LISTING_DAYS: i64 = 30;
const FREE_LISTING_CAP: i64 = 1000;
const FREE_PUBLISH_MIN_POINTS: i64 = 100;
const READ_POOL: usize = 3;
const RETENTION_DAYS: i64 = 60;
const INACTIVE_DAYS: i64 = 30;

// ---------- error ----------
#[derive(Debug)]
struct AppError { status: StatusCode, code: &'static str, msg: String }
fn err(status: StatusCode, code: &'static str, msg: impl Into<String>) -> AppError { AppError { status, code, msg: msg.into() } }
fn bad(code: &'static str, msg: impl Into<String>) -> AppError { err(StatusCode::BAD_REQUEST, code, msg) }
fn unauth(msg: impl Into<String>) -> AppError { err(StatusCode::UNAUTHORIZED, "unauthorized", msg) }
fn notfound(msg: impl Into<String>) -> AppError { err(StatusCode::NOT_FOUND, "not_found", msg) }
fn conflict(msg: impl Into<String>) -> AppError { err(StatusCode::CONFLICT, "conflict", msg) }
fn internal(msg: impl Into<String>) -> AppError { err(StatusCode::INTERNAL_SERVER_ERROR, "internal", msg) }
impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        (self.status, Json(serde_json::json!({"error":{"code":self.code,"message":self.msg}}))).into_response()
    }
}
type R<T> = Result<T, AppError>;

// ---------- state ----------
// SQLite WAL: one writer + N readers. Writes serialize on the writer conn;
// reads round-robin over reader conns so public/hot paths don't block on writes.
struct DbPool { w: Mutex<Connection>, r: Vec<Mutex<Connection>>, rr: AtomicUsize }
#[derive(Clone)]
struct AppState {
    db: Arc<DbPool>,
    cipher: Arc<[u8; 32]>,
    sessions: Arc<tokio::sync::Mutex<HashMap<String, (i64, Instant)>>>,
    captchas: Arc<tokio::sync::Mutex<HashMap<String, (String, Instant)>>>,
    http: reqwest::Client,
}
async fn db<F, T>(state: &AppState, f: F) -> R<T>
where F: FnOnce(&Connection) -> R<T> + Send + 'static, T: Send + 'static {
    let pool = state.db.clone();
    tokio::task::spawn_blocking(move || {
        let conn = pool.w.lock().map_err(|_| internal("db lock poisoned"))?;
        f(&conn)
    }).await.map_err(|_| internal("db task failed"))?
}
async fn rdb<F, T>(state: &AppState, f: F) -> R<T>
where F: FnOnce(&Connection) -> R<T> + Send + 'static, T: Send + 'static {
    let pool = state.db.clone();
    tokio::task::spawn_blocking(move || {
        let i = pool.rr.fetch_add(1, Ordering::Relaxed) % pool.r.len();
        let conn = pool.r[i].lock().map_err(|_| internal("db lock poisoned"))?;
        f(&conn)
    }).await.map_err(|_| internal("db task failed"))?
}

// ---------- time / crypto ----------
fn now() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64 }
fn hex_lower(b: &[u8]) -> String { const H: &[u8] = b"0123456789abcdef"; let mut s = String::with_capacity(b.len() * 2); for x in b { s.push(H[(x >> 4) as usize] as char); s.push(H[(x & 15) as usize] as char); } s }
fn rand_bytes(n: usize) -> Vec<u8> { let mut v = vec![0u8; n]; getrandom::getrandom(&mut v).expect("system randomness unavailable"); v }
fn sha256_hex(b: &[u8]) -> String { hex_lower(&Sha256::digest(b)) }
fn ct_eq(a: &[u8], b: &[u8]) -> bool { if a.len() != b.len() { return false; } a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0 }

fn hash_password(pw: &str) -> String {
    let salt = rand_bytes(16);
    let mut out = [0u8; 32];
    pbkdf2_hmac::<Sha256>(pw.as_bytes(), &salt, PBKDF2_ROUNDS, &mut out);
    format!("pbkdf2${}${}${}", PBKDF2_ROUNDS, hex_lower(&salt), hex_lower(&out))
}
fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 { return None; }
    let b = s.as_bytes(); let mut o = Vec::with_capacity(s.len() / 2);
    for p in b.chunks(2) { let h = (p[0] as char).to_digit(16)?; let l = (p[1] as char).to_digit(16)?; o.push((h * 16 + l) as u8); }
    Some(o)
}
fn verify_password(pw: &str, stored: &str) -> bool {
    let p: Vec<&str> = stored.split('$').collect();
    if p.len() != 4 || p[0] != "pbkdf2" { return false; }
    let rounds: u32 = match p[1].parse() { Ok(r) => r, Err(_) => return false };
    if rounds > 10_000_000 { return false; }
    let salt = match hex_decode(p[2]) { Some(s) => s, None => return false };
    let expect = match hex_decode(p[3]) { Some(h) => h, None => return false };
    if salt.len() != 16 || expect.len() != 32 { return false; }
    let mut actual = [0u8; 32];
    pbkdf2_hmac::<Sha256>(pw.as_bytes(), &salt, rounds, &mut actual);
    ct_eq(&actual, &expect)
}
fn password_ok(pw: &str, username: &str) -> Result<(), AppError> {
    if pw.len() < 8 || pw.len() > 128 { return Err(bad("weak_password", "密码长度需为 8–128 位")); }
    let has_letter = pw.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = pw.chars().any(|c| c.is_ascii_digit());
    if !(has_letter && has_digit) && pw.len() < 12 { return Err(bad("weak_password", "密码需同时包含字母和数字，或长度≥12位")); }
    if pw.eq_ignore_ascii_case("admin") || pw.eq_ignore_ascii_case(username) { return Err(bad("weak_password", "密码不能为 admin 或与用户名相同")); }
    Ok(())
}
fn username_ok(u: &str) -> Result<(), AppError> {
    let u = u.trim();
    if u.len() < 3 || u.len() > 32 { return Err(bad("invalid_username", "用户名需为 3–32 位")); }
    if !u.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '@' || c == '.') { return Err(bad("invalid_username", "用户名仅支持字母数字 _ - @ .")); }
    Ok(())
}

fn encrypt(key: &[u8; 32], plain: &str) -> String {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce_bytes = rand_bytes(12);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher.encrypt(nonce, plain.as_bytes()).expect("encrypt");
    let mut blob = nonce_bytes; blob.extend_from_slice(&ct);
    B64.encode(blob)
}
fn decrypt(key: &[u8; 32], stored: &str) -> R<String> {
    let blob = B64.decode(stored).map_err(|_| internal("bad ciphertext"))?;
    if blob.len() < 13 { return Err(internal("bad ciphertext")); }
    let (n, ct) = blob.split_at(12);
    let cipher = ChaCha20Poly1305::new(key.into());
    let pt = cipher.decrypt(Nonce::from_slice(n), ct).map_err(|_| internal("decrypt failed"))?;
    String::from_utf8(pt).map_err(|_| internal("bad plaintext"))
}

// ---------- captcha ----------
fn gen_captcha() -> (String, String) {
    const ALPHA: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let chars: Vec<char> = (0..5).map(|_| { let r = rand_bytes(1)[0] as usize; ALPHA[r % ALPHA.len()] as char }).collect();
    let answer: String = chars.iter().collect();
    let mut svg = String::from(r##"<svg xmlns="http://www.w3.org/2000/svg" width="140" height="46" viewBox="0 0 140 46"><rect width="140" height="46" fill="#f2f5fa"/>"##);
    for _ in 0..5 {
        let r = rand_bytes(6);
        svg.push_str(&format!(r##"<line x1="{}" y1="{}" x2="{}" y2="{}" stroke="rgba(120,140,170,0.5)" stroke-width="1"/>"##, r[0] % 140, r[1] % 46, r[2] % 140, r[3] % 46));
    }
    for (i, c) in chars.iter().enumerate() {
        let r = rand_bytes(4);
        let x = 14 + i * 25; let y = 30 + (r[0] % 7) as i32 - 3; let rot = (r[1] % 30) as i32 - 15;
        let hue = (r[2] as u16 * 7) % 360;
        svg.push_str(&format!(r##"<text x="{x}" y="{y}" font-family="monospace" font-size="26" font-weight="bold" fill="hsl({hue},55%,38%)" transform="rotate({rot} {x} {y})">{c}</text>"##));
    }
    for _ in 0..20 { let r = rand_bytes(4); svg.push_str(&format!(r##"<circle cx="{}" cy="{}" r="1" fill="rgba(120,140,170,0.5)"/>"##, r[0] % 140, r[1] % 46)); }
    svg.push_str("</svg>");
    (answer, svg)
}

// ---------- schema ----------
fn init_db(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch("
        PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT DEFAULT '', password_hash TEXT NOT NULL, role INTEGER DEFAULT 0, points INTEGER DEFAULT 0, must_change INTEGER DEFAULT 0, active INTEGER DEFAULT 1, created_at INTEGER, last_active INTEGER);
        CREATE TABLE IF NOT EXISTS api_keys(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT, enc_key TEXT, prefix TEXT, hash TEXT DEFAULT '', active INTEGER DEFAULT 1, created_at INTEGER, expired_at INTEGER DEFAULT 0, quota_limit INTEGER DEFAULT 0, quota_used INTEGER DEFAULT 0, model_limits TEXT DEFAULT '', last_used_at INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS channels(id INTEGER PRIMARY KEY, name TEXT, provider TEXT, base_url TEXT, enc_key TEXT, models TEXT DEFAULT '[]', enabled INTEGER DEFAULT 1, created_at INTEGER, priority INTEGER DEFAULT 0, weight INTEGER DEFAULT 1, tag TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS models(id TEXT PRIMARY KEY, name TEXT, description TEXT DEFAULT '', provider TEXT DEFAULT '', input_price INTEGER DEFAULT 0, output_price INTEGER DEFAULT 0, currency TEXT DEFAULT 'POINTS', minor_digits INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY, user_id INTEGER, delta INTEGER, balance_after INTEGER, kind TEXT, note TEXT DEFAULT '', ref INTEGER DEFAULT 0, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS announcements(id INTEGER PRIMARY KEY, title TEXT, content TEXT, level TEXT DEFAULT 'info', pinned INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS listings(id INTEGER PRIMARY KEY, seller_id INTEGER, kind TEXT DEFAULT 'free', title TEXT, base_url TEXT, enc_key TEXT, model TEXT DEFAULT '', models TEXT DEFAULT '', price INTEGER DEFAULT 0, usage INTEGER DEFAULT 0, status TEXT DEFAULT 'active', expires_at INTEGER DEFAULT 0, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS purchases(id INTEGER PRIMARY KEY, buyer_id INTEGER, listing_id INTEGER, price INTEGER, fee INTEGER, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS bills(id INTEGER PRIMARY KEY, user_id INTEGER, model TEXT, input_tokens INTEGER, output_tokens INTEGER, amount INTEGER, currency TEXT, minor_digits INTEGER DEFAULT 2, status TEXT DEFAULT 'recorded', ref INTEGER DEFAULT 0, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS relay_events(id INTEGER PRIMARY KEY, listing_id INTEGER DEFAULT 0, channel_id INTEGER DEFAULT 0, ok INTEGER, created_at INTEGER);
        CREATE INDEX IF NOT EXISTS idx_relay_time ON relay_events(created_at);
        CREATE INDEX IF NOT EXISTS idx_relay_listing ON relay_events(listing_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_ledger_user ON ledger(user_id, id);
        CREATE INDEX IF NOT EXISTS idx_keys_user ON api_keys(user_id);
        CREATE INDEX IF NOT EXISTS idx_keys_hash ON api_keys(hash);
        CREATE INDEX IF NOT EXISTS idx_bills_user ON bills(user_id, id);
        CREATE INDEX IF NOT EXISTS idx_bills_time ON bills(created_at);
        CREATE INDEX IF NOT EXISTS idx_listings_kind ON listings(kind, status, usage);
    ")?;
    // pre-1.0 market redesign: reset buyout tables to the official/free schema
    let has_kind: i64 = conn.query_row("SELECT COUNT(*) FROM pragma_table_info('listings') WHERE name='kind'", [], |r| r.get(0)).unwrap_or(0);
    if has_kind == 0 {
        conn.execute_batch("DROP TABLE IF EXISTS listings; DROP TABLE IF EXISTS purchases;
            CREATE TABLE listings(id INTEGER PRIMARY KEY, seller_id INTEGER, kind TEXT DEFAULT 'free', title TEXT, base_url TEXT, enc_key TEXT, model TEXT DEFAULT '', models TEXT DEFAULT '', price INTEGER DEFAULT 0, usage INTEGER DEFAULT 0, status TEXT DEFAULT 'active', expires_at INTEGER DEFAULT 0, created_at INTEGER);
            CREATE TABLE purchases(id INTEGER PRIMARY KEY, buyer_id INTEGER, listing_id INTEGER, price INTEGER, fee INTEGER, created_at INTEGER);")?;
    }
    let has_hash: i64 = conn.query_row("SELECT COUNT(*) FROM pragma_table_info('api_keys') WHERE name='hash'", [], |r| r.get(0)).unwrap_or(0);
    if has_hash == 0 { conn.execute_batch("ALTER TABLE api_keys ADD COLUMN hash TEXT DEFAULT '';")?; }
    let has_ref: i64 = conn.query_row("SELECT COUNT(*) FROM pragma_table_info('bills') WHERE name='ref'", [], |r| r.get(0)).unwrap_or(0);
    if has_ref == 0 { conn.execute_batch("ALTER TABLE bills ADD COLUMN ref INTEGER DEFAULT 0;")?; }
    let has_provider: i64 = conn.query_row("SELECT COUNT(*) FROM pragma_table_info('models') WHERE name='provider'", [], |r| r.get(0)).unwrap_or(0);
    if has_provider == 0 { conn.execute_batch("ALTER TABLE models ADD COLUMN provider TEXT DEFAULT '';")?; }
    // unify currency to points (1 point = 1 billing unit)
    conn.execute_batch("UPDATE models SET currency='POINTS', minor_digits=0 WHERE currency<>'POINTS'; UPDATE bills SET currency='POINTS', minor_digits=0 WHERE currency<>'POINTS';")?;
    // token/渠道与 New API 对齐的增量列（幂等）
    let migrations: &[(&str, &str, &str)] = &[
        ("api_keys", "expired_at", "INTEGER DEFAULT 0"),
        ("api_keys", "quota_limit", "INTEGER DEFAULT 0"),
        ("api_keys", "quota_used", "INTEGER DEFAULT 0"),
        ("api_keys", "model_limits", "TEXT DEFAULT ''"),
        ("api_keys", "last_used_at", "INTEGER DEFAULT 0"),
        ("channels", "priority", "INTEGER DEFAULT 0"),
        ("channels", "weight", "INTEGER DEFAULT 1"),
        ("channels", "tag", "TEXT DEFAULT ''"),
    ];
    for (table, col, def) in migrations {
        let has: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM pragma_table_info('{}') WHERE name='{}'", table, col), [], |r| r.get(0)).unwrap_or(0);
        if has == 0 { conn.execute_batch(&format!("ALTER TABLE {} ADD COLUMN {} {}", table, col, def))?; }
    }
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
    if count == 0 {
        let t = now();
        conn.execute("INSERT INTO users(username,email,password_hash,role,points,must_change,active,created_at,last_active) VALUES('admin','',?1,1,0,1,1,?2,?2)", params![hash_password("admin"), t])?;
        conn.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('platform_points','0')", [])?;
        conn.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('register_bonus','0')", [])?;
    }
    Ok(())
}
fn open_conn(path: &PathBuf) -> rusqlite::Result<Connection> {
    let c = Connection::open(path)?;
    c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;")?;
    Ok(c)
}
fn expire_free_listings(conn: &Connection) -> rusqlite::Result<usize> {
    conn.execute("DELETE FROM listings WHERE kind='free' AND expires_at>0 AND expires_at<?1", params![now()])
}
// Cascade-remove a user's market footprint so no orphan listing can be routed/paid.
fn purge_user(conn: &Connection, id: i64) -> rusqlite::Result<()> {
    let lids: Vec<i64> = {
        let mut s = conn.prepare("SELECT id FROM listings WHERE seller_id=?1")?;
        let v: Vec<i64> = s.query_map(params![id], |r| r.get(0))?.filter_map(|x| x.ok()).collect();
        v
    };
    for lid in &lids { conn.execute("DELETE FROM relay_events WHERE listing_id=?1", params![lid])?; }
    conn.execute("DELETE FROM listings WHERE seller_id=?1", params![id])?;
    conn.execute("DELETE FROM api_keys WHERE user_id=?1", params![id])?;
    conn.execute("UPDATE bills SET user_id=0 WHERE user_id=?1", params![id])?;
    conn.execute("DELETE FROM users WHERE id=?1", params![id])?;
    Ok(())
}
// Retention: bills/ledger/relay kept 60 days; inactive(30d)+zero-point users auto-purged with cascade.
fn run_retention(conn: &Connection) -> rusqlite::Result<(usize, usize, usize, usize)> {
    let cut = now() - RETENTION_DAYS * 86400;
    let bills = conn.execute("DELETE FROM bills WHERE created_at<?1", params![cut])?;
    let ledger = conn.execute("DELETE FROM ledger WHERE created_at<?1", params![cut])?;
    let relay = conn.execute("DELETE FROM relay_events WHERE created_at<?1", params![cut])?;
    let inactive_cut = now() - INACTIVE_DAYS * 86400;
    let ids: Vec<i64> = {
        let mut s = conn.prepare("SELECT id FROM users WHERE role=0 AND points=0 AND last_active<?1")?;
        let v: Vec<i64> = s.query_map(params![inactive_cut], |r| r.get(0))?.filter_map(|x| x.ok()).collect();
        v
    };
    for id in &ids { purge_user(conn, *id)?; }
    Ok((bills, ledger, relay, ids.len()))
}
fn record_relay(state: AppState, listing_id: i64, channel_id: i64, ok: i64) {
    tokio::spawn(async move {
        let _ = db(&state, move |c| {
            c.execute("INSERT INTO relay_events(listing_id,channel_id,ok,created_at) VALUES(?1,?2,?3,?4)", params![listing_id, channel_id, ok, now()]).map_err(|_| internal("relay"))?;
            Ok(())
        }).await;
    });
}
fn meta_get(conn: &Connection, key: &str) -> i64 {
    conn.query_row("SELECT value FROM meta WHERE key=?1", params![key], |r| r.get::<_, String>(0)).ok().and_then(|s| s.parse().ok()).unwrap_or(0)
}
fn meta_set(conn: &Connection, key: &str, val: i64) -> rusqlite::Result<()> {
    conn.execute("INSERT INTO meta(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2", params![key, val.to_string()])?; Ok(())
}
fn add_ledger(conn: &Connection, user: i64, delta: i64, kind: &str, note: &str, refid: i64) -> R<()> {
    let bal: i64 = conn.query_row("SELECT points FROM users WHERE id=?1", params![user], |r| r.get(0)).map_err(|_| notfound("用户不存在"))?;
    let after = bal + delta;
    if after < 0 { return Err(bad("insufficient_points", "积分余额不足")); }
    conn.execute("UPDATE users SET points=?1 WHERE id=?2", params![after, user]).map_err(|_| internal("update points"))?;
    conn.execute("INSERT INTO ledger(user_id,delta,balance_after,kind,note,ref,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7)", params![user, delta, after, kind, note, refid, now()]).map_err(|_| internal("ledger"))?;
    Ok(())
}

// ---------- session ----------
fn bearer(h: &HeaderMap) -> Option<String> {
    h.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|s| s.strip_prefix("Bearer ")).map(|s| s.to_string())
}
async fn session_user(state: &AppState, h: &HeaderMap) -> Option<(i64, i64)> {
    let token = bearer(h)?;
    let sess = state.sessions.lock().await;
    let (uid, exp) = sess.get(&token).cloned()?;
    if Instant::now() >= exp { return None; }
    let role = db(state, move |c| c.query_row("SELECT role FROM users WHERE id=?1 AND active=1", params![uid], |r| r.get::<_, i64>(0)).map_err(|_| notfound("用户不存在"))).await.ok()?;
    Some((uid, role))
}
async fn require_user(state: &AppState, h: &HeaderMap) -> R<i64> { session_user(state, h).await.map(|(u, _)| u).ok_or_else(|| unauth("请先登录")) }
async fn require_admin(state: &AppState, h: &HeaderMap) -> R<i64> {
    match session_user(state, h).await { Some((u, r)) if r == ROLE_ADMIN => Ok(u), _ => Err(unauth("需要管理员权限")) }
}
async fn new_session(state: &AppState, uid: i64) -> String {
    let token = hex_lower(&rand_bytes(32));
    state.sessions.lock().await.insert(token.clone(), (uid, Instant::now() + SESSION_TTL));
    token
}

// ---------- DTOs ----------
#[derive(Deserialize)] struct LoginReq { username: String, password: String }
#[derive(Deserialize)] struct RegisterReq { username: String, password: String, email: String, captcha_id: String, captcha_code: String }
#[derive(Deserialize)] struct ChangePwReq { old_password: String, new_password: String }
#[derive(Deserialize)] struct KeyReq { name: String, #[serde(default)] expired_at: i64, #[serde(default)] quota_limit: i64, #[serde(default)] model_limits: String }
#[derive(Deserialize)] struct KeyEditReq { name: String, #[serde(default)] expired_at: i64, #[serde(default)] quota_limit: i64, #[serde(default)] model_limits: String }
#[derive(Deserialize)] struct ActiveReq { active: bool }
#[derive(Deserialize)] struct ChannelBatchReq { ids: Vec<i64>, enabled: bool }
#[derive(Deserialize)] struct EnabledReq { enabled: bool }
#[derive(Deserialize)] struct ChannelReq { name: String, provider: String, base_url: String, key: String, models: String, enabled: bool, #[serde(default)] priority: i64, #[serde(default = "dflt_one")] weight: i64, #[serde(default)] tag: String }
#[derive(Deserialize)] struct ChannelEditReq { name: String, #[serde(default)] provider: String, base_url: String, #[serde(default)] key: String, #[serde(default)] models: String, #[serde(default = "dflt_true")] enabled: bool, #[serde(default)] priority: i64, #[serde(default = "dflt_one")] weight: i64, #[serde(default)] tag: String }
#[derive(Deserialize)] struct UserEditReq { #[serde(default)] email: String, role: Option<i64>, #[serde(default)] password: String }
#[derive(Deserialize)] struct AnnouncementEditReq { title: String, #[serde(default)] content: String, #[serde(default)] level: String, #[serde(default)] pinned: bool, #[serde(default = "dflt_true")] enabled: bool }
fn dflt_one() -> i64 { 1 }
fn norm_limits(s: &str) -> String {
    let mut v: Vec<String> = s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    v.sort(); v.dedup(); v.join(",")
}
fn token_status(active: i64, expired_at: i64, quota_limit: i64, quota_used: i64, t: i64) -> &'static str {
    if active != 1 { "disabled" } else if expired_at > 0 && expired_at <= t { "expired" } else if quota_limit > 0 && quota_used >= quota_limit { "exhausted" } else { "active" }
}
#[derive(Deserialize)] struct ModelReq { id: String, name: String, #[serde(default)] description: String, #[serde(default)] provider: String, input_price: i64, output_price: i64, #[serde(default = "dflt_currency")] currency: String, #[serde(default)] minor_digits: i64, #[serde(default = "dflt_true")] enabled: bool }
fn dflt_currency() -> String { "POINTS".into() }
fn dflt_true() -> bool { true }
#[derive(Deserialize)] struct CatalogReq { models: Vec<ModelReq> }
#[derive(Deserialize)] struct TransferReq { to_username: String, amount: i64, note: String }
#[derive(Deserialize)] struct PointsReq { delta: i64, note: String }
#[derive(Deserialize)] struct ListingReq { title: String, base_url: String, key: String, #[serde(default)] models: String, #[serde(default)] price: i64 }
#[derive(Deserialize)] struct AdminUserReq { username: String, email: String, password: String, points: i64 }
#[derive(Deserialize)] struct BillReq { user_id: i64, model: String, input_tokens: i64, output_tokens: i64, amount: i64, currency: String }
#[derive(Deserialize)] struct ListQuery { limit: Option<i64>, days: Option<i64>, offset: Option<i64>, model: Option<String> }
#[derive(Deserialize)] struct RangeQuery { start_timestamp: Option<i64>, end_timestamp: Option<i64> }
#[derive(Serialize)] struct SessionResp { token: String, id: i64, username: String, role: i64, must_change: bool }
#[derive(Serialize)] struct Msg { ok: bool, message: String }
fn ok_msg(m: &str) -> Json<Msg> { Json(Msg { ok: true, message: m.into() }) }

// ---------- auth handlers ----------
async fn captcha_new(State(state): State<AppState>) -> Json<serde_json::Value> {
    let (answer, svg) = gen_captcha();
    let id = hex_lower(&rand_bytes(16));
    state.captchas.lock().await.insert(id.clone(), (answer.to_lowercase(), Instant::now() + CAPTCHA_TTL));
    Json(serde_json::json!({"captcha_id": id, "svg": svg}))
}
async fn verify_captcha(state: &AppState, id: &str, code: &str) -> R<()> {
    let mut capt = state.captchas.lock().await;
    let (answer, exp) = capt.get(id).cloned().ok_or_else(|| bad("captcha_invalid", "验证码不存在或已过期"))?;
    if Instant::now() >= exp { capt.remove(id); return Err(bad("captcha_invalid", "验证码已过期")); }
    if answer != code.trim().to_lowercase() { return Err(bad("captcha_wrong", "验证码错误")); }
    capt.remove(id);
    Ok(())
}
async fn login(State(state): State<AppState>, Json(req): Json<LoginReq>) -> R<Json<SessionResp>> {
    let (uid, role, username, must, hash, active) = db(&state, move |c| {
        c.query_row("SELECT id,role,username,must_change,password_hash,active FROM users WHERE username=?1 COLLATE NOCASE", params![req.username.trim()], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,String>(2)?, r.get::<_,i64>(3)?, r.get::<_,String>(4)?, r.get::<_,i64>(5)?))).map_err(|_| unauth("用户名或密码错误"))
    }).await?;
    if active != 1 || !verify_password(&req.password, &hash) { return Err(unauth("用户名或密码错误")); }
    let _ = db(&state, move |c| { c.execute("UPDATE users SET last_active=?1 WHERE id=?2", params![now(), uid]).map_err(|_| internal("update"))?; Ok(()) }).await;
    let token = new_session(&state, uid).await;
    Ok(Json(SessionResp { token, id: uid, username, role, must_change: must == 1 }))
}
async fn register(State(state): State<AppState>, Json(req): Json<RegisterReq>) -> R<Json<SessionResp>> {
    verify_captcha(&state, &req.captcha_id, &req.captcha_code).await?;
    username_ok(&req.username)?;
    password_ok(&req.password, &req.username)?;
    if req.email.len() > 254 { return Err(bad("invalid_email", "邮箱过长")); }
    let username = req.username.trim().to_string();
    let (uid, bonus) = db(&state, move |c| {
        let exists: i64 = c.query_row("SELECT COUNT(*) FROM users WHERE username=?1 COLLATE NOCASE", params![username], |r| r.get(0)).unwrap_or(0);
        if exists > 0 { return Err(conflict("用户名已存在")); }
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let t = now();
        tx.execute("INSERT INTO users(username,email,password_hash,role,points,must_change,active,created_at,last_active) VALUES(?1,?2,?3,0,0,0,1,?4,?4)", params![username, req.email, hash_password(&req.password), t]).map_err(|_| internal("create user"))?;
        let uid = tx.last_insert_rowid();
        let bonus = meta_get(&tx, "register_bonus");
        if bonus > 0 { add_ledger(&tx, uid, bonus, "register_bonus", "注册奖励", 0)?; }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok((uid, bonus))
    }).await?;
    let _ = bonus;
    let token = new_session(&state, uid).await;
    Ok(Json(SessionResp { token, id: uid, username: req.username.trim().into(), role: ROLE_USER, must_change: false }))
}
async fn logout(State(state): State<AppState>, h: HeaderMap) -> Json<Msg> {
    if let Some(t) = bearer(&h) { state.sessions.lock().await.remove(&t); }
    ok_msg("已退出登录")
}
async fn me(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    rdb(&state, move |c| {
        let (username, email, role, points, must): (String, String, i64, i64, i64) = c.query_row("SELECT username,email,role,points,must_change FROM users WHERE id=?1", params![uid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).map_err(|_| notfound("用户不存在"))?;
        Ok(Json(serde_json::json!({"id":uid,"username":username,"email":email,"role":role,"points":points,"must_change":must==1})))
    }).await
}
async fn change_password(State(state): State<AppState>, h: HeaderMap, Json(req): Json<ChangePwReq>) -> R<Json<Msg>> {
    let uid = require_user(&state, &h).await?;
    let (hash, username) = db(&state, move |c| c.query_row("SELECT password_hash,username FROM users WHERE id=?1", params![uid], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?))).map_err(|_| notfound("用户不存在"))).await?;
    if !verify_password(&req.old_password, &hash) { return Err(bad("wrong_password", "原密码错误")); }
    password_ok(&req.new_password, &username)?;
    if req.new_password == req.old_password { return Err(bad("weak_password", "新密码不能与原密码相同")); }
    let newhash = hash_password(&req.new_password);
    db(&state, move |c| { c.execute("UPDATE users SET password_hash=?1, must_change=0 WHERE id=?2", params![newhash, uid]).map_err(|_| internal("update"))?; Ok(()) }).await?;
    Ok(ok_msg("密码已更新"))
}

// ---------- keys ----------
async fn user_keys(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    rdb(&state, move |c| {
        let t = now();
        let mut stmt = c.prepare("SELECT id,name,prefix,active,created_at,expired_at,quota_limit,quota_used,model_limits,last_used_at FROM api_keys WHERE user_id=?1 ORDER BY id DESC").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![uid], |r| {
            let active: i64 = r.get(3)?; let created: i64 = r.get(4)?;
            let expired_at: i64 = r.get(5)?; let quota_limit: i64 = r.get(6)?; let quota_used: i64 = r.get(7)?;
            let model_limits: String = r.get(8)?; let last_used_at: i64 = r.get(9)?;
            let status = token_status(active, expired_at, quota_limit, quota_used, t);
            Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"name":r.get::<_,String>(1)?,"prefix":r.get::<_,String>(2)?,"active":active==1,"status":status,"created_at":created,"expired_at":expired_at,"quota_limit":quota_limit,"quota_used":quota_used,"model_limits":model_limits,"last_used_at":last_used_at}))
        }).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"total":data.len()})))
    }).await
}
async fn user_create_key(State(state): State<AppState>, h: HeaderMap, Json(req): Json<KeyReq>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    if req.name.trim().is_empty() || req.name.len() > 120 { return Err(bad("invalid_key", "令牌名称无效")); }
    if req.quota_limit < 0 { return Err(bad("invalid_quota", "额度不能为负")); }
    if req.expired_at < 0 { return Err(bad("invalid_expiry", "过期时间无效")); }
    let limits = norm_limits(&req.model_limits);
    let cipher = state.cipher.clone();
    let secret = format!("sk-{}", hex_lower(&rand_bytes(32)));
    let prefix: String = secret.chars().take(10).collect();
    let prefix_resp = prefix.clone();
    let hash = sha256_hex(secret.as_bytes());
    let enc = encrypt(&cipher, &secret);
    let name = req.name.trim().to_string();
    let (expired_at, quota_limit) = (req.expired_at, req.quota_limit);
    let limits_ins = limits.clone();
    let id = db(&state, move |c| { c.execute("INSERT INTO api_keys(user_id,name,enc_key,prefix,hash,active,created_at,expired_at,quota_limit,model_limits) VALUES(?1,?2,?3,?4,?5,1,?6,?7,?8,?9)", params![uid, name, enc, prefix, hash, now(), expired_at, quota_limit, limits_ins]).map_err(|_| internal("create key"))?; Ok(c.last_insert_rowid()) }).await?;
    Ok(Json(serde_json::json!({"id":id,"name":req.name.trim(),"prefix":prefix_resp,"secret":secret,"created_at":now(),"expired_at":req.expired_at,"quota_limit":req.quota_limit,"model_limits":limits})))
}
async fn user_reveal_key(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    let cipher = state.cipher.clone();
    let enc = db(&state, move |c| c.query_row("SELECT enc_key FROM api_keys WHERE id=?1 AND user_id=?2", params![id, uid], |r| r.get::<_,String>(0)).map_err(|_| notfound("令牌不存在"))).await?;
    let secret = decrypt(&cipher, &enc)?;
    Ok(Json(serde_json::json!({"id":id,"secret":secret})))
}
async fn user_edit_key(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<KeyEditReq>) -> R<Json<Msg>> {
    let uid = require_user(&state, &h).await?;
    if req.name.trim().is_empty() || req.name.len() > 120 { return Err(bad("invalid_key", "令牌名称无效")); }
    if req.quota_limit < 0 { return Err(bad("invalid_quota", "额度不能为负")); }
    if req.expired_at < 0 { return Err(bad("invalid_expiry", "过期时间无效")); }
    let limits = norm_limits(&req.model_limits);
    let name = req.name.trim().to_string();
    let (expired_at, quota_limit) = (req.expired_at, req.quota_limit);
    db(&state, move |c| {
        let exists: i64 = c.query_row("SELECT COUNT(*) FROM api_keys WHERE id=?1 AND user_id=?2", params![id, uid], |r| r.get(0)).unwrap_or(0);
        if exists == 0 { return Err(notfound("令牌不存在")); }
        c.execute("UPDATE api_keys SET name=?1, expired_at=?2, quota_limit=?3, model_limits=?4 WHERE id=?5 AND user_id=?6", params![name, expired_at, quota_limit, limits, id, uid]).map_err(|_| internal("edit key"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("令牌已更新"))
}
async fn user_key_status(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<ActiveReq>) -> R<Json<Msg>> {
    let uid = require_user(&state, &h).await?;
    db(&state, move |c| {
        let (exp, ql, qu): (i64, i64, i64) = c.query_row("SELECT expired_at,quota_limit,quota_used FROM api_keys WHERE id=?1 AND user_id=?2", params![id, uid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|_| notfound("令牌不存在"))?;
        if req.active {
            if exp > 0 && exp <= now() { return Err(bad("token_expired", "令牌已过期，请先修改过期时间")); }
            if ql > 0 && qu >= ql { return Err(bad("token_exhausted", "令牌额度已用尽，请先提高额度")); }
        }
        c.execute("UPDATE api_keys SET active=?1 WHERE id=?2 AND user_id=?3", params![req.active as i64, id, uid]).map_err(|_| internal("key status"))?;
        Ok(())
    }).await?;
    Ok(ok_msg(if req.active { "令牌已启用" } else { "令牌已暂停" }))
}
async fn user_delete_key(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<Msg>> {
    let uid = require_user(&state, &h).await?;
    let n = db(&state, move |c| c.execute("DELETE FROM api_keys WHERE id=?1 AND user_id=?2", params![id, uid]).map_err(|_| internal("delete key"))).await?;
    if n == 0 { return Err(notfound("令牌不存在")); }
    Ok(ok_msg("令牌已删除"))
}

// ---------- points ----------
async fn user_points(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    rdb(&state, move |c| {
        let points: i64 = c.query_row("SELECT points FROM users WHERE id=?1", params![uid], |r| r.get(0)).map_err(|_| notfound("用户"))?;
        let mut stmt = c.prepare("SELECT id,delta,balance_after,kind,note,created_at FROM ledger WHERE user_id=?1 ORDER BY id DESC LIMIT 100").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![uid], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"delta":r.get::<_,i64>(1)?,"balance_after":r.get::<_,i64>(2)?,"kind":r.get::<_,String>(3)?,"note":r.get::<_,String>(4)?,"created_at":r.get::<_,i64>(5)?}))).map_err(|_| internal("q"))?;
        let ledger: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"points":points,"ledger":ledger})))
    }).await
}
async fn user_transfer(State(state): State<AppState>, h: HeaderMap, Json(req): Json<TransferReq>) -> R<Json<Msg>> {
    let uid = require_user(&state, &h).await?;
    if req.amount <= 0 { return Err(bad("invalid_amount", "转账积分需为正整数")); }
    let to = req.to_username.trim().to_string();
    db(&state, move |c| {
        let target: i64 = c.query_row("SELECT id FROM users WHERE username=?1 COLLATE NOCASE AND active=1", params![to], |r| r.get(0)).map_err(|_| notfound("目标用户不存在"))?;
        if target == uid { return Err(bad("self_transfer", "不能给自己转账")); }
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        add_ledger(&tx, uid, -req.amount, "transfer_out", &format!("转账给 {}", to), target)?;
        add_ledger(&tx, target, req.amount, "transfer_in", "收到转账", uid)?;
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("转账成功"))
}
async fn admin_adjust_points(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<PointsReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if req.delta == 0 { return Err(bad("invalid_amount", "调整量不能为 0")); }
    db(&state, move |c| {
        let exists: i64 = c.query_row("SELECT COUNT(*) FROM users WHERE id=?1", params![id], |r| r.get(0)).unwrap_or(0);
        if exists == 0 { return Err(notfound("用户不存在")); }
        let kind = if req.delta > 0 { "admin_grant" } else { "admin_deduct" };
        add_ledger(c, id, req.delta, kind, &req.note, 0)?;
        Ok(())
    }).await?;
    Ok(ok_msg("积分已调整"))
}

// ---------- marketplace: official (buyout) + free (relay channels) ----------
#[derive(Deserialize)] struct FreeListingReq { title: String, base_url: String, key: String, model: String }
#[derive(Deserialize)] struct AnnouncementReq { title: String, content: String, level: String, pinned: bool }

async fn market_official_list(State(state): State<AppState>) -> R<Json<serde_json::Value>> {
    rdb(&state, |c| {
        let cut = now() - 86400;
        let mut stmt = c.prepare("SELECT l.id,l.title,l.base_url,l.models,l.usage,l.created_at,u.username,COALESCE(h.ok,0),COALESCE(h.n,0) FROM listings l JOIN users u ON u.id=l.seller_id LEFT JOIN (SELECT listing_id,SUM(ok) ok,COUNT(*) n FROM relay_events WHERE created_at>=?1 GROUP BY listing_id) h ON h.listing_id=l.id WHERE l.kind='official' AND l.status='active' ORDER BY l.usage DESC, l.id DESC").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![cut], |r| {
            let ok: i64 = r.get(7)?; let n: i64 = r.get(8)?;
            Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"title":r.get::<_,String>(1)?,"base_url":r.get::<_,String>(2)?,"models":r.get::<_,String>(3)?,"usage":r.get::<_,i64>(4)?,"created_at":r.get::<_,i64>(5)?,"seller":r.get::<_,String>(6)?,"requests_24h":n,"success_rate":if n>0{Some(ok as f64/n as f64)}else{None}}))
        }).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"total":data.len(),"fee_percent":FEE_PERCENT,"metered":true})))
    }).await
}
async fn market_free_list(State(state): State<AppState>) -> R<Json<serde_json::Value>> {
    rdb(&state, |c| {
        let cut = now() - 86400;
        let mut stmt = c.prepare("SELECT l.id,l.title,l.base_url,l.model,l.usage,l.expires_at,l.created_at,u.username,COALESCE(m.input_price,0),COALESCE(m.output_price,0),COALESCE(h.ok,0),COALESCE(h.n,0) FROM listings l JOIN users u ON u.id=l.seller_id LEFT JOIN models m ON m.id=l.model LEFT JOIN (SELECT listing_id,SUM(ok) ok,COUNT(*) n FROM relay_events WHERE created_at>=?1 GROUP BY listing_id) h ON h.listing_id=l.id WHERE l.kind='free' AND l.status='active' AND l.expires_at>?2 ORDER BY l.usage DESC, l.id DESC LIMIT ?3").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![cut, now(), FREE_LISTING_CAP], |r| {
            let ok: i64 = r.get(10)?; let n: i64 = r.get(11)?;
            Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"title":r.get::<_,String>(1)?,"base_url":r.get::<_,String>(2)?,"model":r.get::<_,String>(3)?,"usage":r.get::<_,i64>(4)?,"expires_at":r.get::<_,i64>(5)?,"created_at":r.get::<_,i64>(6)?,"seller":r.get::<_,String>(7)?,"input_price":r.get::<_,i64>(8)?,"output_price":r.get::<_,i64>(9)?,"requests_24h":n,"success_rate":if n>0{Some(ok as f64/n as f64)}else{None}}))
        }).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        let active: i64 = c.query_row("SELECT COUNT(*) FROM listings WHERE kind='free' AND status='active' AND expires_at>?1", params![now()], |r| r.get(0)).unwrap_or(0);
        Ok(Json(serde_json::json!({"data":data,"total":data.len(),"active":active,"cap":FREE_LISTING_CAP,"days":FREE_LISTING_DAYS,"min_points":FREE_PUBLISH_MIN_POINTS,"metered":true})))
    }).await
}
async fn market_free_create(State(state): State<AppState>, h: HeaderMap, Json(req): Json<FreeListingReq>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    if req.title.trim().is_empty() || req.title.len() > 120 { return Err(bad("invalid_listing", "标题无效")); }
    if !(req.base_url.starts_with("https://") || req.base_url.starts_with("http://")) { return Err(bad("invalid_url", "API 地址需为 http(s)")); }
    if req.key.trim().is_empty() { return Err(bad("invalid_key", "请填写 API Key")); }
    let model = req.model.trim().to_string();
    if model.is_empty() || model.contains(',') { return Err(bad("single_model", "自由市场每个上架仅限一个模型")); }
    let cipher = state.cipher.clone();
    let enc = encrypt(&cipher, req.key.trim());
    let (title, base_url) = (req.title.trim().to_string(), req.base_url);
    let id = db(&state, move |c| {
        let points: i64 = c.query_row("SELECT points FROM users WHERE id=?1", params![uid], |r| r.get(0)).map_err(|_| notfound("用户"))?;
        if points < FREE_PUBLISH_MIN_POINTS { return Err(bad("publish_condition", &format!("发布自由市场需积分 ≥ {}", FREE_PUBLISH_MIN_POINTS))); }
        let exists: i64 = c.query_row("SELECT COUNT(*) FROM models WHERE id=?1 AND enabled=1", params![model], |r| r.get(0)).unwrap_or(0);
        if exists == 0 { return Err(bad("unknown_model", "模型不在平台目录中")); }
        let active: i64 = c.query_row("SELECT COUNT(*) FROM listings WHERE kind='free' AND status='active' AND expires_at>?1", params![now()], |r| r.get(0)).unwrap_or(0);
        if active >= FREE_LISTING_CAP { return Err(conflict("市场上架已达上限 1000")); }
        let exp = now() + FREE_LISTING_DAYS * 86400;
        c.execute("INSERT INTO listings(seller_id,kind,title,base_url,enc_key,model,usage,status,expires_at,created_at) VALUES(?1,'free',?2,?3,?4,?5,0,'active',?6,?7)", params![uid, title, base_url, enc, model, exp, now()]).map_err(|_| internal("create free"))?;
        Ok(c.last_insert_rowid())
    }).await?;
    Ok(Json(serde_json::json!({"id":id,"expires_days":FREE_LISTING_DAYS})))
}
async fn market_free_renew(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    let exp = db(&state, move |c| {
        let (seller, kind, status, expires): (i64, String, String, i64) = c.query_row("SELECT seller_id,kind,status,expires_at FROM listings WHERE id=?1", params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(|_| notfound("上架不存在"))?;
        if seller != uid || kind != "free" { return Err(bad("not_owner", "只能续期自己的自由市场上架")); }
        if status != "active" || expires <= now() { return Err(conflict("已到期或已下架，无法续期")); }
        let new_exp = now() + FREE_LISTING_DAYS * 86400;
        c.execute("UPDATE listings SET expires_at=?1 WHERE id=?2", params![new_exp, id]).map_err(|_| internal("renew"))?;
        Ok(new_exp)
    }).await?;
    Ok(Json(serde_json::json!({"expires_at":exp})))
}
async fn market_admin_official_create(State(state): State<AppState>, h: HeaderMap, Json(req): Json<ListingReq>) -> R<Json<serde_json::Value>> {
    let uid = require_admin(&state, &h).await?;
    if req.title.trim().is_empty() { return Err(bad("invalid_listing", "标题无效")); }
    if req.key.trim().is_empty() { return Err(bad("invalid_key", "请填写 API Key")); }
    let cipher = state.cipher.clone();
    let enc = encrypt(&cipher, req.key.trim());
    let (title, base_url, models, price) = (req.title.trim().to_string(), req.base_url, req.models, req.price.max(0));
    let id = db(&state, move |c| { c.execute("INSERT INTO listings(seller_id,kind,title,base_url,enc_key,models,price,status,created_at) VALUES(?1,'official',?2,?3,?4,?5,?6,'active',?7)", params![uid, title, base_url, enc, models, price, now()]).map_err(|_| internal("create official"))?; Ok(c.last_insert_rowid()) }).await?;
    Ok(Json(serde_json::json!({"id":id})))
}
async fn market_my_listings(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    rdb(&state, move |c| {
        let mut stmt = c.prepare("SELECT id,kind,title,base_url,model,models,price,usage,status,expires_at,created_at FROM listings WHERE seller_id=?1 ORDER BY id DESC").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![uid], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"kind":r.get::<_,String>(1)?,"title":r.get::<_,String>(2)?,"base_url":r.get::<_,String>(3)?,"model":r.get::<_,String>(4)?,"models":r.get::<_,String>(5)?,"price":r.get::<_,i64>(6)?,"usage":r.get::<_,i64>(7)?,"status":r.get::<_,String>(8)?,"expires_at":r.get::<_,i64>(9)?,"created_at":r.get::<_,i64>(10)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"total":data.len()})))
    }).await
}
async fn market_remove(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<Msg>> {
    let uid = require_user(&state, &h).await?;
    let n = db(&state, move |c| c.execute("UPDATE listings SET status='removed' WHERE id=?1 AND seller_id=?2 AND status='active'", params![id, uid]).map_err(|_| internal("remove"))).await?;
    if n == 0 { return Err(notfound("商品不存在或不可下架")); }
    Ok(ok_msg("已下架"))
}

// ---------- announcements ----------
async fn announcements_public(State(state): State<AppState>) -> R<Json<serde_json::Value>> {
    rdb(&state, |c| {
        let mut stmt = c.prepare("SELECT id,title,content,level,pinned,created_at FROM announcements WHERE enabled=1 ORDER BY pinned DESC, id DESC LIMIT 20").map_err(|_| internal("q"))?;
        let rows = stmt.query_map([], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"title":r.get::<_,String>(1)?,"content":r.get::<_,String>(2)?,"level":r.get::<_,String>(3)?,"pinned":r.get::<_,i64>(4)?==1,"created_at":r.get::<_,i64>(5)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data})))
    }).await
}
async fn announcements_admin(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| {
        let mut stmt = c.prepare("SELECT id,title,content,level,pinned,enabled,created_at FROM announcements ORDER BY id DESC").map_err(|_| internal("q"))?;
        let rows = stmt.query_map([], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"title":r.get::<_,String>(1)?,"content":r.get::<_,String>(2)?,"level":r.get::<_,String>(3)?,"pinned":r.get::<_,i64>(4)?==1,"enabled":r.get::<_,i64>(5)?==1,"created_at":r.get::<_,i64>(6)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data})))
    }).await
}
async fn announcements_create(State(state): State<AppState>, h: HeaderMap, Json(req): Json<AnnouncementReq>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    if req.title.trim().is_empty() || req.title.len() > 200 { return Err(bad("invalid_announcement", "标题无效")); }
    if req.content.len() > 20000 { return Err(bad("invalid_announcement", "内容过长")); }
    let level = match req.level.as_str() { "info" | "warn" | "success" => req.level.clone(), _ => "info".into() };
    let (title, content, pinned) = (req.title.trim().to_string(), req.content, req.pinned as i64);
    let id = db(&state, move |c| { c.execute("INSERT INTO announcements(title,content,level,pinned,enabled,created_at) VALUES(?1,?2,?3,?4,1,?5)", params![title, content, level, pinned, now()]).map_err(|_| internal("create ann"))?; Ok(c.last_insert_rowid()) }).await?;
    Ok(Json(serde_json::json!({"id":id})))
}
async fn announcements_delete(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let n = db(&state, move |c| c.execute("DELETE FROM announcements WHERE id=?1", params![id]).map_err(|_| internal("del ann"))).await?;
    if n == 0 { return Err(notfound("公告不存在")); }
    Ok(ok_msg("公告已删除"))
}
async fn announcements_edit(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<AnnouncementEditReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if req.title.trim().is_empty() || req.title.len() > 200 { return Err(bad("invalid_announcement", "标题无效")); }
    if req.content.len() > 20000 { return Err(bad("invalid_announcement", "内容过长")); }
    let level = match req.level.as_str() { "info" | "warn" | "success" => req.level.clone(), _ => "info".into() };
    let (title, content, pinned, enabled) = (req.title.trim().to_string(), req.content, req.pinned as i64, req.enabled as i64);
    let n = db(&state, move |c| c.execute("UPDATE announcements SET title=?1, content=?2, level=?3, pinned=?4, enabled=?5 WHERE id=?6", params![title, content, level, pinned, enabled, id]).map_err(|_| internal("edit ann"))).await?;
    if n == 0 { return Err(notfound("公告不存在")); }
    Ok(ok_msg("公告已更新"))
}
async fn announcements_status(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<EnabledReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let n = db(&state, move |c| c.execute("UPDATE announcements SET enabled=?1 WHERE id=?2", params![req.enabled as i64, id]).map_err(|_| internal("ann status"))).await?;
    if n == 0 { return Err(notfound("公告不存在")); }
    Ok(ok_msg(if req.enabled { "公告已启用" } else { "公告已停用" }))
}

fn clamp_range(q: &RangeQuery) -> (i64, i64) {
    let t = now();
    let mut end = q.end_timestamp.unwrap_or(t);
    if end <= 0 || end > t + 60 { end = t; }
    let mut start = q.start_timestamp.unwrap_or(end - 7 * 86400);
    if start <= 0 { start = end - 7 * 86400; }
    if end - start > 90 * 86400 { start = end - 90 * 86400; }
    if start > end { start = end; }
    (start, end)
}
async fn quota_dates(state: &AppState, uid_filter: Option<i64>, q: RangeQuery) -> R<Json<serde_json::Value>> {
    let (start, end) = clamp_range(&q);
    let uid = uid_filter.unwrap_or(0);
    rdb(state, move |c| {
        let mut stmt = c.prepare("SELECT model, (created_at/3600)*3600 AS bucket, COUNT(*), COALESCE(SUM(amount),0), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0) FROM bills WHERE created_at>=?1 AND created_at<=?2 AND (?3=0 OR user_id=?3) GROUP BY model, bucket ORDER BY bucket, model").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![start, end, uid], |r| {
            let it: i64 = r.get(4)?; let ot: i64 = r.get(5)?;
            Ok(serde_json::json!({"model_name":r.get::<_,String>(0)?,"created_at":r.get::<_,i64>(1)?,"count":r.get::<_,i64>(2)?,"quota":r.get::<_,i64>(3)?,"prompt_tokens":it,"completion_tokens":ot,"token_used":it+ot}))
        }).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"success":true,"data":data,"start_timestamp":start,"end_timestamp":end})))
    }).await
}
async fn user_quota_dates(State(state): State<AppState>, h: HeaderMap, Query(q): Query<RangeQuery>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    quota_dates(&state, Some(uid), q).await
}
async fn admin_quota_dates(State(state): State<AppState>, h: HeaderMap, Query(q): Query<RangeQuery>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    quota_dates(&state, None, q).await
}
async fn user_log_stat(State(state): State<AppState>, h: HeaderMap, Query(q): Query<RangeQuery>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    let (start, end) = clamp_range(&q);
    rdb(&state, move |c| {
        let (n, q_sum, it, ot): (i64, i64, i64, i64) = c.query_row("SELECT COUNT(*), COALESCE(SUM(amount),0), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0) FROM bills WHERE user_id=?1 AND created_at>=?2 AND created_at<=?3", params![uid, start, end], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap_or((0, 0, 0, 0));
        Ok(Json(serde_json::json!({"success":true,"data":{"total_count":n,"total_quota":q_sum,"prompt_tokens":it,"completion_tokens":ot,"total_tokens":it+ot,"start_timestamp":start,"end_timestamp":end}})))
    }).await
}

// ---------- stats & rankings ----------
async fn user_stats(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    rdb(&state, move |c| {
        let cut = now() - 86400;
        let (reqs, it, ot): (i64, i64, i64) = c.query_row("SELECT COUNT(*),COALESCE(SUM(input_tokens),0),COALESCE(SUM(output_tokens),0) FROM bills WHERE user_id=?1 AND created_at>=?2", params![uid, cut], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap_or((0, 0, 0));
        let mut stmt = c.prepare("SELECT currency,COALESCE(SUM(amount),0) FROM bills WHERE user_id=?1 AND created_at>=?2 GROUP BY currency").map_err(|_| internal("q"))?;
        let cost: Vec<_> = stmt.query_map(params![uid, cut], |r| Ok((r.get::<_,String>(0)?, r.get::<_,i64>(1)?))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        let spent: i64 = c.query_row("SELECT COALESCE(SUM(-delta),0) FROM ledger WHERE user_id=?1 AND kind='usage' AND created_at>=?2", params![uid, cut], |r| r.get(0)).unwrap_or(0);
        Ok(Json(serde_json::json!({"hours":24,"requests":reqs,"input_tokens":it,"output_tokens":ot,"cost":cost,"points_spent":spent})))
    }).await
}
async fn admin_stats(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| {
        let cut = now() - 86400;
        let (reqs, it, ot): (i64, i64, i64) = c.query_row("SELECT COUNT(*),COALESCE(SUM(input_tokens),0),COALESCE(SUM(output_tokens),0) FROM bills WHERE created_at>=?1", params![cut], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap_or((0, 0, 0));
        let users: i64 = c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0)).unwrap_or(0);
        let active: i64 = c.query_row("SELECT COUNT(DISTINCT user_id) FROM bills WHERE created_at>=?1", params![cut], |r| r.get(0)).unwrap_or(0);
        Ok(Json(serde_json::json!({"hours":24,"requests":reqs,"input_tokens":it,"output_tokens":ot,"users":users,"active_users_24h":active})))
    }).await
}
#[derive(Deserialize)] struct RankQuery { hours: Option<i64>, period: Option<String> }
async fn rankings(State(state): State<AppState>, Query(q): Query<RankQuery>) -> R<Json<serde_json::Value>> {
    let hours = match q.period.as_deref() { Some("today") => 24, Some("week") => 168, Some("month") => 720, Some("year") => 8760, _ => q.hours.unwrap_or(24) };
    let hours = hours.clamp(1, 8760);
    rdb(&state, move |c| {
        let cut = now() - hours * 3600;
        let mut ms = c.prepare("SELECT b.model,COALESCE(m.provider,''),COUNT(*),COALESCE(SUM(b.input_tokens+b.output_tokens),0) FROM bills b LEFT JOIN models m ON m.id=b.model WHERE b.created_at>=?1 GROUP BY b.model ORDER BY 4 DESC, 3 DESC LIMIT 30").map_err(|_| internal("q"))?;
        let top_models: Vec<_> = ms.query_map(params![cut], |r| Ok(serde_json::json!({"model":r.get::<_,String>(0)?,"vendor":r.get::<_,String>(1)?,"requests":r.get::<_,i64>(2)?,"tokens":r.get::<_,i64>(3)?}))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        let mut us = c.prepare("SELECT u.username,COUNT(*),COALESCE(SUM(b.input_tokens+b.output_tokens),0) FROM bills b JOIN users u ON u.id=b.user_id WHERE b.created_at>=?1 AND b.user_id>0 GROUP BY b.user_id ORDER BY 3 DESC, 2 DESC LIMIT 20").map_err(|_| internal("q"))?;
        let top_users: Vec<_> = us.query_map(params![cut], |r| Ok(serde_json::json!({"username":r.get::<_,String>(0)?,"requests":r.get::<_,i64>(1)?,"tokens":r.get::<_,i64>(2)?}))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"hours":hours,"period":q.period.unwrap_or_else(|| "today".into()),"top_models":top_models,"top_users":top_users,"cache_included":false})))
    }).await
}

// ---------- relay proxy ----------
async fn settle_usage(state: AppState, uid: i64, key_id: i64, model: String, listing: Option<(i64, i64)>, in_t: u64, out_t: u64, status: String) {
    let _ = db(&state, move |c| {
        let (ip, op, cur, dig): (i64, i64, String, i64) = c.query_row("SELECT input_price,output_price,currency,minor_digits FROM models WHERE id=?1", params![model], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap_or((0, 0, "POINTS".into(), 0));
        let cost = ((in_t as i128 * ip as i128 + out_t as i128 * op as i128 + 999_999) / 1_000_000) as i64;
        let bal: i64 = c.query_row("SELECT points FROM users WHERE id=?1", params![uid], |r| r.get(0)).unwrap_or(0);
        let charge = cost.min(bal.max(0));
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        if charge > 0 { add_ledger(&tx, uid, -charge, "usage", &format!("调用 {}", model), 0)?; }
        tx.execute("UPDATE api_keys SET quota_used=quota_used+?1, last_used_at=?2 WHERE id=?3", params![charge, now(), key_id]).map_err(|_| internal("key usage"))?;
        if let Some((lid, seller)) = listing {
            let seller_alive: i64 = if seller > 0 { c.query_row("SELECT COUNT(*) FROM users WHERE id=?1", params![seller], |r| r.get(0)).unwrap_or(0) } else { 0 };
            let seller_gets = if seller_alive > 0 { charge * (100 - FEE_PERCENT) / 100 } else { 0 };
            if seller_gets > 0 { add_ledger(&tx, seller, seller_gets, "sale", &format!("中转售出 {}", model), lid)?; }
            let plat = meta_get(&tx, "platform_points") + (charge - seller_gets);
            meta_set(&tx, "platform_points", plat).map_err(|_| internal("meta"))?;
            tx.execute("UPDATE listings SET usage=usage+?1 WHERE id=?2", params![(in_t + out_t) as i64, lid]).map_err(|_| internal("usage"))?;
        } else {
            let plat = meta_get(&tx, "platform_points") + charge;
            meta_set(&tx, "platform_points", plat).map_err(|_| internal("meta"))?;
        }
        tx.execute("INSERT INTO bills(user_id,model,input_tokens,output_tokens,amount,currency,minor_digits,status,ref,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![uid, model, in_t as i64, out_t as i64, charge, cur, dig, status, listing.map(|l| l.0).unwrap_or(0), now()]).map_err(|_| internal("bill"))?;
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await;
}
struct StreamGuard { state: AppState, uid: i64, key_id: i64, model: String, listing: Option<(i64, i64)>, usage: Arc<Mutex<Option<(u64, u64)>>>, resp_len: Arc<AtomicU64>, prompt_est: u64, done: Arc<AtomicBool> }
impl Drop for StreamGuard {
    fn drop(&mut self) {
        if self.done.swap(true, Ordering::SeqCst) { return; }
        let (i, o) = match *self.usage.lock().unwrap() { Some(v) => v, None => (self.prompt_est, self.resp_len.load(Ordering::Relaxed) / 4) };
        let st = self.state.clone(); let uid = self.uid; let key_id = self.key_id; let model = self.model.clone(); let listing = self.listing;
        tokio::spawn(async move { settle_usage(st, uid, key_id, model, listing, i, o, "estimated".into()).await; });
    }
}
async fn proxy_chat(State(state): State<AppState>, h: HeaderMap, body: axum::body::Bytes) -> R<Response> {
    let secret = bearer(&h).ok_or_else(|| unauth("缺少 API Key"))?;
    let hash = sha256_hex(secret.as_bytes());
    let kmeta = rdb(&state, move |c| {
        c.query_row("SELECT id,user_id,active,expired_at,quota_limit,quota_used,model_limits FROM api_keys WHERE hash=?1", params![hash], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?, r.get::<_,i64>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?, r.get::<_,String>(6)?)))
            .map_err(|_| unauth("API Key 无效"))
    }).await?;
    let (key_id, uid, kactive, expired_at, quota_limit, quota_used, model_limits) = kmeta;
    if kactive != 1 { return Err(err(StatusCode::FORBIDDEN, "token_disabled", "令牌已暂停")); }
    if expired_at > 0 && expired_at <= now() { return Err(err(StatusCode::UNAUTHORIZED, "token_expired", "令牌已过期")); }
    if quota_limit > 0 && quota_used >= quota_limit { return Err(err(StatusCode::FORBIDDEN, "token_exhausted", "令牌额度已用尽")); }
    let uactive: i64 = rdb(&state, move |c| Ok(c.query_row("SELECT active FROM users WHERE id=?1", params![uid], |r| r.get::<_,i64>(0)).unwrap_or(0))).await?;
    if uactive != 1 { return Err(err(StatusCode::FORBIDDEN, "account_disabled", "账户已停用")); }
    let mut req: serde_json::Value = serde_json::from_slice(&body).map_err(|_| bad("bad_json", "请求体非 JSON"))?;
    let model = req.get("model").and_then(|m| m.as_str()).unwrap_or("").to_string();
    if model.is_empty() { return Err(bad("missing_model", "缺少 model 字段")); }
    if !model_limits.is_empty() {
        let allowed: Vec<&str> = model_limits.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
        if !allowed.iter().any(|m| *m == model) { return Err(err(StatusCode::FORBIDDEN, "model_not_allowed", "该令牌不允许调用此模型")); }
    }
    let stream = req.get("stream").and_then(|s| s.as_bool()).unwrap_or(false);
    let prompt_est = (req.get("messages").map(|m| m.to_string().len()).unwrap_or(0) / 4) as u64;
    // route: official channel containing model (priority desc), else official listing, else free listing (ranked by usage)
    let cipher = state.cipher.clone();
    let model_for_route = model.clone();
    let route = rdb(&state, move |c| {
        let mut ch = c.prepare("SELECT id,base_url,enc_key,models FROM channels WHERE enabled=1 ORDER BY priority DESC, id ASC").map_err(|_| internal("q"))?;
        let rows: Vec<(i64, String, String, String)> = ch.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        for (cid, bu, ek, ms) in rows {
            let list: Vec<String> = serde_json::from_str(&ms).unwrap_or_default();
            if list.iter().any(|m| m == &model_for_route) { return Ok(Some((bu, ek, None::<(i64, i64)>, cid))); }
        }
        // official market listings (metered, platform-owned): seller=0 => platform keeps all
        let mut off = c.prepare("SELECT id,base_url,enc_key,models FROM listings WHERE kind='official' AND status='active' ORDER BY usage DESC").map_err(|_| internal("q"))?;
        let offs: Vec<(i64, String, String, String)> = off.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        for (lid, bu, ek, ms) in offs {
            let list: Vec<String> = serde_json::from_str(&ms).unwrap_or_default();
            if list.iter().any(|m| m == &model_for_route) { return Ok(Some((bu, ek, Some((lid, 0i64)), 0))); }
        }
        let free: Option<(String, String, i64, i64)> = c.query_row("SELECT base_url,enc_key,id,seller_id FROM listings WHERE kind='free' AND status='active' AND expires_at>?1 AND model=?2 ORDER BY usage DESC LIMIT 1", params![now(), model_for_route], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).ok();
        Ok(free.map(|(bu, ek, lid, seller)| (bu, ek, Some((lid, seller)), 0)))
    }).await?;
    let (base_url, enc_key, listing, channel_id) = route.ok_or_else(|| notfound("模型不可用：无官方渠道或市场上架"))?;
    let relay_lid = listing.map(|l| l.0).unwrap_or(0);
    let up_key = decrypt(&cipher, &enc_key)?;
    let bal: i64 = rdb(&state, move |c| Ok(c.query_row("SELECT points FROM users WHERE id=?1", params![uid], |r| r.get(0)).unwrap_or(0))).await?;
    if bal <= 0 { return Err(err(StatusCode::PAYMENT_REQUIRED, "insufficient_points", "积分余额不足")); }
    if stream {
        if let Some(obj) = req.as_object_mut() {
            let so = obj.entry("stream_options").or_insert_with(|| serde_json::json!({}));
            if let Some(o) = so.as_object_mut() { o.insert("include_usage".into(), serde_json::json!(true)); }
        }
    }
    let url = format!("{}/chat/completions", base_url.trim_end_matches('/'));
    let resp = match state.http.post(&url).bearer_auth(&up_key).header("Content-Type", "application/json").body(req.to_string()).timeout(Duration::from_secs(300)).send().await {
        Ok(r) => r,
        Err(e) => { record_relay(state.clone(), relay_lid, channel_id, 0); return Err(bad("upstream_unreachable", format!("上游连接失败: {}", e))); }
    };
    let up_status = resp.status();
    if !up_status.is_success() {
        record_relay(state.clone(), relay_lid, channel_id, 0);
        let txt = resp.text().await.unwrap_or_default();
        return Err(err(StatusCode::BAD_GATEWAY, "upstream_error", format!("上游返回 {}: {}", up_status, txt.chars().take(300).collect::<String>())));
    }
    record_relay(state.clone(), relay_lid, channel_id, 1);
    if !stream {
        let v: serde_json::Value = resp.json().await.map_err(|_| bad("upstream_bad_json", "上游响应非 JSON"))?;
        let it = v.get("usage").and_then(|u| u.get("prompt_tokens")).and_then(|x| x.as_u64()).unwrap_or(prompt_est);
        let ot = v.get("usage").and_then(|u| u.get("completion_tokens")).and_then(|x| x.as_u64()).unwrap_or(0);
        let st2 = state.clone(); let m2 = model.clone(); let l2 = listing;
        tokio::spawn(async move { settle_usage(st2, uid, key_id, m2, l2, it, ot, "ok".into()).await; });
        return Ok(Json(v).into_response());
    }
    let usage = Arc::new(Mutex::new(None::<(u64, u64)>));
    let resp_len = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let guard = StreamGuard { state: state.clone(), uid, key_id, model: model.clone(), listing, usage: usage.clone(), resp_len: resp_len.clone(), prompt_est, done: done.clone() };
    let st = state.clone(); let m = model.clone(); let l = listing;
    let inner = resp.bytes_stream().map(move |chunk| {
        if let Ok(b) = &chunk {
            resp_len.fetch_add(b.len() as u64, Ordering::Relaxed);
            let text = String::from_utf8_lossy(b);
            for line in text.lines() {
                if let Some(data) = line.strip_prefix("data:") {
                    let data = data.trim();
                    if data == "[DONE]" {
                        if !done.swap(true, Ordering::SeqCst) {
                            let (i, o) = usage.lock().unwrap().unwrap_or((prompt_est, resp_len.load(Ordering::Relaxed) / 4));
                            let st = st.clone(); let m = m.clone(); let l = l;
                            tokio::spawn(async move { settle_usage(st, uid, key_id, m, l, i, o, "ok".into()).await; });
                        }
                    } else if data.contains("\"usage\"") {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(data) {
                            if let Some(u) = v.get("usage") {
                                let i = u.get("prompt_tokens").and_then(|x| x.as_u64());
                                let o = u.get("completion_tokens").and_then(|x| x.as_u64());
                                if let (Some(i), Some(o)) = (i, o) { *usage.lock().unwrap() = Some((i, o)); }
                            }
                        }
                    }
                }
            }
        }
        chunk
    });
    let out = async_stream::stream! {
        let mut inner = std::pin::pin!(inner);
        while let Some(c) = inner.next().await { yield c; }
        drop(guard);
    };
    Ok(Response::builder().status(200).header("Content-Type", "text/event-stream").header("Cache-Control", "no-cache").body(axum::body::Body::from_stream(out)).unwrap())
}


// ---------- models / channels ----------
async fn public_models(State(state): State<AppState>) -> R<Json<serde_json::Value>> {
    rdb(&state, |c| {
        let mut stmt = c.prepare("SELECT id,name,description,provider,input_price,output_price,currency,minor_digits FROM models WHERE enabled=1 ORDER BY provider, id").map_err(|_| internal("q"))?;
        let rows = stmt.query_map([], |r| Ok(serde_json::json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"description":r.get::<_,String>(2)?,"provider":r.get::<_,String>(3)?,"input_price_per_million":r.get::<_,i64>(4)?,"output_price_per_million":r.get::<_,i64>(5)?,"currency":r.get::<_,String>(6)?,"currency_minor_digits":r.get::<_,i64>(7)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        let mut vs = c.prepare("SELECT DISTINCT provider FROM models WHERE enabled=1 AND provider<>'' ORDER BY provider").map_err(|_| internal("q"))?;
        let vendors: Vec<String> = vs.query_map([], |r| r.get::<_,String>(0)).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"object":"list","data":data,"vendors":vendors})))
    }).await
}
async fn admin_models(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| {
        let mut stmt = c.prepare("SELECT id,name,description,provider,input_price,output_price,currency,minor_digits,enabled FROM models ORDER BY provider, id").map_err(|_| internal("q"))?;
        let rows = stmt.query_map([], |r| Ok(serde_json::json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"description":r.get::<_,String>(2)?,"provider":r.get::<_,String>(3)?,"input_price":r.get::<_,i64>(4)?,"output_price":r.get::<_,i64>(5)?,"currency":r.get::<_,String>(6)?,"minor_digits":r.get::<_,i64>(7)?,"enabled":r.get::<_,i64>(8)?==1}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data})))
    }).await
}
fn currency_digits(cur: &str) -> R<i64> {
    match cur { "POINTS" => Ok(0), "CNY" | "USD" | "EUR" => Ok(2), "JPY" => Ok(0), "KWD" => Ok(3), _ => Err(bad("invalid_currency", "不支持的币种")) }
}
async fn admin_save_model(State(state): State<AppState>, h: HeaderMap, Json(req): Json<ModelReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if req.id.trim().is_empty() || req.id.len() > 128 { return Err(bad("invalid_model", "模型 ID 无效")); }
    let digits = currency_digits(&req.currency)?;
    if req.input_price < 0 || req.output_price < 0 { return Err(bad("invalid_price", "价格不能为负")); }
    db(&state, move |c| {
        c.execute("INSERT INTO models(id,name,description,provider,input_price,output_price,currency,minor_digits,enabled) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) ON CONFLICT(id) DO UPDATE SET name=?2,description=?3,provider=?4,input_price=?5,output_price=?6,currency=?7,minor_digits=?8,enabled=?9",
            params![req.id.trim(), req.name, req.description, req.provider, req.input_price, req.output_price, req.currency, digits, req.enabled as i64]).map_err(|_| internal("save model"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("模型已保存"))
}
async fn admin_model_status(State(state): State<AppState>, h: HeaderMap, Path(id): Path<String>, Json(req): Json<EnabledReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let n = db(&state, move |c| c.execute("UPDATE models SET enabled=?1 WHERE id=?2", params![req.enabled as i64, id]).map_err(|_| internal("model status"))).await?;
    if n == 0 { return Err(notfound("模型不存在")); }
    Ok(ok_msg(if req.enabled { "模型已启用" } else { "模型已暂停" }))
}
async fn admin_delete_model(State(state): State<AppState>, h: HeaderMap, Path(id): Path<String>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    db(&state, move |c| {
        let exists: i64 = c.query_row("SELECT COUNT(*) FROM models WHERE id=?1", params![id], |r| r.get(0)).unwrap_or(0);
        if exists == 0 { return Err(notfound("模型不存在")); }
        let t = now();
        let listings: i64 = c.query_row("SELECT COUNT(*) FROM listings WHERE status='active' AND kind='free' AND expires_at>?1 AND model=?2", params![t, id], |r| r.get(0)).unwrap_or(0);
        if listings > 0 { return Err(err(StatusCode::CONFLICT, "model_in_use", "模型仍被玩家市场上架引用，请先下架后再删除")); }
        let mut st = c.prepare("SELECT models FROM channels WHERE enabled=1").map_err(|_| internal("q"))?;
        let chs: Vec<String> = st.query_map([], |r| r.get::<_,String>(0)).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        for ms in chs {
            let list: Vec<String> = serde_json::from_str(&ms).unwrap_or_default();
            if list.iter().any(|m| m == &id) { return Err(err(StatusCode::CONFLICT, "model_in_use", "模型仍被启用的渠道引用，请先编辑渠道移除该模型")); }
        }
        c.execute("DELETE FROM models WHERE id=?1", params![id]).map_err(|_| internal("delete model"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("模型已删除"))
}
async fn admin_replace_catalog(State(state): State<AppState>, h: HeaderMap, Json(req): Json<CatalogReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if req.models.len() > 512 { return Err(bad("too_many", "模型数量超过 512")); }
    db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        tx.execute("DELETE FROM models", []).map_err(|_| internal("clear"))?;
        for m in &req.models {
            let digits = currency_digits(&m.currency)?;
            tx.execute("INSERT INTO models(id,name,description,provider,input_price,output_price,currency,minor_digits,enabled) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)", params![m.id, m.name, m.description, m.provider, m.input_price, m.output_price, m.currency, digits, m.enabled as i64]).map_err(|_| internal("insert"))?;
        }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("目录已保存"))
}
async fn admin_channels(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| {
        let cut = now() - 86400;
        let mut stmt = c.prepare("SELECT c.id,c.name,c.provider,c.base_url,c.models,c.enabled,c.created_at,c.priority,c.weight,c.tag,COALESCE(h.ok,0),COALESCE(h.n,0) FROM channels c LEFT JOIN (SELECT channel_id,SUM(ok) AS ok,COUNT(*) AS n FROM relay_events WHERE created_at>=?1 AND channel_id>0 GROUP BY channel_id) h ON h.channel_id=c.id ORDER BY c.priority DESC, c.id").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![cut], |r| {
            let ok: i64 = r.get(10)?; let n: i64 = r.get(11)?;
            Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"name":r.get::<_,String>(1)?,"provider":r.get::<_,String>(2)?,"base_url":r.get::<_,String>(3)?,"models":r.get::<_,String>(4)?,"enabled":r.get::<_,i64>(5)?==1,"created_at":r.get::<_,i64>(6)?,"priority":r.get::<_,i64>(7)?,"weight":r.get::<_,i64>(8)?,"tag":r.get::<_,String>(9)?,"requests_24h":n,"success_rate":if n>0{Some(ok as f64/n as f64)}else{None}}))
        }).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"total":data.len()})))
    }).await
}
async fn admin_create_channel(State(state): State<AppState>, h: HeaderMap, Json(req): Json<ChannelReq>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    if req.name.trim().is_empty() || req.base_url.is_empty() { return Err(bad("invalid_channel", "渠道名称/地址无效")); }
    if req.weight < 0 { return Err(bad("invalid_weight", "权重不能为负")); }
    let cipher = state.cipher.clone();
    let enc = encrypt(&cipher, req.key.trim());
    let (name, provider, base_url, models, enabled, priority, weight, tag) = (req.name.trim().to_string(), req.provider, req.base_url, req.models, req.enabled as i64, req.priority, req.weight, req.tag);
    let id = db(&state, move |c| { c.execute("INSERT INTO channels(name,provider,base_url,enc_key,models,enabled,created_at,priority,weight,tag) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)", params![name, provider, base_url, enc, models, enabled, now(), priority, weight, tag]).map_err(|_| internal("create channel"))?; Ok(c.last_insert_rowid()) }).await?;
    Ok(Json(serde_json::json!({"id":id})))
}
async fn admin_edit_channel(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<ChannelEditReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if req.name.trim().is_empty() || req.base_url.is_empty() { return Err(bad("invalid_channel", "渠道名称/地址无效")); }
    if req.weight < 0 { return Err(bad("invalid_weight", "权重不能为负")); }
    let cipher = state.cipher.clone();
    let new_enc = if req.key.trim().is_empty() { None } else { Some(encrypt(&cipher, req.key.trim())) };
    let (name, provider, base_url, models, enabled, priority, weight, tag) = (req.name.trim().to_string(), req.provider, req.base_url, req.models, req.enabled as i64, req.priority, req.weight, req.tag);
    db(&state, move |c| {
        let cur_models: String = c.query_row("SELECT models FROM channels WHERE id=?1", params![id], |r| r.get(0)).map_err(|_| notfound("渠道不存在"))?;
        let models = if models.trim().is_empty() { cur_models } else { models };
        if let Some(enc) = new_enc {
            c.execute("UPDATE channels SET name=?1, provider=?2, base_url=?3, enc_key=?4, models=?5, enabled=?6, priority=?7, weight=?8, tag=?9 WHERE id=?10", params![name, provider, base_url, enc, models, enabled, priority, weight, tag, id]).map_err(|_| internal("edit channel"))?;
        } else {
            c.execute("UPDATE channels SET name=?1, provider=?2, base_url=?3, models=?4, enabled=?5, priority=?6, weight=?7, tag=?8 WHERE id=?9", params![name, provider, base_url, models, enabled, priority, weight, tag, id]).map_err(|_| internal("edit channel"))?;
        }
        Ok(())
    }).await?;
    Ok(ok_msg("渠道已更新"))
}
async fn admin_channel_status(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<EnabledReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let n = db(&state, move |c| c.execute("UPDATE channels SET enabled=?1 WHERE id=?2", params![req.enabled as i64, id]).map_err(|_| internal("channel status"))).await?;
    if n == 0 { return Err(notfound("渠道不存在")); }
    Ok(ok_msg(if req.enabled { "渠道已启用" } else { "渠道已暂停" }))
}
fn ratio_to_points(model_ratio: f64, completion_ratio: f64) -> Option<(i64, i64)> {
    if !model_ratio.is_finite() || model_ratio <= 0.0 { return None; }
    let ip = (model_ratio * 2.0).round().max(1.0) as i64;
    let cr = if completion_ratio.is_finite() && completion_ratio > 0.0 { completion_ratio } else { 1.0 };
    let op = ((ip as f64) * cr).round().max(1.0) as i64;
    Some((ip, op))
}
async fn fetch_upstream_pricing(state: &AppState, base_url: &str, key: &str) -> Option<Vec<(String, i64, i64)>> {
    let base = base_url.trim_end_matches('/');
    let root = base.strip_suffix("/v1").unwrap_or(base);
    let url = format!("{}/api/pricing", root);
    if let Ok(resp) = state.http.get(&url).bearer_auth(key).timeout(Duration::from_secs(20)).send().await {
        if resp.status().is_success() {
            if let Ok(v) = resp.json::<serde_json::Value>().await {
                let mut out = Vec::new();
                if let Some(arr) = v.get("data").and_then(|d| d.as_array()) {
                    for m in arr {
                        let name = m.get("model_name").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                        if name.is_empty() { continue; }
                        let qt = m.get("quota_type").and_then(|x| x.as_i64()).unwrap_or(0);
                        if qt != 0 { continue; }
                        let mr = m.get("model_ratio").and_then(|x| x.as_f64()).unwrap_or(0.0);
                        let cr = m.get("completion_ratio").and_then(|x| x.as_f64()).unwrap_or(0.0);
                        if let Some((ip, op)) = ratio_to_points(mr, cr) { out.push((name, ip, op)); }
                    }
                }
                if !out.is_empty() { return Some(out); }
            }
        }
    }
    let url2 = format!("{}/api/ratio_config", root);
    if let Ok(resp) = state.http.get(&url2).bearer_auth(key).timeout(Duration::from_secs(20)).send().await {
        if resp.status().is_success() {
            if let Ok(v) = resp.json::<serde_json::Value>().await {
                let data = v.get("data").cloned().unwrap_or(serde_json::Value::Null);
                if let Some(map) = data.get("model_ratio").and_then(|x| x.as_object()) {
                    let crs = data.get("completion_ratio").and_then(|x| x.as_object());
                    let mut out = Vec::new();
                    for (name, mr) in map {
                        let mr = mr.as_f64().unwrap_or(0.0);
                        let cr = crs.and_then(|c| c.get(name)).and_then(|x| x.as_f64()).unwrap_or(0.0);
                        if let Some((ip, op)) = ratio_to_points(mr, cr) { out.push((name.clone(), ip, op)); }
                    }
                    if !out.is_empty() { return Some(out); }
                }
            }
        }
    }
    None
}
async fn admin_channel_test(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let cipher = state.cipher.clone();
    let (base_url, enc) = db(&state, move |c| c.query_row("SELECT base_url,enc_key FROM channels WHERE id=?1", params![id], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?))).map_err(|_| notfound("渠道不存在"))).await?;
    let key = decrypt(&cipher, &enc)?;
    let url = format!("{}/models", base_url.trim_end_matches('/'));
    let t0 = Instant::now();
    let res = state.http.get(&url).bearer_auth(&key).timeout(Duration::from_secs(15)).send().await;
    let ms = t0.elapsed().as_millis() as i64;
    match res {
        Ok(resp) if resp.status().is_success() => {
            let n = resp.json::<serde_json::Value>().await.ok().and_then(|v| v.get("data").and_then(|d| d.as_array()).map(|a| a.len())).unwrap_or(0);
            Ok(Json(serde_json::json!({"ok":true,"latency_ms":ms,"models":n})))
        }
        Ok(resp) => Ok(Json(serde_json::json!({"ok":false,"latency_ms":ms,"error":format!("HTTP {}", resp.status())}))),
        Err(e) => Ok(Json(serde_json::json!({"ok":false,"latency_ms":ms,"error":e.to_string()}))),
    }
}
async fn admin_copy_channel(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let id_new = db(&state, move |c| {
        let (name, provider, base_url, enc, models, enabled, priority, weight, tag): (String,String,String,String,String,i64,i64,i64,String) = c.query_row("SELECT name,provider,base_url,enc_key,models,enabled,priority,weight,tag FROM channels WHERE id=?1", params![id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?))).map_err(|_| notfound("渠道不存在"))?;
        c.execute("INSERT INTO channels(name,provider,base_url,enc_key,models,enabled,created_at,priority,weight,tag) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)", params![format!("{} 副本", name), provider, base_url, enc, models, enabled, now(), priority, weight, tag]).map_err(|_| internal("copy channel"))?;
        Ok(c.last_insert_rowid())
    }).await?;
    Ok(Json(serde_json::json!({"id":id_new})))
}
async fn admin_channels_batch_status(State(state): State<AppState>, h: HeaderMap, Json(req): Json<ChannelBatchReq>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    if req.ids.is_empty() || req.ids.len() > 500 { return Err(bad("invalid_ids", "渠道列表为空或过多")); }
    let (ids, en) = (req.ids.clone(), req.enabled as i64);
    let changed = db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let mut n = 0usize;
        for id in &ids { n += tx.execute("UPDATE channels SET enabled=?1 WHERE id=?2", params![en, id]).map_err(|_| internal("batch status"))?; }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(n)
    }).await?;
    Ok(Json(serde_json::json!({"changed":changed})))
}
async fn admin_delete_disabled_channels(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let n = db(&state, move |c| c.execute("DELETE FROM channels WHERE enabled=0", []).map_err(|_| internal("del disabled"))).await?;
    Ok(Json(serde_json::json!({"deleted":n})))
}
async fn admin_sync_channel_prices(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let cipher = state.cipher.clone();
    let (base_url, enc, provider) = db(&state, move |c| c.query_row("SELECT base_url,enc_key,provider FROM channels WHERE id=?1", params![id], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,String>(2)?))).map_err(|_| notfound("渠道不存在"))).await?;
    let key = decrypt(&cipher, &enc)?;
    let prices = fetch_upstream_pricing(&state, &base_url, &key).await.ok_or_else(|| bad("upstream_no_pricing", "上游未返回可用价格（需 New API /api/pricing 或 /api/ratio_config）"))?;
    let count = prices.len();
    let (updated, inserted) = db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let mut updated = 0usize; let mut inserted = 0usize;
        for (name, ip, op) in &prices {
            let exists: i64 = tx.query_row("SELECT COUNT(*) FROM models WHERE id=?1", params![name], |r| r.get(0)).unwrap_or(0);
            if exists > 0 {
                tx.execute("UPDATE models SET input_price=?1, output_price=?2, currency='POINTS', minor_digits=0 WHERE id=?3", params![ip, op, name]).map_err(|_| internal("update price"))?;
                updated += 1;
            } else {
                tx.execute("INSERT INTO models(id,name,description,provider,input_price,output_price,currency,minor_digits,enabled) VALUES(?1,?1,'',?2,?3,?4,'POINTS',0,0)", params![name, provider, ip, op]).map_err(|_| internal("insert price"))?;
                inserted += 1;
            }
        }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok((updated, inserted))
    }).await?;
    Ok(Json(serde_json::json!({"ok":true,"fetched":count,"updated":updated,"inserted":inserted})))
}
async fn admin_delete_channel(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let n = db(&state, move |c| c.execute("DELETE FROM channels WHERE id=?1", params![id]).map_err(|_| internal("del"))).await?;
    if n == 0 { return Err(notfound("渠道不存在")); }
    Ok(ok_msg("渠道已删除"))
}
async fn admin_sync_channel(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let cipher = state.cipher.clone();
    let (base_url, enc, provider) = db(&state, move |c| c.query_row("SELECT base_url,enc_key,provider FROM channels WHERE id=?1", params![id], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,String>(2)?))).map_err(|_| notfound("渠道不存在"))).await?;
    let key = decrypt(&cipher, &enc)?;
    let url = format!("{}/models", base_url.trim_end_matches('/'));
    let resp = state.http.get(&url).bearer_auth(&key).timeout(Duration::from_secs(20)).send().await.map_err(|e| bad("upstream_unreachable", format!("无法连接上游: {}", e)))?;
    if !resp.status().is_success() { return Err(bad("upstream_error", format!("上游返回 {}", resp.status()))); }
    let body: serde_json::Value = resp.json().await.map_err(|_| bad("upstream_bad_json", "上游响应非 JSON"))?;
    let ids: Vec<String> = body.get("data").and_then(|d| d.as_array()).map(|arr| arr.iter().filter_map(|m| m.get("id").and_then(|i| i.as_str()).map(|s| s.to_string())).collect()).unwrap_or_default();
    if ids.is_empty() { return Err(bad("upstream_no_models", "上游未返回模型列表")); }
    let models_json = serde_json::to_string(&ids).unwrap_or_default();
    let count = ids.len();
    let ids_resp = ids.clone();
    db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        tx.execute("UPDATE channels SET models=?1 WHERE id=?2", params![models_json, id]).map_err(|_| internal("update"))?;
        for mid in &ids {
            tx.execute("INSERT INTO models(id,name,provider,input_price,output_price,currency,minor_digits,enabled) VALUES(?1,?1,?2,0,0,'POINTS',0,1) ON CONFLICT(id) DO UPDATE SET provider=CASE WHEN models.provider='' THEN ?2 ELSE models.provider END", params![mid, provider]).map_err(|_| internal("insert model"))?;
        }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await?;
    Ok(Json(serde_json::json!({"synced":count,"models":ids_resp})))
}

// ---------- bills ----------
async fn bills_query(state: &AppState, uid_filter: Option<i64>, q: ListQuery) -> R<Json<serde_json::Value>> {
    let days = q.days.unwrap_or(7).clamp(1, 90);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let offset = q.offset.unwrap_or(0).max(0);
    let model = q.model.unwrap_or_default().trim().to_string();
    let cutoff = now() - days * 86400;
    let uid = uid_filter.unwrap_or(0);
    db(state, move |c| {
        let (total, total_amount): (i64, i64) = c.query_row(
            "SELECT COUNT(*), COALESCE(SUM(amount),0) FROM bills WHERE created_at>=?1 AND (?2=0 OR user_id=?2) AND (?3='' OR model=?3)",
            params![cutoff, uid, model], |r| Ok((r.get(0)?, r.get(1)?))).unwrap_or((0, 0));
        let mut stmt = c.prepare("SELECT id,user_id,model,input_tokens,output_tokens,amount,currency,minor_digits,status,created_at FROM bills WHERE created_at>=?1 AND (?2=0 OR user_id=?2) AND (?3='' OR model=?3) ORDER BY id DESC LIMIT ?4 OFFSET ?5").map_err(|_| internal("q"))?;
        let map = |r: &rusqlite::Row| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"user_id":r.get::<_,i64>(1)?,"model":r.get::<_,String>(2)?,"input_tokens":r.get::<_,i64>(3)?,"output_tokens":r.get::<_,i64>(4)?,"amount":r.get::<_,i64>(5)?,"currency":r.get::<_,String>(6)?,"minor_digits":r.get::<_,i64>(7)?,"status":r.get::<_,String>(8)?,"created_at":r.get::<_,i64>(9)?}));
        let data: Vec<_> = stmt.query_map(params![cutoff, uid, model, limit, offset], map).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"count":data.len(),"total":total,"total_amount":total_amount,"days":days,"limit":limit,"offset":offset})))
    }).await
}
async fn user_bills(State(state): State<AppState>, h: HeaderMap, Query(q): Query<ListQuery>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    bills_query(&state, Some(uid), q).await
}
async fn admin_bills(State(state): State<AppState>, h: HeaderMap, Query(q): Query<ListQuery>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    bills_query(&state, None, q).await
}
async fn admin_add_bill(State(state): State<AppState>, h: HeaderMap, Json(req): Json<BillReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let digits = currency_digits(&req.currency)?;
    db(&state, move |c| { c.execute("INSERT INTO bills(user_id,model,input_tokens,output_tokens,amount,currency,minor_digits,status,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,'recorded',?8)", params![req.user_id, req.model, req.input_tokens, req.output_tokens, req.amount, req.currency, digits, now()]).map_err(|_| internal("bill"))?; Ok(()) }).await?;
    Ok(ok_msg("账单已记录"))
}

// ---------- admin users / platform ----------
async fn admin_users(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| {
        let mut stmt = c.prepare("SELECT id,username,email,role,points,must_change,active,created_at,last_active FROM users ORDER BY id").map_err(|_| internal("q"))?;
        let rows = stmt.query_map([], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"username":r.get::<_,String>(1)?,"email":r.get::<_,String>(2)?,"role":r.get::<_,i64>(3)?,"points":r.get::<_,i64>(4)?,"must_change":r.get::<_,i64>(5)?==1,"active":r.get::<_,i64>(6)?==1,"created_at":r.get::<_,i64>(7)?,"last_active":r.get::<_,i64>(8)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"total":data.len()})))
    }).await
}
async fn admin_create_user(State(state): State<AppState>, h: HeaderMap, Json(req): Json<AdminUserReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    username_ok(&req.username)?;
    password_ok(&req.password, &req.username)?;
    let (username, email, pw, points) = (req.username.trim().to_string(), req.email, req.password, req.points);
    db(&state, move |c| {
        let exists: i64 = c.query_row("SELECT COUNT(*) FROM users WHERE username=?1 COLLATE NOCASE", params![username], |r| r.get(0)).unwrap_or(0);
        if exists > 0 { return Err(conflict("用户名已存在")); }
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        tx.execute("INSERT INTO users(username,email,password_hash,role,points,must_change,active,created_at,last_active) VALUES(?1,?2,?3,0,0,0,1,?4,?4)", params![username, email, hash_password(&pw), now()]).map_err(|_| internal("create"))?;
        let uid = tx.last_insert_rowid();
        if points > 0 { add_ledger(&tx, uid, points, "admin_grant", "初始积分", 0)?; }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("用户已创建"))
}
async fn admin_delete_user(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<Msg>> {
    let admin = require_admin(&state, &h).await?;
    if id == admin { return Err(bad("self_delete", "不能注销当前登录的管理员")); }
    db(&state, move |c| {
        let (points, role): (i64, i64) = c.query_row("SELECT points,role FROM users WHERE id=?1", params![id], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|_| notfound("用户不存在"))?;
        if role == ROLE_ADMIN { return Err(bad("delete_admin", "不能删除管理员账号")); }
        if points != 0 { return Err(conflict("账户积分不为零，请先清零")); }
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        purge_user(&tx, id).map_err(|_| internal("purge user"))?;
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("用户已注销，市场上架与账单已级联清理"))
}
async fn admin_edit_user(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<UserEditReq>) -> R<Json<Msg>> {
    let admin = require_admin(&state, &h).await?;
    if req.email.len() > 254 { return Err(bad("invalid_email", "邮箱过长")); }
    if let Some(r) = req.role { if r != ROLE_USER && r != ROLE_ADMIN { return Err(bad("invalid_role", "角色无效")); } }
    if req.password.len() > 128 { return Err(bad("weak_password", "密码过长")); }
    let email = req.email.trim().to_string();
    db(&state, move |c| {
        let (username, cur_role): (String, i64) = c.query_row("SELECT username,role FROM users WHERE id=?1", params![id], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|_| notfound("用户不存在"))?;
        let new_role = req.role.unwrap_or(cur_role);
        if new_role != cur_role {
            if id == admin { return Err(bad("self_role", "不能修改自己的角色")); }
            if cur_role == ROLE_ADMIN && new_role == ROLE_USER {
                let admins: i64 = c.query_row("SELECT COUNT(*) FROM users WHERE role=1 AND active=1", [], |r| r.get(0)).unwrap_or(0);
                if admins <= 1 { return Err(err(StatusCode::CONFLICT, "last_admin", "至少保留一个管理员")); }
            }
        }
        if !req.password.is_empty() {
            password_ok(&req.password, &username)?;
            let hash = hash_password(&req.password);
            c.execute("UPDATE users SET email=?1, role=?2, password_hash=?3, must_change=1 WHERE id=?4", params![email, new_role, hash, id]).map_err(|_| internal("update user"))?;
        } else {
            c.execute("UPDATE users SET email=?1, role=?2 WHERE id=?3", params![email, new_role, id]).map_err(|_| internal("update user"))?;
        }
        Ok(())
    }).await?;
    Ok(ok_msg("用户已更新"))
}
async fn admin_user_status(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<ActiveReq>) -> R<Json<Msg>> {
    let admin = require_admin(&state, &h).await?;
    if id == admin && !req.active { return Err(bad("self_disable", "不能停用当前登录的管理员")); }
    db(&state, move |c| {
        let role: i64 = c.query_row("SELECT role FROM users WHERE id=?1", params![id], |r| r.get(0)).map_err(|_| notfound("用户不存在"))?;
        if role == ROLE_ADMIN && !req.active { return Err(bad("admin_protect", "不能停用管理员账号")); }
        c.execute("UPDATE users SET active=?1 WHERE id=?2", params![req.active as i64, id]).map_err(|_| internal("user status"))?;
        Ok(())
    }).await?;
    Ok(ok_msg(if req.active { "用户已启用" } else { "用户已停用" }))
}
async fn admin_platform(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| {
        let users: i64 = c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0)).unwrap_or(0);
        let listings: i64 = c.query_row("SELECT COUNT(*) FROM listings WHERE status='active'", [], |r| r.get(0)).unwrap_or(0);
        let purchases: i64 = c.query_row("SELECT COUNT(*) FROM purchases", [], |r| r.get(0)).unwrap_or(0);
        let total_points: i64 = c.query_row("SELECT COALESCE(SUM(points),0) FROM users", [], |r| r.get(0)).unwrap_or(0);
        Ok(Json(serde_json::json!({"platform_points":meta_get(c,"platform_points"),"users":users,"active_listings":listings,"purchases":purchases,"total_user_points":total_points,"fee_percent":FEE_PERCENT})))
    }).await
}
async fn admin_all_listings(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| {
        let mut stmt = c.prepare("SELECT l.id,l.title,l.price,l.status,l.created_at,u.username FROM listings l JOIN users u ON u.id=l.seller_id ORDER BY l.id DESC").map_err(|_| internal("q"))?;
        let rows = stmt.query_map([], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"title":r.get::<_,String>(1)?,"price":r.get::<_,i64>(2)?,"status":r.get::<_,String>(3)?,"created_at":r.get::<_,i64>(4)?,"seller":r.get::<_,String>(5)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data})))
    }).await
}
async fn admin_delete_listing(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let n = tx.execute("DELETE FROM listings WHERE id=?1", params![id]).map_err(|_| internal("del listing"))?;
        if n == 0 { return Err(notfound("上架不存在")); }
        tx.execute("DELETE FROM relay_events WHERE listing_id=?1", params![id]).map_err(|_| internal("del relay"))?;
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("上架已删除"))
}
async fn privacy_cleanup(State(state): State<AppState>, h: HeaderMap) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let (bills, ledger, relay, users) = db(&state, |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let _ = expire_free_listings(&tx).map_err(|_| internal("expire"))?;
        let r = run_retention(&tx).map_err(|_| internal("retention"))?;
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(r)
    }).await?;
    Ok(ok_msg(&format!("清理完成：删除 {} 个30天不活跃零积分账户（级联市场/密钥），过期账单{}条、账本{}条、中转日志{}条；记录保留60天", users, bills, ledger, relay)))
}

// ---------- misc ----------
async fn health() -> Json<serde_json::Value> { Json(serde_json::json!({"status":"ok","version":env!("CARGO_PKG_VERSION")})) }
async fn home() -> Html<&'static str> { Html(include_str!("../web/index.html")) }
async fn spa_fallback(uri: axum::http::Uri) -> Response {
    let p = uri.path();
    if p.starts_with("/api") || p.starts_with("/admin") || p.starts_with("/v1") {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error":{"code":"not_found","message":"接口不存在"}}))).into_response();
    }
    Html(include_str!("../web/index.html")).into_response()
}
async fn setup_status(State(state): State<AppState>) -> Json<serde_json::Value> {
    let must = db(&state, |c| Ok(c.query_row("SELECT must_change FROM users WHERE username='admin'", [], |r| r.get::<_,i64>(0)).unwrap_or(0))).await.unwrap_or(0);
    Json(serde_json::json!({"default_admin":true,"must_change":must==1}))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt().with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))).with_target(false).compact().init();
    let addr: SocketAddr = env::var("GATEWAY_BIND").unwrap_or_else(|_| "127.0.0.1:3000".into()).parse()?;
    let data_dir = env::var_os("GATEWAY_DATA_DIR").map(PathBuf::from).unwrap_or(env::current_dir()?.join("data"));
    std::fs::create_dir_all(&data_dir)?;
    let key_path = data_dir.join("secret.key");
    let cipher: [u8; 32] = if key_path.exists() {
        let b = std::fs::read(&key_path)?;
        if b.len() != 32 { return Err("secret.key must be 32 bytes".into()); }
        let mut k = [0u8; 32]; k.copy_from_slice(&b); k
    } else {
        let k = rand_bytes(32);
        std::fs::write(&key_path, &k)?;
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?; }
        let mut a = [0u8; 32]; a.copy_from_slice(&k); a
    };
    let db_path = data_dir.join("gateway.db");
    let writer = open_conn(&db_path)?;
    init_db(&writer)?;
    // backfill key hashes for keys created before the hash column existed
    {
        let mut stmt = writer.prepare("SELECT id,enc_key FROM api_keys WHERE hash='' OR hash IS NULL")?;
        let rows: Vec<(i64, String)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.filter_map(|x| x.ok()).collect();
        for (id, ek) in rows {
            if let Ok(secret) = decrypt(&cipher, &ek) {
                let h = sha256_hex(secret.as_bytes());
                let _ = writer.execute("UPDATE api_keys SET hash=?1 WHERE id=?2", params![h, id]);
            }
        }
    }
    let _ = expire_free_listings(&writer);
    let _ = run_retention(&writer);
    let mut readers = Vec::new();
    for _ in 0..READ_POOL { readers.push(Mutex::new(open_conn(&db_path)?)); }
    let pool = Arc::new(DbPool { w: Mutex::new(writer), r: readers, rr: AtomicUsize::new(0) });
    let state = AppState {
        db: pool.clone(),
        cipher: Arc::new(cipher),
        sessions: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        captchas: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        http: reqwest::Client::builder().timeout(Duration::from_secs(30)).build()?,
    };
    // hourly expiry sweep for free-market listings (30-day TTL)
    {
        let pool = pool.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(3600));
            loop {
                tick.tick().await;
                let p = pool.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Ok(c) = p.w.lock() {
                        if let Ok(tx) = c.unchecked_transaction() {
                            let _ = expire_free_listings(&tx);
                            let _ = run_retention(&tx);
                            let _ = tx.commit();
                        }
                    }
                }).await;
            }
        });
    }
    let api = Router::new()
        .route("/", get(home))
        .route("/healthz", get(health))
        .route("/api/setup/status", get(setup_status))
        .route("/api/captcha", get(captcha_new))
        .route("/api/login", post(login))
        .route("/api/register", post(register))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/change-password", post(change_password))
        .route("/api/announcements", get(announcements_public))
        .route("/api/rankings", get(rankings))
        .route("/api/user/keys", get(user_keys).post(user_create_key))
        .route("/api/user/keys/{id}/reveal", post(user_reveal_key))
        .route("/api/user/keys/{id}", put(user_edit_key).delete(user_delete_key))
        .route("/api/user/keys/{id}/status", post(user_key_status))
        .route("/api/user/points", get(user_points))
        .route("/api/user/points/transfer", post(user_transfer))
        .route("/api/user/bills", get(user_bills))
        .route("/api/user/stats", get(user_stats))
        .route("/api/data/self", get(user_quota_dates))
        .route("/api/log/self/stat", get(user_log_stat))
        .route("/api/market/official", get(market_official_list))
        .route("/api/market/free", get(market_free_list).post(market_free_create))
        .route("/api/market/free/{id}/renew", post(market_free_renew))
        .route("/api/market/listings/{id}", delete(market_remove))
        .route("/api/market/my-listings", get(market_my_listings))
        .route("/v1/models", get(public_models))
        .route("/admin/models", get(admin_models).put(admin_replace_catalog))
        .route("/admin/models/save", post(admin_save_model))
        .route("/admin/models/{id}/status", post(admin_model_status))
        .route("/admin/models/{id}", delete(admin_delete_model))
        .route("/admin/channels", get(admin_channels).post(admin_create_channel))
        .route("/admin/channels/{id}", put(admin_edit_channel).delete(admin_delete_channel))
        .route("/admin/channels/{id}/status", post(admin_channel_status))
        .route("/admin/channels/{id}/sync", post(admin_sync_channel))
        .route("/admin/channels/status/batch", post(admin_channels_batch_status))
        .route("/admin/channels/disabled", delete(admin_delete_disabled_channels))
        .route("/admin/channels/{id}/test", post(admin_channel_test))
        .route("/admin/channels/{id}/copy", post(admin_copy_channel))
        .route("/admin/channels/{id}/sync-prices", post(admin_sync_channel_prices))
        .route("/admin/users", get(admin_users).post(admin_create_user))
        .route("/admin/users/{id}", put(admin_edit_user).delete(admin_delete_user))
        .route("/admin/users/{id}/status", post(admin_user_status))
        .route("/admin/users/{id}/points", post(admin_adjust_points))
        .route("/admin/bills", get(admin_bills).post(admin_add_bill))
        .route("/admin/stats", get(admin_stats))
        .route("/admin/data", get(admin_quota_dates))
        .route("/admin/platform", get(admin_platform))
        .route("/admin/market/listings", get(admin_all_listings))
        .route("/admin/market/listings/{id}", delete(admin_delete_listing))
        .route("/admin/market/official", post(market_admin_official_create))
        .route("/admin/announcements", get(announcements_admin).post(announcements_create))
        .route("/admin/announcements/{id}", put(announcements_edit).delete(announcements_delete))
        .route("/admin/announcements/{id}/status", post(announcements_status))
        .route("/admin/privacy/cleanup", post(privacy_cleanup))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(60)));
    // relay proxy: long-lived SSE must NOT be bound by the 60s API timeout
    let proxy = Router::new().route("/v1/chat/completions", post(proxy_chat));
    let app = api.merge(proxy)
        .with_state(state)
        .layer(RequestBodyLimitLayer::new(2 * 1024 * 1024))
        .fallback(get(spa_fallback));
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(address=%addr, "gateway listening (sqlite WAL)");
    axum::serve(listener, app).with_graceful_shutdown(shutdown()).await?;
    Ok(())
}
async fn shutdown() { if let Err(e) = tokio::signal::ctrl_c().await { tracing::error!(error=%e, "shutdown signal"); } }

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn password_roundtrip() { let h = hash_password("Abc12345"); assert!(verify_password("Abc12345", &h)); assert!(!verify_password("wrong", &h)); }
    #[test] fn password_rules() { assert!(password_ok("Abc12345", "bob").is_ok()); assert!(password_ok("short", "bob").is_err()); assert!(password_ok("admin", "bob").is_err()); assert!(password_ok("abcdefghij", "bob").is_err()); assert!(password_ok("abcdefghijkl", "bob").is_ok()); }
    #[test] fn encrypt_roundtrip() { let k = [7u8; 32]; let e = encrypt(&k, "sk-secret"); assert_eq!(decrypt(&k, &e).unwrap(), "sk-secret"); }
    #[test] fn fee_math() { let price = 100i64; let fee = price * FEE_PERCENT / 100; assert_eq!(fee, 20); assert_eq!(price - fee, 80); }
    #[test] fn captcha_shape() { let (a, svg) = gen_captcha(); assert_eq!(a.len(), 5); assert!(svg.contains("<svg")); }
    #[test] fn hex_roundtrip() { assert_eq!(hex_decode(&hex_lower(&[0, 15, 255])).unwrap(), vec![0, 15, 255]); }
    #[test] fn token_status_cases() {
        let t = 1000;
        assert_eq!(token_status(0, 0, 0, 0, t), "disabled");
        assert_eq!(token_status(1, 900, 0, 0, t), "expired");
        assert_eq!(token_status(1, 0, 10, 10, t), "exhausted");
        assert_eq!(token_status(1, 0, 10, 9, t), "active");
        assert_eq!(token_status(1, 0, 0, 9999, t), "active");
        assert_eq!(token_status(1, 0, 10, 0, t), "active");
    }
    #[test] fn norm_limits_dedupes() { assert_eq!(norm_limits(" b, a ,,b "), "a,b"); assert_eq!(norm_limits("  "), ""); }
    #[test] fn migrates_old_schema() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT DEFAULT '', password_hash TEXT NOT NULL, role INTEGER DEFAULT 0, points INTEGER DEFAULT 0, must_change INTEGER DEFAULT 0, active INTEGER DEFAULT 1, created_at INTEGER, last_active INTEGER);
        CREATE TABLE api_keys(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT, enc_key TEXT, prefix TEXT, hash TEXT DEFAULT '', active INTEGER DEFAULT 1, created_at INTEGER);
        CREATE TABLE channels(id INTEGER PRIMARY KEY, name TEXT, provider TEXT, base_url TEXT, enc_key TEXT, models TEXT DEFAULT '[]', enabled INTEGER DEFAULT 1, created_at INTEGER);
        CREATE TABLE models(id TEXT PRIMARY KEY, name TEXT, description TEXT DEFAULT '', provider TEXT DEFAULT '', input_price INTEGER DEFAULT 0, output_price INTEGER DEFAULT 0, currency TEXT DEFAULT 'CNY', minor_digits INTEGER DEFAULT 2, enabled INTEGER DEFAULT 1);").unwrap();
        init_db(&c).unwrap();
        let cols: Vec<String> = c.prepare("SELECT name FROM pragma_table_info('api_keys')").unwrap().query_map([], |r| r.get(0)).unwrap().filter_map(|x| x.ok()).collect();
        for need in ["expired_at", "quota_limit", "quota_used", "model_limits", "last_used_at"] { assert!(cols.contains(&need.to_string()), "missing {}", need); }
        let cols2: Vec<String> = c.prepare("SELECT name FROM pragma_table_info('channels')").unwrap().query_map([], |r| r.get(0)).unwrap().filter_map(|x| x.ok()).collect();
        for need in ["priority", "weight", "tag"] { assert!(cols2.contains(&need.to_string()), "missing {}", need); }
    }
    #[test] fn clamp_range_bounds() {
        let t = now();
        let q = RangeQuery { start_timestamp: None, end_timestamp: None };
        let (s, e) = clamp_range(&q);
        assert!(e <= t && e >= t - 5);
        assert_eq!(e - s, 7 * 86400);
        let q2 = RangeQuery { start_timestamp: Some(e - 200 * 86400), end_timestamp: Some(e) };
        let (s2, e2) = clamp_range(&q2);
        assert_eq!(e2 - s2, 90 * 86400);
        let q3 = RangeQuery { start_timestamp: Some(e + 100), end_timestamp: Some(e) };
        let (s3, e3) = clamp_range(&q3);
        assert!(s3 <= e3);
    }
    #[test] fn ratio_to_points_cases() {
        assert_eq!(ratio_to_points(1.25, 4.0), Some((3, 12)));
        assert_eq!(ratio_to_points(0.5, 2.0), Some((1, 2)));
        assert_eq!(ratio_to_points(0.0, 4.0), None);
        assert_eq!(ratio_to_points(f64::NAN, 1.0), None);
        assert_eq!(ratio_to_points(1.0, 0.0), Some((2, 2)));
    }
    #[test] fn channel_priority_order() {
        let c = Connection::open_in_memory().unwrap();
        init_db(&c).unwrap();
        c.execute("INSERT INTO channels(name,provider,base_url,enc_key,models,enabled,created_at,priority,weight) VALUES('lo','p','http://a','e','[]',1,1,0,1)", []).unwrap();
        c.execute("INSERT INTO channels(name,provider,base_url,enc_key,models,enabled,created_at,priority,weight) VALUES('hi','p','http://b','e','[]',1,1,5,1)", []).unwrap();
        c.execute("INSERT INTO channels(name,provider,base_url,enc_key,models,enabled,created_at,priority,weight) VALUES('off','p','http://c','e','[]',0,1,9,1)", []).unwrap();
        let mut st = c.prepare("SELECT name FROM channels WHERE enabled=1 ORDER BY priority DESC, id ASC").unwrap();
        let names: Vec<String> = st.query_map([], |r| r.get(0)).unwrap().filter_map(|x| x.ok()).collect();
        assert_eq!(names, vec!["hi", "lo"]);
    }
    #[test] fn usage_cost_ceils() {
        // 1000 in @2000/M + 500 out @6000/M = 2 + 3 = 5 minor units
        let cost = ((1000i128 * 2000 + 500i128 * 6000 + 999_999) / 1_000_000) as i64;
        assert_eq!(cost, 5);
        // fractional rounds up
        let c2 = ((1i128 * 1 + 0 + 999_999) / 1_000_000) as i64;
        assert_eq!(c2, 1);
    }
    #[test] fn free_market_split_and_ttl() {
        let charge = 100i64;
        let seller = charge * (100 - FEE_PERCENT) / 100;
        assert_eq!(seller, 80);
        assert_eq!(charge - seller, 20);
        assert_eq!(FREE_LISTING_DAYS, 30);
        assert_eq!(FREE_LISTING_CAP, 1000);
    }
    #[test] fn retention_60d_and_inactive_30d_cascade() {
        let c = Connection::open_in_memory().unwrap();
        init_db(&c).unwrap();
        let old = now() - 61 * 86400;
        let recent = now() - 86400;
        c.execute("INSERT INTO bills(user_id,model,input_tokens,output_tokens,amount,currency,minor_digits,status,ref,created_at) VALUES(1,'m',1,1,1,'POINTS',0,'ok',0,?1)", params![old]).unwrap();
        c.execute("INSERT INTO bills(user_id,model,input_tokens,output_tokens,amount,currency,minor_digits,status,ref,created_at) VALUES(1,'m',1,1,1,'POINTS',0,'ok',0,?1)", params![recent]).unwrap();
        c.execute("INSERT INTO ledger(user_id,delta,balance_after,kind,note,ref,created_at) VALUES(1,1,1,'admin_grant','',0,?1)", params![old]).unwrap();
        c.execute("INSERT INTO relay_events(listing_id,channel_id,ok,created_at) VALUES(9,0,1,?1)", params![old]).unwrap();
        // inactive zero-point user with a listing + key
        let inactive = now() - 31 * 86400;
        c.execute("INSERT INTO users(username,email,password_hash,role,points,must_change,active,created_at,last_active) VALUES('ghost','', 'x',0,0,0,1,?1,?1)", params![inactive]).unwrap();
        let gid = c.last_insert_rowid();
        c.execute("INSERT INTO listings(seller_id,kind,title,base_url,enc_key,model,usage,status,expires_at,created_at) VALUES(?1,'free','t','http://x','e','m',0,'active',?2,?3)", params![gid, now() + 86400, now()]).unwrap();
        let lid = c.last_insert_rowid();
        c.execute("INSERT INTO relay_events(listing_id,channel_id,ok,created_at) VALUES(?1,0,1,?2)", params![lid, recent]).unwrap();
        c.execute("INSERT INTO api_keys(user_id,name,enc_key,prefix,hash,active,created_at) VALUES(?1,'k','e','p','h',1,?2)", params![gid, now()]).unwrap();
        let (b, l, r, u) = run_retention(&c).unwrap();
        assert_eq!((b, l, r, u), (1, 1, 1, 1));
        let bills_left: i64 = c.query_row("SELECT COUNT(*) FROM bills", [], |x| x.get(0)).unwrap();
        assert_eq!(bills_left, 1); // recent kept
        let ghost: i64 = c.query_row("SELECT COUNT(*) FROM users WHERE id=?1", params![gid], |x| x.get(0)).unwrap();
        let listings: i64 = c.query_row("SELECT COUNT(*) FROM listings WHERE seller_id=?1", params![gid], |x| x.get(0)).unwrap();
        let keys: i64 = c.query_row("SELECT COUNT(*) FROM api_keys WHERE user_id=?1", params![gid], |x| x.get(0)).unwrap();
        let relay: i64 = c.query_row("SELECT COUNT(*) FROM relay_events WHERE listing_id=?1", params![lid], |x| x.get(0)).unwrap();
        assert_eq!((ghost, listings, keys, relay), (0, 0, 0, 0));
    }
    #[test] fn active_or_nonzero_user_not_purged() {
        let c = Connection::open_in_memory().unwrap();
        init_db(&c).unwrap();
        let old = now() - 31 * 86400;
        c.execute("INSERT INTO users(username,email,password_hash,role,points,must_change,active,created_at,last_active) VALUES('rich','','x',0,5,0,1,?1,?1)", params![old]).unwrap();
        let (_, _, _, u) = run_retention(&c).unwrap();
        assert_eq!(u, 0); // has points -> kept
    }
}
