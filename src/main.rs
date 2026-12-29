use axum::{extract::{Path, Query, State}, http::{HeaderMap, StatusCode}, response::{Html, IntoResponse, Response}, routing::{any, delete, get, post, put}, Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use instant_acme::{Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder, OrderStatus, RetryPolicy};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{aead::{Aead, KeyInit}, ChaCha20Poly1305, Nonce};
use futures_util::StreamExt;
use pbkdf2::pbkdf2_hmac;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, env, net::{IpAddr, SocketAddr}, path::PathBuf, sync::{atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering}, Arc, Mutex}, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};
use tokio::net::TcpListener;
use tower_http::{compression::CompressionLayer, limit::RequestBodyLimitLayer, timeout::TimeoutLayer};
use tracing_subscriber::EnvFilter;

const PBKDF2_ROUNDS: u32 = 100_000;
const ROLE_USER: i64 = 0;
const ROLE_ADMIN: i64 = 1;
const SESSION_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
const CAPTCHA_TTL: Duration = Duration::from_secs(300);
const FEE_PERCENT: i64 = 15; // 玩家市场平台加价默认 15%（用户侧加价，商家按标价全额结算），可用 meta marketplace_fee_pct 覆盖
const FREE_LISTING_DAYS: i64 = 30;
const FREE_LISTING_CAP: i64 = 10_000;
const FREE_SELLER_CAP: i64 = 1000;
const FREE_USER_CAP: i64 = 10;
const MAX_KEYS_PER_USER: i64 = 100;
const FREE_PUBLISH_MIN_POINTS: i64 = 1_000_000;
const READ_POOL: usize = 3;
const RETENTION_DAYS: i64 = 60;
const INACTIVE_DAYS: i64 = 30;
const SEO_PUBLIC_PATHS: &[&str] = &["/", "/pricing", "/rankings", "/market/official", "/market/free", "/downloads", "/terms"];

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
struct TlsRuntime {
    config: RustlsConfig,
    cert_path: PathBuf,
    key_path: PathBuf,
    mode: String,
    domains: Vec<String>,
    email: String,
    staging: bool,
    directory: Option<String>,
    account_path: PathBuf,
    challenges: Arc<tokio::sync::Mutex<HashMap<String, String>>>,
}
#[derive(Clone)]
struct AppState {
    db: Arc<DbPool>,
    cipher: Arc<[u8; 32]>,
    captchas: Arc<tokio::sync::Mutex<HashMap<String, (String, Instant)>>>,
    http: reqwest::Client,
    login_fails: Arc<tokio::sync::Mutex<HashMap<String, (i64, i64)>>>,
    inflight: Arc<tokio::sync::Mutex<HashMap<i64, usize>>>,
    rpm: Arc<tokio::sync::Mutex<HashMap<i64, (i64, i64)>>>,
    ip_rpm: Arc<tokio::sync::Mutex<HashMap<String, (i64, i64)>>>,
    data_dir: Arc<PathBuf>,
    tls: Arc<std::sync::OnceLock<Arc<TlsRuntime>>>,
    tls_auto_renew: Arc<AtomicBool>,
    tls_renew_lock: Arc<tokio::sync::Mutex<()>>,
    max_body: usize,
    breakers: Arc<std::sync::Mutex<HashMap<i64, BreakerState>>>,
}
#[derive(Default)]
struct BreakerState { fail_since: Option<Instant>, open_until: Option<Instant> }
const BREAKER_WINDOW_SECS: u64 = 60;
const BREAKER_COOLDOWN_SECS: u64 = 60;
fn breaker_available(state: &AppState, channel_id: i64) -> bool {
    if channel_id <= 0 { return true; }
    let m = state.breakers.lock().unwrap();
    match m.get(&channel_id) { Some(b) => b.open_until.map_or(true, |t| Instant::now() >= t), None => true }
}
fn breaker_note_ok(state: &AppState, channel_id: i64) {
    if channel_id <= 0 { return; }
    let mut m = state.breakers.lock().unwrap();
    if let Some(b) = m.get_mut(&channel_id) { b.fail_since = None; b.open_until = None; }
}
fn breaker_note_fail(state: &AppState, channel_id: i64) {
    if channel_id <= 0 { return; }
    let nowi = Instant::now();
    let mut m = state.breakers.lock().unwrap();
    let b = m.entry(channel_id).or_default();
    match b.open_until {
        Some(t) if nowi < t => {}
        Some(_) => { b.open_until = Some(nowi + Duration::from_secs(BREAKER_COOLDOWN_SECS)); b.fail_since = None; }
        None => {
            let since = *b.fail_since.get_or_insert(nowi);
            if nowi.duration_since(since) >= Duration::from_secs(BREAKER_WINDOW_SECS) {
                b.open_until = Some(nowi + Duration::from_secs(BREAKER_COOLDOWN_SECS));
                b.fail_since = None;
            }
        }
    }
}
fn is_channel_fault(status: reqwest::StatusCode) -> bool { matches!(status.as_u16(), 401 | 403 | 408 | 429 | 500..=599) }
fn is_failover_status(status: reqwest::StatusCode) -> bool { is_channel_fault(status) || status.as_u16() == 404 }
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
fn is_cjk(c: char) -> bool {
    matches!(c as u32, 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF)
}
fn username_ok(u: &str) -> Result<(), AppError> {
    let u = u.trim();
    let chars: Vec<char> = u.chars().collect();
    if chars.len() < 2 || chars.len() > 24 { return Err(bad("invalid_username", "用户名需为 2–24 个字符")); }
    if u.as_bytes().len() > 72 { return Err(bad("invalid_username", "用户名过长")); }
    if chars.iter().any(|c| c.is_control() || c.is_whitespace()) { return Err(bad("invalid_username", "用户名不能包含空格或控制字符")); }
    if !chars.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@') || is_cjk(*c)) {
        return Err(bad("invalid_username", "用户名仅支持中文、英文字母、数字与 _ - . @"));
    }
    if !chars.iter().any(|c| c.is_ascii_alphanumeric() || is_cjk(*c)) { return Err(bad("invalid_username", "用户名需包含字母、数字或中文")); }
    if chars.iter().all(|c| c.is_ascii_digit()) { return Err(bad("invalid_username", "用户名不能为纯数字，避免与用户 ID 混淆")); }
    let low = u.to_ascii_lowercase();
    const RESERVED: &[&str] = &["admin", "administrator", "root", "system", "support", "official", "api", "gateway", "moderator", "staff", "help"];
    if RESERVED.contains(&low.as_str()) || low.starts_with("admin") || low.starts_with("official") || low.starts_with("support") || low.starts_with("system") || ["管理员", "官方", "客服", "系统"].contains(&u) {
        return Err(bad("reserved_username", "该用户名为系统保留名"));
    }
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
    let mut svg = String::from(r##"<svg xmlns="http://www.w3.org/2000/svg" width="160" height="52" viewBox="0 0 160 52"><defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#eef2fb"/><stop offset="1" stop-color="#e2e8f6"/></linearGradient></defs><rect width="160" height="52" fill="url(#bg)"/>"##);
    // background grille + blotches
    for _ in 0..6 { let r = rand_bytes(1); let x = (r[0] as i32*7) % 150; let y = (r[0] as i32*11) % 44; svg.push_str(&format!(r##"<ellipse cx="{x}" cy="{y}" rx="{}" ry="{}" fill="rgba(120,140,180,0.10)"/>"##, 7 + r[0] % 9, 5 + r[0] % 6)); }
    for _ in 0..5 { let r = rand_bytes(4); svg.push_str(&format!(r##"<rect x="{}" y="{}" width="{}" height="1.4" fill="rgba(90,110,145,0.25)" transform="rotate({} {} {})"/>"##, r[0]%150, r[1]%50, 20 + r[2]%30, (r[3] as i32 % 50) - 25, r[0]%150, r[1]%50)); }
    // heavy curved interference (before text)
    for _ in 0..4 {
        let r = rand_bytes(8);
        svg.push_str(&format!(r##"<path d="M{} {} C{} {} {} {} {} {}" fill="none" stroke="rgba(70,95,140,0.42)" stroke-width="{}"/>"##, r[0]%160, r[1]%52, r[2]%160, r[3]%52, r[4]%160, r[5]%52, r[6]%160, r[7]%52, 1.2 + (r[4]%3) as f64/2.0));
    }
    for _ in 0..6 {
        let r = rand_bytes(6);
        svg.push_str(&format!(r##"<line x1="{}" y1="{}" x2="{}" y2="{}" stroke="rgba(95,115,150,0.50)" stroke-width="1.1"/>"##, r[0] % 160, r[1] % 52, r[2] % 160, r[3] % 52));
    }
    // glyphs: jittered, rotated, skewed, random weight + color + size
    for (i, c) in chars.iter().enumerate() {
        let r = rand_bytes(7);
        let x = 9 + (i as i32) * 29 + (r[0] % 9) as i32 - 4;
        let y = 35 + (r[1] % 13) as i32 - 6;
        let rot = (r[2] % 74) as i32 - 37;
        let hue = (r[3] as u16 * 13 + 190) % 360;
        let fs = 24 + (r[4] % 12) as i32;
        let skew = (r[5] % 17) as i32 - 8;
        let w = if r[6] % 2 == 0 { "bold" } else { "900" };
        svg.push_str(&format!(r##"<text x="{x}" y="{y}" font-family="monospace" font-size="{fs}" font-weight="{w}" fill="hsl({hue},64%,28%)" transform="rotate({rot} {x} {y}) skewX({skew})">{c}</text>"##));
        // ghost duplicate slightly offset to thicken strokes
        let gx = x + (r[5] % 3) as i32 - 1; let gy = y + (r[6] % 3) as i32 - 1;
        svg.push_str(&format!(r##"<text x="{gx}" y="{gy}" font-family="monospace" font-size="{fs}" font-weight="{w}" fill="hsl({hue},45%,46%)" opacity="0.55" transform="rotate({rot} {gx} {gy}) skewX({skew})">{c}</text>"##));
    }
    // strikethrough strokes AFTER text (cover parts of glyphs)
    for _ in 0..3 {
        let r = rand_bytes(6);
        svg.push_str(&format!(r##"<path d="M{} {} Q{} {} {} {}" fill="none" stroke="rgba(60,85,130,0.70)" stroke-width="{}"/>"##, r[0]%160, r[1]%52, r[2]%160, r[3]%52, r[4]%160, r[5]%52, 1.6 + (r[0]%2) as f64*0.7));
    }
    for _ in 0..70 { let r = rand_bytes(4); svg.push_str(&format!(r##"<circle cx="{}" cy="{}" r="{}" fill="rgba(80,100,140,0.55)"/>"##, r[0] % 160, r[1] % 52, 0.7 + (r[2] % 3) as f64 * 0.5)); }
    svg.push_str("</svg>");
    (answer, svg)
}

// ---------- schema ----------
fn init_db(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch("
        PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT DEFAULT '', password_hash TEXT NOT NULL, role INTEGER DEFAULT 0, points INTEGER DEFAULT 0, must_change INTEGER DEFAULT 0, active INTEGER DEFAULT 1, created_at INTEGER, last_active INTEGER, group_name TEXT DEFAULT 'default', shop_enabled INTEGER DEFAULT 1, deposit INTEGER DEFAULT 0, featured_listing_id INTEGER DEFAULT 0, vip_level INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS api_keys(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT, enc_key TEXT, prefix TEXT, hash TEXT DEFAULT '', active INTEGER DEFAULT 1, created_at INTEGER, expired_at INTEGER DEFAULT 0, quota_limit INTEGER DEFAULT 0, quota_used INTEGER DEFAULT 0, model_limits TEXT DEFAULT '', last_used_at INTEGER DEFAULT 0, group_name TEXT DEFAULT 'default', listing_id INTEGER DEFAULT 0, seller_id INTEGER DEFAULT 0, max_concurrency INTEGER DEFAULT 0, rpm_limit INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at INTEGER NOT NULL, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS ip_bans(ip TEXT PRIMARY KEY, until INTEGER NOT NULL, reason TEXT DEFAULT '', created_at INTEGER);
        CREATE TABLE IF NOT EXISTS peers(name TEXT PRIMARY KEY, base_url TEXT DEFAULT '', enc_secret TEXT DEFAULT '', created_at INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS cross_quotes(token TEXT PRIMARY KEY, user_id INTEGER, peer TEXT, to_uid INTEGER, to_masked TEXT, amount INTEGER, note TEXT DEFAULT '', expires_at INTEGER, used INTEGER DEFAULT 0, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS cross_transfers(txid TEXT PRIMARY KEY, from_user_id INTEGER, peer TEXT, to_uid INTEGER, to_masked TEXT, amount INTEGER, note TEXT DEFAULT '', status TEXT DEFAULT 'pending', last_error TEXT DEFAULT '', created_at INTEGER, updated_at INTEGER);
        CREATE TABLE IF NOT EXISTS peer_inbox(txid TEXT PRIMARY KEY, from_peer TEXT, to_uid INTEGER, amount INTEGER, note TEXT DEFAULT '', created_at INTEGER);
        CREATE TABLE IF NOT EXISTS peer_nonces(nonce TEXT PRIMARY KEY, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS holds(id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, amount INTEGER NOT NULL, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS listing_votes(listing_id INTEGER NOT NULL, user_id INTEGER NOT NULL, vote INTEGER NOT NULL, created_at INTEGER, PRIMARY KEY(listing_id,user_id));
        CREATE TABLE IF NOT EXISTS price_audit(id INTEGER PRIMARY KEY, actor INTEGER DEFAULT 0, channel_id INTEGER DEFAULT 0, model TEXT, source TEXT, old_input INTEGER DEFAULT 0, new_input INTEGER DEFAULT 0, old_output INTEGER DEFAULT 0, new_output INTEGER DEFAULT 0, ratio REAL DEFAULT 1, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS price_sync_plans(id INTEGER PRIMARY KEY, channel_id INTEGER NOT NULL, model TEXT DEFAULT '', ratio REAL DEFAULT 1, interval_minutes INTEGER DEFAULT 60, enabled INTEGER DEFAULT 1, last_run_at INTEGER DEFAULT 0, last_status TEXT DEFAULT '', created_at INTEGER);
        CREATE TABLE IF NOT EXISTS channels(id INTEGER PRIMARY KEY, name TEXT, provider TEXT, base_url TEXT, enc_key TEXT, models TEXT DEFAULT '[]', enabled INTEGER DEFAULT 1, created_at INTEGER, priority INTEGER DEFAULT 0, weight INTEGER DEFAULT 1, tag TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS models(id TEXT PRIMARY KEY, name TEXT, description TEXT DEFAULT '', provider TEXT DEFAULT '', input_price INTEGER DEFAULT 0, output_price INTEGER DEFAULT 0, currency TEXT DEFAULT 'USD', minor_digits INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1, cache_read_price INTEGER DEFAULT 0, cache_write_price INTEGER DEFAULT 0, offpeak_input_price INTEGER DEFAULT 0, offpeak_output_price INTEGER DEFAULT 0, offpeak_start INTEGER DEFAULT 0, offpeak_end INTEGER DEFAULT 0, cache_write_12h_price INTEGER DEFAULT 0, enable_groups TEXT DEFAULT '[]', tiers TEXT DEFAULT '[]', billing_mode TEXT DEFAULT 'token', per_call_price INTEGER DEFAULT 0, category TEXT DEFAULT '通用');
        CREATE TABLE IF NOT EXISTS free_usage(user_id INTEGER NOT NULL, window_start INTEGER NOT NULL, used INTEGER DEFAULT 0, PRIMARY KEY(user_id, window_start));
        CREATE TABLE IF NOT EXISTS free_bonus(user_id INTEGER NOT NULL, window_start INTEGER NOT NULL, amount INTEGER DEFAULT 0, PRIMARY KEY(user_id, window_start));
        CREATE TABLE IF NOT EXISTS model_bindings(id INTEGER PRIMARY KEY, model_id TEXT NOT NULL, channel_id INTEGER NOT NULL, upstream_model TEXT NOT NULL, enabled INTEGER DEFAULT 1, priority INTEGER DEFAULT 0, missing_since INTEGER DEFAULT 0, created_at INTEGER DEFAULT 0, UNIQUE(model_id, channel_id));
        CREATE INDEX IF NOT EXISTS idx_bindings_model ON model_bindings(model_id);
        CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY, user_id INTEGER, delta INTEGER, balance_after INTEGER, kind TEXT, note TEXT DEFAULT '', ref INTEGER DEFAULT 0, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS announcements(id INTEGER PRIMARY KEY, title TEXT, content TEXT, level TEXT DEFAULT 'info', pinned INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS listings(id INTEGER PRIMARY KEY, seller_id INTEGER, kind TEXT DEFAULT 'free', title TEXT, base_url TEXT, enc_key TEXT, model TEXT DEFAULT '', models TEXT DEFAULT '', price INTEGER DEFAULT 0, usage INTEGER DEFAULT 0, status TEXT DEFAULT 'active', expires_at INTEGER DEFAULT 0, created_at INTEGER, input_price INTEGER DEFAULT 0, output_price INTEGER DEFAULT 0, cache_read_price INTEGER DEFAULT 0, billing_mode TEXT DEFAULT 'token', per_call_price INTEGER DEFAULT 0, offpeak_input_price INTEGER DEFAULT 0, offpeak_output_price INTEGER DEFAULT 0, offpeak_start INTEGER DEFAULT 0, offpeak_end INTEGER DEFAULT 0, likes INTEGER DEFAULT 0, dislikes INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS purchases(id INTEGER PRIMARY KEY, buyer_id INTEGER, listing_id INTEGER, price INTEGER, fee INTEGER, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS bills(id INTEGER PRIMARY KEY, user_id INTEGER, model TEXT, input_tokens INTEGER, output_tokens INTEGER, amount INTEGER, currency TEXT, minor_digits INTEGER DEFAULT 2, status TEXT DEFAULT 'recorded', ref INTEGER DEFAULT 0, created_at INTEGER, cached_tokens INTEGER DEFAULT 0, cache_write_tokens INTEGER DEFAULT 0, cache_write_12h_tokens INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS redeem_codes(id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, amount INTEGER NOT NULL DEFAULT 0, note TEXT DEFAULT '', created_by INTEGER DEFAULT 0, created_at INTEGER, used_by INTEGER DEFAULT 0, used_at INTEGER DEFAULT 0, expires_at INTEGER DEFAULT 0);
        CREATE INDEX IF NOT EXISTS idx_redeem_code ON redeem_codes(code);
        CREATE TABLE IF NOT EXISTS relay_events(id INTEGER PRIMARY KEY, listing_id INTEGER DEFAULT 0, channel_id INTEGER DEFAULT 0, ok INTEGER, created_at INTEGER, model TEXT DEFAULT '', latency_ms INTEGER DEFAULT 0, duration_ms INTEGER DEFAULT 0, tokens INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS recharge_methods(id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT DEFAULT 'payment', url TEXT DEFAULT '', description TEXT DEFAULT '', enabled INTEGER DEFAULT 1, sort INTEGER DEFAULT 0, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS checkin_logs(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, day INTEGER NOT NULL, amount INTEGER NOT NULL, vip_level INTEGER DEFAULT 0, created_at INTEGER, UNIQUE(user_id, day));
        CREATE INDEX IF NOT EXISTS idx_checkin_user_day ON checkin_logs(user_id, day);
        CREATE INDEX IF NOT EXISTS idx_recharge_sort ON recharge_methods(enabled, sort, id);
        CREATE TABLE IF NOT EXISTS groups(name TEXT PRIMARY KEY, ratio REAL NOT NULL DEFAULT 1, description TEXT DEFAULT '', enabled INTEGER DEFAULT 1);
        CREATE INDEX IF NOT EXISTS idx_relay_time ON relay_events(created_at);
        CREATE INDEX IF NOT EXISTS idx_relay_listing ON relay_events(listing_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_ledger_user ON ledger(user_id, id);
        CREATE INDEX IF NOT EXISTS idx_keys_user ON api_keys(user_id);
        CREATE INDEX IF NOT EXISTS idx_keys_hash ON api_keys(hash);
        CREATE INDEX IF NOT EXISTS idx_bills_user ON bills(user_id, id);
        CREATE INDEX IF NOT EXISTS idx_bills_time ON bills(created_at);
        CREATE INDEX IF NOT EXISTS idx_listings_kind ON listings(kind, status, usage);
        CREATE INDEX IF NOT EXISTS idx_listings_seller ON listings(seller_id, kind, status, expires_at);
        CREATE INDEX IF NOT EXISTS idx_bills_model_time ON bills(model, created_at);
        CREATE INDEX IF NOT EXISTS idx_keys_hash_u ON api_keys(hash);
        CREATE INDEX IF NOT EXISTS idx_holds_user ON holds(user_id);
        CREATE INDEX IF NOT EXISTS idx_plans_due ON price_sync_plans(enabled, last_run_at);
    ")?;
    // pre-1.0 market redesign: reset buyout tables to the official/free schema
    let has_kind: i64 = conn.query_row("SELECT COUNT(*) FROM pragma_table_info('listings') WHERE name='kind'", [], |r| r.get(0)).unwrap_or(0);
    if has_kind == 0 {
        conn.execute_batch("DROP TABLE IF EXISTS listings; DROP TABLE IF EXISTS purchases;
            CREATE TABLE listings(id INTEGER PRIMARY KEY, seller_id INTEGER, kind TEXT DEFAULT 'free', title TEXT, base_url TEXT, enc_key TEXT, model TEXT DEFAULT '', models TEXT DEFAULT '', price INTEGER DEFAULT 0, usage INTEGER DEFAULT 0, status TEXT DEFAULT 'active', expires_at INTEGER DEFAULT 0, created_at INTEGER, input_price INTEGER DEFAULT 0, output_price INTEGER DEFAULT 0, cache_read_price INTEGER DEFAULT 0, billing_mode TEXT DEFAULT 'token', per_call_price INTEGER DEFAULT 0, offpeak_input_price INTEGER DEFAULT 0, offpeak_output_price INTEGER DEFAULT 0, offpeak_start INTEGER DEFAULT 0, offpeak_end INTEGER DEFAULT 0, likes INTEGER DEFAULT 0, dislikes INTEGER DEFAULT 0);
            CREATE TABLE purchases(id INTEGER PRIMARY KEY, buyer_id INTEGER, listing_id INTEGER, price INTEGER, fee INTEGER, created_at INTEGER);")?;
    }
    let has_hash: i64 = conn.query_row("SELECT COUNT(*) FROM pragma_table_info('api_keys') WHERE name='hash'", [], |r| r.get(0)).unwrap_or(0);
    if has_hash == 0 { conn.execute_batch("ALTER TABLE api_keys ADD COLUMN hash TEXT DEFAULT '';")?; }
    let has_ref: i64 = conn.query_row("SELECT COUNT(*) FROM pragma_table_info('bills') WHERE name='ref'", [], |r| r.get(0)).unwrap_or(0);
    if has_ref == 0 { conn.execute_batch("ALTER TABLE bills ADD COLUMN ref INTEGER DEFAULT 0;")?; }
    let has_provider: i64 = conn.query_row("SELECT COUNT(*) FROM pragma_table_info('models') WHERE name='provider'", [], |r| r.get(0)).unwrap_or(0);
    if has_provider == 0 { conn.execute_batch("ALTER TABLE models ADD COLUMN provider TEXT DEFAULT '';")?; }
    // currency: USD, stored as integer micro-USD (1 USD = 1_000_000)
    conn.execute_batch("UPDATE models SET currency='USD', minor_digits=0 WHERE currency<>'USD'; UPDATE bills SET currency='USD', minor_digits=0 WHERE currency<>'USD';")?;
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
        ("models", "cache_read_price", "INTEGER DEFAULT 0"),
        ("models", "cache_write_price", "INTEGER DEFAULT 0"),
        ("models", "offpeak_input_price", "INTEGER DEFAULT 0"),
        ("models", "offpeak_output_price", "INTEGER DEFAULT 0"),
        ("models", "offpeak_start", "INTEGER DEFAULT 0"),
        ("models", "offpeak_end", "INTEGER DEFAULT 0"),
        ("bills", "cached_tokens", "INTEGER DEFAULT 0"),
        ("bills", "cache_write_tokens", "INTEGER DEFAULT 0"),
        ("relay_events", "model", "TEXT DEFAULT ''"),
        ("relay_events", "latency_ms", "INTEGER DEFAULT 0"),
        ("relay_events", "duration_ms", "INTEGER DEFAULT 0"),
        ("relay_events", "tokens", "INTEGER DEFAULT 0"),
        ("users", "group_name", "TEXT DEFAULT 'default'"),
        ("models", "cache_write_12h_price", "INTEGER DEFAULT 0"),
        ("models", "enable_groups", "TEXT DEFAULT '[]'"),
        ("models", "tiers", "TEXT DEFAULT '[]'"),
        ("bills", "cache_write_12h_tokens", "INTEGER DEFAULT 0"),
        ("listings", "input_price", "INTEGER DEFAULT 0"),
        ("listings", "output_price", "INTEGER DEFAULT 0"),
        ("listings", "cache_read_price", "INTEGER DEFAULT 0"),
        ("api_keys", "group_name", "TEXT DEFAULT 'default'"),
        ("api_keys", "listing_id", "INTEGER DEFAULT 0"),
        ("api_keys", "seller_id", "INTEGER DEFAULT 0"),
        ("users", "featured_listing_id", "INTEGER DEFAULT 0"),
        ("users", "vip_level", "INTEGER DEFAULT 0"),
        ("models", "billing_mode", "TEXT DEFAULT 'token'"),
        ("models", "per_call_price", "INTEGER DEFAULT 0"),
        ("listings", "billing_mode", "TEXT DEFAULT 'token'"),
        ("listings", "per_call_price", "INTEGER DEFAULT 0"),
        ("listings", "offpeak_input_price", "INTEGER DEFAULT 0"),
        ("listings", "offpeak_output_price", "INTEGER DEFAULT 0"),
        ("listings", "offpeak_start", "INTEGER DEFAULT 0"),
        ("listings", "offpeak_end", "INTEGER DEFAULT 0"),
        ("users", "shop_enabled", "INTEGER DEFAULT 1"),
        ("users", "deposit", "INTEGER DEFAULT 0"),
        ("listings", "likes", "INTEGER DEFAULT 0"),
        ("listings", "dislikes", "INTEGER DEFAULT 0"),
        ("api_keys", "max_concurrency", "INTEGER DEFAULT 0"),
        ("api_keys", "rpm_limit", "INTEGER DEFAULT 0"),
        ("models", "category", "TEXT DEFAULT '通用'"),
        ("users", "banned_until", "INTEGER DEFAULT 0"),
        ("bills", "ttfb_ms", "INTEGER DEFAULT 0"),
        ("bills", "duration_ms", "INTEGER DEFAULT 0"),
        ("bills", "billing_mode", "TEXT DEFAULT 'token'"),
        ("users", "last_ip", "TEXT DEFAULT ''"),
        ("users", "referred_by", "INTEGER DEFAULT 0"),
        ("models", "discount", "INTEGER DEFAULT 0"),
        ("listings", "discount", "INTEGER DEFAULT 0"),
    ];
    for (table, col, def) in migrations {
        let has: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM pragma_table_info('{}') WHERE name='{}'", table, col), [], |r| r.get(0)).unwrap_or(0);
        if has == 0 { conn.execute_batch(&format!("ALTER TABLE {} ADD COLUMN {} {}", table, col, def))?; }
    }
    let _ = conn.execute("CREATE INDEX IF NOT EXISTS idx_users_referred ON users(referred_by)", []);
    // one-time migration: points -> micro-USD (1 point = 1 USD)
    let usd_flag: i64 = conn.query_row("SELECT COUNT(*) FROM meta WHERE key='usd_v1'", [], |r| r.get(0)).unwrap_or(0);
    if usd_flag == 0 {
        conn.execute_batch("
            UPDATE users SET points=points*1000000;
            UPDATE ledger SET delta=delta*1000000, balance_after=balance_after*1000000;
            UPDATE models SET input_price=input_price*1000000, output_price=output_price*1000000;
            UPDATE bills SET amount=amount*1000000;
            UPDATE listings SET price=price*1000000;
            UPDATE meta SET value=CAST(CAST(value AS INTEGER)*1000000 AS TEXT) WHERE key IN ('platform_points','register_bonus');
            INSERT OR REPLACE INTO meta(key,value) VALUES('usd_v1','1');
        ")?;
    }
    // one-time migration: v0.22 `discount` was "percent of list price"; v0.23 switches to "percent off"
    let disc_flag: i64 = conn.query_row("SELECT COUNT(*) FROM meta WHERE key='discount_off_v1'", [], |r| r.get(0)).unwrap_or(0);
    if disc_flag == 0 {
        conn.execute_batch("
            UPDATE models SET discount=100-discount WHERE discount BETWEEN 1 AND 100;
            UPDATE listings SET discount=100-discount WHERE discount BETWEEN 1 AND 100;
            INSERT OR REPLACE INTO meta(key,value) VALUES('discount_off_v1','1');
        ")?;
    }
    // one-time backfill: channel model lists become explicit model->channel bindings
    let bindings_flag: i64 = conn.query_row("SELECT COUNT(*) FROM meta WHERE key='model_bindings_v1'", [], |r| r.get(0)).unwrap_or(0);
    if bindings_flag == 0 {
        let rows: Vec<(i64, String)> = {
            let mut st = conn.prepare("SELECT id, models FROM channels")?;
            let it = st.query_map([], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,String>(1)?)))?;
            it.filter_map(|x| x.ok()).collect()
        };
        for (cid, ms) in rows {
            for m in serde_json::from_str::<Vec<String>>(&ms).unwrap_or_default() {
                let exists: i64 = conn.query_row("SELECT COUNT(*) FROM models WHERE id=?1", params![m], |r| r.get(0)).unwrap_or(0);
                if exists > 0 {
                    let _ = conn.execute("INSERT OR IGNORE INTO model_bindings(model_id,channel_id,upstream_model,enabled,priority,created_at) VALUES(?1,?2,?3,1,0,?4)", params![m, cid, m, now()]);
                }
            }
        }
        let _ = conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('model_bindings_v1','1')", []);
    }
    // orphan cleanup: deleted users must not leak their ledger into a reused user id
    let _ = conn.execute("DELETE FROM ledger WHERE user_id NOT IN (SELECT id FROM users)", []);
    let _ = conn.execute("DELETE FROM sessions WHERE user_id NOT IN (SELECT id FROM users)", []);
    let _ = conn.execute("DELETE FROM holds WHERE user_id NOT IN (SELECT id FROM users)", []);
    let _ = conn.execute("DELETE FROM listing_votes WHERE user_id NOT IN (SELECT id FROM users)", []);
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
    if count == 0 {
        let t = now();
        conn.execute("INSERT INTO users(username,email,password_hash,role,points,must_change,active,created_at,last_active) VALUES('admin','',?1,1,0,1,1,?2,?2)", params![hash_password("admin"), t])?;
        conn.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('platform_points','0')", [])?;
        conn.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('register_bonus','0')", [])?;
    }
    for (k, v) in SITE_DEFAULTS { conn.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?1,?2)", params![k, v])?; }
    conn.execute("INSERT OR IGNORE INTO groups(name,ratio,description,enabled) VALUES('default',1,'',1)", [])?;
    Ok(())
}
fn open_conn(path: &PathBuf) -> rusqlite::Result<Connection> {
    let c = Connection::open(path)?;
    c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON; PRAGMA cache_size=-64000; PRAGMA temp_store=MEMORY; PRAGMA mmap_size=268435456;")?;
    Ok(c)
}
fn recover_holds(conn: &Connection) -> rusqlite::Result<()> {
    let tx = conn.unchecked_transaction()?;
    tx.execute("UPDATE users SET points=points+COALESCE((SELECT SUM(amount) FROM holds WHERE holds.user_id=users.id),0) WHERE id IN (SELECT user_id FROM holds)", [])?;
    tx.execute("DELETE FROM holds", [])?;
    tx.commit()?;
    Ok(())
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
    conn.execute("DELETE FROM sessions WHERE user_id=?1", params![id])?;
    conn.execute("DELETE FROM holds WHERE user_id=?1", params![id])?;
    conn.execute("DELETE FROM ledger WHERE user_id=?1", params![id])?;
    conn.execute("DELETE FROM listing_votes WHERE user_id=?1", params![id])?;
    conn.execute("DELETE FROM purchases WHERE buyer_id=?1", params![id])?;
    conn.execute("DELETE FROM cross_quotes WHERE user_id=?1", params![id])?;
    conn.execute("UPDATE bills SET user_id=0 WHERE user_id=?1", params![id])?;
    conn.execute("DELETE FROM users WHERE id=?1", params![id])?;
    Ok(())
}
// Retention: bills/ledger/relay kept 60 days; inactive(30d)+zero-point users auto-purged with cascade.
fn run_retention(conn: &Connection) -> rusqlite::Result<(usize, usize, usize, usize)> {
    let rd = meta_get(conn, "retention_days");
    let rd = if rd <= 0 { if rd == 0 { RETENTION_DAYS } else { 0 } } else { rd };
    let cut = now() - rd * 86400;
    let lrd = meta_get(conn, "ledger_retention_days");
    let lrd = if lrd > 0 { lrd } else { rd };
    let lcut = now() - lrd * 86400;
    let bills = if rd > 0 { conn.execute("DELETE FROM bills WHERE created_at<?1", params![cut])? } else { 0 };
    let ledger = if lrd > 0 { conn.execute("DELETE FROM ledger WHERE created_at<?1", params![lcut])? } else { 0 };
    let relay = if rd > 0 { conn.execute("DELETE FROM relay_events WHERE created_at<?1", params![cut])? } else { 0 };
    let inactive_cut = now() - INACTIVE_DAYS * 86400;
    let ids: Vec<i64> = {
        let mut s = conn.prepare("SELECT id FROM users WHERE role=0 AND points=0 AND last_active<?1")?;
        let v: Vec<i64> = s.query_map(params![inactive_cut], |r| r.get(0))?.filter_map(|x| x.ok()).collect();
        v
    };
    for id in &ids { purge_user(conn, *id)?; }
    Ok((bills, ledger, relay, ids.len()))
}
fn record_relay(state: AppState, listing_id: i64, channel_id: i64, model: String, ok: i64, latency_ms: i64, duration_ms: i64, tokens: i64) {
    tokio::spawn(async move {
        let _ = db(&state, move |c| {
            c.execute("INSERT INTO relay_events(listing_id,channel_id,ok,created_at,model,latency_ms,duration_ms,tokens) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)", params![listing_id, channel_id, ok, now(), model, latency_ms, duration_ms, tokens]).map_err(|_| internal("relay"))?;
            Ok(())
        }).await;
    });
}
fn marketplace_fee_pct(conn: &Connection) -> i64 { conn.query_row("SELECT value FROM meta WHERE key='marketplace_fee_pct'", [], |r| r.get::<_, String>(0)).ok().and_then(|s| s.parse::<i64>().ok()).unwrap_or(FEE_PERCENT).clamp(0, 100) }
fn meta_get(conn: &Connection, key: &str) -> i64 {
    conn.query_row("SELECT value FROM meta WHERE key=?1", params![key], |r| r.get::<_, String>(0)).ok().and_then(|s| s.parse().ok()).unwrap_or(0)
}
// 0 表示不限；未设置时才使用 5 美元的默认上限，不能用 meta_get 的 0 默认值混淆。
fn player_market_open(conn: &Connection) -> bool {
    get_setting(conn, "player_market_enabled", "1") != "0"
}
fn market_budget_cap(conn: &Connection) -> i64 {
    match conn.query_row("SELECT value FROM meta WHERE key='market_budget_cap'", [], |r| r.get::<_, String>(0))
        .ok().and_then(|s| s.parse::<i64>().ok())
    {
        Some(v) if (0..=100_000_000).contains(&v) => v,
        _ => 5_000_000,
    }
}
fn meta_set(conn: &Connection, key: &str, val: i64) -> rusqlite::Result<()> {
    conn.execute("INSERT INTO meta(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2", params![key, val.to_string()])?; Ok(())
}
fn referral_bp(conn: &Connection) -> i64 {
    conn.query_row("SELECT value FROM meta WHERE key='referral_reward_bp'", [], |r| r.get::<_, String>(0)).ok().and_then(|s| s.parse::<i64>().ok()).unwrap_or(150).clamp(0, 10_000)
}
fn get_setting(conn: &Connection, key: &str, default: &str) -> String {
    conn.query_row("SELECT value FROM settings WHERE key=?1", params![key], |r| r.get::<_, String>(0)).unwrap_or_else(|_| default.to_string())
}
fn set_setting(conn: &Connection, key: &str, value: &str) -> rusqlite::Result<()> {
    conn.execute("INSERT INTO settings(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2", params![key, value])?;
    Ok(())
}
fn free_plan_enabled(c: &Connection) -> bool { get_setting(c, "free_plan_enabled", "0") == "1" }
fn free_plan_window_hours(c: &Connection) -> i64 { get_setting(c, "free_plan_window_hours", "5").parse().unwrap_or(5).clamp(1, 720) }
fn free_plan_quota(c: &Connection) -> i64 { get_setting(c, "free_plan_quota", "0").parse().unwrap_or(0).max(0) }
// 每用户每窗口的免费额度 = 全站基础额度 + 签到赠送的免费额度
fn free_bonus_of(c: &Connection, uid: i64, window_start: i64) -> i64 {
    c.query_row("SELECT COALESCE(amount,0) FROM free_bonus WHERE user_id=?1 AND window_start=?2", params![uid, window_start], |r| r.get(0)).unwrap_or(0)
}
fn free_quota_effective(c: &Connection, uid: i64, window_start: i64) -> i64 { free_plan_quota(c).saturating_add(free_bonus_of(c, uid, window_start)) }
fn free_plan_models(c: &Connection) -> Vec<String> { serde_json::from_str::<Vec<String>>(&get_setting(c, "free_plan_models", "[]")).unwrap_or_default() }
fn free_plan_aliases(c: &Connection) -> std::collections::HashMap<String, String> {
    serde_json::from_str::<std::collections::HashMap<String, String>>(&get_setting(c, "free_plan_aliases", "{}")).unwrap_or_default()
}
// 匿名模型别名：对外 id/name 用别名，调用时再由别名解析回真实模型；免费额度关闭时别名不生效
fn active_free_aliases(c: &Connection) -> std::collections::HashMap<String, String> {
    if free_plan_enabled(c) { free_plan_aliases(c) } else { std::collections::HashMap::new() }
}
fn resolve_free_alias(c: &Connection, name: &str) -> Option<String> {
    active_free_aliases(c).into_iter().find(|(_, a)| a == name).map(|(real, _)| real)
}
fn free_window_start(hours: i64, t: i64) -> i64 { let w = hours.max(1) * 3600; t - t.rem_euclid(w) }
fn mask_name(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    match chars.len() {
        0 => "*".into(),
        1 => "*".into(),
        2 => format!("{}*", chars[0]),
        3 => format!("{}*{}", chars[0], chars[2]),
        _ => format!("{}***{}", chars[0], chars[chars.len()-1]),
    }
}
const CHECKIN_DEFAULT_JSON: &str = r#"{"enabled":false,"bonus":0}"#;
fn checkin_config(conn: &Connection) -> (bool, i64) {
    let raw = get_setting(conn, "checkin_config", CHECKIN_DEFAULT_JSON);
    let parsed = serde_json::from_str::<serde_json::Value>(&raw).unwrap_or(serde_json::Value::Null);
    let enabled = parsed.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
    let bonus = parsed.get("bonus").and_then(|v| v.as_i64()).unwrap_or(0).max(0);
    (enabled, bonus)
}
fn parse_api_urls(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_else(|_| raw.lines().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
}
fn html_escape(s: &str) -> String { s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;") }
const SITE_DEFAULTS: &[(&str, &str)] = &[
    ("site_name", "Rust Gateway"),
    ("hero_title", "一个 Key，接通全部大模型"),
    ("hero_subtitle", "生产级 AI API 中转站：一个入口、一份账单、一套密钥，兼容 OpenAI/ChatGPT 与 Gemini 接口协议，按量计费以美元结算。"),
    ("seo_title", "AI API 中转站｜ChatGPT API · Gemini API · 大模型 API 网关"),
    ("seo_description", "AI API 中转站：一个 Key 统一接入大模型 API，兼容 OpenAI/ChatGPT 与 Gemini 接口协议，支持 DeepSeek、GLM 等模型，按量计费，附带 DSH、CC Switch 配置指南。"),
    ("seo_keywords", "AI API中转站,大模型API中转,ChatGPT API,ChatGPT API中转,ChatGPT AI API,Gemini API,Gemini API中转,Gemini AI API,OpenAI兼容,DeepSeek API,GLM API,AI网关,大模型聚合,DSH配置,CC Switch"),
    ("site_name_en", "Rust Gateway"),
    ("hero_title_en", "One key, every LLM"),
    ("hero_subtitle_en", "A production-ready AI API relay with one endpoint, one bill, and one key. OpenAI/ChatGPT- and Gemini-compatible APIs, metered in USD."),
    ("seo_title_en", "AI API Relay | ChatGPT API · Gemini API · LLM API Gateway"),
    ("seo_description_en", "Production-ready AI API relay with one key for OpenAI/ChatGPT- and Gemini-compatible APIs, DeepSeek and GLM models, metered billing, and DSH / CC Switch setup guides."),
    ("terms_en", "By using this site you agree to these terms."),
    ("download_links", "DSH 官方版|https://www.deepseek.com/download/|DeepSeek 官方下载页（含 DSH 桌面端）\nDSH 社区版|https://github.com/anywhere-labs/dsh-desktop/releases|社区桌面版 GitHub Releases\nCC Switch|https://github.com/farion1231/cc-switch/releases/latest|Claude Code / Codex / Gemini 配置切换"),
    ("download_links_en", "DSH Official|https://www.deepseek.com/download/|DeepSeek official download page (DSH desktop included)\nDSH Community|https://github.com/anywhere-labs/dsh-desktop/releases|Community desktop GitHub Releases\nCC Switch|https://github.com/farion1231/cc-switch/releases/latest|Claude Code / Codex / Gemini profile switcher"),
    ("terms", "使用本站即表示你同意以下条款。\n\n一、账号\n你需要妥善保管账号与 API Key，因泄露造成的损失由账号持有人承担。\n\n二、计费\n所有调用按模型单价以美元计费，费用从账户余额扣除。价格以模型广场展示为准。\n\n三、市场\n玩家市场由上架者提供渠道，平台按约定比例分成并收取服务费；发布内容须合法合规。\n\n四、隐私\n本站不记录请求正文，账单与日志保留 60 天后自动删除。\n\n五、变更\n本站可随时调整条款与价格，重大变更将在公告中通知。"),
    ("api_base_urls", ""),
    ("season_theme", "auto"),
    ("contact_info", ""),
];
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
    let t = now();
    let uid = rdb(state, move |c| {
        let uid: Option<i64> = c.query_row("SELECT user_id FROM sessions WHERE token=?1 AND expires_at>?2", params![token, t], |r| r.get(0)).ok();
        if uid.is_none() { let _ = c.execute("DELETE FROM sessions WHERE token=?1", params![token]); }
        Ok(uid)
    }).await.ok()??;
    let t2 = now();
    let role = db(state, move |c| c.query_row("SELECT role FROM users WHERE id=?1 AND active=1 AND COALESCE(banned_until,0)<=?2", params![uid, t2], |r| r.get::<_, i64>(0)).map_err(|_| notfound("用户不存在"))).await.ok()?;
    Some((uid, role))
}
async fn require_user(state: &AppState, h: &HeaderMap) -> R<i64> { session_user(state, h).await.map(|(u, _)| u).ok_or_else(|| unauth("请先登录")) }
async fn require_admin(state: &AppState, h: &HeaderMap) -> R<i64> {
    match session_user(state, h).await { Some((u, r)) if r == ROLE_ADMIN => Ok(u), _ => Err(unauth("需要管理员权限")) }
}
async fn new_session(state: &AppState, uid: i64) -> String {
    let token = hex_lower(&rand_bytes(32));
    let t = now();
    let exp = t + SESSION_TTL.as_secs() as i64;
    let tok = token.clone();
    let _ = db(state, move |c| {
        c.execute("INSERT INTO sessions(token,user_id,expires_at,created_at) VALUES(?1,?2,?3,?4)", params![tok, uid, exp, t]).map_err(|_| internal("session"))?;
        Ok(())
    }).await;
    token
}

// ---------- DTOs ----------
#[derive(Deserialize)] struct LoginReq { username: String, password: String, #[serde(default)] captcha_id: String, #[serde(default)] captcha_code: String }
#[derive(Deserialize)] struct RegisterReq { username: String, password: String, #[serde(default)] email: String, #[serde(default)] captcha_id: String, #[serde(default)] captcha_code: String, #[serde(default)] agree_terms: bool, #[serde(default)] invite_code: String }
#[derive(Deserialize)] struct ChangePwReq { old_password: String, new_password: String }
#[derive(Deserialize)] struct KeyReq { name: String, #[serde(default)] expired_at: i64, #[serde(default)] quota_limit: i64, #[serde(default)] model_limits: String, #[serde(default)] group_name: String, #[serde(default)] listing_id: i64, #[serde(default)] seller_id: i64, #[serde(default)] max_concurrency: i64, #[serde(default)] rpm_limit: i64 }
#[derive(Deserialize)] struct KeyEditReq { name: String, expired_at: Option<i64>, quota_limit: Option<i64>, model_limits: Option<String>, group_name: Option<String>, listing_id: Option<i64>, seller_id: Option<i64>, max_concurrency: Option<i64>, rpm_limit: Option<i64> }
#[derive(Deserialize)] struct ActiveReq { active: bool }
#[derive(Deserialize)] struct ChannelBatchReq { ids: Vec<i64>, enabled: bool }
#[derive(Deserialize)] struct EnabledReq { enabled: bool }
#[derive(Deserialize)] struct ChannelReq { name: String, provider: String, base_url: String, key: String, models: String, enabled: bool, #[serde(default)] priority: i64, #[serde(default = "dflt_one")] weight: i64, #[serde(default)] tag: String }
#[derive(Deserialize)] struct ChannelEditReq { name: String, #[serde(default)] provider: String, base_url: String, #[serde(default)] key: String, #[serde(default)] models: String, #[serde(default = "dflt_true")] enabled: bool, #[serde(default)] priority: i64, #[serde(default = "dflt_one")] weight: i64, #[serde(default)] tag: String }
#[derive(Deserialize)] struct UserEditReq { #[serde(default)] email: String, role: Option<i64>, #[serde(default)] password: String, #[serde(default)] group_name: String, vip_level: Option<i64> }
#[derive(Deserialize)] struct AnnouncementEditReq { title: String, #[serde(default)] content: String, #[serde(default)] level: String, #[serde(default)] pinned: bool, #[serde(default = "dflt_true")] enabled: bool }
fn dflt_one() -> i64 { 1 }
fn norm_limits(s: &str) -> String {
    let mut v: Vec<String> = s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    v.sort(); v.dedup(); v.join(",")
}
fn token_status(active: i64, expired_at: i64, quota_limit: i64, quota_used: i64, t: i64) -> &'static str {
    if active != 1 { "disabled" } else if expired_at > 0 && expired_at <= t { "expired" } else if quota_limit > 0 && quota_used >= quota_limit { "exhausted" } else { "active" }
}
#[derive(Deserialize)] struct ModelReq { id: String, name: String, #[serde(default)] description: String, #[serde(default)] provider: String, input_price: i64, output_price: i64, #[serde(default = "dflt_currency")] currency: String, #[serde(default)] minor_digits: i64, #[serde(default = "dflt_true")] enabled: bool, #[serde(default)] cache_read_price: i64, #[serde(default)] cache_write_price: i64, #[serde(default)] offpeak_input_price: i64, #[serde(default)] offpeak_output_price: i64, #[serde(default)] offpeak_start: i64, #[serde(default)] offpeak_end: i64, #[serde(default)] cache_write_12h_price: i64, #[serde(default)] enable_groups: Vec<String>, #[serde(default)] tiers: Vec<ModelTier>, #[serde(default)] billing_mode: String, #[serde(default)] per_call_price: i64, #[serde(default)] category: String, #[serde(default = "dflt_discount")] discount: i64 }
fn dflt_currency() -> String { "USD".into() }
fn dflt_true() -> bool { true }
fn dflt_discount() -> i64 { 0 }
fn dflt_market_budget_cap() -> i64 { 5_000_000 }
fn apply_discount(v: i64, d: i64) -> i64 {
    if v <= 0 { return 0; }
    let d = d.clamp(0, 100);
    if d == 0 { v } else if d >= 100 { 0 } else { ((v as i128 * (100 - d) as i128 + 99) / 100) as i64 }
}
fn discount_ok(d: i64) -> bool { (0..=100).contains(&d) }
#[derive(Deserialize)] struct CatalogReq { models: Vec<ModelReq> }
#[derive(Deserialize)] struct TransferReq { to_username: String, amount: i64, note: String }
#[derive(Deserialize)] struct PointsReq { delta: i64, note: String }
#[derive(Deserialize)] struct ListingReq { title: String, base_url: String, key: String, #[serde(default)] models: String, #[serde(default)] price: i64 }
#[derive(Deserialize)] struct AdminUserReq { username: String, email: String, password: String, points: i64, #[serde(default)] group_name: String, vip_level: Option<i64> }
#[derive(Deserialize)] struct GroupReq { name: String, ratio: f64, #[serde(default)] description: String, #[serde(default = "dflt_true")] enabled: bool }
#[derive(Clone, Serialize, Deserialize)] struct ModelTier { name: String, #[serde(default)] max_context: Option<i64>, #[serde(default)] input_price: i64, #[serde(default)] output_price: i64, #[serde(default)] cache_read_price: i64, #[serde(default)] cache_write_price: i64, #[serde(default)] cache_write_12h_price: i64 }
#[derive(Deserialize)] struct BillReq { user_id: i64, model: String, input_tokens: i64, output_tokens: i64, amount: i64, currency: String }
#[derive(Deserialize)] struct ListQuery { limit: Option<i64>, days: Option<i64>, offset: Option<i64>, model: Option<String>, q: Option<String> }
#[derive(Deserialize)] struct LedgerQuery { limit: Option<i64>, offset: Option<i64>, q: Option<String>, kind: Option<String> }
#[derive(Deserialize)] struct PriceAuditQuery { limit: Option<i64>, q: Option<String> }
#[derive(Deserialize)] struct PlayerListQuery { limit: Option<i64>, q: Option<String>, sort: Option<String> }
#[derive(Deserialize)] struct FeaturedReq { listing_id: i64 }
#[derive(Deserialize)] struct RechargeMethodReq { #[serde(default)] id: i64, name: String, #[serde(default)] kind: String, #[serde(default)] url: String, #[serde(default)] description: String, #[serde(default = "dflt_true")] enabled: bool, #[serde(default)] sort: i64 }
#[derive(Deserialize)] struct CheckinConfigReq { #[serde(default)] enabled: bool, #[serde(default)] bonus: i64 }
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
    if answer != code.trim().to_lowercase() { capt.remove(id); return Err(bad("captcha_wrong", "验证码错误")); }
    capt.remove(id);
    Ok(())
}
async fn mark_login_fail(state: &AppState, key: &str) {
    let mut f = state.login_fails.lock().await;
    let e = f.entry(key.to_string()).or_insert((0, now()));
    if now() - e.1 > 600 { *e = (0, now()); }
    e.0 += 1;
    e.1 = now();
}
fn login_fail_count(f: &mut HashMap<String, (i64, i64)>, key: &str, t: i64) -> i64 {
    match f.get(key).copied() {
        Some((cnt, ts)) => { if t - ts > 600 { f.remove(key); 0 } else { cnt } }
        None => 0,
    }
}
async fn login(State(state): State<AppState>, h: HeaderMap, Json(req): Json<LoginReq>) -> R<Json<SessionResp>> {
    ensure_ip_allowed(&state, &h).await?;
    let uname = req.username.trim().to_string();
    if uname.len() > 128 || req.password.len() > 256 { return Err(err(StatusCode::UNAUTHORIZED, "invalid_credentials", "用户名或密码错误")); }
    let ip_login = client_ip(&h);
    let key = uname.to_lowercase();
    let ipkey = format!("ip:{}", ip_login);
    let need_captcha = {
        let mut f = state.login_fails.lock().await;
        let t = now();
        login_fail_count(&mut f, &key, t) >= 3 || login_fail_count(&mut f, &ipkey, t) >= 10
    };
    if need_captcha {
        if req.captcha_id.trim().is_empty() || req.captcha_code.trim().is_empty() {
            return Err(err(StatusCode::UNAUTHORIZED, "captcha_required", "连续登录失败，请输入图形验证码"));
        }
        verify_captcha(&state, &req.captcha_id, &req.captcha_code).await?;
    }
    let lookup = db(&state, move |c| {
        c.query_row("SELECT id,role,username,must_change,password_hash,active,COALESCE(banned_until,0) FROM users WHERE username=?1 COLLATE NOCASE", params![uname], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,String>(2)?, r.get::<_,i64>(3)?, r.get::<_,String>(4)?, r.get::<_,i64>(5)?, r.get::<_,i64>(6)?))).map_err(|_| err(StatusCode::UNAUTHORIZED, "invalid_credentials", "用户名或密码错误"))
    }).await;
    let (uid, role, username, must, hash, active, banned_until) = match lookup {
        Ok(v) => v,
        Err(_) => { mark_login_fail(&state, &key).await; mark_login_fail(&state, &ipkey).await; return Err(err(StatusCode::UNAUTHORIZED, "invalid_credentials", "用户名或密码错误")); }
    };
    if !verify_password(&req.password, &hash) {
        mark_login_fail(&state, &key).await;
        mark_login_fail(&state, &ipkey).await;
        return Err(err(StatusCode::UNAUTHORIZED, "invalid_credentials", "用户名或密码错误"));
    }
    if active != 1 { return Err(err(StatusCode::FORBIDDEN, "account_disabled", "账号已被停用")); }
    if banned_until > now() { return Err(err(StatusCode::FORBIDDEN, "account_banned", "账号已被封禁，请稍后再试")); }
    { let mut f = state.login_fails.lock().await; f.remove(&key); }
    let _ = db(&state, move |c| { c.execute("UPDATE users SET last_active=?1, last_ip=?2 WHERE id=?3", params![now(), ip_login, uid]).map_err(|_| internal("update"))?; Ok(()) }).await;
    let token = new_session(&state, uid).await;
    Ok(Json(SessionResp { token, id: uid, username, role, must_change: must == 1 }))
}
async fn register(State(state): State<AppState>, h: HeaderMap, Json(req): Json<RegisterReq>) -> R<Json<SessionResp>> {
    ensure_ip_allowed(&state, &h).await?;
    if !req.agree_terms { return Err(bad("terms_required", "请先阅读并同意用户条款")); }
    verify_captcha(&state, &req.captcha_id, &req.captcha_code).await?;
    username_ok(&req.username)?;
    password_ok(&req.password, &req.username)?;
    if req.email.len() > 254 { return Err(bad("invalid_email", "邮箱过长")); }
    let invite_raw = req.invite_code.trim().trim_start_matches('#').to_string();
    let invite_id: i64 = if invite_raw.is_empty() { 0 } else {
        invite_raw.parse::<i64>().ok().filter(|v| *v > 0).ok_or_else(|| bad("invalid_invite_code", "邀请码无效：请填写邀请人的用户 ID"))?
    };
    let username = req.username.trim().to_string();
    let uname = username.clone();
    let email = req.email.trim().to_string();
    let reg_ip = client_ip(&h);
    let (uid, bonus) = db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        if invite_id > 0 {
            let inviter = tx.query_row("SELECT active, COALESCE(banned_until,0) FROM users WHERE id=?1", params![invite_id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))).ok();
            match inviter {
                Some((1, b)) if b <= now() => {}
                _ => return Err(bad("invalid_invite_code", "邀请码无效或邀请人不可用")),
            }
        }
        let exists: i64 = tx.query_row("SELECT COUNT(*) FROM users WHERE username=?1 COLLATE NOCASE", params![uname], |r| r.get(0)).unwrap_or(0);
        if exists > 0 { return Err(err(StatusCode::CONFLICT, "user_exists", "用户名已被占用，请更换")); }
        let t = now();
        tx.execute("INSERT INTO users(username,email,password_hash,role,points,must_change,active,created_at,last_active,last_ip,referred_by) VALUES(?1,?2,?3,0,0,0,1,?4,?4,?5,?6)", params![uname, email, hash_password(&req.password), t, reg_ip, invite_id]).map_err(|e| {
            if e.to_string().contains("UNIQUE") { err(StatusCode::CONFLICT, "user_exists", "用户名已被占用，请更换") } else { internal("create user") }
        })?;
        let uid = tx.last_insert_rowid();
        let bonus = meta_get(&tx, "register_bonus");
        if bonus > 0 { add_ledger(&tx, uid, bonus, "register_bonus", "注册奖励", 0)?; }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok((uid, bonus))
    }).await?;
    let _ = bonus;
    let token = new_session(&state, uid).await;
    Ok(Json(SessionResp { token, id: uid, username, role: ROLE_USER, must_change: false }))
}
async fn logout(State(state): State<AppState>, h: HeaderMap) -> Json<Msg> {
    if let Some(t) = bearer(&h) { let _ = db(&state, move |c| { c.execute("DELETE FROM sessions WHERE token=?1", params![t]).map_err(|_| internal("session"))?; Ok(()) }).await; }
    ok_msg("已退出登录")
}
fn held_amount(c: &Connection, uid: i64) -> i64 {
    c.query_row("SELECT COALESCE(SUM(amount),0) FROM holds WHERE user_id=?1", params![uid], |r| r.get(0)).unwrap_or(0)
}
async fn me(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    rdb(&state, move |c| {
        let (username, email, role, points, must, gname, vip, last_ip): (String, String, i64, i64, i64, String, i64, String) = c.query_row("SELECT username,email,role,points,must_change,COALESCE(group_name,'default'),COALESCE(vip_level,0),COALESCE(last_ip,'') FROM users WHERE id=?1", params![uid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))).map_err(|_| notfound("用户不存在"))?;
        let gratio: f64 = c.query_row("SELECT ratio FROM groups WHERE name=?1", params![gname], |r| r.get(0)).unwrap_or(1.0);
        let frozen = held_amount(c, uid);
        Ok(Json(serde_json::json!({"id":uid,"username":username,"email":email,"role":role,"points":points,"frozen":frozen,"total":points+frozen,"must_change":must==1,"group_name":gname,"group_ratio":gratio,"vip_level":vip,"checkin_enabled":checkin_config(c).0,"last_ip":last_ip,"current_ip":client_ip(&h)})))
    }).await
}
async fn change_password(State(state): State<AppState>, h: HeaderMap, Json(req): Json<ChangePwReq>) -> R<Json<Msg>> {
    let uid = require_user(&state, &h).await?;
    let (hash, username) = db(&state, move |c| c.query_row("SELECT password_hash,username FROM users WHERE id=?1", params![uid], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?))).map_err(|_| notfound("用户不存在"))).await?;
    if !verify_password(&req.old_password, &hash) { return Err(bad("wrong_password", "原密码错误")); }
    password_ok(&req.new_password, &username)?;
    if req.new_password == req.old_password { return Err(bad("weak_password", "新密码不能与原密码相同")); }
    let newhash = hash_password(&req.new_password);
    let cur_tok = bearer(&h).unwrap_or_default();
    db(&state, move |c| {
        c.execute("UPDATE users SET password_hash=?1, must_change=0 WHERE id=?2", params![newhash, uid]).map_err(|_| internal("update"))?;
        c.execute("DELETE FROM sessions WHERE user_id=?1 AND token<>?2", params![uid, cur_tok]).map_err(|_| internal("session revoke"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("密码已更新"))
}

// ---------- keys ----------
async fn user_keys(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    rdb(&state, move |c| {
        let t = now();
        let mut stmt = c.prepare("SELECT k.id,k.name,k.prefix,k.active,k.created_at,k.expired_at,k.quota_limit,k.quota_used,k.model_limits,k.last_used_at,COALESCE(k.group_name,'default'),k.listing_id,COALESCE(l.created_at,0),COALESCE(l.model,''),COALESCE(k.max_concurrency,0),COALESCE(k.rpm_limit,0),COALESCE(k.seller_id,0),COALESCE(su.username,''),(SELECT COUNT(*) FROM listings sl WHERE sl.seller_id=k.seller_id AND sl.kind='free' AND sl.status='active' AND sl.expires_at>?2) FROM api_keys k LEFT JOIN listings l ON l.id=k.listing_id LEFT JOIN users su ON su.id=k.seller_id WHERE k.user_id=?1 ORDER BY k.id DESC").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![uid, t], |r| {
            let active: i64 = r.get(3)?; let created: i64 = r.get(4)?;
            let expired_at: i64 = r.get(5)?; let quota_limit: i64 = r.get(6)?; let quota_used: i64 = r.get(7)?;
            let model_limits: String = r.get(8)?; let last_used_at: i64 = r.get(9)?;
            let group_name: String = r.get(10)?; let listing_id: i64 = r.get(11)?;
            let lcreated: i64 = r.get(12)?; let lmodel: String = r.get(13)?;
            let seller_id: i64 = r.get(16)?; let seller_name: String = r.get(17)?;
            let status = token_status(active, expired_at, quota_limit, quota_used, t);
            let code = if listing_id > 0 { format!("F{}-{}", lcreated, listing_id) } else { String::new() };
            Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"name":r.get::<_,String>(1)?,"prefix":r.get::<_,String>(2)?,"active":active==1,"status":status,"created_at":created,"expired_at":expired_at,"quota_limit":quota_limit,"quota_used":quota_used,"model_limits":model_limits,"last_used_at":last_used_at,"group_name":group_name,"listing_id":listing_id,"listing_code":code,"listing_model":lmodel,"seller_id":seller_id,"seller_name":mask_name(&seller_name),"seller_models":r.get::<_,i64>(18)?,"seller_code":if seller_id>0{format!("P{}",seller_id)}else{String::new()},"max_concurrency":r.get::<_,i64>(14)?,"rpm_limit":r.get::<_,i64>(15)?}))
        }).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"total":data.len(),"key_limit":MAX_KEYS_PER_USER})))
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
    let listing_id = req.listing_id;
    let seller_id = req.seller_id;
    if listing_id > 0 && seller_id > 0 { return Err(bad("invalid_scope", "令牌只能绑定一个玩家组合或单个上架，不能同时绑定")); }
    let group_name = req.group_name.trim().to_string();
    let group_name_resp = if group_name.is_empty() {
        let uq = uid;
        rdb(&state, move |c| Ok(c.query_row("SELECT COALESCE(group_name,'default') FROM users WHERE id=?1", params![uq], |r| r.get::<_,String>(0)).unwrap_or_else(|_| "default".into()))).await?
    } else { group_name.clone() };
    let mut quota_limit = quota_limit;
    let mut capped = false;
    if listing_id > 0 || seller_id > 0 {
        let cap = rdb(&state, |c| Ok(market_budget_cap(c))).await.unwrap_or(5_000_000);
        if cap > 0 && (quota_limit == 0 || quota_limit > cap) { quota_limit = cap; capped = true; }
    }
    let (kmaxc, krpm) = (req.max_concurrency, req.rpm_limit);
    let id = db(&state, move |c| {
        let key_count: i64 = c.query_row("SELECT COUNT(*) FROM api_keys WHERE user_id=?1", params![uid], |r| r.get(0)).map_err(|_| internal("count keys"))?;
        if key_count >= MAX_KEYS_PER_USER {
            return Err(err(StatusCode::CONFLICT, "key_limit", format!("每个账户最多 {} 个令牌，请先删除不用的令牌", MAX_KEYS_PER_USER)));
        }
        let gname = if group_name.is_empty() {
            c.query_row("SELECT COALESCE(group_name,'default') FROM users WHERE id=?1", params![uid], |r| r.get::<_,String>(0)).unwrap_or_else(|_| "default".into())
        } else { group_name.clone() };
        let gn: i64 = c.query_row("SELECT COUNT(*) FROM groups WHERE name=?1", params![gname], |r| r.get(0)).unwrap_or(0);
        if gn == 0 { return Err(bad("unknown_group", "分组不存在")); }
        if listing_id > 0 {
            let ok: i64 = c.query_row("SELECT COUNT(*) FROM listings WHERE id=?1 AND kind='free' AND status='active' AND expires_at>?2", params![listing_id, now()], |r| r.get(0)).unwrap_or(0);
            if ok == 0 { return Err(bad("listing_unavailable", "玩家市场上架不存在或已过期")); }
        }
        if seller_id > 0 {
            if !player_market_open(c) { return Err(bad("player_market_closed", "玩家市场已关闭")); }
            let (shop, n): (i64, i64) = c.query_row("SELECT COALESCE(shop_enabled,1),(SELECT COUNT(*) FROM listings WHERE seller_id=?1 AND kind='free' AND status='active' AND expires_at>?2) FROM users WHERE id=?1", params![seller_id, now()], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|_| notfound("玩家不存在"))?;
            if shop != 1 || n == 0 { return Err(bad("seller_unavailable", "玩家组合不存在或已关闭")); }
        }
        c.execute("INSERT INTO api_keys(user_id,name,enc_key,prefix,hash,active,created_at,expired_at,quota_limit,model_limits,group_name,listing_id,seller_id,max_concurrency,rpm_limit) VALUES(?1,?2,?3,?4,?5,1,?6,?7,?8,?9,?10,?11,?12,?13,?14)", params![uid, name, enc, prefix, hash, now(), expired_at, quota_limit, limits_ins, gname, listing_id, seller_id, kmaxc, krpm]).map_err(|_| internal("create key"))?;
        Ok(c.last_insert_rowid())
    }).await?;
    Ok(Json(serde_json::json!({"id":id,"name":req.name.trim(),"prefix":prefix_resp,"secret":secret,"created_at":now(),"expired_at":req.expired_at,"quota_limit":quota_limit,"model_limits":limits,"group_name":group_name_resp,"listing_id":req.listing_id,"seller_id":seller_id,"seller_code":if seller_id>0{format!("P{}",seller_id)}else{String::new()},"capped":capped,"max_concurrency":kmaxc,"rpm_limit":krpm})))
}
async fn user_reveal_key(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    let cipher = state.cipher.clone();
    let enc = db(&state, move |c| c.query_row("SELECT enc_key FROM api_keys WHERE id=?1 AND user_id=?2", params![id, uid], |r| r.get::<_,String>(0)).map_err(|_| notfound("令牌不存在"))).await?;
    let secret = decrypt(&cipher, &enc)?;
    Ok(Json(serde_json::json!({"id":id,"secret":secret})))
}
fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(*b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}
#[derive(Deserialize)] struct CcSwitchReq { #[serde(default)] app: String, #[serde(default)] model: String }
async fn user_ccswitch_link(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<CcSwitchReq>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    let cipher = state.cipher.clone();
    let (enc, key_name) = db(&state, move |c| c.query_row("SELECT enc_key,name FROM api_keys WHERE id=?1 AND user_id=?2", params![id, uid], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?))).map_err(|_| notfound("令牌不存在"))).await?;
    let secret = decrypt(&cipher, &enc)?;
    let app = req.app.trim().to_ascii_lowercase();
    if !["claude", "codex", "gemini"].contains(&app.as_str()) { return Err(bad("invalid_app", "不支持的应用类型")); }
    let (site_name, base_url, enabled_models) = rdb(&state, |c| {
        let urls = parse_api_urls(&get_setting(c, "api_base_urls", ""));
        let mut st = c.prepare("SELECT id FROM models WHERE enabled=1 AND (input_price>0 OR output_price>0 OR per_call_price>0)").map_err(|_| internal("q"))?;
        let ids: Vec<String> = st.query_map([], |r| r.get::<_,String>(0)).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        Ok((get_setting(c, "site_name", "Rust Gateway"), urls.into_iter().next().unwrap_or_default(), ids))
    }).await?;
    let root = if !base_url.is_empty() {
        base_url.trim_end_matches('/').trim_end_matches("/v1").trim_end_matches('/').to_string()
    } else {
        let proto = h.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).filter(|v| *v == "https" || *v == "http").unwrap_or("https");
        let host = h.get("x-forwarded-host").or_else(|| h.get("host")).and_then(|v| v.to_str().ok()).unwrap_or("api.g8.work");
        format!("{}://{}", proto, host)
    };
    let pick = |prefs: &[&str], fallback: &str| -> Option<String> {
        for p in prefs { if enabled_models.iter().any(|m| m == p) { return Some((*p).to_string()); } }
        if enabled_models.iter().any(|m| m == fallback) { return Some(fallback.to_string()); }
        enabled_models.iter().find(|m| !m.starts_with("gpt-image-") && !m.starts_with("gemini-nano-banana")).cloned()
    };
    let mut params: Vec<(&str, String)> = vec![
        ("resource", "provider".to_string()),
        ("app", app.clone()),
        ("name", format!("{} · {}", if site_name.is_empty() { "Rust Gateway" } else { &site_name }, key_name)),
        ("apiKey", secret),
        ("homepage", root.clone()),
    ];
    let (endpoint, api_format, default_model) = match app.as_str() {
        "claude" => {
            let haiku = pick(&["claude-haiku-5.5"], "");
            let sonnet = pick(&["claude-sonnet-5.5"], "");
            let opus = pick(&["claude-opus-5.5"], "");
            let fable = pick(&["claude-fable-5.2"], "");
            if let Some(m) = &haiku { params.push(("haikuModel", m.clone())); }
            if let Some(m) = &sonnet { params.push(("sonnetModel", m.clone())); }
            if let Some(m) = &opus { params.push(("opusModel", m.clone())); }
            if let Some(m) = &fable { params.push(("fableModel", m.clone())); }
            if let Some(m) = req.model.trim().is_empty().then(|| sonnet.clone()).flatten() { params.push(("model", m)); }
            (root.clone(), "anthropic", None)
        }
        "codex" => {
            let m = if !req.model.trim().is_empty() { Some(req.model.trim().to_string()) } else { pick(&["gpt-6.1-sol", "gpt-6.2-sol", "deepseek-v4.1-flash"], "gpt-6.1-sol") };
            if let Some(m) = &m { params.push(("model", m.clone())); }
            (format!("{}/v1", root), "openai_responses", m)
        }
        _ => {
            let m = if !req.model.trim().is_empty() { Some(req.model.trim().to_string()) } else { pick(&["gemini-4-neon", "gemini-4-hydrogen", "gemini-4-helium", "gemini-4-argon", "gemini-4-carbon"], "gemini-4-neon") };
            if let Some(m) = &m { params.push(("model", m.clone())); }
            (root.clone(), "gemini_native", m)
        }
    };
    let _ = default_model;
    params.push(("endpoint", endpoint));
    params.push(("apiFormat", api_format.to_string()));
    let query: Vec<String> = params.iter().map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v))).collect();
    let link = format!("ccswitch://v1/import?{}", query.join("&"));
    Ok(Json(serde_json::json!({"link": link, "app": app})))
}
async fn user_edit_key(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<KeyEditReq>) -> R<Json<Msg>> {
    let uid = require_user(&state, &h).await?;
    if req.name.trim().is_empty() || req.name.len() > 120 { return Err(bad("invalid_key", "令牌名称无效")); }
    if let Some(q) = req.quota_limit { if q < 0 { return Err(bad("invalid_quota", "额度不能为负")); } }
    if let Some(e) = req.expired_at { if e < 0 { return Err(bad("invalid_expiry", "过期时间无效")); } }
    if let Some(mc) = req.max_concurrency { if mc < 0 { return Err(bad("invalid_limit", "并发/RPM 不能为负")); } }
    if let Some(rpm) = req.rpm_limit { if rpm < 0 { return Err(bad("invalid_limit", "并发/RPM 不能为负")); } }
    let name = req.name.trim().to_string();
    let limits_req = req.model_limits.as_deref().map(norm_limits);
    let group_req = req.group_name.as_deref().map(|s| s.trim().to_string());
    let listing_req = req.listing_id;
    let seller_req = req.seller_id;
    if matches!((listing_req, seller_req), (Some(l), Some(s)) if l > 0 && s > 0) { return Err(bad("invalid_scope", "令牌只能绑定一个玩家组合或单个上架，不能同时绑定")); }
    db(&state, move |c| {
        let row = c.query_row("SELECT expired_at,quota_limit,model_limits,COALESCE(listing_id,0),COALESCE(seller_id,0),COALESCE(max_concurrency,0),COALESCE(rpm_limit,0),COALESCE(group_name,'default') FROM api_keys WHERE id=?1 AND user_id=?2", params![id, uid], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,String>(2)?, r.get::<_,i64>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?, r.get::<_,i64>(6)?, r.get::<_,String>(7)?))).map_err(|_| notfound("令牌不存在"))?;
        let (ex_exp, ex_quota, ex_limits, ex_listing, ex_seller, ex_maxc, ex_rpm, ex_group) = row;
        let expired_at = req.expired_at.unwrap_or(ex_exp);
        let mut quota_limit = req.quota_limit.unwrap_or(ex_quota);
        let limits = limits_req.unwrap_or(ex_limits);
        let listing_id = listing_req.unwrap_or(ex_listing);
        let seller_id = seller_req.unwrap_or(ex_seller);
        let kmaxc = req.max_concurrency.unwrap_or(ex_maxc);
        let krpm = req.rpm_limit.unwrap_or(ex_rpm);
        let group_name = group_req.unwrap_or(ex_group);
        if listing_id > 0 && seller_id > 0 { return Err(bad("invalid_scope", "令牌只能绑定一个玩家组合或单个上架，不能同时绑定")); }
        if listing_id > 0 || seller_id > 0 {
            let cap = market_budget_cap(c);
            if cap > 0 && (quota_limit == 0 || quota_limit > cap) { quota_limit = cap; }
        }
        if !group_name.is_empty() {
            let gn: i64 = c.query_row("SELECT COUNT(*) FROM groups WHERE name=?1", params![group_name], |r| r.get(0)).unwrap_or(0);
            if gn == 0 { return Err(bad("unknown_group", "分组不存在")); }
        }
        if listing_id > 0 {
            let ok: i64 = c.query_row("SELECT COUNT(*) FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.id=?1 AND l.kind='free' AND l.status='active' AND l.expires_at>?2 AND COALESCE(u.shop_enabled,1)=1", params![listing_id, now()], |r| r.get(0)).unwrap_or(0);
            if ok == 0 { return Err(bad("listing_unavailable", "玩家市场上架不存在或已过期")); }
        }
        if seller_id > 0 {
            if !player_market_open(c) { return Err(bad("player_market_closed", "玩家市场已关闭")); }
            let (shop, n): (i64, i64) = c.query_row("SELECT COALESCE(shop_enabled,1),(SELECT COUNT(*) FROM listings WHERE seller_id=?1 AND kind='free' AND status='active' AND expires_at>?2) FROM users WHERE id=?1", params![seller_id, now()], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|_| notfound("玩家不存在"))?;
            if shop != 1 || n == 0 { return Err(bad("seller_unavailable", "玩家组合不存在或已关闭")); }
        }
        if group_name.is_empty() {
            c.execute("UPDATE api_keys SET name=?1, expired_at=?2, quota_limit=?3, model_limits=?4, listing_id=?5, seller_id=?6, max_concurrency=?7, rpm_limit=?8 WHERE id=?9 AND user_id=?10", params![name, expired_at, quota_limit, limits, listing_id, seller_id, kmaxc, krpm, id, uid]).map_err(|_| internal("edit key"))?;
        } else {
            c.execute("UPDATE api_keys SET name=?1, expired_at=?2, quota_limit=?3, model_limits=?4, listing_id=?5, seller_id=?6, group_name=?7, max_concurrency=?8, rpm_limit=?9 WHERE id=?10 AND user_id=?11", params![name, expired_at, quota_limit, limits, listing_id, seller_id, group_name, kmaxc, krpm, id, uid]).map_err(|_| internal("edit key"))?;
        }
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
async fn user_points(State(state): State<AppState>, h: HeaderMap, Query(q): Query<LedgerQuery>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    let search = q.q.unwrap_or_default().trim().to_string();
    let kind = q.kind.unwrap_or_default().trim().to_string();
    let offset = q.offset.unwrap_or(0).max(0);
    let req_limit = q.limit;
    rdb(&state, move |c| {
        let (points, shop): (i64, i64) = c.query_row("SELECT points, COALESCE(shop_enabled,1) FROM users WHERE id=?1", params![uid], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|_| notfound("用户"))?;
        if shop != 1 { return Err(err(StatusCode::FORBIDDEN, "shop_disabled", "玩家商店权限已关闭，请联系管理员")); }
        let admin_limit: i64 = c.query_row("SELECT value FROM meta WHERE key='ledger_limit'", [], |r| r.get::<_,String>(0)).ok().and_then(|s| s.parse().ok()).unwrap_or(100).clamp(1, 10_000);
        let limit = req_limit.unwrap_or(admin_limit).clamp(1, admin_limit);
        let total: i64 = c.query_row("SELECT COUNT(*) FROM ledger WHERE user_id=?1 AND (?2='' OR kind=?2) AND (?3='' OR instr(lower(note),lower(?3))>0 OR instr(lower(kind),lower(?3))>0 OR CAST(ref AS TEXT)=?3)", params![uid, kind, search], |r| r.get(0)).unwrap_or(0);
        let mut stmt = c.prepare("SELECT id,delta,balance_after,kind,note,created_at FROM ledger WHERE user_id=?1 AND (?2='' OR kind=?2) AND (?3='' OR instr(lower(note),lower(?3))>0 OR instr(lower(kind),lower(?3))>0 OR CAST(ref AS TEXT)=?3) ORDER BY id DESC LIMIT ?4 OFFSET ?5").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![uid, kind, search, limit, offset], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"delta":r.get::<_,i64>(1)?,"balance_after":r.get::<_,i64>(2)?,"kind":r.get::<_,String>(3)?,"note":r.get::<_,String>(4)?,"created_at":r.get::<_,i64>(5)?}))).map_err(|_| internal("q"))?;
        let ledger: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        let frozen = held_amount(c, uid);
        Ok(Json(serde_json::json!({"points":points,"frozen":frozen,"total":points+frozen,"ledger":ledger,"ledger_total":total,"limit":limit,"admin_limit":admin_limit,"offset":offset})))
    }).await
}
async fn user_referral(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    rdb(&state, move |c| {
        let (referrer_id, referrer_name): (i64, String) = c.query_row("SELECT COALESCE(referred_by,0), COALESCE((SELECT username FROM users r WHERE r.id=users.referred_by),'') FROM users WHERE id=?1", params![uid], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|_| notfound("用户不存在"))?;
        let invited: i64 = c.query_row("SELECT COUNT(*) FROM users WHERE referred_by=?1", params![uid], |r| r.get(0)).unwrap_or(0);
        let earned: i64 = c.query_row("SELECT COALESCE(SUM(delta),0) FROM ledger WHERE user_id=?1 AND kind='referral_reward'", params![uid], |r| r.get(0)).unwrap_or(0);
        let bp = referral_bp(c);
        Ok(Json(serde_json::json!({"code":uid,"reward_pct":bp as f64 / 100.0,"reward_bp":bp,"invited_count":invited,"reward_total":earned,"referrer_id":referrer_id,"referrer_name":referrer_name})))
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
    let delta = req.delta; let note = req.note.clone();
    db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let (username, referred_by): (String, i64) = tx.query_row("SELECT username, COALESCE(referred_by,0) FROM users WHERE id=?1", params![id], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|_| notfound("用户不存在"))?;
        let kind = if delta > 0 { "admin_grant" } else { "admin_deduct" };
        add_ledger(&tx, id, delta, kind, &note, 0)?;
        if delta > 0 && referred_by > 0 && referred_by != id {
            let bp = referral_bp(&tx);
            if bp > 0 {
                let reward = delta.saturating_mul(bp) / 10_000;
                if reward > 0 {
                    let inviter: Option<(String, i64, i64)> = tx.query_row("SELECT username,active,COALESCE(banned_until,0) FROM users WHERE id=?1", params![referred_by], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok();
                    if let Some((_inv_name, active, banned)) = inviter {
                        if active == 1 && banned <= now() {
                            let memo = format!("推广奖励：{} 充值 ${:.2} 的 {:.2}%", username, delta as f64 / 1_000_000.0, bp as f64 / 100.0);
                            add_ledger(&tx, referred_by, reward, "referral_reward", &memo, id)?;
                        }
                    }
                }
            }
        }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("积分已调整"))
}
// ---------- CDK recharge codes ----------
#[derive(Deserialize)] struct CdkCreateReq { amount: i64, #[serde(default)] count: i64, #[serde(default)] note: String, #[serde(default)] expires_at: i64 }
#[derive(Deserialize)] struct CdkRedeemReq { code: String }
fn cdk_code() -> String {
    let raw = hex_lower(&rand_bytes(8)).to_uppercase();
    format!("GW-{}-{}-{}-{}", &raw[0..4], &raw[4..8], &raw[8..12], &raw[12..16])
}
async fn admin_cdk_list(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| {
        let mut st = c.prepare("SELECT c.id,c.code,c.amount,c.note,c.created_at,c.used_by,c.used_at,c.expires_at,COALESCE(u.username,'') FROM redeem_codes c LEFT JOIN users u ON u.id=c.used_by ORDER BY c.id DESC LIMIT 500").map_err(|_| internal("q"))?;
        let now = now();
        let rows = st.query_map([], |r| {
            let used: i64 = r.get(5)?; let exp: i64 = r.get(7)?;
            let status = if used > 0 { "used" } else if exp > 0 && exp <= now { "expired" } else { "unused" };
            Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"code":r.get::<_,String>(1)?,"amount":r.get::<_,i64>(2)?,"note":r.get::<_,String>(3)?,"created_at":r.get::<_,i64>(4)?,"used_by":used,"used_at":r.get::<_,i64>(6)?,"expires_at":exp,"used_by_name":r.get::<_,String>(8)?,"status":status}))
        }).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data})))
    }).await
}
async fn admin_cdk_create(State(state): State<AppState>, h: HeaderMap, Json(req): Json<CdkCreateReq>) -> R<Json<serde_json::Value>> {
    let admin = require_admin(&state, &h).await?;
    if req.amount <= 0 || req.amount > 1_000_000_000_000_000 { return Err(bad("invalid_amount", "充值金额需为正数")); }
    let count = if req.count <= 0 { 1 } else { req.count };
    if count > 100 { return Err(bad("invalid_count", "一次最多生成 100 张兑换码")); }
    if req.note.len() > 200 { return Err(bad("invalid_note", "备注过长")); }
    if req.expires_at > 0 && req.expires_at <= now() { return Err(bad("invalid_expiry", "过期时间需晚于当前时间")); }
    let (amount, note, expires_at) = (req.amount, req.note.trim().to_string(), req.expires_at);
    let codes = db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let mut codes: Vec<String> = Vec::new();
        for _ in 0..count {
            for _try in 0..4 {
                let code = cdk_code();
                let n = tx.execute("INSERT OR IGNORE INTO redeem_codes(code,amount,note,created_by,created_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6)", params![code, amount, note, admin, now(), expires_at]).map_err(|_| internal("cdk create"))?;
                if n > 0 { codes.push(code); break; }
            }
        }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(codes)
    }).await?;
    Ok(Json(serde_json::json!({"codes":codes,"count":codes.len()})))
}
async fn admin_cdk_delete(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let n = db(&state, move |c| {
        let used: Option<i64> = c.query_row("SELECT used_by FROM redeem_codes WHERE id=?1", params![id], |r| r.get(0)).ok();
        match used {
            None => Ok(0usize),
            Some(u) if u > 0 => Err(err(StatusCode::CONFLICT, "cdk_used", "兑换码已使用，不能删除")),
            Some(_) => c.execute("DELETE FROM redeem_codes WHERE id=?1", params![id]).map_err(|_| internal("cdk delete")),
        }
    }).await?;
    if n == 0 { return Err(notfound("兑换码不存在")); }
    Ok(ok_msg("兑换码已删除"))
}
async fn user_cdk_redeem(State(state): State<AppState>, h: HeaderMap, Json(req): Json<CdkRedeemReq>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    let code = req.code.trim().to_uppercase();
    if code.is_empty() || code.len() > 64 { return Err(bad("invalid_code", "兑换码格式无效")); }
    let out = db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let row: Option<(i64, i64, i64, i64)> = tx.query_row("SELECT id,amount,used_by,COALESCE(expires_at,0) FROM redeem_codes WHERE code=?1", params![code], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).ok();
        let (id, amount, used, exp) = row.ok_or_else(|| bad("cdk_not_found", "兑换码不存在"))?;
        if used > 0 { return Err(err(StatusCode::CONFLICT, "cdk_used", "兑换码已使用")); }
        if exp > 0 && exp <= now() { return Err(bad("cdk_expired", "兑换码已过期")); }
        let n = tx.execute("UPDATE redeem_codes SET used_by=?1, used_at=?2 WHERE id=?3 AND used_by=0", params![uid, now(), id]).map_err(|_| internal("cdk use"))?;
        if n == 0 { return Err(err(StatusCode::CONFLICT, "cdk_used", "兑换码已使用")); }
        add_ledger(&tx, uid, amount, "cdk_recharge", "CDK 充值", id)?;
        let (username, referred_by): (String, i64) = tx.query_row("SELECT username,COALESCE(referred_by,0) FROM users WHERE id=?1", params![uid], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|_| notfound("用户不存在"))?;
        if referred_by > 0 && referred_by != uid {
            let bp = referral_bp(&tx);
            if bp > 0 {
                let reward = amount.saturating_mul(bp) / 10_000;
                if reward > 0 {
                    let inviter: Option<(String, i64, i64)> = tx.query_row("SELECT username,active,COALESCE(banned_until,0) FROM users WHERE id=?1", params![referred_by], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok();
                    if let Some((_inv_name, active, banned)) = inviter {
                        if active == 1 && banned <= now() {
                            let memo = format!("推广奖励：{} 充值 ${:.2} 的 {:.2}%", username, amount as f64 / 1_000_000.0, bp as f64 / 100.0);
                            add_ledger(&tx, referred_by, reward, "referral_reward", &memo, uid)?;
                        }
                    }
                }
            }
        }
        tx.commit().map_err(|_| internal("commit"))?;
        let bal: i64 = c.query_row("SELECT points FROM users WHERE id=?1", params![uid], |r| r.get(0)).unwrap_or(0);
        Ok(serde_json::json!({"ok":true,"amount":amount,"points":bal,"message":"充值成功"}))
    }).await?;
    Ok(Json(out))
}

// ---------- recharge methods / daily check-in ----------
async fn recharge_methods_public(State(state): State<AppState>) -> R<Json<serde_json::Value>> {
    rdb(&state, |c| {
        let mut st = c.prepare("SELECT id,name,kind,url,description,sort FROM recharge_methods WHERE enabled=1 ORDER BY sort ASC,id ASC").map_err(|_| internal("q"))?;
        let rows = st.query_map([], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"name":r.get::<_,String>(1)?,"kind":r.get::<_,String>(2)?,"url":r.get::<_,String>(3)?,"description":r.get::<_,String>(4)?,"sort":r.get::<_,i64>(5)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"total":data.len()})))
    }).await
}
async fn admin_recharge_methods(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| {
        let mut st = c.prepare("SELECT id,name,kind,url,description,enabled,sort,created_at FROM recharge_methods ORDER BY sort ASC,id ASC").map_err(|_| internal("q"))?;
        let rows = st.query_map([], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"name":r.get::<_,String>(1)?,"kind":r.get::<_,String>(2)?,"url":r.get::<_,String>(3)?,"description":r.get::<_,String>(4)?,"enabled":r.get::<_,i64>(5)?==1,"sort":r.get::<_,i64>(6)?,"created_at":r.get::<_,i64>(7)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data})))
    }).await
}
fn recharge_url_ok(u: &str) -> bool { u.is_empty() || u.starts_with("https://") || u.starts_with("http://") }
async fn admin_recharge_save(State(state): State<AppState>, h: HeaderMap, Json(req): Json<RechargeMethodReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 80 { return Err(bad("invalid_name", "充值方式名称无效")); }
    if !["payment", "cdk", "link"].contains(&req.kind.as_str()) { return Err(bad("invalid_kind", "充值方式类型无效")); }
    if !recharge_url_ok(req.url.trim()) || req.url.len() > 500 { return Err(bad("invalid_url", "链接需为 http(s) 且不超过 500 字符")); }
    if req.description.len() > 500 { return Err(bad("invalid_description", "说明过长")); }
    if req.sort < 0 || req.sort > 10_000 { return Err(bad("invalid_sort", "排序需在 0–10000")); }
    let (kind, url, desc, enabled, sort) = (req.kind, req.url.trim().to_string(), req.description.trim().to_string(), req.enabled as i64, req.sort);
    db(&state, move |c| {
        if req.id > 0 {
            let n = c.execute("UPDATE recharge_methods SET name=?1,kind=?2,url=?3,description=?4,enabled=?5,sort=?6 WHERE id=?7", params![name, kind, url, desc, enabled, sort, req.id]).map_err(|_| internal("recharge update"))?;
            if n == 0 { return Err(notfound("充值方式不存在")); }
        } else {
            c.execute("INSERT INTO recharge_methods(name,kind,url,description,enabled,sort,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7)", params![name, kind, url, desc, enabled, sort, now()]).map_err(|_| internal("recharge insert"))?;
        }
        Ok(())
    }).await?;
    Ok(ok_msg("充值方式已保存"))
}
async fn admin_recharge_delete(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let n = db(&state, move |c| c.execute("DELETE FROM recharge_methods WHERE id=?1", params![id]).map_err(|_| internal("recharge delete"))).await?;
    if n == 0 { return Err(notfound("充值方式不存在")); }
    Ok(ok_msg("充值方式已删除"))
}
async fn user_checkin_status(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    rdb(&state, move |c| {
        let (points, vip): (i64, i64) = c.query_row("SELECT points,COALESCE(vip_level,0) FROM users WHERE id=?1", params![uid], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|_| notfound("用户不存在"))?;
        let (enabled, bonus) = checkin_config(c);
        let day = now() / 86400;
        let row: Option<(i64, i64)> = c.query_row("SELECT amount,created_at FROM checkin_logs WHERE user_id=?1 AND day=?2", params![uid, day], |r| Ok((r.get(0)?, r.get(1)?))).ok();
        let ws = free_window_start(free_plan_window_hours(c), now());
        let bonus_now = free_bonus_of(c, uid, ws);
        Ok(Json(serde_json::json!({
            "enabled":enabled,"vip_level":vip,"points":points,"bonus":bonus,"free_bonus":bonus_now,
            "window_hours":free_plan_window_hours(c),"reset_at":ws + free_plan_window_hours(c) * 3600,
            "checked_in":row.is_some(),"last_amount":row.map(|x| x.0).unwrap_or(0),"last_at":row.map(|x| x.1).unwrap_or(0)
        })))
    }).await
}
async fn user_checkin(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    let out = db(&state, move |c| {
        let points: i64 = c.query_row("SELECT points FROM users WHERE id=?1", params![uid], |r| r.get(0)).map_err(|_| notfound("用户不存在"))?;
        let (enabled, bonus) = checkin_config(c);
        if !enabled { return Err(bad("checkin_disabled", "签到功能暂未开启")); }
        if bonus <= 0 { return Err(bad("checkin_no_bonus", "签到赠送额度未配置")); }
        let day = now() / 86400;
        let exists: i64 = c.query_row("SELECT COUNT(*) FROM checkin_logs WHERE user_id=?1 AND day=?2", params![uid, day], |r| r.get(0)).unwrap_or(0);
        if exists > 0 { return Err(conflict("今日已签到，明天再来")); }
        let ws = free_window_start(free_plan_window_hours(c), now());
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let n = tx.execute("INSERT OR IGNORE INTO checkin_logs(user_id,day,amount,vip_level,created_at) VALUES(?1,?2,?3,0,?4)", params![uid, day, bonus, now()]).map_err(|_| internal("checkin log"))?;
        if n == 0 { return Err(conflict("今日已签到，明天再来")); }
        tx.execute("INSERT INTO free_bonus(user_id,window_start,amount) VALUES(?1,?2,?3) ON CONFLICT(user_id,window_start) DO UPDATE SET amount=amount+?3", params![uid, ws, bonus]).map_err(|_| internal("checkin bonus"))?;
        tx.commit().map_err(|_| internal("commit"))?;
        let total = free_bonus_of(c, uid, ws);
        Ok(serde_json::json!({"ok":true,"amount":bonus,"points":points,"free_bonus":total,"message":"签到成功，已赠送免费额度"}))
    }).await?;
    Ok(Json(out))
}
async fn admin_checkin_get(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| {
        let (enabled, bonus) = checkin_config(c);
        Ok(Json(serde_json::json!({"enabled":enabled,"bonus":bonus})))
    }).await
}
async fn admin_checkin_save(State(state): State<AppState>, h: HeaderMap, Json(req): Json<CheckinConfigReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if req.bonus < 0 || req.bonus > 100_000_000 { return Err(bad("invalid_bonus", "签到赠送额度需在 0–100 美元")); }
    if req.enabled && req.bonus <= 0 { return Err(bad("invalid_bonus", "开启签到时需设置大于 0 的赠送额度")); }
    let cfg = serde_json::json!({"enabled":req.enabled,"bonus":req.bonus});
    let raw = serde_json::to_string(&cfg).map_err(|_| internal("json"))?;
    db(&state, move |c| { set_setting(c, "checkin_config", &raw).map_err(|_| internal("save checkin"))?; Ok(()) }).await?;
    Ok(ok_msg("签到配置已保存"))
}

// ---------- marketplace: official (buyout) + free (relay channels) ----------
#[derive(Deserialize)] struct FreeListingReq { title: String, base_url: String, key: String, model: String, #[serde(default)] input_price: i64, #[serde(default)] output_price: i64, #[serde(default)] cache_read_price: i64, #[serde(default)] billing_mode: String, #[serde(default)] per_call_price: i64, #[serde(default)] offpeak_input_price: i64, #[serde(default)] offpeak_output_price: i64, #[serde(default)] offpeak_start: i64, #[serde(default)] offpeak_end: i64, #[serde(default = "dflt_discount")] discount: i64 }
#[derive(Deserialize)] struct PricePreviewReq { base_url: String, key: String, model: String }
#[derive(Deserialize)] struct MarketUpstreamReq { base_url: String, key: String }
async fn market_upstream_models(State(state): State<AppState>, h: HeaderMap, Json(req): Json<MarketUpstreamReq>) -> R<Json<serde_json::Value>> {
    let _ = require_user(&state, &h).await?;
    if !(req.base_url.starts_with("https://") || req.base_url.starts_with("http://")) { return Err(bad("invalid_url", "API 地址需为 http(s)")); }
    if req.key.trim().is_empty() { return Err(bad("invalid_key", "请填写 API Key")); }
    ensure_public_upstream(&req.base_url).await?;
    let base = req.base_url.trim().trim_end_matches('/').to_string();
    let key = req.key.trim().to_string();
    let url = format!("{}/models", base);
    let resp = state.http.get(&url).bearer_auth(&key).timeout(Duration::from_secs(20)).send().await.map_err(|e| bad("upstream_unreachable", format!("无法连接上游: {}", e)))?;
    if !resp.status().is_success() { return Err(bad("upstream_error", format!("上游返回 {}", resp.status()))); }
    let body: serde_json::Value = resp.json().await.map_err(|_| bad("upstream_bad_json", "上游响应非 JSON"))?;
    let ids: Vec<String> = body.get("data").and_then(|d| d.as_array()).map(|arr| arr.iter().filter_map(|m| m.get("id").and_then(|i| i.as_str()).map(|s| s.to_string())).filter(|s| model_name_ok(s)).collect()).unwrap_or_default();
    if ids.is_empty() { return Err(bad("upstream_no_models", "上游未返回可用的英文模型名")); }
    let pricing = fetch_upstream_pricing(&state, &base, &key).await.map(|(p, _)| p).unwrap_or_default();
    let pmap: std::collections::HashMap<String, SyncedPrice> = pricing.into_iter().map(|p| (p.name.clone(), p)).collect();
    let models: Vec<serde_json::Value> = ids.iter().map(|id| match pmap.get(id) {
        Some(p) => serde_json::json!({"id":id,"priced":true,"input":p.input,"output":p.output,"cache_read":p.cache_read,"per_call":p.per_call,"billing_mode":p.billing_mode}),
        None => serde_json::json!({"id":id,"priced":false,"input":0,"output":0,"cache_read":0,"per_call":0,"billing_mode":"token"}),
    }).collect();
    let count = models.len();
    Ok(Json(serde_json::json!({"models":models,"count":count})))
}
#[derive(Deserialize)] struct ChannelImportReq { models: Vec<String>, #[serde(default)] replace: bool, #[serde(default)] update_prices: bool, #[serde(default)] price_ratio: f64, #[serde(default)] groups: Vec<String>, #[serde(default)] category: String, #[serde(default)] enable: bool, #[serde(default)] rename: std::collections::HashMap<String, String>, #[serde(default)] priority: i64 }
#[derive(Deserialize)] struct PriceSyncReq { #[serde(default)] ratio: f64, #[serde(default)] dry_run: bool, #[serde(default)] discount: Option<i64> }
#[derive(Deserialize)] struct AnnouncementReq { title: String, content: String, level: String, pinned: bool }

async fn market_official_list(State(state): State<AppState>) -> R<Json<serde_json::Value>> {
    rdb(&state, |c| {
        if !player_market_open(c) { return Err(bad("player_market_closed", "玩家市场已关闭")); }
        let cut = now() - 86400;
        let mut stmt = c.prepare("SELECT l.id,l.title,l.base_url,l.models,l.usage,l.created_at,u.username,COALESCE(h.ok,0),COALESCE(h.n,0) FROM listings l JOIN users u ON u.id=l.seller_id LEFT JOIN (SELECT listing_id,SUM(ok) ok,COUNT(*) n FROM relay_events WHERE created_at>=?1 GROUP BY listing_id) h ON h.listing_id=l.id WHERE l.kind='official' AND l.status='active' ORDER BY l.usage DESC, l.id DESC").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![cut], |r| {
            let ok: i64 = r.get(7)?; let n: i64 = r.get(8)?;
            Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"title":r.get::<_,String>(1)?,"base_url":r.get::<_,String>(2)?,"models":r.get::<_,String>(3)?,"usage":r.get::<_,i64>(4)?,"created_at":r.get::<_,i64>(5)?,"seller":r.get::<_,String>(6)?,"requests_24h":n,"success_rate":if n>0{Some(ok as f64/n as f64)}else{None}}))
        }).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"total":data.len(),"fee_percent":marketplace_fee_pct(c),"metered":true})))
    }).await
}
async fn market_free_list(State(state): State<AppState>) -> R<Json<serde_json::Value>> {
    rdb(&state, |c| {
        if !player_market_open(c) { return Err(bad("player_market_closed", "玩家市场已关闭")); }
        let fee = marketplace_fee_pct(c);
        let cut = now() - 86400;
        let mut stmt = c.prepare("SELECT l.id,l.title,l.base_url,l.model,l.usage,l.expires_at,l.created_at,u.username,COALESCE(l.input_price,0),COALESCE(l.output_price,0),COALESCE(h.ok,0),COALESCE(h.n,0),COALESCE(l.cache_read_price,0),COALESCE(l.billing_mode,'token'),COALESCE(l.per_call_price,0),COALESCE(l.offpeak_input_price,0),COALESCE(l.offpeak_output_price,0),COALESCE(l.offpeak_start,0),COALESCE(l.offpeak_end,0),COALESCE(l.likes,0),COALESCE(l.dislikes,0),COALESCE(u.shop_enabled,1),COALESCE(u.deposit,0),COALESCE(l.discount,0),l.seller_id FROM listings l JOIN users u ON u.id=l.seller_id LEFT JOIN (SELECT listing_id,SUM(ok) ok,COUNT(*) n FROM relay_events WHERE created_at>=?1 GROUP BY listing_id) h ON h.listing_id=l.id WHERE l.kind='free' AND l.status='active' AND l.expires_at>?2 AND COALESCE(u.shop_enabled,1)=1 ORDER BY l.usage DESC, l.id DESC LIMIT ?3").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![cut, now(), FREE_LISTING_CAP], |r| {
            let ok: i64 = r.get(10)?; let n: i64 = r.get(11)?;
            let id: i64 = r.get(0)?; let created: i64 = r.get(6)?;
            let likes: i64 = r.get(19)?; let dislikes: i64 = r.get(20)?; let disc: i64 = r.get(23)?;
            let username: String = r.get(7)?;
            let good = if likes + dislikes > 0 { Some(likes as f64 / (likes + dislikes) as f64) } else { None };
            // 展示给猎户的始终是平台加价后的到手价（= 商家标价 × (100+fee)/100），商家结算仍按标价全额。
            let pw = |v: i64| -> i64 { if v > 0 { ((apply_discount(v, disc) as f64) * (100 + fee) as f64 / 100.0).round() as i64 } else { 0 } };
            Ok(serde_json::json!({
                "id":id,"code":format!("F{}-{}", created, id),"title":r.get::<_,String>(1)?,"base_url":r.get::<_,String>(2)?,"model":r.get::<_,String>(3)?,
                "usage":r.get::<_,i64>(4)?,"expires_at":r.get::<_,i64>(5)?,"created_at":created,"seller":mask_name(&username),"seller_id":r.get::<_,i64>(24)?,
                "input_price":pw(r.get::<_,i64>(8)?),"output_price":pw(r.get::<_,i64>(9)?),"requests_24h":n,"success_rate":if n>0{Some(ok as f64/n as f64)}else{None},
                "cache_read_price":pw(r.get::<_,i64>(12)?),"billing_mode":r.get::<_,String>(13)?,"per_call_price":pw(r.get::<_,i64>(14)?),
                "offpeak_input_price":pw(r.get::<_,i64>(15)?),"offpeak_output_price":pw(r.get::<_,i64>(16)?),"offpeak_start":r.get::<_,i64>(17)?,"offpeak_end":r.get::<_,i64>(18)?,
                "likes":likes,"dislikes":dislikes,"good_rate":good,"shop_enabled":r.get::<_,i64>(21)?==1,"deposit":r.get::<_,i64>(22)?,"discount":r.get::<_,i64>(23)?
            }))
        }).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        let active: i64 = c.query_row("SELECT COUNT(*) FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.kind='free' AND l.status='active' AND l.expires_at>?1 AND COALESCE(u.shop_enabled,1)=1", params![now()], |r| r.get(0)).unwrap_or(0);
        let sellers: i64 = c.query_row("SELECT COUNT(DISTINCT l.seller_id) FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.kind='free' AND l.status='active' AND l.expires_at>?1 AND COALESCE(u.shop_enabled,1)=1", params![now()], |r| r.get(0)).unwrap_or(0);
        Ok(Json(serde_json::json!({"data":data,"total":data.len(),"active":active,"sellers":sellers,"cap":FREE_LISTING_CAP,"seller_cap":FREE_SELLER_CAP,"user_cap":FREE_USER_CAP,"days":FREE_LISTING_DAYS,"min_points":FREE_PUBLISH_MIN_POINTS,"budget_cap":market_budget_cap(c),"metered":true})))
    }).await
}
async fn market_players(State(state): State<AppState>, Query(q): Query<PlayerListQuery>) -> R<Json<serde_json::Value>> {
    let limit = q.limit.unwrap_or(12).clamp(1, 1000);
    let search = q.q.unwrap_or_default().trim().to_string();
    let sort = q.sort.unwrap_or_else(|| "popular".to_string());
    rdb(&state, move |c| {
        if !player_market_open(c) { return Err(bad("player_market_closed", "玩家市场已关闭")); }
        let data = player_bundles_json(c, limit, &search, &sort).map_err(|_| internal("q"))?;
        let active: i64 = c.query_row("SELECT COUNT(*) FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.kind='free' AND l.status='active' AND l.expires_at>?1 AND COALESCE(u.shop_enabled,1)=1", params![now()], |r| r.get(0)).unwrap_or(0);
        let sellers: i64 = c.query_row("SELECT COUNT(DISTINCT l.seller_id) FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.kind='free' AND l.status='active' AND l.expires_at>?1 AND COALESCE(u.shop_enabled,1)=1", params![now()], |r| r.get(0)).unwrap_or(0);
        Ok(Json(serde_json::json!({"data":data,"total":data.len(),"limit":limit,"active":active,"sellers":sellers,"cap":FREE_LISTING_CAP,"seller_cap":FREE_SELLER_CAP,"user_cap":FREE_USER_CAP,"days":FREE_LISTING_DAYS,"min_points":FREE_PUBLISH_MIN_POINTS,"budget_cap":market_budget_cap(c)})))
    }).await
}
async fn market_player_detail(State(state): State<AppState>, Path(id): Path<i64>) -> R<Json<serde_json::Value>> {
    let cutoff = now() - 86400;
    rdb(&state, move |c| {
        if !player_market_open(c) { return Err(bad("player_market_closed", "玩家市场已关闭")); }
        let (username, shop, deposit, featured_raw): (String, i64, i64, i64) = c.query_row("SELECT username,COALESCE(shop_enabled,1),COALESCE(deposit,0),COALESCE(featured_listing_id,0) FROM users WHERE id=?1", params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(|_| notfound("玩家不存在"))?;
        if shop != 1 { return Err(notfound("该玩家暂不可用")); }
        let models = player_models_json(c, id, 0, cutoff).map_err(|_| internal("q"))?;
        if models.is_empty() { return Err(notfound("该玩家暂无可用的组合模型")); }
        let featured_id = if featured_raw > 0 && models.iter().any(|m| m.get("listing_id").and_then(|x| x.as_i64()) == Some(featured_raw)) { featured_raw } else { models.first().and_then(|m| m.get("listing_id")).and_then(|x| x.as_i64()).unwrap_or(0) };
        let featured_model = models.iter().find(|m| m.get("listing_id").and_then(|x| x.as_i64()) == Some(featured_id)).and_then(|m| m.get("model")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let (calls, tokens): (i64, i64) = c.query_row("SELECT (SELECT COUNT(*) FROM relay_events e JOIN listings l ON l.id=e.listing_id WHERE l.seller_id=?1 AND e.created_at>=?2),(SELECT COALESCE(SUM(usage),0) FROM listings WHERE seller_id=?1 AND kind='free')", params![id, now() - 30 * 86400], |r| Ok((r.get(0)?, r.get(1)?))).unwrap_or((0, 0));
        let c24: i64 = c.query_row("SELECT COUNT(*) FROM relay_events e JOIN listings l ON l.id=e.listing_id WHERE l.seller_id=?1 AND e.created_at>=?2", params![id, now() - 86400], |r| r.get(0)).unwrap_or(0);
        let models_count = models.len();
        Ok(Json(serde_json::json!({
            "seller_id":id,"seller":mask_name(&username),"seller_masked":mask_name(&username),
            "shop_enabled":shop==1,"deposit":deposit,"models":models,"models_count":models_count,
            "featured_listing_id":featured_id,"featured_model":featured_model,
            "calls":calls,"calls_24h":c24,"tokens":tokens,"usage":tokens,
            "success_rate":serde_json::Value::Null
        })))
    }).await
}
async fn market_set_featured(State(state): State<AppState>, h: HeaderMap, Json(req): Json<FeaturedReq>) -> R<Json<Msg>> {
    let uid = require_user(&state, &h).await?;
    let lid = req.listing_id;
    db(&state, move |c| {
        if !player_market_open(c) { return Err(bad("player_market_closed", "玩家市场已关闭")); }
        if lid > 0 {
            let n: i64 = c.query_row("SELECT COUNT(*) FROM listings WHERE id=?1 AND seller_id=?2 AND kind='free' AND status='active' AND expires_at>?3", params![lid, uid, now()], |r| r.get(0)).unwrap_or(0);
            if n == 0 { return Err(notfound("只能把自己的有效上架设为代表模型")); }
        }
        c.execute("UPDATE users SET featured_listing_id=?1 WHERE id=?2", params![lid, uid]).map_err(|_| internal("featured"))?;
        Ok(())
    }).await?;
    Ok(ok_msg(if lid > 0 { "代表模型已设置" } else { "代表模型已取消" }))
}
async fn market_free_create(State(state): State<AppState>, h: HeaderMap, Json(req): Json<FreeListingReq>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    {
        let open = rdb(&state, |c| Ok(player_market_open(c))).await?;
        if !open { return Err(bad("player_market_closed", "玩家市场已关闭")); }
    }
    if !(req.base_url.starts_with("https://") || req.base_url.starts_with("http://")) { return Err(bad("invalid_url", "API 地址需为 http(s)")); }
    if req.key.trim().is_empty() { return Err(bad("invalid_key", "请填写 API Key")); }
    ensure_public_upstream(&req.base_url).await?;
    let model = req.model.trim().to_string();
    if !model_name_ok(&model) { return Err(bad("invalid_model", "模型名仅允许英文字母、数字与 . _ - : / @ +，禁止中文与自定义内容")); }
    {
        let up_url = format!("{}/models", req.base_url.trim().trim_end_matches('/'));
        let resp = state.http.get(&up_url).bearer_auth(req.key.trim()).timeout(Duration::from_secs(20)).send().await.map_err(|e| bad("upstream_unreachable", format!("无法连接上游: {}", e)))?;
        if !resp.status().is_success() { return Err(bad("upstream_error", format!("上游返回 {}", resp.status()))); }
        let body: serde_json::Value = resp.json().await.map_err(|_| bad("upstream_bad_json", "上游响应非 JSON"))?;
        let listed = body.get("data").and_then(|d| d.as_array()).map(|arr| arr.iter().filter_map(|m| m.get("id").and_then(|i| i.as_str())).any(|id| id == model)).unwrap_or(false);
        if !listed { return Err(bad("unknown_model", "该模型不在上游 /models 列表中，请先拉取模型后再选择")); }
    }
    if req.input_price < 0 || req.output_price < 0 || req.cache_read_price < 0 || req.per_call_price < 0 || req.offpeak_input_price < 0 || req.offpeak_output_price < 0 { return Err(bad("invalid_price", "价格不能为负")); }
    let bmode = if req.billing_mode.trim().is_empty() { "token".to_string() } else { req.billing_mode.trim().to_string() };
    if bmode != "token" && bmode != "per_call" { return Err(bad("invalid_billing_mode", "计费方式无效")); }
    if bmode == "per_call" && req.per_call_price <= 0 { return Err(bad("price_required", "按次计费需填写单次价格，0 价不能上架")); }
    if bmode == "token" && (req.input_price <= 0 || req.output_price <= 0) { return Err(bad("price_required", "请填写输入与输出价格（美元 / 百万 Token），0 价不能上架")); }
    if !(0..=23).contains(&req.offpeak_start) || !(0..=23).contains(&req.offpeak_end) { return Err(bad("invalid_offpeak", "谷时小时需在 0–23 之间")); }
    if !discount_ok(req.discount) { return Err(bad("invalid_discount", "减免需为 0–100（0=原价，20=减免20%）")); }
    let cipher = state.cipher.clone();
    let enc = encrypt(&cipher, req.key.trim());
    let (title, base_url) = (model.clone(), req.base_url);
    let (ip, op, cr, pc, oi, oo, os, oe) = (req.input_price, req.output_price, req.cache_read_price, req.per_call_price, req.offpeak_input_price, req.offpeak_output_price, req.offpeak_start, req.offpeak_end);
    let id = db(&state, move |c| {
        let (points, shop): (i64, i64) = c.query_row("SELECT points, COALESCE(shop_enabled,1) FROM users WHERE id=?1", params![uid], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|_| notfound("用户"))?;
        if shop != 1 { return Err(err(StatusCode::FORBIDDEN, "shop_disabled", "玩家商店权限已关闭，请联系管理员")); }
        if points < FREE_PUBLISH_MIN_POINTS { return Err(bad("publish_condition", "发布玩家市场需账户余额 ≥ $1")); }
        let active: i64 = c.query_row("SELECT COUNT(*) FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.kind='free' AND l.status='active' AND l.expires_at>?1 AND COALESCE(u.shop_enabled,1)=1", params![now()], |r| r.get(0)).unwrap_or(0);
        if active >= FREE_LISTING_CAP { return Err(conflict("市场上架已达全站上限，请稍后再试")); }
        let mine: i64 = c.query_row("SELECT COUNT(*) FROM listings WHERE seller_id=?1 AND kind='free' AND status='active' AND expires_at>?2", params![uid, now()], |r| r.get(0)).unwrap_or(0);
        if mine >= FREE_USER_CAP { return Err(conflict(format!("每位玩家最多上架 {} 个模型", FREE_USER_CAP))); }
        if mine == 0 {
            let sellers: i64 = c.query_row("SELECT COUNT(DISTINCT l.seller_id) FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.kind='free' AND l.status='active' AND l.expires_at>?1 AND COALESCE(u.shop_enabled,1)=1", params![now()], |r| r.get(0)).unwrap_or(0);
            if sellers >= FREE_SELLER_CAP { return Err(conflict(format!("玩家市场上架玩家已达上限 {} 位", FREE_SELLER_CAP))); }
        }
        let exp = now() + FREE_LISTING_DAYS * 86400;
        c.execute("INSERT INTO listings(seller_id,kind,title,base_url,enc_key,model,usage,status,expires_at,created_at,input_price,output_price,cache_read_price,billing_mode,per_call_price,offpeak_input_price,offpeak_output_price,offpeak_start,offpeak_end,discount) VALUES(?1,'free',?2,?3,?4,?5,0,'active',?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)", params![uid, title, base_url, enc, model, exp, now(), ip, op, cr, bmode, pc, oi, oo, os, oe, req.discount]).map_err(|_| internal("create free"))?;
        Ok(c.last_insert_rowid())
    }).await?;
    Ok(Json(serde_json::json!({"id":id,"code":format!("F{}-{}", now(), id),"expires_days":FREE_LISTING_DAYS})))
}
async fn market_price_preview(State(state): State<AppState>, h: HeaderMap, Json(req): Json<PricePreviewReq>) -> R<Json<serde_json::Value>> {
    let _ = require_user(&state, &h).await?;
    if !(req.base_url.starts_with("https://") || req.base_url.starts_with("http://")) { return Err(bad("invalid_url", "API 地址需为 http(s)")); }
    if req.key.trim().is_empty() { return Err(bad("invalid_key", "请填写 API Key")); }
    ensure_public_upstream(&req.base_url).await?;
    let model = req.model.trim().to_string();
    if model.is_empty() { return Err(bad("missing_model", "请选择模型")); }
    match fetch_upstream_pricing(&state, req.base_url.trim(), req.key.trim()).await {
        Some((prices, _groups)) => {
            match prices.into_iter().find(|p| p.name == model) {
                Some(p) => Ok(Json(serde_json::json!({"found":true,"input":p.input,"output":p.output,"cache_read":p.cache_read,"cache_write":p.cache_write,"cache_write_12h":p.cache_write_12h,"per_call":p.per_call,"billing_mode":p.billing_mode}))),
                None => Ok(Json(serde_json::json!({"found":false,"message":"上游价格表中没有该模型"}))),
            }
        }
        None => Ok(Json(serde_json::json!({"found":false,"message":"上游未提供价格接口"}))),
    }
}
#[derive(Deserialize)] struct VoteReq { vote: i64 }
async fn market_vote(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<VoteReq>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    let v = if req.vote > 0 { 1 } else if req.vote < 0 { -1 } else { 0 };
    db(&state, move |c| {
        let seller: i64 = c.query_row("SELECT seller_id FROM listings WHERE id=?1 AND kind='free' AND status='active'", params![id], |r| r.get(0)).map_err(|_| notfound("上架不存在"))?;
        if seller == uid { return Err(bad("self_vote", "不能给自己的上架投票")); }
        if v == 0 {
            c.execute("DELETE FROM listing_votes WHERE listing_id=?1 AND user_id=?2", params![id, uid]).map_err(|_| internal("vote"))?;
        } else {
            c.execute("INSERT INTO listing_votes(listing_id,user_id,vote,created_at) VALUES(?1,?2,?3,?4) ON CONFLICT(listing_id,user_id) DO UPDATE SET vote=?3, created_at=?4", params![id, uid, v, now()]).map_err(|_| internal("vote"))?;
        }
        let likes: i64 = c.query_row("SELECT COUNT(*) FROM listing_votes WHERE listing_id=?1 AND vote=1", params![id], |r| r.get(0)).unwrap_or(0);
        let dislikes: i64 = c.query_row("SELECT COUNT(*) FROM listing_votes WHERE listing_id=?1 AND vote=-1", params![id], |r| r.get(0)).unwrap_or(0);
        c.execute("UPDATE listings SET likes=?1, dislikes=?2 WHERE id=?3", params![likes, dislikes, id]).map_err(|_| internal("vote count"))?;
        Ok(Json(serde_json::json!({"likes":likes,"dislikes":dislikes,"good_rate":if likes+dislikes>0{Some(likes as f64/(likes+dislikes) as f64)}else{None},"my_vote":v})))
    }).await
}
#[derive(Deserialize)] struct ListingStatusReq { status: String }
#[derive(Deserialize)] struct ListingBatchReq { ids: Vec<i64>, action: String }
async fn admin_listings_batch(State(state): State<AppState>, h: HeaderMap, Json(req): Json<ListingBatchReq>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    if req.ids.is_empty() || req.ids.len() > 1000 { return Err(bad("invalid_ids", "上架列表为空或过多")); }
    let action = req.action.clone();
    if !["remove", "active", "delete"].contains(&action.as_str()) { return Err(bad("invalid_action", "未知批量操作")); }
    let done = db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let mut n = 0usize;
        for id in &req.ids {
            let x = if action == "delete" { tx.execute("DELETE FROM listings WHERE id=?1", params![id]) } else { tx.execute("UPDATE listings SET status=?1 WHERE id=?2", params![if action == "remove" { "removed" } else { "active" }, id]) }.map_err(|_| internal("batch listing"))?;
            if x > 0 { n += 1; }
        }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(n)
    }).await?;
    Ok(Json(serde_json::json!({"ok":true,"done":done})))
}
async fn admin_listing_status(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<ListingStatusReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if req.status != "active" && req.status != "removed" { return Err(bad("invalid_status", "状态无效")); }
    let st = req.status.clone();
    let n = db(&state, move |c| c.execute("UPDATE listings SET status=?1 WHERE id=?2", params![st, id]).map_err(|_| internal("listing status"))).await?;
    if n == 0 { return Err(notfound("上架不存在")); }
    Ok(ok_msg(if req.status == "active" { "上架已恢复" } else { "上架已下架" }))
}
#[derive(Deserialize)] struct ShopReq { #[serde(default)] shop_enabled: bool, #[serde(default)] deposit: i64 }
async fn admin_user_shop(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<ShopReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if req.deposit < 0 { return Err(bad("invalid_deposit", "保证金不能为负")); }
    let n = db(&state, move |c| c.execute("UPDATE users SET shop_enabled=?1, deposit=?2 WHERE id=?3", params![req.shop_enabled as i64, req.deposit, id]).map_err(|_| internal("shop"))).await?;
    if n == 0 { return Err(notfound("用户不存在")); }
    Ok(ok_msg("店铺设置已更新"))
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
        let mut stmt = c.prepare("SELECT id,kind,title,base_url,model,models,price,usage,status,expires_at,created_at,(SELECT COALESCE(featured_listing_id,0) FROM users WHERE id=?1) FROM listings WHERE seller_id=?1 ORDER BY id DESC").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![uid], |r| { let featured: i64 = r.get(11)?; Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"kind":r.get::<_,String>(1)?,"title":r.get::<_,String>(2)?,"base_url":r.get::<_,String>(3)?,"model":r.get::<_,String>(4)?,"models":r.get::<_,String>(5)?,"price":r.get::<_,i64>(6)?,"usage":r.get::<_,i64>(7)?,"status":r.get::<_,String>(8)?,"expires_at":r.get::<_,i64>(9)?,"created_at":r.get::<_,i64>(10)?,"featured":featured==r.get::<_,i64>(0)?}))}).map_err(|_| internal("q"))?;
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
        let mut stmt = c.prepare("SELECT model, (created_at/3600)*3600 AS bucket, COUNT(*), COALESCE(SUM(amount),0), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cached_tokens),0), COALESCE(SUM(cache_write_tokens),0), COALESCE(SUM(cache_write_12h_tokens),0) FROM bills WHERE created_at>=?1 AND created_at<=?2 AND (?3=0 OR user_id=?3) GROUP BY model, bucket ORDER BY bucket, model").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![start, end, uid], |r| {
            let it: i64 = r.get(4)?; let ot: i64 = r.get(5)?; let cached: i64 = r.get(6)?; let cwrite: i64 = r.get(7)?; let cwrite12: i64 = r.get(8)?;
            Ok(serde_json::json!({"model_name":r.get::<_,String>(0)?,"created_at":r.get::<_,i64>(1)?,"count":r.get::<_,i64>(2)?,"quota":r.get::<_,i64>(3)?,"prompt_tokens":it,"completion_tokens":ot,"token_used":it+ot,"cached_tokens":cached,"cache_write_tokens":cwrite,"cache_write_12h_tokens":cwrite12}))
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
        let (n, q_sum, it, ot, cached, cwrite, cwrite12): (i64, i64, i64, i64, i64, i64, i64) = c.query_row("SELECT COUNT(*), COALESCE(SUM(amount),0), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cached_tokens),0), COALESCE(SUM(cache_write_tokens),0), COALESCE(SUM(cache_write_12h_tokens),0) FROM bills WHERE user_id=?1 AND created_at>=?2 AND created_at<=?3", params![uid, start, end], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))).unwrap_or((0, 0, 0, 0, 0, 0, 0));
        Ok(Json(serde_json::json!({"success":true,"data":{"total_count":n,"total_quota":q_sum,"prompt_tokens":it,"completion_tokens":ot,"total_tokens":it+ot,"cached_tokens":cached,"cache_write_tokens":cwrite,"cache_write_12h_tokens":cwrite12,"start_timestamp":start,"end_timestamp":end}})))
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
        let top_users: Vec<_> = us.query_map(params![cut], |r| { let u: String = r.get(0)?; Ok(serde_json::json!({"username":mask_name(&u),"requests":r.get::<_,i64>(1)?,"tokens":r.get::<_,i64>(2)?})) }).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"hours":hours,"period":q.period.unwrap_or_else(|| "today".into()),"top_models":top_models,"top_users":top_users,"cache_included":false})))
    }).await
}

// ---------- relay proxy ----------
#[derive(Clone, Copy)]
struct Usage { prompt: u64, completion: u64, cached: u64, cache_write: u64, cache_write_12h: u64 }
fn parse_usage(v: &serde_json::Value) -> Usage {
    let u = v.get("usage")
        .or_else(|| v.get("response").and_then(|r| r.get("usage")))
        .or_else(|| v.get("message").and_then(|m| m.get("usage")));
    let prompt = u.and_then(|x| x.get("prompt_tokens")).and_then(|x| x.as_u64())
        .or_else(|| u.and_then(|x| x.get("input_tokens")).and_then(|x| x.as_u64()))
        .or_else(|| v.get("usageMetadata").and_then(|x| x.get("promptTokenCount")).and_then(|x| x.as_u64()))
        .unwrap_or(0);
    let completion = u.and_then(|x| x.get("completion_tokens")).and_then(|x| x.as_u64())
        .or_else(|| u.and_then(|x| x.get("output_tokens")).and_then(|x| x.as_u64()))
        .or_else(|| v.get("usageMetadata").and_then(|x| x.get("candidatesTokenCount")).and_then(|x| x.as_u64()))
        .unwrap_or(0);
    let cached = u.and_then(|x| x.get("prompt_tokens_details")).and_then(|d| d.get("cached_tokens")).and_then(|x| x.as_u64())
        .or_else(|| u.and_then(|x| x.get("input_tokens_details")).and_then(|d| d.get("cached_tokens")).and_then(|x| x.as_u64()))
        .or_else(|| u.and_then(|x| x.get("cache_read_input_tokens")).and_then(|x| x.as_u64()))
        .or_else(|| v.get("usageMetadata").and_then(|x| x.get("cachedContentTokenCount")).and_then(|x| x.as_u64()))
        .unwrap_or(0);
    let cw12 = u.and_then(|x| x.get("cache_creation_12h_input_tokens")).and_then(|x| x.as_u64())
        .or_else(|| u.and_then(|x| x.get("cache_creation_12h_tokens")).and_then(|x| x.as_u64()))
        .or_else(|| u.and_then(|x| x.get("cache_creation")).and_then(|x| x.get("ephemeral_1h_input_tokens")).and_then(|x| x.as_u64()))
        .or_else(|| u.and_then(|x| x.get("prompt_tokens_details")).and_then(|d| d.get("cache_creation_12h_tokens")).and_then(|x| x.as_u64())).unwrap_or(0);
    let total_cw = u.and_then(|x| x.get("cache_creation_input_tokens")).and_then(|x| x.as_u64())
        .or_else(|| u.and_then(|x| x.get("cache_creation")).and_then(|x| x.get("ephemeral_5m_input_tokens")).and_then(|x| x.as_u64()))
        .or_else(|| u.and_then(|x| x.get("prompt_tokens_details")).and_then(|d| d.get("cache_creation_tokens")).and_then(|x| x.as_u64())).unwrap_or(0);
    let cache_write = total_cw.saturating_sub(cw12);
    Usage { prompt, completion, cached, cache_write, cache_write_12h: cw12 }
}
struct PriceSet { input: i64, output: i64, cache_read: i64, cache_write: i64, cache_write_12h: i64, off_in: i64, off_out: i64, off_start: i64, off_end: i64 }
fn in_offpeak(hour: i64, start: i64, end: i64) -> bool {
    if start == end || start < 0 || end < 0 || start > 23 || end > 23 { return false; }
    if start < end { hour >= start && hour < end } else { hour >= start || hour < end }
}
fn compute_cost_micro(p: &PriceSet, hour: i64, u: &Usage) -> i64 {
    let off = in_offpeak(hour, p.off_start, p.off_end);
    let ip = if off && p.off_in > 0 { p.off_in } else { p.input };
    let op = if off && p.off_out > 0 { p.off_out } else { p.output };
    let cpr = if p.cache_read > 0 { p.cache_read } else { ip };
    let cpw = if p.cache_write > 0 { p.cache_write } else { ip };
    let cp12 = if p.cache_write_12h > 0 { p.cache_write_12h } else { cpw };
    let cached = u.cached.min(u.prompt);
    let cw12 = u.cache_write_12h.min(u.prompt.saturating_sub(cached));
    let cw = u.cache_write.min(u.prompt.saturating_sub(cached + cw12));
    let normal = u.prompt.saturating_sub(cached + cw + cw12);
    let num = normal as i128 * ip as i128 + cached as i128 * cpr as i128 + cw as i128 * cpw as i128 + cw12 as i128 * cp12 as i128 + u.completion as i128 * op as i128;
    if num <= 0 { return 0; }
    ((num + 999_999) / 1_000_000) as i64
}
fn select_tier(tiers: &[ModelTier], prompt: u64) -> Option<ModelTier> {
    if tiers.is_empty() { return None; }
    let mut ts = tiers.to_vec();
    ts.sort_by_key(|t| t.max_context.unwrap_or(i64::MAX));
    let p = prompt as i64;
    ts.iter().find(|t| t.max_context.map_or(true, |m| p <= m)).cloned().or_else(|| ts.last().cloned())
}
async fn free_plan_covers(state: &AppState, uid: i64, model: &str) -> bool {
    if uid <= 0 { return false; }
    let mq = model.to_string();
    rdb(state, move |c| {
        if !free_plan_enabled(c) { return Ok(false); }
        if !free_plan_models(c).iter().any(|m| m == &mq) { return Ok(false); }
        let ws = free_window_start(free_plan_window_hours(c), now());
        let used: i64 = c.query_row("SELECT COALESCE(used,0) FROM free_usage WHERE user_id=?1 AND window_start=?2", params![uid, ws], |r| r.get(0)).unwrap_or(0);
        Ok(used < free_quota_effective(c, uid, ws))
    }).await.unwrap_or(false)
}
async fn estimate_hold(state: &AppState, model: &str, listing: Option<(i64, i64)>, prompt: u64, max_tokens: u64) -> i64 {
    let mq = model.to_string();
    let lq = listing.map(|l| l.0);
    let vals = rdb(state, move |c| {
        let mrow = c.query_row("SELECT input_price,output_price,cache_read_price,cache_write_price,cache_write_12h_price,offpeak_input_price,offpeak_output_price,offpeak_start,offpeak_end,tiers,billing_mode,per_call_price,COALESCE(discount,0) FROM models WHERE id=?1", params![mq], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?, r.get::<_,i64>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?, r.get::<_,i64>(6)?, r.get::<_,i64>(7)?, r.get::<_,i64>(8)?, r.get::<_,String>(9)?, r.get::<_,String>(10)?, r.get::<_,i64>(11)?, r.get::<_,i64>(12)?))).ok();
        let (mut ip, mut op, mut cpr, mut cpw, mut cp12, off_in, off_out, off_start, off_end, tiers_json, bmode, bper, mut discount) = match mrow { Some(v) => v, None => (0,0,0,0,0,0,0,0,0,"[]".into(),"token".into(),0,100) };
        let mut per_call = if bmode == "per_call" && bper > 0 { bper } else { 0 };
        if per_call == 0 {
            let tiers: Vec<ModelTier> = serde_json::from_str(&tiers_json).unwrap_or_default();
            if let Some(t) = select_tier(&tiers, prompt) {
                ip = t.input_price; op = t.output_price; cpr = t.cache_read_price; cpw = t.cache_write_price; cp12 = t.cache_write_12h_price;
            }
        }
        if let Some(lid) = lq {
            let lrow = c.query_row("SELECT input_price,output_price,cache_read_price,billing_mode,per_call_price,COALESCE(discount,0) FROM listings WHERE id=?1", params![lid], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?, r.get::<_,String>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?))).ok();
            if let Some((lip, lop, lcr, lm, lp, ldisc)) = lrow {
                discount = ldisc;
                if lm == "per_call" && lp > 0 { per_call = lp; }
                else {
                    if lip > 0 { ip = lip; }
                    if lop > 0 { op = lop; }
                    cpr = if lcr > 0 { lcr } else { ip };
                    cpw = ip; cp12 = ip;
                }
            }
        }
        Ok((per_call, ip, op, cpr, cpw, cp12, off_in, off_out, off_start, off_end, discount, marketplace_fee_pct(c)))
    }).await.unwrap_or((0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100, FEE_PERCENT));
    let (per_call, ip, op, cpr, cpw, cp12, off_in, off_out, _os, _oe, discount, fee_pct) = vals;
    let upl = |v: i64| if lq.is_some() { v.saturating_mul(100 + fee_pct) / 100 } else { v };
    if per_call > 0 { return upl(apply_discount(per_call, discount).max(1)); }
    let ps = PriceSet { input: ip, output: op, cache_read: cpr, cache_write: cpw, cache_write_12h: cp12, off_in, off_out, off_start: 0, off_end: 0 };
    let u = Usage { prompt, completion: max_tokens, cached: 0, cache_write: 0, cache_write_12h: 0 };
    upl(apply_discount(compute_cost_micro(&ps, 0, &u), discount).max(1))
}
async fn take_hold(state: &AppState, uid: i64, hold: i64) -> R<(String, i64)> {
    if hold <= 0 { return Ok((String::new(), 0)); }
    let guard: i64 = rdb(state, |c| Ok(meta_get(c, "spend_guard_pct"))).await.unwrap_or(0);
    let guard = if guard <= 0 { 50 } else { guard.clamp(0, 500) };
    let need = hold.saturating_add(hold.saturating_mul(guard) / 100);
    let hid = hex_lower(&rand_bytes(16));
    let h2 = hid.clone();
    db(state, move |c| {
        let bal: i64 = c.query_row("SELECT points FROM users WHERE id=?1", params![uid], |r| r.get(0)).unwrap_or(0);
        if bal < need {
            return Err(err(StatusCode::PAYMENT_REQUIRED, "insufficient_balance", format!("余额不足：本次需预留 ${:.4}，保留 {}% 安全边界后共需 ${:.4}（当前余额 ${:.4}）", hold as f64 / 1_000_000.0, guard, need as f64 / 1_000_000.0, bal as f64 / 1_000_000.0)));
        }
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        tx.execute("UPDATE users SET points=points-?1 WHERE id=?2", params![hold, uid]).map_err(|_| internal("hold"))?;
        tx.execute("INSERT INTO holds(id,user_id,amount,created_at) VALUES(?1,?2,?3,?4)", params![hid, uid, hold, now()]).map_err(|_| internal("hold row"))?;
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await?;
    Ok((h2, hold))
}

async fn settle_usage(state: AppState, uid: i64, key_id: i64, model: String, listing: Option<(i64, i64)>, usage: Usage, status: String, hold_id: String, hold: i64, failure: bool, ttfb_ms: i64, duration_ms: i64) {
    let _ = db(&state, move |c| {
        let hour = (now() % 86400) / 3600;
        let mrow = c.query_row("SELECT input_price,output_price,cache_read_price,cache_write_price,cache_write_12h_price,offpeak_input_price,offpeak_output_price,offpeak_start,offpeak_end,tiers,billing_mode,per_call_price,COALESCE(discount,0) FROM models WHERE id=?1", params![model], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?, r.get::<_,i64>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?, r.get::<_,i64>(6)?, r.get::<_,i64>(7)?, r.get::<_,i64>(8)?, r.get::<_,String>(9)?, r.get::<_,String>(10)?, r.get::<_,i64>(11)?, r.get::<_,i64>(12)?)));
        let (mut ip, mut op, mut cpr, mut cpw, mut cp12, off_in, off_out, off_start, off_end, tiers_json, bmode, bper, mut discount) = match mrow { Ok(v) => v, Err(_) => (0,0,0,0,0,0,0,0,0,"[]".to_string(),"token".into(),0,100) };
        let mut per_call = if bmode == "per_call" && bper > 0 { bper } else { 0 };
        if per_call == 0 {
            let tiers: Vec<ModelTier> = serde_json::from_str(&tiers_json).unwrap_or_default();
            if let Some(t) = select_tier(&tiers, usage.prompt) {
                ip = t.input_price; op = t.output_price; cpr = t.cache_read_price; cpw = t.cache_write_price; cp12 = t.cache_write_12h_price;
            }
        }
        if let Some((lid, _seller)) = listing {
            let lrow = c.query_row("SELECT input_price,output_price,cache_read_price,billing_mode,per_call_price,offpeak_input_price,offpeak_output_price,offpeak_start,offpeak_end,COALESCE(discount,0) FROM listings WHERE id=?1", params![lid], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?, r.get::<_,String>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?, r.get::<_,i64>(6)?, r.get::<_,i64>(7)?, r.get::<_,i64>(8)?, r.get::<_,i64>(9)?))).ok();
            if let Some((lip, lop, lcr, lm, lp, lo_in, lo_out, lo_start, lo_end, ldisc)) = lrow {
                discount = ldisc;
                if lm == "per_call" && lp > 0 { per_call = lp; }
                else {
                    if lip > 0 { ip = lip; }
                    if lop > 0 { op = lop; }
                    cpr = if lcr > 0 { lcr } else { ip };
                    cpw = ip;
                    cp12 = ip;
                    if in_offpeak(hour, lo_start, lo_end) { if lo_in > 0 { ip = lo_in; } if lo_out > 0 { op = lo_out; } }
                }
            }
        }
        let ps = PriceSet { input: ip, output: op, cache_read: cpr, cache_write: cpw, cache_write_12h: cp12, off_in, off_out, off_start, off_end };
        let mut cost = if per_call > 0 { per_call } else { compute_cost_micro(&ps, hour, &usage) };
        if failure {
            let pct: i64 = c.query_row("SELECT value FROM meta WHERE key='failure_fee_pct'", [], |r| r.get::<_,String>(0)).ok().and_then(|s| s.parse().ok()).unwrap_or(20).clamp(0, 100);
            let base = if per_call > 0 { per_call } else { compute_cost_micro(&ps, hour, &Usage { prompt: usage.prompt, completion: 0, cached: 0, cache_write: 0, cache_write_12h: 0 }) };
            cost = apply_discount(base, discount).saturating_mul(pct) / 100;
        } else {
            cost = apply_discount(cost, discount);
        }
        let bal: i64 = c.query_row("SELECT points FROM users WHERE id=?1", params![uid], |r| r.get(0)).unwrap_or(0);
        // 免费额度计划：命中列表且窗口内仍有余量时，本次不扣余额，只累计免费额度用量。
        let mut free_charged = false;
        if listing.is_none() && uid > 0 && free_plan_enabled(c) && free_plan_models(c).iter().any(|m| m == &model) {
            let ws = free_window_start(free_plan_window_hours(c), now());
            let used: i64 = c.query_row("SELECT COALESCE(used,0) FROM free_usage WHERE user_id=?1 AND window_start=?2", params![uid, ws], |r| r.get(0)).unwrap_or(0);
            if used < free_quota_effective(c, uid, ws) {
                free_charged = true;
                let _ = c.execute("INSERT INTO free_usage(user_id,window_start,used) VALUES(?1,?2,?3) ON CONFLICT(user_id,window_start) DO UPDATE SET used=used+?3", params![uid, ws, cost.max(0)]);
            }
        }
        // 玩家市场：用户侧按 (100 + 平台加价)% 结算，商家按标价全额到手；官方模型不加价。默认 15%，可由 meta marketplace_fee_pct 覆盖。
        let fee_pct = marketplace_fee_pct(c);
        let marked = if listing.is_some() { cost.saturating_mul(100 + fee_pct) / 100 } else { cost };
        // The hold is only a reservation, never a cap on the real cost: release it and charge
        // the actual metered amount, bounded by the balance the user will have after release.
        let charge = if free_charged { 0 } else { marked.min(bal.saturating_add(hold).max(0)) };
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        if !hold_id.is_empty() {
            tx.execute("UPDATE users SET points=points+?1 WHERE id=?2", params![hold, uid]).map_err(|_| internal("release hold"))?;
            tx.execute("DELETE FROM holds WHERE id=?1", params![hold_id]).map_err(|_| internal("drop hold"))?;
        }
        if charge > 0 { add_ledger(&tx, uid, -charge, "usage", &format!("调用 {}", model), 0)?; }
        tx.execute("UPDATE api_keys SET quota_used=quota_used+?1, last_used_at=?2 WHERE id=?3", params![charge, now(), key_id]).map_err(|_| internal("key usage"))?;
        if let Some((lid, seller)) = listing {
            let seller_alive: i64 = if seller > 0 { c.query_row("SELECT COUNT(*) FROM users WHERE id=?1", params![seller], |r| r.get(0)).unwrap_or(0) } else { 0 };
            let seller_gets = if seller_alive > 0 { charge * 100 / (100 + fee_pct) } else { 0 };
            if seller_gets > 0 { add_ledger(&tx, seller, seller_gets, "sale", &format!("中转售出 {}", model), lid)?; }
            let plat = meta_get(&tx, "platform_points") + (charge - seller_gets);
            meta_set(&tx, "platform_points", plat).map_err(|_| internal("meta"))?;
            tx.execute("UPDATE listings SET usage=usage+?1 WHERE id=?2", params![(usage.prompt + usage.completion) as i64, lid]).map_err(|_| internal("usage"))?;
        } else {
            let plat = meta_get(&tx, "platform_points") + charge;
            meta_set(&tx, "platform_points", plat).map_err(|_| internal("meta"))?;
        }
        let bill_mode = if per_call > 0 { "per_call" } else { "token" };
        tx.execute("INSERT INTO bills(user_id,model,input_tokens,output_tokens,amount,currency,minor_digits,status,ref,created_at,cached_tokens,cache_write_tokens,cache_write_12h_tokens,ttfb_ms,duration_ms,billing_mode) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
            params![uid, model, usage.prompt as i64, usage.completion as i64, charge, "USD", 0, status, listing.map(|l| l.0).unwrap_or(0), now(), usage.cached as i64, usage.cache_write as i64, usage.cache_write_12h as i64, ttfb_ms, duration_ms, bill_mode]).map_err(|_| internal("bill"))?;
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await;
}
struct StreamGuard { state: AppState, uid: i64, key_id: i64, model: String, listing: Option<(i64, i64)>, channel_id: i64, t_start: Instant, ttfb_ms: i64, usage: Arc<Mutex<Option<Usage>>>, resp_len: Arc<AtomicU64>, prompt_est: u64, done: Arc<AtomicBool>, hold_id: String, hold: i64, _inflight: Option<Arc<InflightGuard>> }
impl Drop for StreamGuard {
    fn drop(&mut self) {
        if self.done.swap(true, Ordering::SeqCst) { return; }
        let u = match *self.usage.lock().unwrap() { Some(v) => v, None => Usage { prompt: self.prompt_est, completion: self.resp_len.load(Ordering::Relaxed) / 4, cached: 0, cache_write: 0, cache_write_12h: 0 } };
        let dur = (self.t_start.elapsed().as_millis() as i64).max(1);
        record_relay(self.state.clone(), self.listing.map(|l| l.0).unwrap_or(0), self.channel_id, self.model.clone(), 0, self.ttfb_ms, dur, u.completion as i64);
        let st = self.state.clone(); let uid = self.uid; let key_id = self.key_id; let model = self.model.clone(); let listing = self.listing;
        let hid = self.hold_id.clone(); let hd = self.hold; let ttfb = self.ttfb_ms;
        tokio::spawn(async move { settle_usage(st, uid, key_id, model, listing, u, "estimated".into(), hid, hd, false, ttfb, dur).await; });
    }
}
async fn proxy_forward(state: AppState, url: String, up_key: String, payload: String, stream: bool, model: String, listing: Option<(i64, i64)>, relay_lid: i64, channel_id: i64, uid: i64, key_id: i64, prompt_est: u64, hold_id: String, hold: i64, inflight: Option<Arc<InflightGuard>>, allow_failover: bool, alias: Option<String>) -> R<Response> {
    let t_start = Instant::now();
    let resp = match state.http.post(&url).bearer_auth(&up_key).header("Content-Type", "application/json").body(payload).timeout(Duration::from_secs(300)).send().await {
        Ok(r) => r,
        Err(e) => {
            let dur = (t_start.elapsed().as_millis() as i64).max(1);
            record_relay(state.clone(), relay_lid, channel_id, model.clone(), 0, dur, dur, 0);
            breaker_note_fail(&state, channel_id);
            if allow_failover { return Err(bad("upstream_unreachable", format!("上游连接失败: {}", e))); }
            let u = Usage { prompt: prompt_est, completion: 0, cached: 0, cache_write: 0, cache_write_12h: 0 };
            settle_usage(state.clone(), uid, key_id, model.clone(), listing, u, "failed".into(), hold_id.clone(), hold, true, dur, dur).await;
            return Err(bad("upstream_unreachable", format!("上游连接失败: {}", e)));
        }
    };
    let up_status = resp.status();
    let ttfb_ms = (t_start.elapsed().as_millis() as i64).max(1);
    if !up_status.is_success() {
        record_relay(state.clone(), relay_lid, channel_id, model.clone(), 0, ttfb_ms, ttfb_ms, 0);
        if is_channel_fault(up_status) { breaker_note_fail(&state, channel_id); }
        let retryable = is_failover_status(up_status);
        let txt = resp.text().await.unwrap_or_default();
        if !(allow_failover && retryable) {
            let u = Usage { prompt: prompt_est, completion: 0, cached: 0, cache_write: 0, cache_write_12h: 0 };
            settle_usage(state.clone(), uid, key_id, model.clone(), listing, u, "failed".into(), hold_id.clone(), hold, true, ttfb_ms, ttfb_ms).await;
        }
        let code: &'static str = if retryable { "upstream_error" } else { "upstream_rejected" };
        return Err(err(StatusCode::BAD_GATEWAY, code, format!("上游返回 {}: {}", up_status, txt.chars().take(300).collect::<String>())));
    }
    breaker_note_ok(&state, channel_id);
    if !stream {
        let v: serde_json::Value = match resp.json().await {
            Ok(v) => v,
            Err(_) => {
                let u = Usage { prompt: prompt_est, completion: 0, cached: 0, cache_write: 0, cache_write_12h: 0 };
                let dur = (t_start.elapsed().as_millis() as i64).max(1);
                settle_usage(state.clone(), uid, key_id, model.clone(), listing, u, "failed".into(), hold_id.clone(), hold, true, ttfb_ms, dur).await;
                return Err(bad("upstream_bad_json", "上游响应非 JSON"));
            }
        };
        let mut u = parse_usage(&v);
        if u.prompt == 0 && u.completion == 0 { u.prompt = prompt_est; }
        let dur = (t_start.elapsed().as_millis() as i64).max(1);
        record_relay(state.clone(), relay_lid, channel_id, model.clone(), 1, ttfb_ms, dur, u.completion as i64);
        let st2 = state.clone(); let m2 = model.clone(); let l2 = listing;
        tokio::spawn(async move { settle_usage(st2, uid, key_id, m2, l2, u, "ok".into(), hold_id, hold, false, ttfb_ms, dur).await; });
        let mut v = v;
        if let Some(a) = &alias { if v.get("model").is_some() { v["model"] = serde_json::Value::String(a.clone()); } }
        return Ok(Json(v).into_response());
    }
    let usage = Arc::new(Mutex::new(None::<Usage>));
    let resp_len = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let guard = StreamGuard { state: state.clone(), uid, key_id, model: model.clone(), listing, channel_id, t_start, ttfb_ms, usage: usage.clone(), resp_len: resp_len.clone(), prompt_est, done: done.clone(), hold_id: hold_id.clone(), hold, _inflight: inflight };
    let st = state.clone(); let srec = state.clone(); let m = model.clone(); let mrec = model.clone(); let l = listing;
    let inner = resp.bytes_stream().map(move |chunk| {
        let mut out: Option<axum::body::Bytes> = None;
        if let Ok(b) = &chunk {
            resp_len.fetch_add(b.len() as u64, Ordering::Relaxed);
            let text = String::from_utf8_lossy(b);
            if let Some(a) = &alias {
                let masked = mask_model_fields(&text, a);
                if masked != text { out = Some(axum::body::Bytes::from(masked)); }
            }
            for line in text.lines() {
                if let Some(data) = line.strip_prefix("data:") {
                    let data = data.trim();
                    if data == "[DONE]" {
                        if !done.swap(true, Ordering::SeqCst) {
                            let u = usage.lock().unwrap().unwrap_or(Usage { prompt: prompt_est, completion: resp_len.load(Ordering::Relaxed) / 4, cached: 0, cache_write: 0, cache_write_12h: 0 });
                            let dur = (t_start.elapsed().as_millis() as i64).max(1);
                            record_relay(srec.clone(), relay_lid, channel_id, mrec.clone(), 1, ttfb_ms, dur, u.completion as i64);
                            let st = st.clone(); let m = m.clone(); let l = l; let hid = hold_id.clone();
                            tokio::spawn(async move { settle_usage(st, uid, key_id, m, l, u, "ok".into(), hid, hold, false, ttfb_ms, dur).await; });
                        }
                    } else if data.contains("\"usage\"") {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(data) {
                            if v.get("usage").is_some() { *usage.lock().unwrap() = Some(parse_usage(&v)); }
                        }
                    }
                }
            }
        }
        match out { Some(b) => Ok(b), None => chunk }
    });
    let out = async_stream::stream! {
        let mut pin = std::pin::pin!(inner);
        while let Some(c) = pin.next().await { yield c; }
        drop(guard);
    };
    Ok(Response::builder().status(200).header("Content-Type", "text/event-stream").header("Cache-Control", "no-cache").body(axum::body::Body::from_stream(out)).unwrap())
}
struct InflightGuard { map: Arc<tokio::sync::Mutex<HashMap<i64, usize>>>, key: i64 }
impl Drop for InflightGuard {
    fn drop(&mut self) {
        let map = self.map.clone();
        let key = self.key;
        tokio::spawn(async move {
            let mut m = map.lock().await;
            if let Some(v) = m.get_mut(&key) { *v = v.saturating_sub(1); if *v == 0 { m.remove(&key); } }
        });
    }
}
fn client_ip(h: &HeaderMap) -> String {
    if let Some(v) = h.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = v.split(',').next() { let s = first.trim(); if !s.is_empty() { return s.to_string(); } }
    }
    if let Some(v) = h.get("x-real-ip").and_then(|v| v.to_str().ok()) { if !v.trim().is_empty() { return v.trim().to_string(); } }
    String::new()
}
async fn ip_banned_until(state: &AppState, ip: &str) -> Option<i64> {
    if ip.is_empty() { return None; }
    let ipq = ip.to_string();
    let until: i64 = rdb(state, move |c| Ok(c.query_row("SELECT until FROM ip_bans WHERE ip=?1", params![ipq], |r| r.get(0)).unwrap_or(0))).await.ok()?;
    if until > now() { Some(until) } else { None }
}
async fn ensure_ip_allowed(state: &AppState, h: &HeaderMap) -> R<()> {
    let ip = client_ip(h);
    if let Some(until) = ip_banned_until(state, &ip).await {
        return Err(err(StatusCode::FORBIDDEN, "ip_banned", format!("IP 已被封禁至 {}", until)));
    }
    Ok(())
}
fn proxy_trusted(ip: IpAddr) -> bool {
    let cfg = env::var("GATEWAY_TRUST_PROXY").unwrap_or_else(|_| "loopback".into());
    for tok in cfg.split(',') {
        match tok.trim() {
            "all" | "*" => return true,
            "loopback" => { if ip.is_loopback() { return true; } }
            "private" => {
                let ok = match ip { IpAddr::V4(v) => v.is_private() || v.is_loopback(), IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00, };
                if ok { return true; }
            }
            s => { if let Ok(x) = s.parse::<IpAddr>() { if x == ip { return true; } } }
            _ => {}
        }
    }
    false
}
fn add_sec_headers(h: &mut HeaderMap) {
    let ins = |h: &mut HeaderMap, k: &'static str, v: &'static str| { if let Ok(name) = axum::http::HeaderName::from_bytes(k.as_bytes()) { let val = axum::http::HeaderValue::from_static(v); h.insert(name, val); } };
    ins(h, "x-content-type-options", "nosniff");
    ins(h, "x-frame-options", "DENY");
    ins(h, "referrer-policy", "no-referrer");
    ins(h, "strict-transport-security", "max-age=31536000");
    ins(h, "permissions-policy", "camera=(), microphone=(), geolocation=()");
    // 处理函数可对特殊资源（如历史 SVG Logo）设置更严格的 CSP；全局中间件不覆盖它。
    if !h.contains_key("content-security-policy") {
        ins(h, "content-security-policy", "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
    }
}
async fn ip_ban_mw(State(state): State<AppState>, mut req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    // Direct connections use the socket peer; forwarded headers are trusted only from configured proxies.
    if let Some(ci) = req.extensions().get::<axum::extract::ConnectInfo<SocketAddr>>().cloned() {
        let pip = ci.0.ip();
        if !proxy_trusted(pip) {
            req.headers_mut().remove("x-forwarded-for");
            req.headers_mut().remove("x-real-ip");
            if let Ok(val) = axum::http::HeaderValue::from_str(&pip.to_string()) { req.headers_mut().insert("x-real-ip", val); }
        } else if client_ip(req.headers()).is_empty() {
            if let Ok(val) = axum::http::HeaderValue::from_str(&pip.to_string()) { req.headers_mut().insert("x-real-ip", val); }
        }
    }
    let path = req.uri().path().to_string();
    if path != "/healthz" && !path.starts_with("/admin/ip-bans") && !path.starts_with("/internal/") {
        let ip = client_ip(req.headers());
        if let Some(until) = ip_banned_until(&state, &ip).await {
            let mut resp = (StatusCode::FORBIDDEN, Json(serde_json::json!({"error":{"code":"ip_banned","message":format!("IP 已被封禁至 {}", until)}}))).into_response();
            add_sec_headers(resp.headers_mut());
            return resp;
        }
    }
    let mut resp = next.run(req).await;
    add_sec_headers(resp.headers_mut());
    resp
}
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 { let h = Sha256::digest(key); k[..32].copy_from_slice(&h); } else { k[..key.len()].copy_from_slice(key); }
    let mut ipad = [0x36u8; 64]; let mut opad = [0x5cu8; 64];
    for i in 0..64 { ipad[i] ^= k[i]; opad[i] ^= k[i]; }
    let mut inner = Sha256::new(); inner.update(ipad); inner.update(msg);
    let ih = inner.finalize();
    let mut outer = Sha256::new(); outer.update(opad); outer.update(&ih);
    let out = outer.finalize(); let mut a = [0u8; 32]; a.copy_from_slice(&out); a
}
fn peer_sign(secret: &str, method: &str, path: &str, ts: i64, nonce: &str, body: &str) -> String {
    let msg = format!("{}\n{}\n{}\n{}\n{}", method.to_uppercase(), path, ts, nonce, body);
    hex_lower(&hmac_sha256(secret.as_bytes(), msg.as_bytes()))
}
async fn get_server_key(state: &AppState) -> R<String> {
    let cipher = state.cipher.clone();
    db(state, move |c| {
        let enc = get_setting(c, "server_key_enc", "");
        if !enc.is_empty() {
            if let Ok(k) = decrypt(&cipher, &enc) { if k.len() >= 32 { return Ok(k); } }
        }
        let k = hex_lower(&rand_bytes(32));
        let e = encrypt(&cipher, &k);
        set_setting(c, "server_key_enc", &e).map_err(|_| internal("server key"))?;
        Ok(k)
    }).await
}
async fn allow_transfer_enabled(state: &AppState) -> R<bool> {
    rdb(state, |c| Ok(get_setting(c, "allow_transfer", "0") == "1")).await
}
#[derive(Debug)]
enum PeerErr { Net(String), Http(u16, String) }
impl PeerErr {
    fn message(&self) -> String {
        match self { PeerErr::Net(e) => format!("peer network error: {}", e), PeerErr::Http(c, m) => format!("peer returned {}: {}", c, m.chars().take(160).collect::<String>()) }
    }
}
fn peer_err_to_app(e: PeerErr) -> AppError {
    match e { PeerErr::Http(404, _) => err(StatusCode::NOT_FOUND, "peer_user_not_found", "目标服务器用户不存在"), PeerErr::Http(c, _) if c == 401 || c == 403 => err(StatusCode::BAD_GATEWAY, "peer_auth_failed", "互通密钥或服务器名称不匹配"), _ => bad("peer_unreachable", e.message()) }
}
async fn peer_call(state: &AppState, peer: &str, method: &str, path: &str, body: &serde_json::Value) -> Result<serde_json::Value, PeerErr> {
    let pq = peer.to_string();
    let row: Option<(String, String, i64)> = rdb(state, move |c| Ok(c.query_row("SELECT base_url,enc_secret,COALESCE(enabled,1) FROM peers WHERE name=?1", params![pq], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,i64>(2)?))).ok())).await.map_err(|e| PeerErr::Net(e.msg))?;
    let (base, enc, enabled) = row.ok_or_else(|| PeerErr::Net("peer not found".into()))?;
    if enabled != 1 { return Err(PeerErr::Net("peer disabled".into())); }
    let secret = decrypt(&state.cipher, &enc).map_err(|_| PeerErr::Net("peer secret cannot be decrypted".into()))?;
    let self_name: String = rdb(state, |c| { let n = get_setting(c, "peer_name", ""); Ok(if n.trim().is_empty() { "server".to_string() } else { n }) }).await.map_err(|e| PeerErr::Net(e.msg))?;
    let ts = now(); let nonce = hex_lower(&rand_bytes(16)); let body_str = body.to_string();
    let sig = peer_sign(&secret, method, path, ts, &nonce, &body_str);
    let url = format!("{}{}", base.trim_end_matches('/'), path);
    let req = if method.eq_ignore_ascii_case("GET") { state.http.get(&url) } else { state.http.post(&url).header("Content-Type", "application/json").body(body_str) };
    let resp = req.header("X-Peer-Id", &self_name).header("X-Peer-Ts", ts.to_string()).header("X-Peer-Nonce", &nonce).header("X-Peer-Sig", &sig).timeout(Duration::from_secs(20)).send().await.map_err(|e| PeerErr::Net(e.to_string()))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    if (200..300).contains(&status) { serde_json::from_str(&text).map_err(|_| PeerErr::Net("peer returned non-JSON".into())) } else { Err(PeerErr::Http(status, text)) }
}
async fn verify_peer_req(state: &AppState, h: &HeaderMap, method: &str, path: &str, body: &str) -> R<String> {
    let g = |name: &str| h.get(name).and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_string();
    let pid = g("x-peer-id"); let ts: i64 = g("x-peer-ts").parse().unwrap_or(0); let nonce = g("x-peer-nonce"); let sig = g("x-peer-sig");
    if pid.is_empty() || ts == 0 || nonce.is_empty() || sig.is_empty() { return Err(unauth("缺少互通认证头")); }
    if pid.len() > 64 || !pid.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) { return Err(unauth("互通服务器标识无效")); }
    let nowi = now();
    if (nowi - ts).abs() > 300 { return Err(unauth("互通请求已过期")); }
    let inbound = rdb(state, |c| Ok(get_setting(c, "allow_inbound", "0") == "1")).await?;
    if !inbound { return Err(err(StatusCode::FORBIDDEN, "peer_inbound_disabled", "本服务器未允许其他服务器接入")); }
    let secret = get_server_key(state).await?;
    let expect = peer_sign(&secret, method, path, ts, &nonce, body);
    if !ct_eq(expect.as_bytes(), sig.as_bytes()) { return Err(unauth("互通签名校验失败")); }
    let n2 = nonce.clone();
    db(state, move |c| {
        let _ = c.execute("DELETE FROM peer_nonces WHERE created_at < ?1", params![nowi - 600]);
        let n = c.execute("INSERT OR IGNORE INTO peer_nonces(nonce,created_at) VALUES(?1,?2)", params![n2, nowi]).map_err(|_| internal("nonce"))?;
        if n == 0 { return Err(unauth("重复的互通请求")); }
        Ok(())
    }).await?;
    Ok(pid)
}
async fn internal_peer_ping(State(state): State<AppState>, h: HeaderMap, body: axum::body::Bytes) -> R<Json<serde_json::Value>> {
    let raw = String::from_utf8_lossy(&body).to_string();
    let _ = verify_peer_req(&state, &h, "POST", "/internal/peer/ping", &raw).await?;
    Ok(Json(serde_json::json!({"ok":true,"service":"rust-api-gateway","time":now()})))
}
#[derive(Deserialize)] struct PeerResolveReq { uid: i64 }
async fn internal_peer_resolve(State(state): State<AppState>, h: HeaderMap, body: axum::body::Bytes) -> R<Json<serde_json::Value>> {
    let raw = String::from_utf8_lossy(&body).to_string();
    let _ = verify_peer_req(&state, &h, "POST", "/internal/peer/resolve", &raw).await?;
    if !allow_transfer_enabled(&state).await? { return Err(err(StatusCode::FORBIDDEN, "transfer_disabled", "本服务器未开启跨服转账")); }
    let req: PeerResolveReq = serde_json::from_str(&raw).map_err(|_| bad("bad_json", "请求体非 JSON"))?;
    let nowi = now();
    let urow: Option<(String, i64, i64)> = rdb(&state, move |c| Ok(c.query_row("SELECT username,active,COALESCE(banned_until,0) FROM users WHERE id=?1", params![req.uid], |r| Ok((r.get::<_,String>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?))).ok())).await?;
    let (username, active, banned) = urow.ok_or_else(|| notfound("目标用户不存在"))?;
    if active != 1 || banned > nowi { return Err(bad("user_unavailable", "目标用户不可用")); }
    Ok(Json(serde_json::json!({"uid":req.uid,"masked":mask_name(&username),"username":mask_name(&username),"exists":true})))
}
#[derive(Deserialize)] struct PeerCreditReq { txid: String, to_uid: i64, amount: i64, #[serde(default)] note: String }
async fn internal_peer_credit(State(state): State<AppState>, h: HeaderMap, body: axum::body::Bytes) -> R<Json<serde_json::Value>> {
    let raw = String::from_utf8_lossy(&body).to_string();
    let from_peer = verify_peer_req(&state, &h, "POST", "/internal/peer/credit", &raw).await?;
    let req: PeerCreditReq = serde_json::from_str(&raw).map_err(|_| bad("bad_json", "请求体非 JSON"))?;
    if req.txid.len() < 16 || req.txid.len() > 100 || !req.txid.chars().all(|c| c.is_ascii_alphanumeric()) { return Err(bad("invalid_txid", "交易号无效")); }
    if req.amount <= 0 || req.amount > 1_000_000_000_000 { return Err(bad("invalid_amount", "金额无效")); }
    {
        let tq = req.txid.clone();
        let already: i64 = rdb(&state, move |c| Ok(c.query_row("SELECT COUNT(*) FROM peer_inbox WHERE txid=?1", params![tq], |r| r.get(0)).unwrap_or(0))).await?;
        if already > 0 { return Ok(Json(serde_json::json!({"ok":true,"duplicate":true}))); }
    }
    if !allow_transfer_enabled(&state).await? { return Err(err(StatusCode::FORBIDDEN, "transfer_disabled", "本服务器未开启跨服转账")); }
    let txid = req.txid.clone(); let to_uid = req.to_uid; let amount = req.amount; let note = req.note.chars().take(120).collect::<String>();
    let peer = from_peer.clone();
    let res = db(&state, move |c| {
        let exists: i64 = c.query_row("SELECT COUNT(*) FROM peer_inbox WHERE txid=?1", params![txid], |r| r.get(0)).unwrap_or(0);
        if exists > 0 { return Ok((true, false)); }
        let urow: Option<(i64, i64)> = c.query_row("SELECT active,COALESCE(banned_until,0) FROM users WHERE id=?1", params![to_uid], |r| Ok((r.get(0)?, r.get(1)?))).ok();
        let (active, banned) = urow.ok_or_else(|| notfound("目标用户不存在"))?;
        if active != 1 || banned > now() { return Err(bad("user_unavailable", "目标用户不可用")); }
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let memo = if note.trim().is_empty() { format!("跨服转入 · {}", peer) } else { format!("跨服转入 · {} · {}", peer, note.trim()) };
        add_ledger(&tx, to_uid, amount, "transfer_in", &memo, 0)?;
        tx.execute("INSERT INTO peer_inbox(txid,from_peer,to_uid,amount,note,created_at) VALUES(?1,?2,?3,?4,?5,?6)", params![req.txid, peer, to_uid, amount, note, now()]).map_err(|_| internal("peer inbox"))?;
        tx.commit().map_err(|_| internal("commit"))?;
        Ok((true, true))
    }).await?;
    Ok(Json(serde_json::json!({"ok":true,"duplicate":!res.1})))
}
#[derive(Deserialize)] struct PeerStatusReq { txid: String }
async fn internal_peer_status(State(state): State<AppState>, h: HeaderMap, body: axum::body::Bytes) -> R<Json<serde_json::Value>> {
    let raw = String::from_utf8_lossy(&body).to_string();
    let _ = verify_peer_req(&state, &h, "POST", "/internal/peer/status", &raw).await?;
    let req: PeerStatusReq = serde_json::from_str(&raw).map_err(|_| bad("bad_json", "请求体非 JSON"))?;
    let txid = req.txid.clone();
    let credited: i64 = rdb(&state, move |c| Ok(c.query_row("SELECT COUNT(*) FROM peer_inbox WHERE txid=?1", params![txid], |r| r.get(0)).unwrap_or(0))).await?;
    Ok(Json(serde_json::json!({"ok":true,"credited":credited>0})))
}

async fn acquire_limits(state: &AppState, key_id: i64, kc: i64, kr: i64, ip: &str) -> R<Option<InflightGuard>> {
    let (dc, dr, di) = rdb(state, |c| Ok((meta_get(c, "default_key_concurrency"), meta_get(c, "default_key_rpm"), meta_get(c, "default_ip_rpm")))).await.unwrap_or((0, 0, 0));
    let conc = if kc > 0 { kc } else { dc };
    let rpm = if kr > 0 { kr } else { dr };
    if rpm > 0 {
        let mut m = state.rpm.lock().await;
        if m.len() > 100_000 { m.retain(|_, (ts, _)| now() - *ts < 120); }
        let e = m.entry(key_id).or_insert((now(), 0));
        if now() - e.0 >= 60 { *e = (now(), 0); }
        if e.1 >= rpm { return Err(err(StatusCode::TOO_MANY_REQUESTS, "rate_limited", format!("令牌每分钟请求上限 {}，请稍后再试", rpm))); }
        e.1 += 1;
    }
    if di > 0 && !ip.is_empty() {
        let mut m = state.ip_rpm.lock().await;
        if m.len() > 100_000 { m.retain(|_, (ts, _)| now() - *ts < 120); }
        let e = m.entry(ip.to_string()).or_insert((now(), 0));
        if now() - e.0 >= 60 { *e = (now(), 0); }
        if e.1 >= di { return Err(err(StatusCode::TOO_MANY_REQUESTS, "ip_rate_limited", format!("IP 每分钟请求上限 {}，请稍后再试", di))); }
        e.1 += 1;
    }
    if conc > 0 {
        let mut m = state.inflight.lock().await;
        let c = *m.get(&key_id).unwrap_or(&0);
        if c >= conc as usize { return Err(err(StatusCode::TOO_MANY_REQUESTS, "concurrency_limit", format!("令牌并发上限 {}，请稍后再试", conc))); }
        m.insert(key_id, c + 1);
        return Ok(Some(InflightGuard { map: state.inflight.clone(), key: key_id }));
    }
    Ok(None)
}

async fn proxy_chat(State(state): State<AppState>, h: HeaderMap, body: axum::body::Bytes) -> R<Response> {
    ensure_ip_allowed(&state, &h).await?;
    let secret = bearer(&h).ok_or_else(|| unauth("缺少 API Key"))?;
    let hash = sha256_hex(secret.as_bytes());
    let kmeta = rdb(&state, move |c| {
        c.query_row("SELECT id,user_id,active,expired_at,quota_limit,quota_used,model_limits,COALESCE(group_name,'default'),listing_id,COALESCE(max_concurrency,0),COALESCE(rpm_limit,0),COALESCE(seller_id,0) FROM api_keys WHERE hash=?1", params![hash], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?, r.get::<_,i64>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?, r.get::<_,String>(6)?, r.get::<_,String>(7)?, r.get::<_,i64>(8)?, r.get::<_,i64>(9)?, r.get::<_,i64>(10)?, r.get::<_,i64>(11)?)))
            .map_err(|_| unauth("API Key 无效"))
    }).await?;
    let (key_id, uid, kactive, expired_at, quota_limit, quota_used, model_limits, kgroup, klisting, kmaxc, krpm, kseller) = kmeta;
    if kactive != 1 { return Err(err(StatusCode::FORBIDDEN, "token_disabled", "令牌已暂停")); }
    if expired_at > 0 && expired_at <= now() { return Err(err(StatusCode::UNAUTHORIZED, "token_expired", "令牌已过期")); }
    if quota_limit > 0 && quota_used >= quota_limit { return Err(err(StatusCode::FORBIDDEN, "token_exhausted", "令牌额度已用尽")); }
    let (uactive, ubanned): (i64, i64) = rdb(&state, move |c| Ok(c.query_row("SELECT active, COALESCE(banned_until,0) FROM users WHERE id=?1", params![uid], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?))).unwrap_or((0, 0)))).await?;
    if uactive != 1 { return Err(err(StatusCode::FORBIDDEN, "account_disabled", "账户已停用")); }
    if ubanned > now() { return Err(err(StatusCode::FORBIDDEN, "account_banned", "账号已被封禁")); }
    {
        let ipc = client_ip(&h);
        let _ = db(&state, move |c| { c.execute("UPDATE users SET last_ip=?1 WHERE id=?2", params![ipc, uid]).map_err(|_| internal("last ip"))?; Ok(()) }).await;
    }
    let mut req: serde_json::Value = serde_json::from_slice(&body).map_err(|_| bad("bad_json", "请求体非 JSON"))?;
    let mut model = req.get("model").and_then(|m| m.as_str()).unwrap_or("").to_string();
    if model.is_empty() { return Err(bad("missing_model", "缺少 model 字段")); }
    let req_model = model.clone();
    // 匿名模型：请求里用别名，内部解析回真实模型；响应里再改回别名
    let mut alias: Option<String> = None;
    {
        let mq = model.clone();
        if let Some(real) = rdb(&state, move |c| Ok(resolve_free_alias(c, &mq))).await? {
            if real != model {
                alias = Some(model.clone());
                if let Some(obj) = req.as_object_mut() { obj.insert("model".into(), serde_json::json!(real.clone())); }
                model = real;
            }
        }
    }
    if !model_limits.is_empty() {
        let allowed: Vec<&str> = model_limits.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
        if !allowed.iter().any(|m| *m == model || *m == req_model) { return Err(err(StatusCode::FORBIDDEN, "model_not_allowed", "该令牌不允许调用此模型")); }
    }
    let (menabled, eg_json) = if kseller > 0 {
        // A player-bundle key is scoped by the seller's listings, not the official catalog.
        (1, "[]".to_string())
    } else {
        let mq = model.clone();
        let mrow = rdb(&state, move |c| Ok(c.query_row("SELECT enabled, COALESCE(enable_groups,'[]') FROM models WHERE id=?1", params![mq], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,String>(1)?))).ok())).await?;
        match mrow {
            Some(v) => v,
            None => {
                // A model can be sold by a community listing without being in the official catalog.
                let mq2 = model.clone();
                let listed: i64 = rdb(&state, move |c| Ok(c.query_row("SELECT COUNT(*) FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.kind='free' AND l.status='active' AND l.expires_at>?1 AND l.model=?2 AND COALESCE(u.shop_enabled,1)=1", params![now(), mq2], |r| r.get(0)).unwrap_or(0))).await?;
                if listed == 0 { return Err(notfound("模型不可用：模型不在目录中")); }
                (1, "[]".to_string())
            }
        }
    };
    if menabled != 1 { return Err(notfound("模型已暂停")); }
    let egs: Vec<String> = serde_json::from_str(&eg_json).unwrap_or_default();
    if !egs.is_empty() && !egs.iter().any(|g| g == &kgroup) { return Err(err(StatusCode::FORBIDDEN, "group_not_allowed", "当前令牌分组不可用该模型")); }
    let stream = req.get("stream").and_then(|s| s.as_bool()).unwrap_or(false);
    let prompt_est = (req.get("messages").map(|m| m.to_string().len()).unwrap_or(0) / 4) as u64;
    let cipher = state.cipher.clone();
    let ip = client_ip(&h);
    let inflight = acquire_limits(&state, key_id, kmaxc, krpm, &ip).await?;
    if kseller > 0 {
        let (seller, mq) = (kseller, model.clone());
        let lrow = rdb(&state, move |c| Ok(c.query_row("SELECT l.id,l.seller_id,l.model,l.base_url,l.enc_key,l.kind,l.status,l.expires_at FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.seller_id=?1 AND l.kind='free' AND l.status='active' AND l.expires_at>?2 AND l.model=?3 AND COALESCE(u.shop_enabled,1)=1 ORDER BY l.usage DESC, l.id DESC LIMIT 1", params![seller, now(), mq], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,String>(2)?, r.get::<_,String>(3)?, r.get::<_,String>(4)?, r.get::<_,String>(5)?, r.get::<_,String>(6)?, r.get::<_,i64>(7)?))).ok())).await?;
        let (lid, seller, lmodel, lurl, lek, lkind, lstatus, lexp) = lrow.ok_or_else(|| err(StatusCode::FORBIDDEN, "model_not_in_bundle", "该玩家组合中没有这个模型"))?;
        if lkind != "free" || lstatus != "active" || lexp <= now() { return Err(err(StatusCode::FORBIDDEN, "listing_unavailable", "玩家组合中的上架已过期或下架")); }
        if model != lmodel { return Err(err(StatusCode::FORBIDDEN, "model_mismatch", format!("该玩家组合中的模型为 {}", lmodel))); }
        let up_key = decrypt(&cipher, &lek)?;
        let url = format!("{}/chat/completions", lurl.trim_end_matches('/'));
        let max_tokens = req.get("max_tokens").or_else(|| req.get("max_completion_tokens")).and_then(|x| x.as_u64()).unwrap_or(1024).clamp(1, 8192);
        let hold_amt = estimate_hold(&state, &model, Some((lid, seller)), prompt_est, max_tokens).await;
        let (hold_id, hold) = take_hold(&state, uid, hold_amt).await?;
        let mut req2 = req.clone();
        if stream { if let Some(obj) = req2.as_object_mut() { let so = obj.entry("stream_options").or_insert_with(|| serde_json::json!({})); if let Some(o) = so.as_object_mut() { o.insert("include_usage".into(), serde_json::json!(true)); } } }
        return proxy_forward(state, url, up_key, req2.to_string(), stream, model, Some((lid, seller)), lid, 0, uid, key_id, prompt_est, hold_id, hold, inflight.map(Arc::new), false, alias).await;
    }
    if klisting > 0 {
        let lq = klisting;
        let lrow = rdb(&state, move |c| Ok(c.query_row("SELECT l.id,l.seller_id,l.model,l.base_url,l.enc_key,l.kind,l.status,l.expires_at FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.id=?1 AND COALESCE(u.shop_enabled,1)=1", params![lq], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,String>(2)?, r.get::<_,String>(3)?, r.get::<_,String>(4)?, r.get::<_,String>(5)?, r.get::<_,String>(6)?, r.get::<_,i64>(7)?))).ok())).await?;
        let (lid, seller, lmodel, lurl, lek, lkind, lstatus, lexp) = lrow.ok_or_else(|| err(StatusCode::FORBIDDEN, "listing_unavailable", "令牌绑定的玩家上架不可用"))?;
        if lkind != "free" || lstatus != "active" || lexp <= now() { return Err(err(StatusCode::FORBIDDEN, "listing_unavailable", "令牌绑定的玩家上架已过期或下架")); }
        if model != lmodel { return Err(err(StatusCode::FORBIDDEN, "model_mismatch", format!("该令牌绑定上架模型为 {}", lmodel))); }
        let up_key = decrypt(&cipher, &lek)?;
        let path = "/chat/completions";
        let url = format!("{}{}", lurl.trim_end_matches('/'), path);
        let max_tokens = req.get("max_tokens").or_else(|| req.get("max_completion_tokens")).and_then(|x| x.as_u64()).unwrap_or(1024).clamp(1, 8192);
        let hold_amt = estimate_hold(&state, &model, Some((lid, seller)), prompt_est, max_tokens).await;
        let (hold_id, hold) = take_hold(&state, uid, hold_amt).await?;
        let mut req2 = req.clone();
        if stream { if let Some(obj) = req2.as_object_mut() { let so = obj.entry("stream_options").or_insert_with(|| serde_json::json!({})); if let Some(o) = so.as_object_mut() { o.insert("include_usage".into(), serde_json::json!(true)); } } }
        return proxy_forward(state, url, up_key, req2.to_string(), stream, model, Some((lid, seller)), lid, 0, uid, key_id, prompt_est, hold_id, hold, inflight.map(Arc::new), false, alias).await;
    }
    let inflight = inflight.map(Arc::new);
    let targets = route_model(&state, &model, 0, 0, &kgroup).await?;
    let max_tokens = req.get("max_tokens").or_else(|| req.get("max_completion_tokens")).and_then(|x| x.as_u64()).unwrap_or(1024).clamp(1, 8192);
    let first_listing = targets.first().and_then(|t| t.listing);
    let hold_amt = if free_plan_covers(&state, uid, &model).await { 0 } else { estimate_hold(&state, &model, first_listing, prompt_est, max_tokens).await };
    let (hold_id, hold) = take_hold(&state, uid, hold_amt).await?;
    let mut req2 = req.clone();
    if stream {
        if let Some(obj) = req2.as_object_mut() {
            let so = obj.entry("stream_options").or_insert_with(|| serde_json::json!({}));
            if let Some(o) = so.as_object_mut() { o.insert("include_usage".into(), serde_json::json!(true)); }
        }
    }
    let payload_base = req2.to_string();
    let mut last_err: Option<AppError> = None;
    for (idx, tgt) in targets.iter().enumerate() {
        let up_key = decrypt(&cipher, &tgt.enc_key)?;
        let payload = if tgt.upstream_model == model { payload_base.clone() } else { rewrite_json_model(&payload_base, &tgt.upstream_model) };
        let url = format!("{}/chat/completions", tgt.base_url.trim_end_matches('/'));
        let has_more = idx + 1 < targets.len();
        match proxy_forward(state.clone(), url, up_key, payload, stream, model.clone(), tgt.listing, tgt.listing.map(|l| l.0).unwrap_or(0), tgt.channel_id, uid, key_id, prompt_est, hold_id.clone(), hold, inflight.clone(), has_more, alias.clone()).await {
            Ok(r) => return Ok(r),
            Err(e) => {
                let retryable = e.code == "upstream_unreachable" || e.code == "upstream_error";
                if has_more && retryable { last_err = Some(e); continue; }
                return Err(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| bad("upstream_unreachable", "无可用上游")))

}

fn api_key_from_request(h: &HeaderMap, uri: &axum::http::Uri) -> Option<String> {
    if let Some(v) = bearer(h) { return Some(v); }
    for name in ["x-api-key", "x-goog-api-key"] {
        if let Some(v) = h.get(name).and_then(|v| v.to_str().ok()) { if !v.trim().is_empty() { return Some(v.trim().to_string()); } }
    }
    if let Some(q) = uri.query() {
        for kv in q.split('&') {
            if let Some(v) = kv.strip_prefix("key=") { if !v.is_empty() { return Some(v.to_string()); } }
        }
    }
    None
}
// 把 JSON 文本里所有 "model":"..." / "modelVersion":"..." 的字符串值替换成别名（流式分片用）
fn mask_model_fields(text: &str, alias: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let mut found: Option<(usize, &'static str)> = None;
        for key in ["\"model\":\"", "\"modelVersion\":\""] {
            if let Some(i) = rest.find(key) {
                if found.map(|(j, _)| i < j).unwrap_or(true) { found = Some((i, key)); }
            }
        }
        let (i, key) = match found { Some(x) => x, None => break };
        let after = &rest[i + key.len()..];
        let j = match after.find('"') { Some(j) => j, None => break };
        out.push_str(&rest[..i]);
        out.push_str(key);
        out.push_str(alias);
        out.push('"');
        rest = &after[j + 1..];
    }
    out.push_str(rest);
    out
}
fn rewrite_json_model(payload: &str, upstream_model: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(payload) {
        Ok(mut v) if v.get("model").is_some() => { v["model"] = serde_json::Value::String(upstream_model.to_string()); serde_json::to_string(&v).unwrap_or_else(|_| payload.to_string()) }
        _ => payload.to_string(),
    }
}
fn multipart_model(body: &[u8], ct: &str) -> String {
    let _ = ct;
    let text = String::from_utf8_lossy(body);
    let needle = "name=\"model\"";
    if let Some(pos) = text.find(needle) {
        let rest = &text[pos + needle.len()..];
        if let Some(p) = rest.find("\r\n\r\n") {
            let val = &rest[p + 4..];
            return val.split("\r\n").next().unwrap_or("").trim().to_string();
        }
    }
    String::new()
}
#[derive(Clone)]
struct RouteTarget { base_url: String, enc_key: String, listing: Option<(i64, i64)>, channel_id: i64, upstream_model: String }
async fn route_model(state: &AppState, model: &str, klisting: i64, kseller: i64, kgroup: &str) -> R<Vec<RouteTarget>> {
    if kseller > 0 {
        let (seller, mq) = (kseller, model.to_string());
        let lrow = rdb(state, move |c| Ok(c.query_row("SELECT l.id,l.seller_id,l.model,l.base_url,l.enc_key,l.kind,l.status,l.expires_at FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.seller_id=?1 AND l.kind='free' AND l.status='active' AND l.expires_at>?2 AND l.model=?3 AND COALESCE(u.shop_enabled,1)=1 ORDER BY l.usage DESC, l.id DESC LIMIT 1", params![seller, now(), mq], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,String>(2)?, r.get::<_,String>(3)?, r.get::<_,String>(4)?, r.get::<_,String>(5)?, r.get::<_,String>(6)?, r.get::<_,i64>(7)?))).ok())).await?;
        let (lid, seller, lmodel, lurl, lek, lkind, lstatus, lexp) = lrow.ok_or_else(|| err(StatusCode::FORBIDDEN, "model_not_in_bundle", "该玩家组合中没有这个模型"))?;
        if lkind != "free" || lstatus != "active" || lexp <= now() { return Err(err(StatusCode::FORBIDDEN, "listing_unavailable", "玩家组合中的上架已过期或下架")); }
        if model != lmodel { return Err(err(StatusCode::FORBIDDEN, "model_mismatch", format!("该玩家组合中的模型为 {}", lmodel))); }
        return Ok(vec![RouteTarget { base_url: lurl, enc_key: lek, listing: Some((lid, seller)), channel_id: 0, upstream_model: model.to_string() }]);
    }
    if klisting > 0 {
        let lq = klisting;
        let lrow = rdb(state, move |c| Ok(c.query_row("SELECT l.id,l.seller_id,l.model,l.base_url,l.enc_key,l.kind,l.status,l.expires_at FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.id=?1 AND COALESCE(u.shop_enabled,1)=1", params![lq], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,String>(2)?, r.get::<_,String>(3)?, r.get::<_,String>(4)?, r.get::<_,String>(5)?, r.get::<_,String>(6)?, r.get::<_,i64>(7)?))).ok())).await?;
        let (lid, seller, lmodel, lurl, lek, lkind, lstatus, lexp) = lrow.ok_or_else(|| err(StatusCode::FORBIDDEN, "listing_unavailable", "令牌绑定的玩家上架不可用"))?;
        if lkind != "free" || lstatus != "active" || lexp <= now() { return Err(err(StatusCode::FORBIDDEN, "listing_unavailable", "令牌绑定的玩家上架已过期或下架")); }
        if model != lmodel { return Err(err(StatusCode::FORBIDDEN, "model_mismatch", format!("该令牌绑定上架模型为 {}", lmodel))); }
        return Ok(vec![RouteTarget { base_url: lurl, enc_key: lek, listing: Some((lid, seller)), channel_id: 0, upstream_model: model.to_string() }]);
    }
    let mq = model.to_string();
    let mrow = rdb(state, move |c| Ok(c.query_row("SELECT enabled, COALESCE(enable_groups,'[]') FROM models WHERE id=?1", params![mq], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,String>(1)?))).ok())).await?;
    let (menabled, eg_json) = match mrow {
        Some(v) => v,
        None => {
            let mq2 = model.to_string();
            let listed: i64 = rdb(state, move |c| Ok(c.query_row("SELECT COUNT(*) FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.kind='free' AND l.status='active' AND l.expires_at>?1 AND l.model=?2 AND COALESCE(u.shop_enabled,1)=1", params![now(), mq2], |r| r.get(0)).unwrap_or(0))).await?;
            if listed == 0 { return Err(notfound("模型不可用：模型不在目录中")); }
            (1, "[]".to_string())
        }
    };
    if menabled != 1 { return Err(notfound("模型已暂停")); }
    let egs: Vec<String> = serde_json::from_str(&eg_json).unwrap_or_default();
    if !egs.is_empty() && !egs.iter().any(|g| g == kgroup) { return Err(err(StatusCode::FORBIDDEN, "group_not_allowed", "当前令牌分组不可用该模型")); }
    let model_for_route = model.to_string();
    let cands: Vec<RouteTarget> = rdb(state, move |c| {
        let mut out: Vec<RouteTarget> = Vec::new();
        if let Ok(mut st) = c.prepare("SELECT c.id,c.base_url,c.enc_key,b.upstream_model FROM model_bindings b JOIN channels c ON c.id=b.channel_id WHERE b.model_id=?1 AND b.enabled=1 AND c.enabled=1 ORDER BY b.priority DESC, c.priority DESC, c.id ASC") {
            if let Ok(rows) = st.query_map(params![model_for_route], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,String>(1)?, r.get::<_,String>(2)?, r.get::<_,String>(3)?))) {
                for (cid, bu, ek, up) in rows.flatten() { out.push(RouteTarget { base_url: bu, enc_key: ek, listing: None, channel_id: cid, upstream_model: up }); }
            }
        }
        if let Ok(mut off) = c.prepare("SELECT id,base_url,enc_key,models FROM listings WHERE kind='official' AND status='active' ORDER BY usage DESC") {
            if let Ok(rows) = off.query_map([], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,String>(1)?, r.get::<_,String>(2)?, r.get::<_,String>(3)?))) {
                for (lid, bu, ek, ms) in rows.flatten() {
                    let list: Vec<String> = serde_json::from_str(&ms).unwrap_or_default();
                    if list.iter().any(|m| m == &model_for_route) { out.push(RouteTarget { base_url: bu, enc_key: ek, listing: Some((lid, 0)), channel_id: 0, upstream_model: model_for_route.clone() }); }
                }
            }
        }
        if let Ok((bu, ek, lid, seller)) = c.query_row("SELECT l.base_url,l.enc_key,l.id,l.seller_id FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.kind='free' AND l.status='active' AND l.expires_at>?1 AND l.model=?2 AND COALESCE(u.shop_enabled,1)=1 ORDER BY l.usage DESC LIMIT 1", params![now(), model_for_route], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,i64>(2)?, r.get::<_,i64>(3)?))) {
            out.push(RouteTarget { base_url: bu, enc_key: ek, listing: Some((lid, seller)), channel_id: 0, upstream_model: model_for_route.clone() });
        }
        Ok(out)
    }).await?;
    if cands.is_empty() { return Err(notfound("模型不可用：无官方渠道或市场上架")); }
    let available: Vec<RouteTarget> = cands.iter().filter(|t| breaker_available(state, t.channel_id)).cloned().collect();
    if available.is_empty() { return Ok(cands); }
    Ok(available)
}
async fn proxy_generic(State(state): State<AppState>, req: axum::extract::Request) -> R<Response> {
    let (parts, body) = req.into_parts();
    let h = parts.headers;
    let method = parts.method;
    let uri = parts.uri;
    let raw_path = uri.path().to_string();
    // 根路径别名（/messages、/responses、/images/generations、/models）统一归一到 /v1 前缀再转发
    let path = if raw_path.starts_with("/v1/") || raw_path.starts_with("/v1beta/") || raw_path == "/v1" || raw_path == "/v1beta" { raw_path.clone() } else if raw_path.starts_with("/messages") || raw_path.starts_with("/responses") || raw_path.starts_with("/images/") || raw_path.starts_with("/models") { format!("/v1{}", raw_path) } else { raw_path.clone() };
    let query = uri.query().unwrap_or("").to_string();
    if method == axum::http::Method::GET && path == "/v1beta/models" {
        let data = rdb(&state, |c| {
            let aliases = active_free_aliases(c);
            let mut st = c.prepare("SELECT id,name FROM models WHERE enabled=1 ORDER BY id").map_err(|_| internal("q"))?;
            let rows = st.query_map([], |r| {
                let id: String = r.get(0)?;
                let name: String = r.get(1)?;
                let (id, name) = match aliases.get(&id) { Some(a) => (a.clone(), a.clone()), None => (id, name) };
                Ok(serde_json::json!({"name":format!("models/{}", id), "displayName":name}))
            }).map_err(|_| internal("q"))?;
            Ok(rows.filter_map(|x| x.ok()).collect::<Vec<_>>())
        }).await?;
        return Ok(Json(serde_json::json!({"models":data})).into_response());
    }
    if ["/v1/files", "/v1/fine-tunes", "/v1/images/variations", "/v1/realtime"].iter().any(|p| path == *p || path.starts_with(&format!("{}/", p))) {
        return Err(err(StatusCode::NOT_IMPLEMENTED, "not_implemented", "该接口暂未实现"));
    }
    if h.get("upgrade").and_then(|v| v.to_str().ok()).map(|v| v.eq_ignore_ascii_case("websocket")).unwrap_or(false) {
        return Err(err(StatusCode::NOT_IMPLEMENTED, "websocket_not_implemented", "WebSocket 升级接口暂未实现"));
    }
    ensure_ip_allowed(&state, &h).await?;
    let secret = api_key_from_request(&h, &uri).ok_or_else(|| unauth("缺少 API Key"))?;
    let hash = sha256_hex(secret.as_bytes());
    let kmeta = rdb(&state, move |c| {
        c.query_row("SELECT id,user_id,active,expired_at,quota_limit,quota_used,model_limits,COALESCE(group_name,'default'),listing_id,COALESCE(max_concurrency,0),COALESCE(rpm_limit,0),COALESCE(seller_id,0) FROM api_keys WHERE hash=?1", params![hash], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?, r.get::<_,i64>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?, r.get::<_,String>(6)?, r.get::<_,String>(7)?, r.get::<_,i64>(8)?, r.get::<_,i64>(9)?, r.get::<_,i64>(10)?, r.get::<_,i64>(11)?))).map_err(|_| unauth("API Key 无效"))
    }).await?;
    let (key_id, uid, kactive, expired_at, quota_limit, quota_used, model_limits, kgroup, klisting, kmaxc, krpm, kseller) = kmeta;
    if kactive != 1 { return Err(err(StatusCode::FORBIDDEN, "token_disabled", "令牌已暂停")); }
    if expired_at > 0 && expired_at <= now() { return Err(err(StatusCode::UNAUTHORIZED, "token_expired", "令牌已过期")); }
    if quota_limit > 0 && quota_used >= quota_limit { return Err(err(StatusCode::FORBIDDEN, "token_exhausted", "令牌额度已用尽")); }
    let (uactive, ubanned): (i64, i64) = rdb(&state, move |c| Ok(c.query_row("SELECT active, COALESCE(banned_until,0) FROM users WHERE id=?1", params![uid], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?))).unwrap_or((0, 0)))).await?;
    if uactive != 1 { return Err(err(StatusCode::FORBIDDEN, "account_disabled", "账户已停用")); }
    if ubanned > now() { return Err(err(StatusCode::FORBIDDEN, "account_banned", "账号已被封禁")); }
    let body = axum::body::to_bytes(body, state.max_body).await.map_err(|_| err(StatusCode::PAYLOAD_TOO_LARGE, "request_body_too_large", "请求体超过网关大小限制（GATEWAY_MAX_BODY_MB，默认 128MB）；这是 HTTP 请求体限制，不是上下文 token 限制"))?;
    let ct = h.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let ct_lower = ct.to_ascii_lowercase();
    let mut model = String::new();
    let mut stream = false;
    if path.starts_with("/v1beta/models/") {
        let rest = path.trim_start_matches("/v1beta/models/");
        model = rest.split(':').next().unwrap_or("").to_string();
        if path.contains(":streamGenerateContent") { stream = true; }
    }
    if model.is_empty() && (ct_lower.contains("json") || body.first() == Some(&b'{')) {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
            if let Some(m) = v.get("model").and_then(|x| x.as_str()) { model = m.to_string(); }
            if let Some(s) = v.get("stream").and_then(|x| x.as_bool()) { stream = s; }
        }
    }
    if model.is_empty() && ct_lower.contains("multipart/form-data") { model = multipart_model(&body, &ct); }
    if model.is_empty() && klisting > 0 {
        let lq = klisting;
        model = rdb(&state, move |c| Ok(c.query_row("SELECT model FROM listings WHERE id=?1", params![lq], |r| r.get::<_,String>(0)).unwrap_or_default())).await?;
    }
    if query.split('&').any(|kv| kv == "stream=true" || kv == "stream=1") { stream = true; }
    if model.is_empty() { return Err(bad("missing_model", "缺少 model 字段或模型路径")); }
    let req_model = model.clone();
    // 匿名模型：路径或请求体里的别名解析回真实模型
    let mut path = path;
    let mut body = body;
    let mut alias: Option<String> = None;
    {
        let mq = model.clone();
        if let Some(real) = rdb(&state, move |c| Ok(resolve_free_alias(c, &mq))).await? {
            if real != model {
                alias = Some(model.clone());
                if path.starts_with("/v1beta/models/") {
                    let rest = path.trim_start_matches("/v1beta/models/");
                    let suffix = rest.find(':').map(|i| rest[i..].to_string()).unwrap_or_default();
                    path = format!("/v1beta/models/{}{}", real, suffix);
                }
                if ct_lower.contains("json") || body.first() == Some(&b'{') {
                    if let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&body) {
                        if v.get("model").is_some() {
                            v["model"] = serde_json::Value::String(real.clone());
                            if let Ok(nb) = serde_json::to_vec(&v) { body = axum::body::Bytes::from(nb); }
                        }
                    }
                }
                model = real;
            }
        }
    }
    if !model_limits.is_empty() {
        let allowed: Vec<&str> = model_limits.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
        if !allowed.iter().any(|m| *m == model || *m == req_model) { return Err(err(StatusCode::FORBIDDEN, "model_not_allowed", "该令牌不允许调用此模型")); }
    }
    let cipher = state.cipher.clone();
    let ip = client_ip(&h);
    let inflight = acquire_limits(&state, key_id, kmaxc, krpm, &ip).await?;
    let targets = route_model(&state, &model, klisting, kseller, &kgroup).await?;
    let prompt_est = (body.len() / 4) as u64;
    let first_listing = targets.first().and_then(|t| t.listing);
    let hold_amt = if free_plan_covers(&state, uid, &model).await { 0 } else { estimate_hold(&state, &model, first_listing, prompt_est, 1024).await };
    let (hold_id, hold) = take_hold(&state, uid, hold_amt).await?;
    let mut winner: Option<(RouteTarget, reqwest::Response, Instant, i64)> = None;
    let mut last_err: Option<AppError> = None;
    for (idx, tgt) in targets.iter().enumerate() {
        let up_key = decrypt(&cipher, &tgt.enc_key)?;
        let base_trim = tgt.base_url.trim_end_matches('/');
        let root = base_trim.strip_suffix("/v1").unwrap_or(base_trim);
        let path_up = if path.starts_with("/v1beta/models/") && tgt.upstream_model != model {
            let rest = path.trim_start_matches("/v1beta/models/");
            match rest.find(':') {
                Some(i) => format!("/v1beta/models/{}{}", tgt.upstream_model, &rest[i..]),
                None => format!("/v1beta/models/{}", tgt.upstream_model),
            }
        } else { path.clone() };
        let up_path = if let Some(rest) = path_up.strip_prefix("/v1/") { format!("{}/{}", base_trim, rest) } else { format!("{}{}", root, path_up) };
        let url = if query.is_empty() { up_path } else { format!("{}?{}", up_path, query) };
        let payload: Vec<u8> = if tgt.upstream_model != model {
            match serde_json::from_slice::<serde_json::Value>(&body) {
                Ok(mut v) if v.get("model").is_some() => { v["model"] = serde_json::Value::String(tgt.upstream_model.clone()); serde_json::to_vec(&v).unwrap_or_else(|_| body.to_vec()) }
                _ => body.to_vec(),
            }
        } else { body.to_vec() };
        let mut rb = state.http.request(method.clone(), &url).timeout(Duration::from_secs(300));
        if !ct.is_empty() { rb = rb.header("content-type", &ct); }
        rb = rb.header("authorization", format!("Bearer {}", up_key));
        if path.contains("/messages") { rb = rb.header("x-api-key", &up_key); }
        if path.starts_with("/v1beta") { rb = rb.header("x-goog-api-key", &up_key); }
        for name in ["anthropic-version", "accept", "openai-beta"] {
            if let Some(v) = h.get(name).and_then(|v| v.to_str().ok()) { rb = rb.header(name, v); }
        }
        let t_start = Instant::now();
        match rb.body(payload).send().await {
            Ok(resp) => {
                let up_status = resp.status();
                let ttfb_ms = (t_start.elapsed().as_millis() as i64).max(1);
                if up_status.is_success() {
                    breaker_note_ok(&state, tgt.channel_id);
                    winner = Some((tgt.clone(), resp, t_start, ttfb_ms));
                    break;
                }
                let txt = resp.text().await.unwrap_or_default();
                record_relay(state.clone(), tgt.listing.map(|l| l.0).unwrap_or(0), tgt.channel_id, model.clone(), 0, ttfb_ms, ttfb_ms, 0);
                if is_channel_fault(up_status) { breaker_note_fail(&state, tgt.channel_id); }
                let retryable = is_failover_status(up_status);
                let e = err(StatusCode::BAD_GATEWAY, "upstream_error", format!("上游返回 {}: {}", up_status, txt.chars().take(300).collect::<String>()));
                if retryable && idx + 1 < targets.len() { last_err = Some(e); continue; }
                let u = Usage { prompt: prompt_est, completion: 0, cached: 0, cache_write: 0, cache_write_12h: 0 };
                settle_usage(state.clone(), uid, key_id, model.clone(), tgt.listing, u, "failed".into(), hold_id.clone(), hold, true, ttfb_ms, ttfb_ms).await;
                return Err(e);
            }
            Err(e) => {
                let dur = (t_start.elapsed().as_millis() as i64).max(1);
                record_relay(state.clone(), tgt.listing.map(|l| l.0).unwrap_or(0), tgt.channel_id, model.clone(), 0, dur, dur, 0);
                breaker_note_fail(&state, tgt.channel_id);
                let e2 = bad("upstream_unreachable", format!("上游连接失败: {}", e));
                if idx + 1 < targets.len() { last_err = Some(e2); continue; }
                let u = Usage { prompt: prompt_est, completion: 0, cached: 0, cache_write: 0, cache_write_12h: 0 };
                settle_usage(state.clone(), uid, key_id, model.clone(), tgt.listing, u, "failed".into(), hold_id.clone(), hold, true, dur, dur).await;
                return Err(e2);
            }
        }
    }
    let (tgt, resp, t_start, ttfb_ms) = match winner {
        Some(w) => w,
        None => { return Err(last_err.unwrap_or_else(|| bad("upstream_unreachable", "无可用上游"))); }
    };
    let listing = tgt.listing;
    let channel_id = tgt.channel_id;
    let relay_lid = listing.map(|l| l.0).unwrap_or(0);
    let out_ct = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("application/json").to_string();
    if !stream {
        let bytes = resp.bytes().await.map_err(|_| bad("upstream_read", "读取上游响应失败"))?;
        let mut u = Usage { prompt: 0, completion: 0, cached: 0, cache_write: 0, cache_write_12h: 0 };
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) { u = parse_usage(&v); }
        if u.prompt == 0 && u.completion == 0 { u.prompt = prompt_est; }
        let dur = (t_start.elapsed().as_millis() as i64).max(1);
        record_relay(state.clone(), relay_lid, channel_id, model.clone(), 1, ttfb_ms, dur, u.completion as i64);
        settle_usage(state.clone(), uid, key_id, model.clone(), listing, u, "ok".into(), hold_id.clone(), hold, false, ttfb_ms, dur).await;
        let mut bytes = bytes;
        if let Some(a) = &alias {
            if let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                let mut changed = false;
                if v.get("model").is_some() { v["model"] = serde_json::Value::String(a.clone()); changed = true; }
                if v.get("modelVersion").is_some() { v["modelVersion"] = serde_json::Value::String(a.clone()); changed = true; }
                if changed { if let Ok(nb) = serde_json::to_vec(&v) { bytes = axum::body::Bytes::from(nb); } }
            }
        }
        return Ok(Response::builder().status(200).header("content-type", out_ct).body(axum::body::Body::from(bytes)).unwrap());
    }
    let usage = Arc::new(Mutex::new(None::<Usage>));
    let resp_len = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let guard = StreamGuard { state: state.clone(), uid, key_id, model: model.clone(), listing, channel_id, t_start, ttfb_ms, usage: usage.clone(), resp_len: resp_len.clone(), prompt_est, done: done.clone(), hold_id: hold_id.clone(), hold, _inflight: inflight.map(Arc::new) };
    let st = state.clone(); let srec = state.clone(); let m = model.clone(); let mrec = model.clone(); let l = listing;
    let alias_disp = alias.clone();
    let inner = resp.bytes_stream().map(move |chunk| {
        let mut out: Option<axum::body::Bytes> = None;
        if let Ok(b) = &chunk {
            resp_len.fetch_add(b.len() as u64, Ordering::Relaxed);
            let text = String::from_utf8_lossy(b);
            if let Some(a) = &alias_disp {
                let t2 = mask_model_fields(&text, a);
                if t2 != text { out = Some(axum::body::Bytes::from(t2)); }
            }
            for line in text.lines() {
                if let Some(data) = line.strip_prefix("data:") {
                    let data = data.trim();
                    if data == "[DONE]" || data.contains("\"message_stop\"") || data.contains("\"response.completed\"") {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(data) {
                            let nu = parse_usage(&v);
                            if nu.prompt > 0 || nu.completion > 0 || nu.cached > 0 {
                                let mut g = usage.lock().unwrap();
                                let mut cur = g.unwrap_or(Usage { prompt: 0, completion: 0, cached: 0, cache_write: 0, cache_write_12h: 0 });
                                cur.prompt = cur.prompt.max(nu.prompt); cur.completion = cur.completion.max(nu.completion); cur.cached = cur.cached.max(nu.cached);
                                cur.cache_write = cur.cache_write.max(nu.cache_write); cur.cache_write_12h = cur.cache_write_12h.max(nu.cache_write_12h);
                                *g = Some(cur);
                            }
                        }
                        if !done.swap(true, Ordering::SeqCst) {
                            let u = usage.lock().unwrap().unwrap_or(Usage { prompt: prompt_est, completion: resp_len.load(Ordering::Relaxed) / 4, cached: 0, cache_write: 0, cache_write_12h: 0 });
                            let dur = (t_start.elapsed().as_millis() as i64).max(1);
                            record_relay(srec.clone(), relay_lid, channel_id, mrec.clone(), 1, ttfb_ms, dur, u.completion as i64);
                            let st = st.clone(); let m = m.clone(); let hid = hold_id.clone();
                            tokio::spawn(async move { settle_usage(st, uid, key_id, m, l, u, "ok".into(), hid, hold, false, ttfb_ms, dur).await; });
                        }
                    } else if data.contains("usage") || data.contains("usageMetadata") {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(data) {
                            let nu = parse_usage(&v);
                            if nu.prompt > 0 || nu.completion > 0 || nu.cached > 0 {
                                let mut g = usage.lock().unwrap();
                                let mut cur = g.unwrap_or(Usage { prompt: 0, completion: 0, cached: 0, cache_write: 0, cache_write_12h: 0 });
                                cur.prompt = cur.prompt.max(nu.prompt); cur.completion = cur.completion.max(nu.completion); cur.cached = cur.cached.max(nu.cached);
                                cur.cache_write = cur.cache_write.max(nu.cache_write); cur.cache_write_12h = cur.cache_write_12h.max(nu.cache_write_12h);
                                *g = Some(cur);
                            }
                        }
                    }
                }
            }
        }
        match out { Some(b) => Ok(b), None => chunk }
    });
    let out = async_stream::stream! {
        let mut pin = std::pin::pin!(inner);
        while let Some(c) = pin.next().await { yield c; }
        drop(guard);
    };
    Ok(Response::builder().status(200).header("Content-Type", "text/event-stream").header("Cache-Control", "no-cache").body(axum::body::Body::from_stream(out)).unwrap())
}

// ---------- models / channels ----------
fn official_models_json(c: &rusqlite::Connection, cutoff: i64) -> rusqlite::Result<Vec<serde_json::Value>> {
    let mut umap: std::collections::HashMap<String, (i64, i64)> = std::collections::HashMap::new();
    if let Ok(mut st) = c.prepare("SELECT model, COALESCE(SUM(input_tokens+output_tokens),0), COUNT(*) FROM bills WHERE created_at>=?1 AND COALESCE(ref,0)=0 GROUP BY model") {
        if let Ok(rows) = st.query_map(params![cutoff], |r| Ok((r.get::<_,String>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?))) {
            for x in rows.flatten() { umap.insert(x.0, (x.1, x.2)); }
        }
    }
    let mut chmap: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    if let Ok(mut st) = c.prepare("SELECT b.model_id, c.name FROM model_bindings b JOIN channels c ON c.id=b.channel_id WHERE b.enabled=1 AND c.enabled=1 ORDER BY b.priority DESC, c.priority DESC, c.id ASC") {
        if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?))) {
            for (mid, name) in rows.flatten() {
                let e = chmap.entry(mid).or_default();
                if !e.contains(&name) { e.push(name); }
            }
        }
    }
    let mut stmt = c.prepare("SELECT id,name,description,provider,input_price,output_price,currency,minor_digits,cache_read_price,cache_write_price,offpeak_input_price,offpeak_output_price,offpeak_start,offpeak_end,cache_write_12h_price,enable_groups,tiers,billing_mode,per_call_price,category,COALESCE(discount,0) FROM models WHERE enabled=1 AND (input_price>0 OR output_price>0 OR per_call_price>0) ORDER BY provider, id")?;
    let rows = stmt.query_map([], |r| {
        let id: String = r.get(0)?;
        let eg: String = r.get(15)?; let tj: String = r.get(16)?;
        let enable_groups: Vec<String> = serde_json::from_str(&eg).unwrap_or_default();
        let disc: i64 = r.get::<_,i64>(20)?;
        let tiers: Vec<ModelTier> = serde_json::from_str::<Vec<ModelTier>>(&tj).unwrap_or_default().into_iter().map(|mut t| { t.input_price=apply_discount(t.input_price,disc); t.output_price=apply_discount(t.output_price,disc); t.cache_read_price=apply_discount(t.cache_read_price,disc); t.cache_write_price=apply_discount(t.cache_write_price,disc); t.cache_write_12h_price=apply_discount(t.cache_write_12h_price,disc); t }).collect();
        let (ut, ur) = umap.get(&id).copied().unwrap_or((0, 0));
        let channels = chmap.get(&id).cloned().unwrap_or_default();
        let alias = active_free_aliases(c).get(&id).cloned();
        let (id, name, provider, desc, channels): (String, String, String, String, Vec<String>) = match alias {
            Some(a) => (a.clone(), a, "匿名".to_string(), String::new(), Vec::new()),
            None => (id, r.get::<_,String>(1)?, r.get::<_,String>(3)?, r.get::<_,String>(2)?, channels),
        };
        Ok(serde_json::json!({
            "id":id,"name":name,"description":desc,"provider":provider,
            "input_price_per_million":apply_discount(r.get::<_,i64>(4)?,disc),"output_price_per_million":apply_discount(r.get::<_,i64>(5)?,disc),"currency":r.get::<_,String>(6)?,"currency_minor_digits":r.get::<_,i64>(7)?,
            "cache_read_price":apply_discount(r.get::<_,i64>(8)?,disc),"cache_write_price":apply_discount(r.get::<_,i64>(9)?,disc),
            "offpeak_input_price":apply_discount(r.get::<_,i64>(10)?,disc),"offpeak_output_price":apply_discount(r.get::<_,i64>(11)?,disc),"offpeak_start":r.get::<_,i64>(12)?,"offpeak_end":r.get::<_,i64>(13)?,
            "cache_write_12h_price":apply_discount(r.get::<_,i64>(14)?,disc),"enable_groups":enable_groups,"tiers":tiers,
            "billing_mode":r.get::<_,String>(17)?,"per_call_price":apply_discount(r.get::<_,i64>(18)?,disc),"category":r.get::<_,String>(19)?,"discount":disc,
            "source":"official","channels":channels,"usage_30d":ut,"requests_30d":ur
        }))
    })?;
    Ok(rows.filter_map(|x| x.ok()).collect())
}
fn player_models_json(c: &Connection, seller_id: i64, listing_id: i64, cutoff: i64) -> rusqlite::Result<Vec<serde_json::Value>> {
    let t = now();
    let fee = marketplace_fee_pct(c);
    let mut stmt = c.prepare("SELECT l.id,l.model,l.title,u.id,u.username,COALESCE(l.input_price,0),COALESCE(l.output_price,0),COALESCE(l.cache_read_price,0),COALESCE(l.billing_mode,'token'),COALESCE(l.per_call_price,0),COALESCE(l.offpeak_input_price,0),COALESCE(l.offpeak_output_price,0),COALESCE(l.offpeak_start,0),COALESCE(l.offpeak_end,0),COALESCE(l.usage,0),(SELECT COALESCE(SUM(e.tokens),0) FROM relay_events e WHERE e.listing_id=l.id AND e.created_at>=?1),(SELECT COUNT(*) FROM relay_events e WHERE e.listing_id=l.id AND e.created_at>=?1),COALESCE(l.discount,0) FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.kind='free' AND l.status='active' AND l.expires_at>?2 AND COALESCE(u.shop_enabled,1)=1 AND (?3=0 OR l.seller_id=?3) AND (?4=0 OR l.id=?4) ORDER BY l.usage DESC, l.id DESC LIMIT 1000")?;
    let rows = stmt.query_map(params![cutoff, t, seller_id, listing_id], |r| {
        let model: String = r.get(1)?;
        let username: String = r.get(4)?;
        let disc: i64 = r.get(17)?;
        let pw = |v: i64| -> i64 { if v > 0 { ((apply_discount(v, disc) as f64) * (100 + fee) as f64 / 100.0).round() as i64 } else { 0 } };
        Ok(serde_json::json!({
            "id":model,"model":model,"name":model,"description":r.get::<_,String>(2)?,"provider":mask_name(&username),
            "input_price_per_million":pw(r.get::<_,i64>(5)?),"output_price_per_million":pw(r.get::<_,i64>(6)?),"currency":"USD","currency_minor_digits":0,
            "cache_read_price":pw(r.get::<_,i64>(7)?),"cache_write_price":0,
            "offpeak_input_price":pw(r.get::<_,i64>(10)?),"offpeak_output_price":pw(r.get::<_,i64>(11)?),"offpeak_start":r.get::<_,i64>(12)?,"offpeak_end":r.get::<_,i64>(13)?,
            "cache_write_12h_price":0,"enable_groups":[],"tiers":[],
            "billing_mode":r.get::<_,String>(8)?,"per_call_price":pw(r.get::<_,i64>(9)?),"category":"玩家","discount":disc,
            "source":"player","seller":mask_name(&username),"seller_id":r.get::<_,i64>(3)?,"title":r.get::<_,String>(2)?,"listing_id":r.get::<_,i64>(0)?,
            "usage_30d":r.get::<_,i64>(15)?,"requests_30d":r.get::<_,i64>(16)?,"channels":[mask_name(&username)]
        }))
    })?;
    Ok(rows.filter_map(|x| x.ok()).collect())
}
async fn public_models(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let cutoff = now() - 30 * 86400;
    let secret = bearer(&h);
    if let Some(secret) = secret {
        let token = secret.clone();
        let is_session = rdb(&state, move |c| Ok(c.query_row("SELECT COUNT(*) FROM sessions WHERE token=?1 AND expires_at>?2", params![token, now()], |r| r.get::<_,i64>(0)).unwrap_or(0) > 0)).await?;
        if !is_session {
            let hash = sha256_hex(secret.as_bytes());
            let scope = rdb(&state, move |c| Ok(c.query_row("SELECT COALESCE(k.seller_id,0),COALESCE(k.listing_id,0),k.active,k.expired_at,k.quota_limit,k.quota_used,u.active,COALESCE(u.banned_until,0) FROM api_keys k JOIN users u ON u.id=k.user_id WHERE k.hash=?1", params![hash], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?, r.get::<_,i64>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?, r.get::<_,i64>(6)?, r.get::<_,i64>(7)?))).ok())).await?;
            if let Some((seller_id, listing_id, kactive, kexp, kquota, kused, uactive, ubanned)) = scope {
                if kactive != 1 { return Err(err(StatusCode::FORBIDDEN, "token_disabled", "令牌已暂停")); }
                if kexp > 0 && kexp <= now() { return Err(unauth("令牌已过期")); }
                if kquota > 0 && kused >= kquota { return Err(err(StatusCode::FORBIDDEN, "token_exhausted", "令牌额度已用尽")); }
                if uactive != 1 { return Err(err(StatusCode::FORBIDDEN, "account_disabled", "账户已停用")); }
                if ubanned > now() { return Err(err(StatusCode::FORBIDDEN, "account_banned", "账号已被封禁")); }
                if seller_id > 0 || listing_id > 0 {
                    let data = rdb(&state, move |c| Ok(player_models_json(c, seller_id, listing_id, cutoff).map_err(|_| internal("q"))?)).await?;
                    return Ok(Json(serde_json::json!({"object":"list","data":data,"vendors":[]})));
                }
            } else {
                return Err(unauth("API Key 无效"));
            }
        }
    }
    rdb(&state, move |c| {
        let data = official_models_json(c, cutoff).map_err(|_| internal("q"))?;
        let mut vs = c.prepare("SELECT DISTINCT provider FROM models WHERE enabled=1 AND provider<>'' ORDER BY provider").map_err(|_| internal("q"))?;
        let vendors: Vec<String> = vs.query_map([], |r| r.get::<_,String>(0)).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"object":"list","data":data,"vendors":vendors})))
    }).await
}
fn player_bundles_json(c: &Connection, limit: i64, q: &str, sort: &str) -> rusqlite::Result<Vec<serde_json::Value>> {
    let t = now();
    let order = match sort {
        "tokens" => "agg.tokens DESC, COALESCE(calls.calls,0) DESC, u.id ASC",
        "new" => "u.id DESC",
        _ => "COALESCE(calls.calls,0) DESC, agg.tokens DESC, u.id ASC",
    };
    let sql = format!("WITH active AS (SELECT l.* FROM listings l WHERE l.kind='free' AND l.status='active' AND l.expires_at>?1), agg AS (SELECT seller_id, COUNT(*) models, COALESCE(SUM(usage),0) tokens FROM active GROUP BY seller_id), calls AS (SELECT a.seller_id, COUNT(*) calls, COALESCE(SUM(e.ok),0) oks, COALESCE(SUM(e.tokens),0) tok FROM relay_events e JOIN active a ON a.id=e.listing_id WHERE e.created_at>=?5 GROUP BY a.seller_id), calls24 AS (SELECT a.seller_id, COUNT(*) calls, COALESCE(SUM(e.ok),0) oks FROM relay_events e JOIN active a ON a.id=e.listing_id WHERE e.created_at>=?2 GROUP BY a.seller_id) SELECT u.id,u.username,COALESCE(u.shop_enabled,1),COALESCE(u.deposit,0),COALESCE(u.featured_listing_id,0),agg.models,agg.tokens,COALESCE(calls.calls,0),COALESCE(calls.oks,0),COALESCE(calls24.calls,0),COALESCE(calls24.oks,0),COALESCE((SELECT a.id FROM active a WHERE a.id=u.featured_listing_id),(SELECT a.id FROM active a WHERE a.seller_id=u.id ORDER BY a.usage DESC,a.id DESC LIMIT 1),0),COALESCE((SELECT a.model FROM active a WHERE a.id=u.featured_listing_id),(SELECT a.model FROM active a WHERE a.seller_id=u.id ORDER BY a.usage DESC,a.id DESC LIMIT 1),''),COALESCE((SELECT a.title FROM active a WHERE a.id=u.featured_listing_id),(SELECT a.title FROM active a WHERE a.seller_id=u.id ORDER BY a.usage DESC,a.id DESC LIMIT 1),''),COALESCE((SELECT a.input_price FROM active a WHERE a.id=u.featured_listing_id),(SELECT a.input_price FROM active a WHERE a.seller_id=u.id ORDER BY a.usage DESC,a.id DESC LIMIT 1),0),COALESCE((SELECT a.output_price FROM active a WHERE a.id=u.featured_listing_id),(SELECT a.output_price FROM active a WHERE a.seller_id=u.id ORDER BY a.usage DESC,a.id DESC LIMIT 1),0),COALESCE((SELECT a.billing_mode FROM active a WHERE a.id=u.featured_listing_id),(SELECT a.billing_mode FROM active a WHERE a.seller_id=u.id ORDER BY a.usage DESC,a.id DESC LIMIT 1),'token'),COALESCE((SELECT a.per_call_price FROM active a WHERE a.id=u.featured_listing_id),(SELECT a.per_call_price FROM active a WHERE a.seller_id=u.id ORDER BY a.usage DESC,a.id DESC LIMIT 1),0),COALESCE((SELECT a.discount FROM active a WHERE a.id=u.featured_listing_id),(SELECT a.discount FROM active a WHERE a.seller_id=u.id ORDER BY a.usage DESC,a.id DESC LIMIT 1),0) FROM users u JOIN agg ON agg.seller_id=u.id LEFT JOIN calls ON calls.seller_id=u.id LEFT JOIN calls24 ON calls24.seller_id=u.id WHERE COALESCE(u.shop_enabled,1)=1 AND (?3='' OR CAST(u.id AS TEXT)=?3) ORDER BY {} LIMIT ?4", order);
    let mut stmt = c.prepare(&sql)?;
    let rows = stmt.query_map(params![t, t - 86400, q, limit, t - 30 * 86400], |r| {
        let username: String = r.get(1)?;
        let calls: i64 = r.get(7)?;
        let c24: i64 = r.get(9)?;
        let ok24: i64 = r.get(10)?;
        let disc: i64 = r.get(18)?;
        let fp = r.get::<_, i64>(14)?;
        let fo = r.get::<_, i64>(15)?;
        let fpc = r.get::<_, i64>(17)?;
        let pw = |v: i64| -> i64 { if v > 0 { ((apply_discount(v, disc) as f64) * (100 + marketplace_fee_pct(c)) as f64 / 100.0).round() as i64 } else { 0 } };
        Ok(serde_json::json!({
            "seller_id":r.get::<_,i64>(0)?,"seller":mask_name(&username),"seller_masked":mask_name(&username),
            "shop_enabled":r.get::<_,i64>(2)?==1,"deposit":r.get::<_,i64>(3)?,
            "featured_listing_id":r.get::<_,i64>(11)?,"featured_model":r.get::<_,String>(12)?,
            "featured_title":r.get::<_,String>(13)?,
            "featured":{"listing_id":r.get::<_,i64>(11)?,"model":r.get::<_,String>(12)?,"title":r.get::<_,String>(13)?,"input_price":pw(fp),"output_price":pw(fo),"billing_mode":r.get::<_,String>(16)?,"per_call_price":pw(fpc)},
            "models":r.get::<_,i64>(5)?,"tokens":r.get::<_,i64>(6)?,"usage":r.get::<_,i64>(6)?,
            "calls":calls,"success_calls":r.get::<_,i64>(8)?,"calls_24h":c24,
            "success_rate":if c24>0{Some(ok24 as f64/c24 as f64)}else{None}
        }))
    })?;
    Ok(rows.filter_map(|x| x.ok()).collect())
}
async fn free_plan_public(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let uid = session_user(&state, &h).await.map(|(u, _)| u).unwrap_or(0);
    rdb(&state, move |c| {
        let enabled = free_plan_enabled(c);
        let hours = free_plan_window_hours(c);
        let quota = free_plan_quota(c);
        let ids = free_plan_models(c);
        let aliases = active_free_aliases(c);
        let mut models = Vec::new();
        for id in &ids {
            if let Ok((name, desc, input, output, cache, pc, bm)) = c.query_row("SELECT name,COALESCE(description,''),input_price,output_price,cache_read_price,per_call_price,COALESCE(billing_mode,'token') FROM models WHERE id=?1 AND enabled=1", params![id], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,i64>(2)?, r.get::<_,i64>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?, r.get::<_,String>(6)?))) {
                // 匿名模型：对外只暴露别名（可调用），不暴露真实模型名/描述
                let alias = aliases.get(id).cloned();
                let (pub_id, pub_name, pub_desc) = match &alias {
                    Some(a) => (a.clone(), a.clone(), String::new()),
                    None => (id.clone(), name, desc),
                };
                models.push(serde_json::json!({"id":pub_id,"name":pub_name,"description":pub_desc,"alias":alias.is_some(),"input_price":input,"output_price":output,"cache_read_price":cache,"per_call_price":pc,"billing_mode":bm}));
            }
        }
        let ws = free_window_start(hours, now());
        let used: i64 = if uid > 0 { c.query_row("SELECT COALESCE(used,0) FROM free_usage WHERE user_id=?1 AND window_start=?2", params![uid, ws], |r| r.get(0)).unwrap_or(0) } else { 0 };
        let bonus: i64 = if uid > 0 { free_bonus_of(c, uid, ws) } else { 0 };
        let effective = quota.saturating_add(bonus);
        Ok(Json(serde_json::json!({"enabled":enabled,"window_hours":hours,"quota":quota,"bonus":bonus,"quota_effective":effective,"used":used,"remaining":(effective-used).max(0),"reset_at":ws+hours*3600,"models":models})))
    }).await
}
#[derive(Deserialize)] struct FreePlanReq { #[serde(default)] enabled: bool, #[serde(default)] window_hours: i64, #[serde(default)] quota: i64, #[serde(default)] models: Vec<String>, #[serde(default)] aliases: std::collections::HashMap<String, String> }
async fn admin_free_plan_get(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| Ok(Json(serde_json::json!({"enabled":free_plan_enabled(c),"window_hours":free_plan_window_hours(c),"quota":free_plan_quota(c),"models":free_plan_models(c),"aliases":free_plan_aliases(c)})))).await
}
async fn admin_free_plan_save(State(state): State<AppState>, h: HeaderMap, Json(req): Json<FreePlanReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if !(1..=720).contains(&req.window_hours) { return Err(bad("invalid_window", "窗口小时需在 1–720 之间")); }
    if !(0..=1_000_000_000_000).contains(&req.quota) { return Err(bad("invalid_quota", "额度无效")); }
    // 别名校验：合法模型名、唯一、不与真实模型 id 冲突
    let mut aliases: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (mid, a) in &req.aliases {
        let a = a.trim().to_string();
        if a.is_empty() { continue; }
        if !req.models.iter().any(|m| m == mid) { continue; }
        if !model_name_ok(&a) { return Err(bad("invalid_alias", "匿名名称仅允许英文字母、数字与 . _ - : / @ +")); }
        if !seen.insert(a.clone()) { return Err(bad("duplicate_alias", "匿名名称重复")); }
        aliases.insert(mid.clone(), a);
    }
    {
        let al = aliases.clone();
        let hit_cnt: i64 = rdb(&state, move |c| {
            let mut n = 0i64;
            for (mid, a) in &al {
                let hit: i64 = c.query_row("SELECT COUNT(*) FROM models WHERE id=?1 AND id<>?2", params![a, mid], |r| r.get(0)).unwrap_or(0);
                n += hit;
            }
            Ok(n)
        }).await?;
        if hit_cnt > 0 { return Err(conflict("匿名名称与已有模型 ID 冲突，请换一个")); }
    }
    let models = serde_json::to_string(&req.models).unwrap_or_else(|_| "[]".into());
    let aliases_json = serde_json::to_string(&aliases).unwrap_or_else(|_| "{}".into());
    db(&state, move |c| {
        set_setting(c, "free_plan_enabled", if req.enabled { "1" } else { "0" }).map_err(|_| internal("set"))?;
        set_setting(c, "free_plan_window_hours", &req.window_hours.to_string()).map_err(|_| internal("set"))?;
        set_setting(c, "free_plan_quota", &req.quota.to_string()).map_err(|_| internal("set"))?;
        set_setting(c, "free_plan_models", &models).map_err(|_| internal("set"))?;
        set_setting(c, "free_plan_aliases", &aliases_json).map_err(|_| internal("set"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("免费额度已保存"))
}
async fn public_plaza(State(state): State<AppState>) -> R<Json<serde_json::Value>> {
    let cutoff = now() - 30 * 86400;
    rdb(&state, move |c| {
        let market_open = player_market_open(c);
        let mut data = official_models_json(c, cutoff).map_err(|_| internal("q"))?;
        data.sort_by(|a, b| {
            let au = a["usage_30d"].as_i64().unwrap_or(0);
            let bu = b["usage_30d"].as_i64().unwrap_or(0);
            bu.cmp(&au).then_with(|| a["id"].as_str().unwrap_or("").cmp(b["id"].as_str().unwrap_or("")))
        });
        let mut players = if market_open { player_models_json(c, 0, 0, cutoff).map_err(|_| internal("q"))? } else { Vec::new() };
        data.append(&mut players);
        let bundles = if market_open { player_bundles_json(c, 1000, "", "popular").map_err(|_| internal("q"))? } else { Vec::new() };
        let mut vs = c.prepare("SELECT DISTINCT provider FROM models WHERE enabled=1 AND provider<>'' ORDER BY provider").map_err(|_| internal("q"))?;
        let vendors: Vec<String> = vs.query_map([], |r| r.get::<_,String>(0)).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        let mut gs = c.prepare("SELECT name, COALESCE(description,'') FROM groups WHERE enabled=1 ORDER BY name").map_err(|_| internal("q"))?;
        let groups: Vec<serde_json::Value> = gs.query_map([], |r| Ok(serde_json::json!({"name":r.get::<_,String>(0)?,"description":r.get::<_,String>(1)?}))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"object":"list","data":data,"players":bundles,"vendors":vendors,"groups":groups,"player_market_enabled":market_open})))
    }).await
}
async fn admin_models(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| {
        let mut bmap: std::collections::HashMap<String, Vec<serde_json::Value>> = std::collections::HashMap::new();
        let mut chmap: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
        if let Ok(mut st) = c.prepare("SELECT b.model_id, b.channel_id, COALESCE(ch.name,''), b.upstream_model, b.enabled, b.priority, b.missing_since, COALESCE(ch.enabled,0) FROM model_bindings b LEFT JOIN channels ch ON ch.id=b.channel_id ORDER BY b.model_id, b.priority DESC, b.channel_id") {
            if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,i64>(1)?, r.get::<_,String>(2)?, r.get::<_,String>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?, r.get::<_,i64>(6)?, r.get::<_,i64>(7)?))) {
                for (mid, cid, cname, up, en, prio, missing, c_en) in rows.flatten() {
                    bmap.entry(mid.clone()).or_default().push(serde_json::json!({"channel_id":cid,"channel_name":cname,"upstream_model":up,"enabled":en==1,"priority":prio,"missing_since":missing,"channel_enabled":c_en==1}));
                    if c_en == 1 && !chmap.get(&mid).map(|v| v.iter().any(|x| x == &cname)).unwrap_or(false) { chmap.entry(mid).or_default().push(cname); }
                }
            }
        }
        let mut stmt = c.prepare("SELECT id,name,description,provider,input_price,output_price,currency,minor_digits,enabled,cache_read_price,cache_write_price,offpeak_input_price,offpeak_output_price,offpeak_start,offpeak_end,cache_write_12h_price,enable_groups,tiers,billing_mode,per_call_price,category,COALESCE(discount,0) FROM models ORDER BY provider, id").map_err(|_| internal("q"))?;
        let rows = stmt.query_map([], |r| {
            let id: String = r.get(0)?;
            let eg: String = r.get(16)?; let tj: String = r.get(17)?;
            let enable_groups: Vec<String> = serde_json::from_str(&eg).unwrap_or_default();
            let tiers: Vec<ModelTier> = serde_json::from_str(&tj).unwrap_or_default();
            let channels = chmap.get(&id).cloned().unwrap_or_default();
            Ok(serde_json::json!({
                "id":id,"name":r.get::<_,String>(1)?,"description":r.get::<_,String>(2)?,"provider":r.get::<_,String>(3)?,
                "input_price":r.get::<_,i64>(4)?,"output_price":r.get::<_,i64>(5)?,"currency":r.get::<_,String>(6)?,"minor_digits":r.get::<_,i64>(7)?,"enabled":r.get::<_,i64>(8)?==1,
                "cache_read_price":r.get::<_,i64>(9)?,"cache_write_price":r.get::<_,i64>(10)?,"offpeak_input_price":r.get::<_,i64>(11)?,"offpeak_output_price":r.get::<_,i64>(12)?,"offpeak_start":r.get::<_,i64>(13)?,"offpeak_end":r.get::<_,i64>(14)?,
                "cache_write_12h_price":r.get::<_,i64>(15)?,"enable_groups":enable_groups,"tiers":tiers,
                "billing_mode":r.get::<_,String>(18)?,"per_call_price":r.get::<_,i64>(19)?,"category":r.get::<_,String>(20)?,"discount":r.get::<_,i64>(21)?,"channels":channels,"bindings":bmap.get(&id).cloned().unwrap_or_default()
            }))
        }).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data})))
    }).await
}
fn currency_digits(cur: &str) -> R<i64> {
    match cur { "USD" | "POINTS" => Ok(0), "CNY" | "EUR" => Ok(2), "JPY" => Ok(0), "KWD" => Ok(3), _ => Err(bad("invalid_currency", "不支持的币种")) }
}
fn norm_tiers(mut tiers: Vec<ModelTier>) -> Result<Vec<ModelTier>, AppError> {
    for t in &tiers {
        if t.name.trim().is_empty() || t.name.len() > 40 { return Err(bad("invalid_tier", "档位名称无效")); }
        if t.input_price < 0 || t.output_price < 0 || t.cache_read_price < 0 || t.cache_write_price < 0 || t.cache_write_12h_price < 0 { return Err(bad("invalid_price", "价格不能为负")); }
        if let Some(m) = t.max_context { if m <= 0 { return Err(bad("invalid_tier", "档位上下文长度需为正数")); } }
    }
    tiers.sort_by_key(|t| t.max_context.unwrap_or(i64::MAX));
    let names: std::collections::HashSet<String> = tiers.iter().map(|t| t.name.clone()).collect();
    if names.len() != tiers.len() && tiers.len() > 1 {
        // allow duplicate names (e.g. both "base"); rename to context labels
        let mut prev: Option<i64> = None;
        for t in tiers.iter_mut() {
            match t.max_context {
                Some(m) => { t.name = format!("0_{}", if m % 1000 == 0 { format!("{}k", m / 1000) } else { m.to_string() }); prev = Some(m); }
                None => { if let Some(p) = prev { t.name = format!("{}k_plus", p / 1000); } }
            }
        }
    }
    Ok(tiers)
}
fn audit_price(conn: &Connection, actor: i64, channel: i64, model: &str, source: &str, oi: i64, ni: i64, oo: i64, no: i64, ratio: f64) -> R<()> {
    conn.execute("INSERT INTO price_audit(actor,channel_id,model,source,old_input,new_input,old_output,new_output,ratio,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)", params![actor, channel, model, source, oi, ni, oo, no, ratio, now()]).map_err(|_| internal("audit"))?;
    Ok(())
}
async fn admin_price_audit(State(state): State<AppState>, h: HeaderMap, Query(q): Query<PriceAuditQuery>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let search = q.q.unwrap_or_default().trim().to_string();
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    rdb(&state, move |c| {
        let filter = "(?1='' OR instr(lower(model),lower(?1))>0 OR instr(lower(source),lower(?1))>0 OR CAST(actor AS TEXT)=?1 OR CAST(channel_id AS TEXT)=?1)";
        let total: i64 = c.query_row(&format!("SELECT COUNT(*) FROM price_audit WHERE {filter}"), params![search], |r| r.get(0)).unwrap_or(0);
        let mut st = c.prepare(&format!("SELECT id,actor,channel_id,model,source,old_input,new_input,old_output,new_output,ratio,created_at FROM price_audit WHERE {filter} ORDER BY id DESC LIMIT ?2")).map_err(|_| internal("q"))?;
        let rows = st.query_map(params![search, limit], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"actor":r.get::<_,i64>(1)?,"channel_id":r.get::<_,i64>(2)?,"model":r.get::<_,String>(3)?,"source":r.get::<_,String>(4)?,"old_input":r.get::<_,i64>(5)?,"new_input":r.get::<_,i64>(6)?,"old_output":r.get::<_,i64>(7)?,"new_output":r.get::<_,i64>(8)?,"ratio":r.get::<_,f64>(9)?,"created_at":r.get::<_,i64>(10)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"total":total,"limit":limit,"q":search})))
    }).await
}
fn detect_vendor(model: &str) -> &'static str {
    let s = model.to_lowercase();
    let table: &[(&[&str], &str)] = &[
        (&["gpt", "chatgpt", "o1", "o3", "o4", "dall-e", "sora", "whisper", "tts-", "text-embedding"], "OpenAI"),
        (&["claude"], "Anthropic"),
        (&["gemini", "gemma", "palm", "imagen", "veo"], "Google"),
        (&["deepseek"], "DeepSeek"),
        (&["qwen", "qwq", "tongyi"], "Qwen"),
        (&["glm", "chatglm", "zhipu"], "Zhipu"),
        (&["kimi", "moonshot"], "Moonshot"),
        (&["llama", "meta-"], "Meta"),
        (&["mistral", "mixtral", "codestral"], "Mistral"),
        (&["grok"], "xAI"),
        (&["doubao", "seed-", "bytedance"], "ByteDance"),
        (&["ernie", "wenxin"], "Baidu"),
        (&["hunyuan"], "Tencent"),
        (&["minimax", "abab"], "MiniMax"),
        (&["yi-", "01-ai"], "01.AI"),
        (&["baichuan"], "Baichuan"),
        (&["step-", "stepfun"], "StepFun"),
        (&["sensenova"], "SenseTime"),
        (&["spark"], "iFlytek"),
        (&["internlm"], "InternLM"),
        (&["phi-"], "Microsoft"),
        (&["nova", "titan"], "Amazon"),
        (&["command"], "Cohere"),
        (&["jamba"], "AI21"),
        (&["sonar"], "Perplexity"),
    ];
    for (keys, vendor) in table { if keys.iter().any(|k| s.contains(k)) { return vendor; } }
    "Other"
}
async fn admin_save_model(State(state): State<AppState>, h: HeaderMap, Json(req): Json<ModelReq>) -> R<Json<Msg>> {
    let admin = require_admin(&state, &h).await?;
    if req.id.trim().is_empty() || req.id.len() > 128 { return Err(bad("invalid_model", "模型 ID 无效")); }
    if req.input_price < 0 || req.output_price < 0 || req.cache_read_price < 0 || req.cache_write_price < 0 || req.cache_write_12h_price < 0 || req.offpeak_input_price < 0 || req.offpeak_output_price < 0 || req.per_call_price < 0 { return Err(bad("invalid_price", "价格不能为负")); }
    let bmode = if req.billing_mode.trim().is_empty() { "token".to_string() } else { req.billing_mode.trim().to_string() };
    if bmode != "token" && bmode != "per_call" { return Err(bad("invalid_billing_mode", "计费方式无效")); }
    if req.enabled {
        if bmode == "per_call" && req.per_call_price <= 0 { return Err(bad("price_required", "按次计费必须填写单次价格，0 价不能上架")); }
        if bmode == "token" && req.input_price <= 0 && req.output_price <= 0 { return Err(bad("price_required", "输入/输出价不能同时为 0，0 价不能上架")); }
    }
    if !(0..=23).contains(&req.offpeak_start) || !(0..=23).contains(&req.offpeak_end) { return Err(bad("invalid_offpeak", "谷时小时需在 0–23 之间")); }
    if !discount_ok(req.discount) { return Err(bad("invalid_discount", "减免需为 0–100（0=原价，20=减免20%）")); }
    let tiers = norm_tiers(req.tiers.clone())?;
    let tiers_json = serde_json::to_string(&tiers).unwrap_or_else(|_| "[]".into());
    let groups_json = serde_json::to_string(&req.enable_groups).unwrap_or_else(|_| "[]".into());
    let eg = req.enable_groups.clone();
    let vendor = if req.provider.trim().is_empty() || req.provider.eq_ignore_ascii_case("other") || req.provider.eq_ignore_ascii_case("unknown") { detect_vendor(req.id.trim()).to_string() } else { req.provider.clone() };
    let cat = if req.category.trim().is_empty() { "通用".to_string() } else { req.category.trim().to_string() };
    db(&state, move |c| {
        for g in &eg {
            let n: i64 = c.query_row("SELECT COUNT(*) FROM groups WHERE name=?1", params![g], |r| r.get(0)).unwrap_or(0);
            if n == 0 { return Err(bad("unknown_group", "分组不存在")); }
        }
        let oldp: (i64, i64) = c.query_row("SELECT input_price,output_price FROM models WHERE id=?1", params![req.id.trim()], |r| Ok((r.get(0)?, r.get(1)?))).unwrap_or((0, 0));
        c.execute("INSERT INTO models(id,name,description,provider,input_price,output_price,currency,minor_digits,enabled,cache_read_price,cache_write_price,offpeak_input_price,offpeak_output_price,offpeak_start,offpeak_end,cache_write_12h_price,enable_groups ,tiers,billing_mode,per_call_price,category,discount) VALUES(?1,?2,?3,?4,?5,?6,'USD',0,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20) ON CONFLICT(id) DO UPDATE SET name=?2,description=?3,provider=?4,input_price=?5,output_price=?6,currency='USD',minor_digits=0,enabled=?7,cache_read_price=?8,cache_write_price=?9,offpeak_input_price=?10,offpeak_output_price=?11,offpeak_start=?12,offpeak_end=?13,cache_write_12h_price=?14,enable_groups=?15,tiers=?16,billing_mode=?17,per_call_price=?18,category=?19,discount=?20",
            params![req.id.trim(), req.name, req.description, vendor, req.input_price, req.output_price, req.enabled as i64, req.cache_read_price, req.cache_write_price, req.offpeak_input_price, req.offpeak_output_price, req.offpeak_start, req.offpeak_end, req.cache_write_12h_price, groups_json, tiers_json, bmode, req.per_call_price, cat, req.discount]).map_err(|_| internal("save model"))?;
        audit_price(c, admin, 0, req.id.trim(), "manual", oldp.0, req.input_price, oldp.1, req.output_price, 1.0)?;
        Ok(())
    }).await?;
    Ok(ok_msg("模型已保存"))
}
async fn admin_model_status(State(state): State<AppState>, h: HeaderMap, Path(id): Path<String>, Json(req): Json<EnabledReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let id_q = id.clone();
    let prices: (i64, i64, i64, String) = db(&state, move |c| c.query_row("SELECT input_price,output_price,per_call_price,COALESCE(billing_mode,'token') FROM models WHERE id=?1", params![id_q], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(|_| notfound("模型不存在"))).await?;
    if req.enabled {
        let (ip, op, pc, bm) = prices;
        if bm == "per_call" && pc <= 0 { return Err(bad("price_required", "按次计费必须填写单次价格，0 价不能上架")); }
        if bm != "per_call" && ip <= 0 && op <= 0 { return Err(bad("price_required", "输入/输出价不能同时为 0，0 价不能上架")); }
    }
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
        c.execute("DELETE FROM model_bindings WHERE model_id=?1", params![id]).map_err(|_| internal("delete bindings"))?;
        c.execute("DELETE FROM models WHERE id=?1", params![id]).map_err(|_| internal("delete model"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("模型已删除"))
}
async fn admin_replace_catalog(State(state): State<AppState>, h: HeaderMap, Json(req): Json<CatalogReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if req.models.len() > 512 { return Err(bad("too_many", "模型数量超过 512")); }
    for m in &req.models {
        let bm = if m.billing_mode.trim().is_empty() { "token" } else { m.billing_mode.trim() };
        if m.enabled && bm != "per_call" && m.input_price <= 0 && m.output_price <= 0 { return Err(bad("price_required", "0 价模型不能上架")); }
        if m.enabled && bm == "per_call" && m.per_call_price <= 0 { return Err(bad("price_required", "按次计费模型需填写单次价格")); }
        if !discount_ok(m.discount) { return Err(bad("invalid_discount", "减免需为 0–100")); }
    }
    db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        tx.execute("DELETE FROM models", []).map_err(|_| internal("clear"))?;
        for m in &req.models {
            let tiers = norm_tiers(m.tiers.clone())?;
            let tiers_json = serde_json::to_string(&tiers).unwrap_or_else(|_| "[]".into());
            let groups_json = serde_json::to_string(&m.enable_groups).unwrap_or_else(|_| "[]".into());
            let bmode = if m.billing_mode.trim().is_empty() { "token".to_string() } else { m.billing_mode.trim().to_string() };
            tx.execute("INSERT INTO models(id,name,description,provider,input_price,output_price,currency,minor_digits,enabled,cache_read_price,cache_write_price,offpeak_input_price,offpeak_output_price,offpeak_start,offpeak_end,cache_write_12h_price,enable_groups,tiers,billing_mode,per_call_price,discount) VALUES(?1,?2,?3,?4,?5,?6,'USD',0,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)", params![m.id, m.name, m.description, m.provider, m.input_price, m.output_price, m.enabled as i64, m.cache_read_price, m.cache_write_price, m.offpeak_input_price, m.offpeak_output_price, m.offpeak_start, m.offpeak_end, m.cache_write_12h_price, groups_json, tiers_json, bmode, m.per_call_price, m.discount]).map_err(|_| internal("insert"))?;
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
fn ratio_to_usd_micro(model_ratio: f64, completion_ratio: f64) -> Option<(i64, i64)> {
    if !model_ratio.is_finite() || model_ratio <= 0.0 { return None; }
    let ip = (model_ratio * 2.0 * 1_000_000.0).round().max(1.0) as i64;
    let cr = if completion_ratio.is_finite() && completion_ratio > 0.0 { completion_ratio } else { 1.0 };
    let op = ((ip as f64) * cr).round().max(1.0) as i64;
    Some((ip, op))
}
fn to_micro_usd(x: f64) -> i64 { if !x.is_finite() || x <= 0.0 { 0 } else { (x * 1_000_000.0).round() as i64 } }
fn model_name_ok(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/' | '@' | '+'))
}
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_loopback() || v.is_private() || v.is_link_local() || v.is_unspecified() || v.is_multicast() || v.is_broadcast() || v.is_documentation()
                || o[0] == 0 || (o[0] == 100 && (o[1] & 0xc0) == 64) || (o[0] == 192 && o[1] == 0 && o[2] == 0) || (o[0] == 192 && o[1] == 88 && o[2] == 99)
                || (o[0] == 198 && (o[1] & 0xfe) == 18) || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() { return public_ip(IpAddr::V4(v4)); }
            let s = v.segments();
            if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
                let v4 = std::net::Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
                return public_ip(IpAddr::V4(v4));
            }
            !(v.is_loopback() || v.is_unspecified() || v.is_multicast() || (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfec0
                || (s[0] == 0x0064 && s[1] == 0xff9b) || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
                || (s[0] == 0x2001 && (s[1] == 0 || s[1] == 0x0002 || s[1] == 0x0010 || s[1] == 0x0db8)) || s[0] == 0x2002)
        }
    }
}
async fn ensure_public_upstream(url: &str) -> R<()> {
    if env::var("GATEWAY_ALLOW_PRIVATE_UPSTREAMS").ok().as_deref() == Some("1") { return Ok(()); }
    let u = reqwest::Url::parse(url.trim()).map_err(|_| bad("invalid_url", "API 地址无效"))?;
    if u.scheme() != "http" && u.scheme() != "https" { return Err(bad("invalid_url", "API 地址需为 http(s)")); }
    let host = u.host_str().ok_or_else(|| bad("invalid_url", "API 地址缺少主机名"))?;
    let port = u.port_or_known_default().unwrap_or(443);
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !public_ip(ip) { return Err(bad("upstream_private_blocked", "不允许访问内网或本机地址")); }
        return Ok(());
    }
    let h = host.to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") || h.ends_with(".internal") { return Err(bad("upstream_private_blocked", "不允许访问内网或本机地址")); }
    let addrs = tokio::net::lookup_host((host, port)).await.map_err(|_| bad("upstream_unresolved", "无法解析上游地址"))?;
    let mut found = false;
    for a in addrs { found = true; if !public_ip(a.ip()) { return Err(bad("upstream_private_blocked", "不允许访问内网或本机地址")); } }
    if !found { return Err(bad("upstream_unresolved", "无法解析上游地址")); }
    Ok(())
}
fn parse_coeffs(inner: &str) -> (i64, i64, i64, i64, i64) {
    let mut p = 0.0; let mut c = 0.0; let mut cr = 0.0; let mut cc = 0.0; let mut cc12 = 0.0;
    for part in inner.split('+') {
        let part = part.trim();
        if let Some((var, coef)) = part.split_once('*') {
            let var = var.trim();
            let coef: f64 = coef.trim().parse().unwrap_or(0.0);
            match var { "p" => p = coef, "c" => c = coef, "cr" => cr = coef, "cc" => cc = coef, "cc12h" => cc12 = coef, _ => {} }
        }
    }
    (to_micro_usd(p), to_micro_usd(c), to_micro_usd(cr), to_micro_usd(cc), to_micro_usd(cc12))
}
fn parse_condition(expr: &str, qpos: usize) -> Option<(String, i64)> {
    let pre = &expr[..qpos];
    let lp = pre.rfind("len")?;
    let after = pre[lp + 3..].trim_start();
    let (op, rest) = if let Some(r) = after.strip_prefix("<=") { ("<=", r) } else if let Some(r) = after.strip_prefix(">=") { (">=", r) } else if let Some(r) = after.strip_prefix('<') { ("<", r) } else if let Some(r) = after.strip_prefix('>') { (">", r) } else { return None; };
    let num: String = rest.trim_start().chars().take_while(|c| c.is_ascii_digit()).collect();
    let n: i64 = num.parse().ok()?;
    Some((op.to_string(), n))
}
fn rename_duplicate_tiers(out: &mut Vec<ModelTier>) {
    let names: std::collections::HashSet<String> = out.iter().map(|t| t.name.clone()).collect();
    if out.len() > 1 && names.len() < out.len() {
        let mut prev: Option<i64> = None;
        for t in out.iter_mut() {
            match t.max_context {
                Some(m) => { t.name = format!("0_{}", if m % 1000 == 0 { format!("{}k", m / 1000) } else { m.to_string() }); prev = Some(m); }
                None => { if let Some(p) = prev { t.name = format!("{}k_plus", p / 1000); } }
            }
        }
    }
}
fn parse_tiers_expr(expr: &str) -> Vec<ModelTier> {
    let mut items: Vec<(usize, String, String)> = Vec::new();
    let mut search = 0usize;
    while let Some(rel) = expr[search..].find("tier(\"") {
        let start = search + rel;
        let after = &expr[start + 6..];
        let q = match after.find('"') { Some(q) => q, None => break };
        let name = after[..q].to_string();
        let rest = &after[q + 1..];
        let comma = match rest.find(',') { Some(c) => c, None => break };
        let inner_start = start + 6 + q + 1 + comma + 1;
        let mut depth = 0i32; let mut end = None;
        for (idx, ch) in expr[inner_start..].char_indices() {
            match ch { '(' => depth += 1, ')' => { if depth == 0 { end = Some(inner_start + idx); break; } depth -= 1; }, _ => {} }
        }
        let e = match end { Some(e) => e, None => break };
        items.push((start, name, expr[inner_start..e].to_string()));
        search = e + 1;
    }
    if items.is_empty() { return vec![]; }
    let mut out: Vec<ModelTier> = Vec::new();
    for (pos, name, inner) in &items {
        let (p, c, cr, cc, cc12) = parse_coeffs(inner);
        let mut max_ctx: Option<i64> = None;
        if let Some(qpos) = expr[..*pos].rfind('?') {
            let colon = expr[qpos..*pos].rfind(':').map(|x| qpos + x);
            let is_true = match colon { Some(cpos) => qpos > cpos, None => true };
            if let Some((op, n)) = parse_condition(expr, qpos) {
                if is_true {
                    match op.as_str() { "<=" => max_ctx = Some(n), "<" => max_ctx = Some(n - 1), _ => max_ctx = None }
                } else {
                    match op.as_str() { ">=" => max_ctx = Some(n - 1), ">" => max_ctx = Some(n), _ => max_ctx = None }
                }
            }
        }
        out.push(ModelTier { name: name.clone(), max_context: max_ctx, input_price: p, output_price: c, cache_read_price: cr, cache_write_price: cc, cache_write_12h_price: cc12 });
    }
    out.sort_by_key(|t| t.max_context.unwrap_or(i64::MAX));
    rename_duplicate_tiers(&mut out);
    out
}
#[derive(Clone)]
struct SyncedPrice { name: String, input: i64, output: i64, cache_read: i64, cache_write: i64, cache_write_12h: i64, per_call: i64, billing_mode: String, tiers: Vec<ModelTier>, enable_groups: Vec<String> }
async fn fetch_upstream_pricing(state: &AppState, base_url: &str, key: &str) -> Option<(Vec<SyncedPrice>, Vec<(String, f64, String)>)> {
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
                        let expr = m.get("billing_expr").and_then(|x| x.as_str()).unwrap_or("");
                        let mut tiers = if !expr.is_empty() { parse_tiers_expr(expr) } else { vec![] };
                        let mut input = 0i64; let mut output = 0i64; let mut cache_read = 0i64; let mut cache_write = 0i64; let mut cache_write_12h = 0i64;
                        let mut per_call = 0i64; let mut bmode = "token".to_string();
                        let enable_groups: Vec<String> = m.get("enable_groups").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|g| g.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
                        let cache_ratio = m.get("cache_ratio").and_then(|x| x.as_f64()).unwrap_or(0.0);
                        let create_cache_ratio = m.get("create_cache_ratio").and_then(|x| x.as_f64()).unwrap_or(0.0);
                        if !tiers.is_empty() {
                            if tiers.len() == 1 && tiers[0].max_context.is_none() {
                                let t = tiers.remove(0);
                                input = t.input_price; output = t.output_price; cache_read = t.cache_read_price; cache_write = t.cache_write_price; cache_write_12h = t.cache_write_12h_price;
                            } else {
                                let t = &tiers[0];
                                input = t.input_price; output = t.output_price; cache_read = t.cache_read_price; cache_write = t.cache_write_price; cache_write_12h = t.cache_write_12h_price;
                            }
                        } else if qt == 1 {
                            let mp = m.get("model_price").and_then(|x| x.as_f64()).unwrap_or(0.0);
                            per_call = to_micro_usd(mp);
                            if per_call <= 0 { continue; }
                            bmode = "per_call".into();
                        } else {
                            let mr = m.get("model_ratio").and_then(|x| x.as_f64()).unwrap_or(0.0);
                            let cr = m.get("completion_ratio").and_then(|x| x.as_f64()).unwrap_or(0.0);
                            if let Some((ip, op)) = ratio_to_usd_micro(mr, cr) {
                                input = ip; output = op;
                            } else { continue; }
                        }
                        // New API also exposes cache_ratio / create_cache_ratio on the model entry;
                        // use them when billing_expr did not spell out cr / cc explicitly.
                        if cache_read == 0 && cache_ratio > 0.0 && cache_ratio.is_finite() && input > 0 {
                            cache_read = ((input as f64) * cache_ratio).round().max(1.0) as i64;
                        }
                        if cache_write == 0 && create_cache_ratio > 0.0 && create_cache_ratio.is_finite() && input > 0 {
                            cache_write = ((input as f64) * create_cache_ratio).round().max(1.0) as i64;
                        }
                        if !tiers.is_empty() {
                            for t in tiers.iter_mut() {
                                if t.cache_read_price == 0 && cache_read > 0 { t.cache_read_price = ((t.input_price as f64) * cache_ratio).round().max(1.0) as i64; }
                                if t.cache_write_price == 0 && create_cache_ratio > 0.0 && t.input_price > 0 { t.cache_write_price = ((t.input_price as f64) * create_cache_ratio).round().max(1.0) as i64; }
                            }
                        }
                        out.push(SyncedPrice { name, input, output, cache_read, cache_write, cache_write_12h, per_call, billing_mode: bmode, tiers, enable_groups });
                    }
                }
                if !out.is_empty() {
                    let mut groups = Vec::new();
                    if let Some(gr) = v.get("group_ratio").and_then(|x| x.as_object()) {
                        let desc = v.get("usable_group").and_then(|x| x.as_object());
                        for (gname, ratio) in gr {
                            if let Some(r) = ratio.as_f64() { if r.is_finite() && r >= 0.0 && gname.len() <= 32 && !gname.contains(',') { groups.push((gname.clone(), r, desc.and_then(|d| d.get(gname)).and_then(|x| x.as_str()).unwrap_or("").to_string())); } }
                        }
                    }
                    return Some((out, groups));
                }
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
                    let chs = data.get("cache_ratio").and_then(|x| x.as_object());
                    let mut out = Vec::new();
                    for (name, mr) in map {
                        let mr = mr.as_f64().unwrap_or(0.0);
                        let cr = crs.and_then(|c| c.get(name)).and_then(|x| x.as_f64()).unwrap_or(0.0);
                        let cache_ratio = chs.and_then(|c| c.get(name)).and_then(|x| x.as_f64()).unwrap_or(0.0);
                        if let Some((ip, op)) = ratio_to_usd_micro(mr, cr) {
                            let crp = if cache_ratio > 0.0 && cache_ratio.is_finite() { ((ip as f64) * cache_ratio).round().max(1.0) as i64 } else { 0 };
                            out.push(SyncedPrice { name: name.clone(), input: ip, output: op, cache_read: crp, cache_write: 0, cache_write_12h: 0, per_call: 0, billing_mode: "token".into(), tiers: vec![], enable_groups: vec![] });
                        }
                    }
                    if !out.is_empty() { return Some((out, vec![])); }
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
async fn admin_sync_channel_prices(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, payload: Option<Json<PriceSyncReq>>) -> R<Json<serde_json::Value>> {
    let admin = require_admin(&state, &h).await?;
    let markup = rdb(&state, |c| Ok(meta_get(c, "default_markup_pct"))).await.unwrap_or(0);
    let def_ratio = 1.0 + (markup.max(0) as f64) / 100.0;
    let (mut ratio, dry_run, disc) = match payload { Some(Json(r)) => { let mut x = if r.ratio > 0.0 { r.ratio } else { def_ratio }; if !x.is_finite() { x = def_ratio; } if let Some(d) = r.discount { if !discount_ok(d) { return Err(bad("invalid_discount", "减免需为 0–100")); } } (x.clamp(0.0, 100.0), r.dry_run, r.discount) }, None => (def_ratio, false, None) };
    if ratio <= 0.0 { ratio = def_ratio; }
    let cipher = state.cipher.clone();
    let (base_url, enc, _provider) = db(&state, move |c| c.query_row("SELECT base_url,enc_key,provider FROM channels WHERE id=?1", params![id], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,String>(2)?))).map_err(|_| notfound("渠道不存在"))).await?;
    let key = decrypt(&cipher, &enc)?;
    let (prices, groups) = fetch_upstream_pricing(&state, &base_url, &key).await.ok_or_else(|| bad("upstream_no_pricing", "上游未返回可用价格（需 New API /api/pricing 或 /api/ratio_config）"))?;
    let fetched = prices.len();
    let gcount = groups.len();
    let (updated, skipped, changes) = db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let bmap: std::collections::HashMap<String, Vec<String>> = {
            let mut st = tx.prepare("SELECT upstream_model, model_id FROM model_bindings WHERE channel_id=?1").map_err(|_| internal("q"))?;
            let it = st.query_map(params![id], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?))).map_err(|_| internal("q"))?;
            let mut m: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
            for (up, mid) in it.filter_map(|x| x.ok()) { m.entry(up).or_default().push(mid); }
            m
        };
        let scale = |v: i64| -> i64 { if v > 0 { ((v as f64) * ratio).round().max(1.0) as i64 } else { 0 } };
        let mut updated = 0usize; let mut skipped = 0usize; let mut changes: Vec<serde_json::Value> = Vec::new();
        let has_bindings = !bmap.is_empty();
        for p in &prices {
            // 有绑定表的渠道只同步本渠道绑定的公开模型；未绑定的上游模型一律跳过，避免跨分区改价
            let targets: Vec<String> = if has_bindings { bmap.get(&p.name).cloned().unwrap_or_default() } else { vec![p.name.clone()] };
            if targets.is_empty() { skipped += 1; continue; }
            for mid in &targets {
                let row = c.query_row("SELECT input_price,output_price,cache_read_price,cache_write_price,cache_write_12h_price,per_call_price,COALESCE(billing_mode,'token') FROM models WHERE id=?1", params![mid], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?, r.get::<_,i64>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?, r.get::<_,String>(6)?))).ok();
                let (oip, oop, ocr, ocw, oc12, opc, obm) = match row { Some(v) => v, None => { skipped += 1; continue; } };
                let nip = if p.input > 0 { scale(p.input) } else { oip };
                let nop = if p.output > 0 { scale(p.output) } else { oop };
                let ncr = if p.cache_read > 0 { scale(p.cache_read) } else { ocr };
                let ncw = if p.cache_write > 0 { scale(p.cache_write) } else { ocw };
                let nc12 = if p.cache_write_12h > 0 { scale(p.cache_write_12h) } else { oc12 };
                let npc = if p.per_call > 0 { scale(p.per_call) } else { opc };
                let nbm = if p.billing_mode == "per_call" && npc > 0 { "per_call".to_string() } else if nip > 0 || nop > 0 { "token".to_string() } else { obm.clone() };
                if nip == 0 && nop == 0 && npc == 0 { skipped += 1; continue; }
                if nip == oip && nop == oop && ncr == ocr && ncw == ocw && nc12 == oc12 && npc == opc && nbm == obm {
                    if !dry_run { if let Some(d) = disc { tx.execute("UPDATE models SET discount=?1 WHERE id=?2", params![d, mid]).map_err(|_| internal("sync discount"))?; } }
                    continue;
                }
                changes.push(serde_json::json!({"model":mid,"upstream":p.name,"input":[oip,nip],"output":[oop,nop],"cache_read":[ocr,ncr],"cache_write":[ocw,ncw],"cache_write_12h":[oc12,nc12],"per_call":[opc,npc],"billing_mode":[obm,nbm]}));
                if !dry_run {
                    let tiers: Vec<serde_json::Value> = p.tiers.iter().map(|t| serde_json::json!({"name":t.name,"max_context":t.max_context,"input_price":scale(t.input_price),"output_price":scale(t.output_price),"cache_read_price":scale(t.cache_read_price),"cache_write_price":scale(t.cache_write_price),"cache_write_12h_price":scale(t.cache_write_12h_price)})).collect();
                    let tj = serde_json::to_string(&tiers).unwrap_or_else(|_| "[]".into());
                    tx.execute("UPDATE models SET input_price=?1, output_price=?2, cache_read_price=?3, cache_write_price=?4, cache_write_12h_price=?5, per_call_price=?6, billing_mode=?7, tiers=?8, currency='USD', minor_digits=0 WHERE id=?9", params![nip, nop, ncr, ncw, nc12, npc, nbm, tj, mid]).map_err(|_| internal("update price"))?;
                    audit_price(&tx, admin, id, mid, "sync", oip, nip, oop, nop, ratio)?;
                    if let Some(d) = disc { tx.execute("UPDATE models SET discount=?1 WHERE id=?2", params![d, mid]).map_err(|_| internal("sync discount"))?; }
                    updated += 1;
                }
            }
        }
        if !dry_run { tx.commit().map_err(|_| internal("commit"))?; }
        Ok((updated, skipped, changes))
    }).await?;
    Ok(Json(serde_json::json!({"ok":true,"dry_run":dry_run,"ratio":ratio,"discount":disc,"fetched":fetched,"updated":updated,"skipped":skipped,"groups":gcount,"changes":changes})))
}
async fn admin_delete_channel(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let n = db(&state, move |c| c.execute("DELETE FROM channels WHERE id=?1", params![id]).map_err(|_| internal("del"))).await?;
    if n == 0 { return Err(notfound("渠道不存在")); }
    Ok(ok_msg("渠道已删除"))
}
async fn admin_channel_upstream_models(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<serde_json::Value>> {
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
    let pricing = fetch_upstream_pricing(&state, &base_url, &key).await.map(|(p, _)| p).unwrap_or_default();
    let pmap: std::collections::HashMap<String, SyncedPrice> = pricing.into_iter().map(|p| (p.name.clone(), p)).collect();
    let catalog = rdb(&state, |c| {
        let mut st = c.prepare("SELECT id,enabled,input_price,output_price,cache_read_price,provider FROM models").map_err(|_| internal("q"))?;
        let rows: Vec<(String, i64, i64, i64, i64, String)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        let mut map = std::collections::HashMap::new();
        for (mid, en, ip, op, cr, prov) in rows { map.insert(mid, (en, ip, op, cr, prov)); }
        Ok(map)
    }).await?;
    let mut list = Vec::new();
    for mid in &ids {
        let (in_catalog, en, cip, cop, ccr) = match catalog.get(mid) {
            Some((en, ip, op, cr, _)) => (true, *en == 1, *ip, *op, *cr),
            None => (false, false, 0, 0, 0),
        };
        let p = pmap.get(mid);
        list.push(serde_json::json!({
            "id": mid,
            "provider": provider,
            "in_catalog": in_catalog,
            "enabled": en,
            "catalog_input": cip, "catalog_output": cop, "catalog_cache_read": ccr,
            "input": p.map(|x| x.input).unwrap_or(0),
            "output": p.map(|x| x.output).unwrap_or(0),
            "cache_read": p.map(|x| x.cache_read).unwrap_or(0),
            "per_call": p.map(|x| x.per_call).unwrap_or(0),
            "billing_mode": p.map(|x| x.billing_mode.clone()).unwrap_or_else(|| "token".into()),
            "priced": p.map(|x| x.input > 0 || x.output > 0 || x.per_call > 0).unwrap_or(false),
        }));
    }
    Ok(Json(serde_json::json!({"models":list,"count":list.len(),"provider":provider})))
}
#[derive(Clone, Deserialize)] struct BindingReq { channel_id: i64, upstream_model: String, #[serde(default)] enabled: bool, #[serde(default)] priority: i64 }
#[derive(Deserialize)] struct BindingsReq { bindings: Vec<BindingReq> }
async fn admin_model_bindings(State(state): State<AppState>, h: HeaderMap, Path(id): Path<String>, Json(req): Json<BindingsReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let model_id = id.clone();
    let bindings = req.bindings.clone();
    if bindings.len() > 32 { return Err(bad("too_many_bindings", "来源渠道过多")); }
    db(&state, move |c| {
        let exists: i64 = c.query_row("SELECT COUNT(*) FROM models WHERE id=?1", params![model_id], |r| r.get(0)).unwrap_or(0);
        if exists == 0 { return Err(notfound("模型不存在")); }
        let mut seen: std::collections::HashSet<i64> = std::collections::HashSet::new();
        for b in &bindings {
            if !model_name_ok(b.upstream_model.trim()) { return Err(bad("invalid_upstream", "上游模型名无效")); }
            let n: i64 = c.query_row("SELECT COUNT(*) FROM channels WHERE id=?1", params![b.channel_id], |r| r.get(0)).unwrap_or(0);
            if n == 0 { return Err(bad("unknown_channel", "渠道不存在")); }
            if !seen.insert(b.channel_id) { return Err(bad("duplicate_channel", "同一渠道只能绑定一次")); }
        }
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let existing: Vec<(i64, i64)> = {
            let mut st = tx.prepare("SELECT id, channel_id FROM model_bindings WHERE model_id=?1").map_err(|_| internal("q"))?;
            let it = st.query_map(params![model_id], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?))).map_err(|_| internal("q"))?;
            it.filter_map(|x| x.ok()).collect()
        };
        for (bid, cid) in existing { if !bindings.iter().any(|b| b.channel_id == cid) { tx.execute("DELETE FROM model_bindings WHERE id=?1", params![bid]).map_err(|_| internal("unbind"))?; } }
        for b in &bindings {
            tx.execute("INSERT INTO model_bindings(model_id,channel_id,upstream_model,enabled,priority,created_at) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(model_id,channel_id) DO UPDATE SET upstream_model=?3, enabled=?4, priority=?5, missing_since=0", params![model_id, b.channel_id, b.upstream_model.trim(), b.enabled as i64, b.priority, now()]).map_err(|_| internal("bind model"))?;
        }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("来源渠道已保存"))
}
#[derive(Deserialize)] struct ModelRenameReq { new_id: String }
async fn admin_rename_model(State(state): State<AppState>, h: HeaderMap, Path(id): Path<String>, Json(req): Json<ModelRenameReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let new_id = req.new_id.trim().to_string();
    if !model_name_ok(&new_id) { return Err(bad("invalid_model", "模型 ID 无效")); }
    let old_id = id.clone();
    if new_id == old_id { return Ok(ok_msg("模型 ID 未变化")); }
    db(&state, move |c| {
        let exists: i64 = c.query_row("SELECT COUNT(*) FROM models WHERE id=?1", params![old_id], |r| r.get(0)).unwrap_or(0);
        if exists == 0 { return Err(notfound("模型不存在")); }
        let dup: i64 = c.query_row("SELECT COUNT(*) FROM models WHERE id=?1", params![new_id], |r| r.get(0)).unwrap_or(0);
        if dup > 0 { return Err(conflict("目标模型 ID 已存在")); }
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        tx.execute("INSERT INTO models(id,name,description,provider,input_price,output_price,currency,minor_digits,enabled,cache_read_price,cache_write_price,offpeak_input_price,offpeak_output_price,offpeak_start,offpeak_end,cache_write_12h_price,enable_groups,tiers,billing_mode,per_call_price,category,discount) SELECT ?1,name,description,provider,input_price,output_price,currency,minor_digits,enabled,cache_read_price,cache_write_price,offpeak_input_price,offpeak_output_price,offpeak_start,offpeak_end,cache_write_12h_price,enable_groups,tiers,billing_mode,per_call_price,category,discount FROM models WHERE id=?2", params![new_id, old_id]).map_err(|_| internal("rename copy"))?;
        tx.execute("DELETE FROM model_bindings WHERE model_id=?1", params![new_id]).map_err(|_| internal("rename bindings"))?;
        tx.execute("UPDATE model_bindings SET model_id=?1 WHERE model_id=?2", params![new_id, old_id]).map_err(|_| internal("rename bindings"))?;
        tx.execute("DELETE FROM models WHERE id=?1", params![old_id]).map_err(|_| internal("rename drop"))?;
        // 同步免费额度模型列表与匿名别名里的旧模型 ID，避免改名后免费额度失效
        if let Ok(raw) = tx.query_row("SELECT value FROM settings WHERE key='free_plan_models'", [], |r| r.get::<_, String>(0)) {
            if let Ok(mut list) = serde_json::from_str::<Vec<String>>(&raw) {
                if list.iter().any(|m| m == &old_id) {
                    for m in list.iter_mut() { if m == &old_id { *m = new_id.clone(); } }
                    if let Ok(js) = serde_json::to_string(&list) { let _ = tx.execute("INSERT INTO settings(key,value) VALUES('free_plan_models',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![js]); }
                }
            }
        }
        if let Ok(raw) = tx.query_row("SELECT value FROM settings WHERE key='free_plan_aliases'", [], |r| r.get::<_, String>(0)) {
            if let Ok(mut map) = serde_json::from_str::<std::collections::HashMap<String, String>>(&raw) {
                if let Some(a) = map.remove(&old_id) { map.insert(new_id.clone(), a); }
                if let Ok(js) = serde_json::to_string(&map) { let _ = tx.execute("INSERT INTO settings(key,value) VALUES('free_plan_aliases',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![js]); }
            }
        }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("模型已改名"))
}
async fn admin_channel_import(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<ChannelImportReq>) -> R<Json<serde_json::Value>> {
    let admin = require_admin(&state, &h).await?;
    let markup = rdb(&state, |c| Ok(meta_get(c, "default_markup_pct"))).await.unwrap_or(0);
    let mut ratio = req.price_ratio;
    if !ratio.is_finite() || ratio <= 0.0 { ratio = 1.0 + (markup.max(0) as f64) / 100.0; }
    let ratio = ratio.clamp(0.0, 100.0);
    let cipher = state.cipher.clone();
    let (base_url, enc, provider, existing_json) = db(&state, move |c| c.query_row("SELECT base_url,enc_key,provider,models FROM channels WHERE id=?1", params![id], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,String>(2)?, r.get::<_,String>(3)?))).map_err(|_| notfound("渠道不存在"))).await?;
    let key = decrypt(&cipher, &enc)?;
    let url = format!("{}/models", base_url.trim_end_matches('/'));
    let resp = state.http.get(&url).bearer_auth(&key).timeout(Duration::from_secs(20)).send().await.map_err(|e| bad("upstream_unreachable", format!("无法连接上游: {}", e)))?;
    if !resp.status().is_success() { return Err(bad("upstream_error", format!("上游返回 {}", resp.status()))); }
    let body: serde_json::Value = resp.json().await.map_err(|_| bad("upstream_bad_json", "上游响应非 JSON"))?;
    let upstream: std::collections::HashSet<String> = body.get("data").and_then(|d| d.as_array()).map(|arr| arr.iter().filter_map(|m| m.get("id").and_then(|i| i.as_str()).map(|x| x.to_string())).collect()).unwrap_or_default();
    if upstream.is_empty() { return Err(bad("upstream_no_models", "上游未返回模型列表")); }
    let mut selected: Vec<String> = Vec::new();
    for m in &req.models { if upstream.contains(m) && !selected.contains(m) { selected.push(m.clone()); } }
    if selected.is_empty() { return Err(bad("no_selection", "请至少选择一个上游模型")); }
    let pricing = fetch_upstream_pricing(&state, &base_url, &key).await.map(|(p, _)| p).unwrap_or_default();
    let local_groups: std::collections::HashSet<String> = rdb(&state, |c| {
        let mut st = c.prepare("SELECT name FROM groups WHERE enabled=1").map_err(|_| internal("q"))?;
        let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(|_| internal("q"))?;
        Ok(rows.filter_map(|x| x.ok()).collect::<std::collections::HashSet<String>>())
    }).await.unwrap_or_default();
    for g in &req.groups {
        if !local_groups.contains(g) { return Err(bad("unknown_group", format!("分组不存在: {}", g))); }
    }
    let pmap: std::collections::HashMap<String, SyncedPrice> = pricing.into_iter().map(|mut p| {
        // Upstream New API group names rarely match local access groups; keep only groups that exist locally.
        // An empty list means "all groups allowed", so imported models stay callable.
        p.enable_groups.retain(|g| local_groups.contains(g));
        (p.name.clone(), p)
    }).collect();
    let mut merged = selected.clone();
    if !req.replace {
        if let Ok(prev) = serde_json::from_str::<Vec<String>>(&existing_json) {
            for m in prev { if !merged.contains(&m) { merged.push(m); } }
        }
    }
    let models_json = serde_json::to_string(&merged).unwrap_or_else(|_| "[]".into());
    let selected_for_db = selected.clone();
    let req_groups = req.groups.clone();
    let req_category = req.category.clone();
    let req_enable = req.enable;
    let req_rename = req.rename.clone();
    let req_priority = req.priority;
    let req_replace = req.replace;
    let req_update_prices = req.update_prices;
    let (imported, updated, unpriced): (usize, usize, Vec<String>) = db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        tx.execute("UPDATE channels SET models=?1 WHERE id=?2", params![models_json, id]).map_err(|_| internal("update channel"))?;
        let scale = |v: i64| -> i64 { if v > 0 { ((v as f64) * ratio).round().max(1.0) as i64 } else { 0 } };
        let mut imported = 0usize; let mut updated = 0usize; let mut unpriced: Vec<String> = Vec::new();
        let mut kept: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
        let cat = if req_category.trim().is_empty() { String::new() } else { req_category.trim().to_string() };
        for mid in &selected_for_db {
            let pub_id = req_rename.get(mid).cloned().unwrap_or_else(|| mid.clone());
            let pub_id = pub_id.trim().to_string();
            if !model_name_ok(&pub_id) { unpriced.push(format!("{} (模型名无效)", mid)); continue; }
            kept.insert((pub_id.clone(), mid.clone()));
            let (ip, op, cr, cw, cw12, pc, bm, tj, gj) = match pmap.get(mid) {
                Some(p) => {
                    let tiers: Vec<serde_json::Value> = p.tiers.iter().map(|t| serde_json::json!({"name":t.name,"max_context":t.max_context,"input_price":scale(t.input_price),"output_price":scale(t.output_price),"cache_read_price":scale(t.cache_read_price),"cache_write_price":scale(t.cache_write_price),"cache_write_12h_price":scale(t.cache_write_12h_price)})).collect();
                    (scale(p.input), scale(p.output), scale(p.cache_read), scale(p.cache_write), scale(p.cache_write_12h), scale(p.per_call), p.billing_mode.clone(), serde_json::to_string(&tiers).unwrap_or_else(|_| "[]".into()), serde_json::to_string(&p.enable_groups).unwrap_or_else(|_| "[]".into()))
                }
                None => (0, 0, 0, 0, 0, 0, "token".to_string(), "[]".to_string(), "[]".to_string()),
            };
            let groups_json = if req_groups.is_empty() { gj } else { serde_json::to_string(&req_groups).unwrap_or_else(|_| "[]".into()) };
            if ip <= 0 && op <= 0 && pc <= 0 { unpriced.push(mid.clone()); }
            let oldp: Option<(i64, i64)> = tx.query_row("SELECT input_price,output_price FROM models WHERE id=?1", params![pub_id], |r| Ok((r.get(0)?, r.get(1)?))).ok();
            let exists = oldp.is_some();
            let vp = { let a = detect_vendor(&pub_id); if a != "Other" { a } else { detect_vendor(mid) } }.to_string();
            let prov = if vp != "Other" { vp } else { provider.clone() };
            if exists {
                if req_update_prices {
                    tx.execute("UPDATE models SET provider=CASE WHEN provider='' THEN ?1 ELSE provider END, input_price=?2, output_price=?3, cache_read_price=?4, cache_write_price=?5, cache_write_12h_price=?6, per_call_price=?7, billing_mode=?8, tiers=?9, enable_groups=?10, category=CASE WHEN ?11='' THEN category ELSE ?11 END, currency='USD', minor_digits=0, enabled=CASE WHEN ?12=1 THEN 1 ELSE enabled END WHERE id=?13", params![prov, ip, op, cr, cw, cw12, pc, bm, tj, groups_json, cat, req_enable as i64, pub_id]).map_err(|_| internal("update model"))?;
                } else if req_enable || !cat.is_empty() {
                    tx.execute("UPDATE models SET provider=CASE WHEN provider='' THEN ?1 ELSE provider END, category=CASE WHEN ?2='' THEN category ELSE ?2 END, enabled=CASE WHEN ?3=1 THEN 1 ELSE enabled END WHERE id=?4", params![prov, cat, req_enable as i64, pub_id]).map_err(|_| internal("update model"))?;
                } else {
                    tx.execute("UPDATE models SET provider=CASE WHEN provider='' THEN ?1 ELSE provider END WHERE id=?2", params![prov, pub_id]).map_err(|_| internal("update model"))?;
                }
                updated += 1;
            } else {
                tx.execute("INSERT INTO models(id,name,description,provider,input_price,output_price,currency,minor_digits,enabled,cache_read_price,cache_write_price,cache_write_12h_price,tiers,enable_groups,billing_mode,per_call_price,category,discount) VALUES(?1,?1,'',?2,?3,?4,'USD',0,?5,?6,?7,?8,?9,?10,?11,?12,?13,0)", params![pub_id, prov, ip, op, req_enable as i64, cr, cw, cw12, tj, groups_json, bm, pc, if cat.is_empty() { "通用".to_string() } else { cat.clone() }]).map_err(|_| internal("insert model"))?;
                imported += 1;
            }
            tx.execute("INSERT INTO model_bindings(model_id,channel_id,upstream_model,enabled,priority,created_at) VALUES(?1,?2,?3,1,?4,?5) ON CONFLICT(model_id,channel_id) DO UPDATE SET upstream_model=?3, enabled=1, priority=?4, missing_since=0", params![pub_id, id, mid, req_priority, now()]).map_err(|_| internal("bind model"))?;
            let (oi, oo) = oldp.unwrap_or((0, 0));
            audit_price(&tx, admin, id, mid, "import", oi, ip, oo, op, ratio)?;
        }
        if req_replace {
            let brows: Vec<(i64, String, String)> = {
                let mut st = tx.prepare("SELECT id, model_id, upstream_model FROM model_bindings WHERE channel_id=?1").map_err(|_| internal("q"))?;
                let it = st.query_map(params![id], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,String>(1)?, r.get::<_,String>(2)?))).map_err(|_| internal("q"))?;
                it.filter_map(|x| x.ok()).collect()
            };
            for (bid, mid, up) in brows { if !kept.contains(&(mid, up)) { tx.execute("DELETE FROM model_bindings WHERE id=?1", params![bid]).map_err(|_| internal("unbind"))?; } }
        }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok((imported, updated, unpriced))
    }).await?;
    Ok(Json(serde_json::json!({"imported":imported,"updated":updated,"models":selected,"unpriced":unpriced,"ratio":ratio,"channel_models":merged})))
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
            tx.execute("INSERT INTO models(id,name,provider,input_price,output_price,currency,minor_digits,enabled,discount) VALUES(?1,?1,?2,0,0,'USD',0,0,0) ON CONFLICT(id) DO UPDATE SET provider=CASE WHEN models.provider='' THEN ?2 ELSE models.provider END", params![mid, provider]).map_err(|_| internal("insert model"))?;
        }
        // 渠道方已下架的模型：只停用对应绑定并留痕，公开模型与其他渠道的绑定不受影响
        let id_set: std::collections::HashSet<String> = ids.iter().cloned().collect();
        let brows: Vec<(i64, String)> = {
            let mut st = tx.prepare("SELECT id, upstream_model FROM model_bindings WHERE channel_id=?1").map_err(|_| internal("q"))?;
            let it = st.query_map(params![id], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,String>(1)?))).map_err(|_| internal("q"))?;
            it.filter_map(|x| x.ok()).collect()
        };
        for (bid, up) in brows {
            if id_set.contains(&up) { tx.execute("UPDATE model_bindings SET missing_since=0 WHERE id=?1", params![bid]).map_err(|_| internal("bindings"))?; }
            else { tx.execute("UPDATE model_bindings SET enabled=0, missing_since=CASE WHEN missing_since=0 THEN ?1 ELSE missing_since END WHERE id=?2", params![now(), bid]).map_err(|_| internal("bindings"))?; }
        }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await?;
    Ok(Json(serde_json::json!({"synced":count,"models":ids_resp})))
}

// ---------- groups ----------
async fn groups_public(State(state): State<AppState>) -> R<Json<serde_json::Value>> {
    rdb(&state, |c| {
        let mut st = c.prepare("SELECT name,ratio,description FROM groups WHERE enabled=1 ORDER BY ratio DESC, name").map_err(|_| internal("q"))?;
        let rows = st.query_map([], |r| Ok(serde_json::json!({"name":r.get::<_,String>(0)?,"ratio":r.get::<_,f64>(1)?,"description":r.get::<_,String>(2)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"success":true,"data":data})))
    }).await
}
async fn admin_groups(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| {
        let mut st = c.prepare("SELECT name,ratio,description,enabled FROM groups ORDER BY ratio DESC, name").map_err(|_| internal("q"))?;
        let rows = st.query_map([], |r| Ok(serde_json::json!({"name":r.get::<_,String>(0)?,"ratio":r.get::<_,f64>(1)?,"description":r.get::<_,String>(2)?,"enabled":r.get::<_,i64>(3)?==1}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data})))
    }).await
}
async fn admin_group_save(State(state): State<AppState>, h: HeaderMap, Json(req): Json<GroupReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 32 || name.contains(',') { return Err(bad("invalid_group", "分组名称无效")); }
    if !req.ratio.is_finite() || req.ratio < 0.0 || req.ratio > 1000.0 { return Err(bad("invalid_ratio", "倍率无效")); }
    if req.description.len() > 200 { return Err(bad("invalid_group", "描述过长")); }
    db(&state, move |c| {
        c.execute("INSERT INTO groups(name,ratio,description,enabled) VALUES(?1,?2,?3,?4) ON CONFLICT(name) DO UPDATE SET ratio=?2, description=?3, enabled=?4", params![name, req.ratio, req.description, req.enabled as i64]).map_err(|_| internal("save group"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("分组已保存"))
}
async fn admin_group_delete(State(state): State<AppState>, h: HeaderMap, Path(name): Path<String>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if name == "default" { return Err(bad("group_protected", "默认分组不能删除")); }
    let name2 = name.clone();
    db(&state, move |c| {
        let used: i64 = c.query_row("SELECT COUNT(*) FROM users WHERE group_name=?1", params![name2], |r| r.get(0)).unwrap_or(0);
        if used > 0 { return Err(conflict("分组仍有用户在使用")); }
        let mut st = c.prepare("SELECT id, enable_groups FROM models").map_err(|_| internal("q"))?;
        let rows: Vec<(String, String)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        drop(st);
        for (id, eg) in rows {
            let mut list: Vec<String> = serde_json::from_str(&eg).unwrap_or_default();
            if list.iter().any(|g| g == &name2) {
                list.retain(|g| g != &name2);
                let js = serde_json::to_string(&list).unwrap_or_else(|_| "[]".into());
                c.execute("UPDATE models SET enable_groups=?1 WHERE id=?2", params![js, id]).map_err(|_| internal("update model groups"))?;
            }
        }
        let n = c.execute("DELETE FROM groups WHERE name=?1", params![name2]).map_err(|_| internal("del group"))?;
        if n == 0 { return Err(notfound("分组不存在")); }
        Ok(())
    }).await?;
    Ok(ok_msg("分组已删除"))
}

// ---------- site settings / metrics / model batch ----------
#[derive(Deserialize)] struct ModelBatchReq { ids: Vec<String>, action: String, #[serde(default)] discount: Option<i64>, #[serde(default)] ratio: Option<f64>, #[serde(default)] description: Option<String> }
#[derive(Deserialize)] struct SiteReq { #[serde(default)] site_name: String, #[serde(default)] hero_title: String, #[serde(default)] hero_subtitle: String, #[serde(default)] seo_title: String, #[serde(default)] seo_description: String, #[serde(default)] seo_keywords: String, #[serde(default)] terms: String, #[serde(default)] api_base_urls: Vec<String>, #[serde(default)] site_name_en: String, #[serde(default)] hero_title_en: String, #[serde(default)] hero_subtitle_en: String, #[serde(default)] seo_title_en: String, #[serde(default)] seo_description_en: String, #[serde(default)] terms_en: String, #[serde(default)] download_links: String, #[serde(default)] download_links_en: String, #[serde(default)] season_theme: String, #[serde(default)] contact_info: String }
#[derive(Deserialize)] struct LogoReq { #[serde(default)] data_url: String }

async fn admin_models_batch(State(state): State<AppState>, h: HeaderMap, Json(req): Json<ModelBatchReq>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    if req.ids.is_empty() || req.ids.len() > 500 { return Err(bad("invalid_ids", "模型列表为空或过多")); }
    let action = req.action.clone();
    if !["enable","disable","delete","discount","markup","description"].contains(&action.as_str()) { return Err(bad("invalid_action", "未知批量操作")); }
    let batch_discount = req.discount;
    let batch_ratio = req.ratio;
    let batch_desc = req.description.clone();
    if action == "discount" {
        let d = batch_discount.ok_or_else(|| bad("invalid_discount", "缺少减免比例"))?;
        if !discount_ok(d) { return Err(bad("invalid_discount", "减免需为 0–100")); }
    }
    if action == "markup" {
        let r = batch_ratio.unwrap_or(0.0);
        if !r.is_finite() || r <= 0.0 || r > 100.0 { return Err(bad("invalid_ratio", "统一倍率需在 0–100 之间")); }
    }
    if action == "description" {
        let d = batch_desc.clone().unwrap_or_default();
        if d.len() > 500 { return Err(bad("invalid_description", "模型描述过长")); }
    }
    let (done, skipped) = db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let mut done = 0usize; let mut skipped: Vec<String> = Vec::new();
        for id in &req.ids {
            let exists: i64 = tx.query_row("SELECT COUNT(*) FROM models WHERE id=?1", params![id], |r| r.get(0)).unwrap_or(0);
            if exists == 0 { skipped.push(id.clone()); continue; }
            match action.as_str() {
                "enable" => {
                    let (ip, op, pc, bm): (i64, i64, i64, String) = tx.query_row("SELECT input_price,output_price,per_call_price,COALESCE(billing_mode,'token') FROM models WHERE id=?1", params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap_or((0,0,0,"token".into()));
                    if (bm == "per_call" && pc <= 0) || (bm != "per_call" && ip <= 0 && op <= 0) { skipped.push(id.clone()); continue; }
                    tx.execute("UPDATE models SET enabled=1 WHERE id=?1", params![id]).map_err(|_| internal("batch"))?; done += 1;
                }
                "disable" => { tx.execute("UPDATE models SET enabled=0 WHERE id=?1", params![id]).map_err(|_| internal("batch"))?; done += 1; }
                "discount" => {
                    tx.execute("UPDATE models SET discount=?1 WHERE id=?2", params![batch_discount.unwrap_or(0), id]).map_err(|_| internal("batch discount"))?; done += 1;
                }
                "markup" => {
                    let r = batch_ratio.unwrap_or(1.0);
                    let scale = |v: i64| -> i64 { if v > 0 { ((v as f64) * r).round().max(1.0) as i64 } else { 0 } };
                    let row: (i64, i64, i64, i64, i64, i64, i64, i64, String) = tx.query_row("SELECT input_price,output_price,cache_read_price,cache_write_price,cache_write_12h_price,offpeak_input_price,offpeak_output_price,per_call_price,COALESCE(tiers,'[]') FROM models WHERE id=?1", params![id], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?, x.get(4)?, x.get(5)?, x.get(6)?, x.get(7)?, x.get(8)?))).unwrap_or((0, 0, 0, 0, 0, 0, 0, 0, "[]".into()));
                    let (ip, op, cr, cw, cw12, oi, oo, pc) = (scale(row.0), scale(row.1), scale(row.2), scale(row.3), scale(row.4), scale(row.5), scale(row.6), scale(row.7));
                    let mut tiers: Vec<ModelTier> = serde_json::from_str(&row.8).unwrap_or_default();
                    for t in tiers.iter_mut() { t.input_price = scale(t.input_price); t.output_price = scale(t.output_price); t.cache_read_price = scale(t.cache_read_price); t.cache_write_price = scale(t.cache_write_price); t.cache_write_12h_price = scale(t.cache_write_12h_price); }
                    let tiers_json = serde_json::to_string(&tiers).unwrap_or_else(|_| "[]".into());
                    tx.execute("UPDATE models SET input_price=?1,output_price=?2,cache_read_price=?3,cache_write_price=?4,cache_write_12h_price=?5,offpeak_input_price=?6,offpeak_output_price=?7,per_call_price=?8,tiers=?9 WHERE id=?10", params![ip, op, cr, cw, cw12, oi, oo, pc, tiers_json, id]).map_err(|_| internal("batch markup"))?; done += 1;
                }
                "description" => {
                    tx.execute("UPDATE models SET description=?1 WHERE id=?2", params![batch_desc.clone().unwrap_or_default(), id]).map_err(|_| internal("batch description"))?; done += 1;
                }
                _ => {
                    let t = now();
                    let listings: i64 = tx.query_row("SELECT COUNT(*) FROM listings WHERE status='active' AND kind='free' AND expires_at>?1 AND model=?2", params![t, id], |r| r.get(0)).unwrap_or(0);
                    if listings > 0 { skipped.push(id.clone()); continue; }
                    tx.execute("DELETE FROM model_bindings WHERE model_id=?1", params![id]).map_err(|_| internal("batch"))?;
                    tx.execute("DELETE FROM models WHERE id=?1", params![id]).map_err(|_| internal("batch"))?; done += 1;
                }
            }
        }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok((done, skipped))
    }).await?;
    Ok(Json(serde_json::json!({"done":done,"skipped":skipped})))
}
async fn public_metrics(State(state): State<AppState>) -> R<Json<serde_json::Value>> {
    rdb(&state, |c| {
        let cut = now() - 86400;
        let (reqs, ok, avg_lat, tok_sum, ok_dur, ok_tok): (i64,i64,f64,i64,i64,i64) = c.query_row(
          "SELECT COUNT(*), COALESCE(SUM(ok),0), COALESCE(AVG(CASE WHEN ok=1 THEN latency_ms END),0), COALESCE(SUM(tokens),0), COALESCE(SUM(CASE WHEN ok=1 THEN duration_ms END),0), COALESCE(SUM(CASE WHEN ok=1 THEN tokens END),0) FROM relay_events WHERE created_at>=?1", params![cut],
          |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))).unwrap_or((0,0,0.0,0,0,0));
        let tps = if ok_dur > 0 { ok_tok as f64 * 1000.0 / ok_dur as f64 } else { 0.0 };
        let mut st = c.prepare("SELECT model, COUNT(*), COALESCE(SUM(ok),0), COALESCE(AVG(CASE WHEN ok=1 THEN latency_ms END),0), COALESCE(SUM(CASE WHEN ok=1 THEN duration_ms END),0), COALESCE(SUM(CASE WHEN ok=1 THEN tokens END),0) FROM relay_events WHERE created_at>=?1 AND model<>'' GROUP BY model").map_err(|_| internal("q"))?;
        let mut models = serde_json::Map::new();
        let rows = st.query_map(params![cut], |r| Ok((r.get::<_,String>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?, r.get::<_,f64>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?))).map_err(|_| internal("q"))?;
        for row in rows.filter_map(|x| x.ok()) {
            let (name, n, okc, lat, dsum, tsum) = row;
            models.insert(name, serde_json::json!({"requests":n,"success_rate":if n>0{okc as f64/n as f64}else{0.0},"latency_ms":lat,"tps":if dsum>0{tsum as f64*1000.0/dsum as f64}else{0.0}}));
        }
        Ok(Json(serde_json::json!({"window_hours":24,"requests":reqs,"success_rate":if reqs>0{ok as f64/reqs as f64}else{0.0},"latency_ms":avg_lat,"tps":tps,"tokens":tok_sum,"models":serde_json::Value::Object(models)})))
    }).await
}
async fn public_downloads(State(state): State<AppState>) -> R<Json<serde_json::Value>> {
    let repo = std::env::var("GATEWAY_REPO").unwrap_or_else(|_| "huanxiang666/rust-api-gateway".into());
    let fallback = format!("https://github.com/{}/releases/latest", repo);
    let url = format!("https://api.github.com/repos/{}/releases/latest", repo);
    let resp = state.http.get(&url).header("User-Agent", "rust-api-gateway").timeout(Duration::from_secs(6)).send().await;
    if let Ok(r) = resp {
        if r.status().is_success() {
            if let Ok(v) = r.json::<serde_json::Value>().await {
                let assets: Vec<serde_json::Value> = v.get("assets").and_then(|a| a.as_array()).map(|arr| arr.iter().filter_map(|a| {
                    Some(serde_json::json!({"name": a.get("name")?.as_str()?, "size": a.get("size")?.as_i64().unwrap_or(0), "url": a.get("browser_download_url")?.as_str()?}))
                }).collect()).unwrap_or_default();
                let sha = assets.iter().find(|a| a.get("name").and_then(|n| n.as_str()).map(|n| n.contains("SHA256")).unwrap_or(false)).cloned();
                return Ok(Json(serde_json::json!({
                    "repo": repo, "tag": v.get("tag_name").and_then(|x| x.as_str()).unwrap_or(""),
                    "html_url": v.get("html_url").and_then(|x| x.as_str()).unwrap_or(&fallback),
                    "published_at": v.get("published_at").and_then(|x| x.as_str()).unwrap_or(""),
                    "assets": assets, "sha": sha, "fallback": false
                })));
            }
        }
    }
    Ok(Json(serde_json::json!({"repo": repo, "tag": "", "html_url": fallback, "assets": [], "sha": null, "fallback": true})))
}
async fn site_public(State(state): State<AppState>) -> R<Json<serde_json::Value>> {
    rdb(&state, |c| {
        let logo = get_setting(c, "logo", "");
        Ok(Json(serde_json::json!({
            "site_name": get_setting(c,"site_name","Rust Gateway"),
            "hero_title": get_setting(c,"hero_title",""),
            "hero_subtitle": get_setting(c,"hero_subtitle",""),
            "seo_title": get_setting(c,"seo_title",""),
            "seo_description": get_setting(c,"seo_description",""),
            "seo_keywords": get_setting(c,"seo_keywords",""),
            "terms": get_setting(c,"terms",""),
            "site_name_en": get_setting(c,"site_name_en",""),
            "hero_title_en": get_setting(c,"hero_title_en",""),
            "hero_subtitle_en": get_setting(c,"hero_subtitle_en",""),
            "seo_title_en": get_setting(c,"seo_title_en",""),
            "seo_description_en": get_setting(c,"seo_description_en",""),
            "terms_en": get_setting(c,"terms_en",""),
            "download_links": get_setting(c,"download_links",""),
            "download_links_en": get_setting(c,"download_links_en",""),
            "has_logo": !logo.is_empty(),
            "logo_version": get_setting(c,"logo_updated","0").parse::<i64>().unwrap_or(0),
            "api_base_urls": parse_api_urls(&get_setting(c,"api_base_urls","")),
            "season_theme": get_setting(c,"season_theme","auto"),
            "contact_info": get_setting(c,"contact_info",""),
            "referral_reward_pct": referral_bp(c) as f64 / 100.0
        })))
    }).await
}
async fn admin_site_get(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| {
        let logo = get_setting(c, "logo", "");
        Ok(Json(serde_json::json!({
            "site_name": get_setting(c,"site_name",""),
            "hero_title": get_setting(c,"hero_title",""),
            "hero_subtitle": get_setting(c,"hero_subtitle",""),
            "seo_title": get_setting(c,"seo_title",""),
            "seo_description": get_setting(c,"seo_description",""),
            "seo_keywords": get_setting(c,"seo_keywords",""),
            "terms": get_setting(c,"terms",""),
            "site_name_en": get_setting(c,"site_name_en",""),
            "hero_title_en": get_setting(c,"hero_title_en",""),
            "hero_subtitle_en": get_setting(c,"hero_subtitle_en",""),
            "seo_title_en": get_setting(c,"seo_title_en",""),
            "seo_description_en": get_setting(c,"seo_description_en",""),
            "terms_en": get_setting(c,"terms_en",""),
            "download_links": get_setting(c,"download_links",""),
            "download_links_en": get_setting(c,"download_links_en",""),
            "has_logo": !logo.is_empty(),
            "logo_version": get_setting(c,"logo_updated","0").parse::<i64>().unwrap_or(0),
            "api_base_urls": parse_api_urls(&get_setting(c,"api_base_urls","")),
            "season_theme": get_setting(c,"season_theme","auto"),
            "contact_info": get_setting(c,"contact_info","")
        })))
    }).await
}
async fn admin_site_update(State(state): State<AppState>, h: HeaderMap, Json(req): Json<SiteReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if req.site_name.len() > 80 || req.hero_title.len() > 200 || req.hero_subtitle.len() > 600 || req.seo_title.len() > 200 || req.seo_description.len() > 500 || req.seo_keywords.len() > 300 || req.terms.len() > 20000 || req.contact_info.len() > 1000 { return Err(bad("too_long", "内容超出长度限制")); }
    let mut urls = req.api_base_urls.clone();
    urls.retain(|u| !u.trim().is_empty());
    if urls.len() > 10 { return Err(bad("too_many_urls", "API 地址最多 10 个")); }
    for u in &urls {
        let u = u.trim();
        if u.len() > 200 || !(u.starts_with("https://") || u.starts_with("http://")) { return Err(bad("invalid_url", "API 地址需为 http(s) 且不超过 200 字符")); }
    }
    let urls_json = serde_json::to_string(&urls).unwrap_or_else(|_| "[]".into());
    let season = req.season_theme.trim().to_string();
    if !["auto","spring","summer","autumn","winter"].contains(&season.as_str()) { return Err(bad("invalid_season", "季节主题无效")); }
    db(&state, move |c| {
        let pairs = [
            ("site_name", req.site_name.trim()), ("hero_title", req.hero_title.trim()), ("hero_subtitle", req.hero_subtitle.trim()),
            ("seo_title", req.seo_title.trim()), ("seo_description", req.seo_description.trim()), ("seo_keywords", req.seo_keywords.trim()), ("terms", req.terms.trim()),
            ("site_name_en", req.site_name_en.trim()), ("hero_title_en", req.hero_title_en.trim()), ("hero_subtitle_en", req.hero_subtitle_en.trim()),
            ("seo_title_en", req.seo_title_en.trim()), ("seo_description_en", req.seo_description_en.trim()), ("terms_en", req.terms_en.trim()),
            ("download_links", req.download_links.trim()),
            ("download_links_en", req.download_links_en.trim()),
            ("season_theme", season.as_str()),
            ("contact_info", req.contact_info.trim()),
        ];
        set_setting(c, "api_base_urls", &urls_json).map_err(|_| internal("save settings"))?;
        for (k, v) in pairs { set_setting(c, k, v).map_err(|_| internal("save settings"))?; }
        Ok(())
    }).await?;
    Ok(ok_msg("站点设置已保存"))
}
async fn admin_site_logo(State(state): State<AppState>, h: HeaderMap, Json(req): Json<LogoReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let d = req.data_url.trim().to_string();
    if d.is_empty() { return Err(bad("invalid_logo", "缺少图片数据")); }
    let rest = d.strip_prefix("data:image/").ok_or_else(|| bad("invalid_logo", "仅支持 data:image/... 格式"))?;
    let (mt, bpart) = rest.split_once(";base64,").ok_or_else(|| bad("invalid_logo", "仅支持 base64 图片"))?;
    if !["png","jpeg","jpg","webp","gif"].contains(&mt) { return Err(bad("invalid_logo", "仅支持 PNG / JPG / WebP / GIF")); }
    let bytes = B64.decode(bpart.trim()).map_err(|_| bad("invalid_logo", "图片解码失败"))?;
    if bytes.len() > 512 * 1024 { return Err(bad("logo_too_large", "图片不得超过 512 KB")); }
    db(&state, move |c| {
        set_setting(c, "logo", &d).map_err(|_| internal("save logo"))?;
        set_setting(c, "logo_updated", &now().to_string()).map_err(|_| internal("save logo"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("Logo 已更新"))
}
async fn admin_site_logo_delete(State(state): State<AppState>, h: HeaderMap) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    db(&state, move |c| {
        set_setting(c, "logo", "").map_err(|_| internal("save logo"))?;
        set_setting(c, "logo_updated", &now().to_string()).map_err(|_| internal("save logo"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("已恢复默认闪电图标"))
}
async fn vendor_icon(Path(name): Path<String>) -> Response {
    let svg: &'static str = match name.as_str() {
        "openai.svg" => include_str!("../web/vendor-icons/openai.svg"),
        "anthropic.svg" => include_str!("../web/vendor-icons/anthropic.svg"),
        "deepseek.svg" => include_str!("../web/vendor-icons/deepseek.svg"),
        "google.svg" => include_str!("../web/vendor-icons/google.svg"),
        "gemini.svg" => include_str!("../web/vendor-icons/gemini.svg"),
        "qwen.svg" => include_str!("../web/vendor-icons/qwen.svg"),
        "alibaba.svg" => include_str!("../web/vendor-icons/alibaba.svg"),
        "moonshot.svg" => include_str!("../web/vendor-icons/moonshot.svg"),
        "kimi.svg" => include_str!("../web/vendor-icons/kimi.svg"),
        "zhipu.svg" => include_str!("../web/vendor-icons/zhipu.svg"),
        "meta.svg" => include_str!("../web/vendor-icons/meta.svg"),
        "mistral.svg" => include_str!("../web/vendor-icons/mistral.svg"),
        "xai.svg" => include_str!("../web/vendor-icons/xai.svg"),
        "minimax.svg" => include_str!("../web/vendor-icons/minimax.svg"),
        "bytedance.svg" => include_str!("../web/vendor-icons/bytedance.svg"),
        "doubao.svg" => include_str!("../web/vendor-icons/doubao.svg"),
        "microsoft.svg" => include_str!("../web/vendor-icons/microsoft.svg"),
        "newapi.svg" => include_str!("../web/vendor-icons/newapi.svg"),
        _ => return (StatusCode::NOT_FOUND, "not found").into_response(),
    };
    Response::builder().status(200).header("Content-Type", "image/svg+xml").header("Cache-Control", "public, max-age=86400").body(axum::body::Body::from(svg)).unwrap()
}
async fn site_logo(State(state): State<AppState>) -> Response {
    let d = rdb(&state, |c| Ok(get_setting(c, "logo", ""))).await.unwrap_or_default();
    if let Some(rest) = d.strip_prefix("data:image/") {
        if let Some((meta, b64)) = rest.split_once(";base64,") {
            // 不信任数据库里的 MIME：配置导入可写入任意值，只允许白名单并用归一化值生成响应头。
            let mt = meta.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            if ["png","jpeg","jpg","webp","gif","svg+xml"].contains(&mt.as_str()) {
                if let Ok(bytes) = B64.decode(b64) {
                    let mut rb = Response::builder().status(200)
                        .header("Content-Type", format!("image/{}", mt))
                        .header("Cache-Control", "no-cache")
                        .header("X-Content-Type-Options", "nosniff");
                    // 历史/导入数据可能仍含 SVG；单独直接访问时不允许其执行脚本。
                    if mt == "svg+xml" {
                        rb = rb.header("Content-Security-Policy", "sandbox; default-src 'none'; style-src 'unsafe-inline'");
                    }
                    if let Ok(resp) = rb.body(axum::body::Body::from(bytes)) { return resp; }
                }
            }
        }
    }
    (StatusCode::NOT_FOUND, Json(serde_json::json!({"error":{"code":"not_found","message":"未设置 Logo"}}))).into_response()
}

// ---------- bills ----------
async fn bills_query(state: &AppState, uid_filter: Option<i64>, q: ListQuery) -> R<Json<serde_json::Value>> {
    let days = q.days.unwrap_or(7).clamp(1, 3650);
    let max_limit = if uid_filter.is_some() { 1000 } else { 10_000 };
    let limit = q.limit.unwrap_or(100).clamp(1, max_limit);
    let offset = q.offset.unwrap_or(0).max(0);
    let model = q.model.unwrap_or_default().trim().to_string();
    let search = q.q.unwrap_or_default().trim().to_string();
    let cutoff = now() - days * 86400;
    let uid = uid_filter.unwrap_or(0);
    db(state, move |c| {
        let (total, total_amount): (i64, i64) = c.query_row(
            "SELECT COUNT(*), COALESCE(SUM(b.amount),0) FROM bills b LEFT JOIN users u ON u.id=b.user_id WHERE b.created_at>=?1 AND (?2=0 OR b.user_id=?2) AND (?3='' OR b.model=?3) AND (?4='' OR instr(lower(b.model),lower(?4))>0 OR instr(lower(COALESCE(u.username,'')),lower(?4))>0 OR CAST(b.user_id AS TEXT)=?4 OR CAST(b.ref AS TEXT)=?4 OR instr(lower(b.status),lower(?4))>0)",
            params![cutoff, uid, model, search], |r| Ok((r.get(0)?, r.get(1)?))).unwrap_or((0, 0));
        let mut stmt = c.prepare("SELECT b.id,b.user_id,b.model,b.input_tokens,b.output_tokens,b.amount,b.currency,b.minor_digits,b.status,b.created_at,b.cached_tokens,b.cache_write_tokens,b.cache_write_12h_tokens,COALESCE(b.ttfb_ms,0),COALESCE(b.duration_ms,0),COALESCE(b.billing_mode,'token'),COALESCE(u.username,'') FROM bills b LEFT JOIN users u ON u.id=b.user_id WHERE b.created_at>=?1 AND (?2=0 OR b.user_id=?2) AND (?3='' OR b.model=?3) AND (?4='' OR instr(lower(b.model),lower(?4))>0 OR instr(lower(COALESCE(u.username,'')),lower(?4))>0 OR CAST(b.user_id AS TEXT)=?4 OR CAST(b.ref AS TEXT)=?4 OR instr(lower(b.status),lower(?4))>0) ORDER BY b.id DESC LIMIT ?5 OFFSET ?6").map_err(|_| internal("q"))?;
        let map = |r: &rusqlite::Row| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"user_id":r.get::<_,i64>(1)?,"model":r.get::<_,String>(2)?,"input_tokens":r.get::<_,i64>(3)?,"output_tokens":r.get::<_,i64>(4)?,"amount":r.get::<_,i64>(5)?,"currency":r.get::<_,String>(6)?,"minor_digits":r.get::<_,i64>(7)?,"status":r.get::<_,String>(8)?,"created_at":r.get::<_,i64>(9)?,"cached_tokens":r.get::<_,i64>(10)?,"cache_write_tokens":r.get::<_,i64>(11)?,"cache_write_12h_tokens":r.get::<_,i64>(12)?,"ttfb_ms":r.get::<_,i64>(13)?,"duration_ms":r.get::<_,i64>(14)?,"billing_mode":r.get::<_,String>(15)?,"username":r.get::<_,String>(16)?}));
        let data: Vec<_> = stmt.query_map(params![cutoff, uid, model, search, limit, offset], map).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"count":data.len(),"total":total,"total_amount":total_amount,"days":days,"limit":limit,"offset":offset,"q":search})))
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
#[derive(Deserialize)] struct PlanReq { #[serde(default)] id: i64, #[serde(default)] model: String, #[serde(default)] ratio: f64, #[serde(default)] interval_minutes: i64, #[serde(default = "dflt_true")] enabled: bool }
async fn admin_channel_plans(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, move |c| {
        let mut st = c.prepare("SELECT id,channel_id,model,ratio,interval_minutes,enabled,last_run_at,last_status FROM price_sync_plans WHERE channel_id=?1 ORDER BY id").map_err(|_| internal("q"))?;
        let rows = st.query_map(params![id], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"channel_id":r.get::<_,i64>(1)?,"model":r.get::<_,String>(2)?,"ratio":r.get::<_,f64>(3)?,"interval_minutes":r.get::<_,i64>(4)?,"enabled":r.get::<_,i64>(5)?==1,"last_run_at":r.get::<_,i64>(6)?,"last_status":r.get::<_,String>(7)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data})))
    }).await
}
async fn admin_channel_plan_save(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<PlanReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if req.interval_minutes < 5 || req.interval_minutes > 1440 { return Err(bad("invalid_interval", "间隔需在 5–1440 分钟")); }
    if !req.ratio.is_finite() || req.ratio <= 0.0 || req.ratio > 100.0 { return Err(bad("invalid_ratio", "加价比率需在 0–100")); }
    let model = req.model.trim().to_string();
    let (mid, ratio, interval, enabled) = (req.id, req.ratio, req.interval_minutes, req.enabled);
    db(&state, move |c| {
        let exists: i64 = c.query_row("SELECT COUNT(*) FROM channels WHERE id=?1", params![id], |r| r.get(0)).unwrap_or(0);
        if exists == 0 { return Err(notfound("渠道不存在")); }
        if mid > 0 {
            c.execute("UPDATE price_sync_plans SET model=?1, ratio=?2, interval_minutes=?3, enabled=?4 WHERE id=?5 AND channel_id=?6", params![model, ratio, interval, enabled as i64, mid, id]).map_err(|_| internal("plan"))?;
        } else {
            c.execute("INSERT INTO price_sync_plans(channel_id,model,ratio,interval_minutes,enabled,last_run_at,last_status,created_at) VALUES(?1,?2,?3,?4,?5,0,'',?6)", params![id, model, ratio, interval, enabled as i64, now()]).map_err(|_| internal("plan"))?;
        }
        Ok(())
    }).await?;
    Ok(ok_msg("同步计划已保存"))
}
async fn admin_plan_status(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<EnabledReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    db(&state, move |c| c.execute("UPDATE price_sync_plans SET enabled=?1 WHERE id=?2", params![req.enabled as i64, id]).map_err(|_| internal("plan"))).await?;
    Ok(ok_msg("计划已更新"))
}
async fn admin_plan_delete(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    db(&state, move |c| c.execute("DELETE FROM price_sync_plans WHERE id=?1", params![id]).map_err(|_| internal("plan"))).await?;
    Ok(ok_msg("计划已删除"))
}
async fn apply_plan_prices(state: &AppState, channel_id: i64, ratio: f64, filter: &str) -> Result<usize, AppError> {
    let cipher = state.cipher.clone();
    let (base, enc) = db(state, move |c| c.query_row("SELECT base_url,enc_key FROM channels WHERE id=?1", params![channel_id], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?))).map_err(|_| notfound("渠道不存在"))).await?;
    let key = decrypt(&cipher, &enc)?;
    let (prices, _) = fetch_upstream_pricing(state, &base, &key).await.ok_or_else(|| bad("upstream_no_pricing", "上游无价格"))?;
    let f = filter.trim().to_string();
    let ratio = if ratio.is_finite() && ratio > 0.0 { ratio } else { 1.0 };
    let n = db(state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let bmap: std::collections::HashMap<String, Vec<String>> = {
            let mut st = tx.prepare("SELECT upstream_model, model_id FROM model_bindings WHERE channel_id=?1").map_err(|_| internal("q"))?;
            let it = st.query_map(params![channel_id], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?))).map_err(|_| internal("q"))?;
            let mut m: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
            for (up, mid) in it.filter_map(|x| x.ok()) { m.entry(up).or_default().push(mid); }
            m
        };
        let scale = |v: i64| -> i64 { if v > 0 { ((v as f64) * ratio).round().max(1.0) as i64 } else { 0 } };
        let mut n = 0usize;
        let has_bindings = !bmap.is_empty();
        for p in &prices {
            let targets: Vec<String> = if has_bindings { bmap.get(&p.name).cloned().unwrap_or_default() } else { vec![p.name.clone()] };
            if targets.is_empty() { continue; }
            if !f.is_empty() && p.name != f && !targets.iter().any(|t| t == &f) { continue; }
            for mid in &targets {
                let row = c.query_row("SELECT input_price,output_price,cache_read_price,cache_write_price,cache_write_12h_price,per_call_price,COALESCE(billing_mode,'token') FROM models WHERE id=?1", params![mid], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?, r.get::<_,i64>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?, r.get::<_,String>(6)?))).ok();
                let (oip, oop, ocr, ocw, oc12, opc, obm) = match row { Some(v) => v, None => continue };
                let nip = if p.input > 0 { scale(p.input) } else { oip };
                let nop = if p.output > 0 { scale(p.output) } else { oop };
                let ncr = if p.cache_read > 0 { scale(p.cache_read) } else { ocr };
                let ncw = if p.cache_write > 0 { scale(p.cache_write) } else { ocw };
                let nc12 = if p.cache_write_12h > 0 { scale(p.cache_write_12h) } else { oc12 };
                let npc = if p.per_call > 0 { scale(p.per_call) } else { opc };
                if nip == 0 && nop == 0 && npc == 0 { continue; }
                let nbm = if p.billing_mode == "per_call" && npc > 0 { "per_call".to_string() } else if nip > 0 || nop > 0 { "token".to_string() } else { obm };
                let tiers: Vec<serde_json::Value> = p.tiers.iter().map(|t| serde_json::json!({"name":t.name,"max_context":t.max_context,"input_price":scale(t.input_price),"output_price":scale(t.output_price),"cache_read_price":scale(t.cache_read_price),"cache_write_price":scale(t.cache_write_price),"cache_write_12h_price":scale(t.cache_write_12h_price)})).collect();
                let tj = serde_json::to_string(&tiers).unwrap_or_else(|_| "[]".into());
                tx.execute("UPDATE models SET input_price=?1, output_price=?2, cache_read_price=?3, cache_write_price=?4, cache_write_12h_price=?5, per_call_price=?6, billing_mode=?7, tiers=?8, currency='USD', minor_digits=0 WHERE id=?9", params![nip, nop, ncr, ncw, nc12, npc, nbm, tj, mid]).map_err(|_| internal("plan price"))?;
                audit_price(&tx, 0, channel_id, mid, "plan", oip, nip, oop, nop, ratio)?;
                n += 1;
            }
        }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(n)
    }).await?;
    Ok(n)
}

async fn admin_ops(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| {
        let get = |k: &str, d: i64| -> i64 { c.query_row("SELECT value FROM meta WHERE key=?1", params![k], |r| r.get::<_,String>(0)).ok().and_then(|s| s.parse().ok()).unwrap_or(d) };
        let bills: i64 = c.query_row("SELECT COUNT(*) FROM bills", [], |r| r.get(0)).unwrap_or(0);
        let events: i64 = c.query_row("SELECT COUNT(*) FROM relay_events", [], |r| r.get(0)).unwrap_or(0);
        let ledger: i64 = c.query_row("SELECT COUNT(*) FROM ledger", [], |r| r.get(0)).unwrap_or(0);
        Ok(Json(serde_json::json!({
            "spend_guard_pct":get("spend_guard_pct",50),"failure_fee_pct":get("failure_fee_pct",20),"default_markup_pct":get("default_markup_pct",20),"log_limit":get("log_limit",200000),
            "default_key_concurrency":get("default_key_concurrency",0),"default_key_rpm":get("default_key_rpm",0),"default_ip_rpm":get("default_ip_rpm",0),"market_budget_cap":get("market_budget_cap",5000000),"retention_days":get("retention_days",60),"referral_reward_pct":referral_bp(c) as f64 / 100.0,"referral_reward_bp":referral_bp(c),"marketplace_fee_pct":marketplace_fee_pct(c),"ledger_limit":get("ledger_limit",100),"ledger_retention_days":get("ledger_retention_days",0),"player_market_enabled":get_setting(c,"player_market_enabled","1")!="0",
            "counts":{"bills":bills,"events":events,"ledger":ledger}
        })))
    }).await
}
fn dflt_ledger_limit() -> i64 { 100 }
#[derive(Deserialize)] struct OpsReq { #[serde(default)] spend_guard_pct: i64, #[serde(default)] failure_fee_pct: i64, #[serde(default)] default_markup_pct: i64, #[serde(default)] log_limit: i64, #[serde(default)] default_key_concurrency: i64, #[serde(default)] default_key_rpm: i64, #[serde(default)] default_ip_rpm: i64, #[serde(default = "dflt_market_budget_cap")] market_budget_cap: i64, #[serde(default)] retention_days: i64, #[serde(default)] referral_reward_pct: Option<f64>, #[serde(default = "dflt_ledger_limit")] ledger_limit: i64, #[serde(default)] ledger_retention_days: i64, #[serde(default = "dflt_true")] player_market_enabled: bool, #[serde(default)] marketplace_fee_pct: Option<i64> }
fn dflt_fee_pct() -> i64 { FEE_PERCENT }
async fn admin_ops_save(State(state): State<AppState>, h: HeaderMap, Json(req): Json<OpsReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if !(0..=500).contains(&req.spend_guard_pct) { return Err(bad("invalid_guard", "安全边界需在 0–500%")); }
    if !(0..=100).contains(&req.failure_fee_pct) { return Err(bad("invalid_failure_fee", "失败计费需在 0–100%")); }
    if !(0..=1000).contains(&req.default_markup_pct) { return Err(bad("invalid_markup", "默认加价需在 0–1000%")); }
    if !(1000..=10_000_000).contains(&req.log_limit) { return Err(bad("invalid_log_limit", "日志上限需在 1,000–10,000,000")); }
    if !(0..=10_000).contains(&req.default_key_concurrency) { return Err(bad("invalid_concurrency", "并发上限需在 0–10,000（0=不限）")); }
    if !(0..=1_000_000).contains(&req.default_key_rpm) { return Err(bad("invalid_rpm", "RPM 需在 0–1,000,000（0=不限）")); }
    if !(0..=1_000_000).contains(&req.default_ip_rpm) { return Err(bad("invalid_ip_rpm", "IP RPM 需在 0–1,000,000（0=不限）")); }
    if !(0..=100_000_000).contains(&req.market_budget_cap) { return Err(bad("invalid_budget_cap", "玩家市场预算上限需在 0–100 美元（0=不限）")); }
    if !(0..=3650).contains(&req.retention_days) { return Err(bad("invalid_retention", "保留天数需在 0–3650（0=永久）")); }
    if let Some(p) = req.referral_reward_pct { if !(0.0..=100.0).contains(&p) || !p.is_finite() { return Err(bad("invalid_referral", "推广奖励比例需在 0–100%")); } }
    if let Some(f) = req.marketplace_fee_pct { if !(0..=100).contains(&f) { return Err(bad("invalid_market_fee", "玩家市场加价比例需在 0–100%")); } }
    if !(1..=10_000).contains(&req.ledger_limit) { return Err(bad("invalid_ledger_limit", "流水显示上限需在 1–10000")); }
    if !(0..=3650).contains(&req.ledger_retention_days) { return Err(bad("invalid_ledger_retention", "流水保存天数需在 0–3650（0=沿用账单保留天数）")); }
    db(&state, move |c| {
        meta_set(c, "spend_guard_pct", req.spend_guard_pct).map_err(|_| internal("meta"))?;
        meta_set(c, "failure_fee_pct", req.failure_fee_pct).map_err(|_| internal("meta"))?;
        meta_set(c, "default_markup_pct", req.default_markup_pct).map_err(|_| internal("meta"))?;
        meta_set(c, "log_limit", req.log_limit).map_err(|_| internal("meta"))?;
        meta_set(c, "default_key_concurrency", req.default_key_concurrency).map_err(|_| internal("meta"))?;
        meta_set(c, "default_key_rpm", req.default_key_rpm).map_err(|_| internal("meta"))?;
        meta_set(c, "default_ip_rpm", req.default_ip_rpm).map_err(|_| internal("meta"))?;
        meta_set(c, "market_budget_cap", req.market_budget_cap).map_err(|_| internal("meta"))?;
        meta_set(c, "retention_days", req.retention_days).map_err(|_| internal("meta"))?;
        if let Some(p) = req.referral_reward_pct { meta_set(c, "referral_reward_bp", (p * 100.0).round() as i64).map_err(|_| internal("meta"))?; }
        if let Some(f) = req.marketplace_fee_pct { meta_set(c, "marketplace_fee_pct", f).map_err(|_| internal("meta"))?; }
        meta_set(c, "ledger_limit", req.ledger_limit).map_err(|_| internal("meta"))?;
        meta_set(c, "ledger_retention_days", req.ledger_retention_days).map_err(|_| internal("meta"))?;
        set_setting(c, "player_market_enabled", if req.player_market_enabled { "1" } else { "0" }).map_err(|_| internal("settings"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("运营参数已保存"))
}
#[derive(Deserialize)] struct LogClearReq { #[serde(default)] scope: String }
async fn admin_logs_clear(State(state): State<AppState>, h: HeaderMap, Json(req): Json<LogClearReq>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let scope = req.scope.trim().to_string();
    if !["all", "events", "bills", "ledger", "price_audit"].contains(&scope.as_str()) {
        return Err(bad("invalid_scope", "清空范围无效（all / events / bills / ledger / price_audit）"));
    }
    let res = db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let mut n = 0i64;
        if scope == "events" || scope == "all" { n += tx.execute("DELETE FROM relay_events", []).map_err(|_| internal("clear"))? as i64; }
        if scope == "bills" || scope == "all" { n += tx.execute("DELETE FROM bills", []).map_err(|_| internal("clear"))? as i64; }
        if scope == "all" || scope == "price_audit" { n += tx.execute("DELETE FROM price_audit", []).map_err(|_| internal("clear"))? as i64; }
        if scope == "ledger" || scope == "all" { n += tx.execute("DELETE FROM ledger", []).map_err(|_| internal("clear"))? as i64; }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(n)
    }).await?;
    Ok(Json(serde_json::json!({"ok":true,"deleted":res})))
}
fn trim_logs(conn: &Connection, limit: usize) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM bills WHERE id NOT IN (SELECT id FROM bills ORDER BY id DESC LIMIT ?1)", params![limit as i64])?;
    conn.execute("DELETE FROM relay_events WHERE id NOT IN (SELECT id FROM relay_events ORDER BY id DESC LIMIT ?1)", params![limit as i64])?;
    conn.execute("DELETE FROM ledger WHERE id NOT IN (SELECT id FROM ledger ORDER BY id DESC LIMIT ?1)", params![limit as i64])?;
    Ok(())
}

#[derive(Deserialize)] struct UserListQuery { q: Option<String>, page: Option<i64>, size: Option<i64> }
async fn admin_users(State(state): State<AppState>, h: HeaderMap, Query(q): Query<UserListQuery>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let search = q.q.unwrap_or_default().trim().to_string();
    let page = q.page.unwrap_or(1).max(1);
    let size = q.size.unwrap_or(20).clamp(1, 100);
    let offset = (page - 1) * size;
    let total: i64 = rdb(&state, { let s2 = search.clone(); move |c| Ok(c.query_row("SELECT COUNT(*) FROM users WHERE (?1='' OR instr(lower(username),lower(?1))>0 OR instr(lower(email),lower(?1))>0 OR CAST(id AS TEXT)=?1)", params![s2], |r| r.get(0)).unwrap_or(0)) }).await?;
    let data: Vec<serde_json::Value> = rdb(&state, move |c| {
        let mut stmt = c.prepare("SELECT id,username,email,role,points,must_change,active,created_at,last_active,COALESCE(group_name,'default'),COALESCE(shop_enabled,1),COALESCE(deposit,0),COALESCE(banned_until,0),COALESCE(last_ip,''),COALESCE(referred_by,0),COALESCE((SELECT username FROM users r WHERE r.id=users.referred_by),''),(SELECT COUNT(*) FROM users i WHERE i.referred_by=users.id),(SELECT COALESCE(SUM(delta),0) FROM ledger l WHERE l.user_id=users.id AND l.kind='referral_reward'),COALESCE(vip_level,0) FROM users WHERE (?1='' OR instr(lower(username),lower(?1))>0 OR instr(lower(email),lower(?1))>0 OR CAST(id AS TEXT)=?1) ORDER BY id DESC LIMIT ?2 OFFSET ?3").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![search, size, offset], |r| {
            let banned_until: i64 = r.get(12)?;
            Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"username":r.get::<_,String>(1)?,"email":r.get::<_,String>(2)?,"role":r.get::<_,i64>(3)?,"points":r.get::<_,i64>(4)?,"must_change":r.get::<_,i64>(5)?==1,"active":r.get::<_,i64>(6)?==1,"created_at":r.get::<_,i64>(7)?,"last_active":r.get::<_,i64>(8)?,"group_name":r.get::<_,String>(9)?,"shop_enabled":r.get::<_,i64>(10)?==1,"deposit":r.get::<_,i64>(11)?,"banned_until":banned_until,"banned":banned_until>now(),"last_ip":r.get::<_,String>(13)?,"referred_by":r.get::<_,i64>(14)?,"referrer_name":r.get::<_,String>(15)?,"invited_count":r.get::<_,i64>(16)?,"referral_earned":r.get::<_,i64>(17)?,"vip_level":r.get::<_,i64>(18)?}))
        }).map_err(|_| internal("q"))?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }).await?;
    let pages = if size > 0 { (total + size - 1) / size } else { 1 };
    Ok(Json(serde_json::json!({"data":data,"total":total,"page":page,"size":size,"pages":pages})))
}
#[derive(Deserialize)] struct UserBatchReq { ids: Vec<i64>, action: String, #[serde(default)] hours: i64 }
async fn admin_users_batch(State(state): State<AppState>, h: HeaderMap, Json(req): Json<UserBatchReq>) -> R<Json<serde_json::Value>> {
    let admin = require_admin(&state, &h).await?;
    if req.ids.is_empty() || req.ids.len() > 500 { return Err(bad("invalid_ids", "用户列表为空或过多")); }
    if !["enable", "disable", "delete", "ban", "unban"].contains(&req.action.as_str()) { return Err(bad("invalid_action", "未知批量操作")); }
    let (done, skipped) = db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let mut done = 0usize; let mut skipped: Vec<i64> = Vec::new();
        let until = if req.hours <= 0 { 0 } else { now() + req.hours.clamp(1, 24 * 365 * 10) * 3600 };
        for id in &req.ids {
            if *id == admin { skipped.push(*id); continue; }
            let info: Option<(i64, i64)> = tx.query_row("SELECT role, points FROM users WHERE id=?1", params![id], |r| Ok((r.get(0)?, r.get(1)?))).ok();
            let (role, points) = match info { Some(v) => v, None => { skipped.push(*id); continue; } };
            match req.action.as_str() {
                "delete" => {
                    if role == ROLE_ADMIN || points != 0 { skipped.push(*id); continue; }
                    purge_user(&tx, *id).map_err(|_| internal("purge user"))?;
                    done += 1;
                }
                "enable" => { let n = tx.execute("UPDATE users SET active=1, banned_until=0 WHERE id=?1", params![id]).map_err(|_| internal("batch enable"))?; if n > 0 { done += 1 } }
                "disable" => { if role == ROLE_ADMIN { skipped.push(*id); continue; } let n = tx.execute("UPDATE users SET active=0 WHERE id=?1", params![id]).map_err(|_| internal("batch disable"))?; if n > 0 { done += 1 } }
                "ban" => { if role == ROLE_ADMIN { skipped.push(*id); continue; } let n = tx.execute("UPDATE users SET banned_until=?1 WHERE id=?2", params![until, id]).map_err(|_| internal("batch ban"))?; if n > 0 { done += 1 } }
                "unban" => { let n = tx.execute("UPDATE users SET banned_until=0 WHERE id=?1", params![id]).map_err(|_| internal("batch unban"))?; if n > 0 { done += 1 } }
                _ => {}
            }
        }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok((done, skipped))
    }).await?;
    Ok(Json(serde_json::json!({"done":done,"skipped":skipped})))
}
#[derive(Deserialize)] struct BanReq { hours: i64 }
async fn admin_user_ban(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Json(req): Json<BanReq>) -> R<Json<Msg>> {
    let admin = require_admin(&state, &h).await?;
    if id == admin && req.hours > 0 { return Err(bad("self_ban", "不能封禁当前登录的管理员")); }
    let until = if req.hours <= 0 { 0 } else { now() + req.hours.clamp(1, 24 * 365 * 10) * 3600 };
    let n = db(&state, move |c| c.execute("UPDATE users SET banned_until=?1 WHERE id=?2", params![until, id]).map_err(|_| internal("ban"))).await?;
    if n == 0 { return Err(notfound("用户不存在")); }
    Ok(ok_msg(if req.hours > 0 { "用户已封禁" } else { "已解除封禁" }))
}
async fn admin_ip_bans(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let t = now();
    rdb(&state, move |c| {
        let mut st = c.prepare("SELECT ip,until,reason,created_at FROM ip_bans WHERE until>?1 ORDER BY until DESC").map_err(|_| internal("q"))?;
        let rows = st.query_map(params![t], |r| Ok(serde_json::json!({"ip":r.get::<_,String>(0)?,"until":r.get::<_,i64>(1)?,"reason":r.get::<_,String>(2)?,"created_at":r.get::<_,i64>(3)?}))).map_err(|_| internal("q"))?;
        Ok(Json(serde_json::json!({"data": rows.filter_map(|x| x.ok()).collect::<Vec<_>>()})))
    }).await
}
#[derive(Deserialize)] struct IpBanReq { ip: String, hours: i64, #[serde(default)] reason: String }
async fn admin_ip_ban_save(State(state): State<AppState>, h: HeaderMap, Json(req): Json<IpBanReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let ip = req.ip.trim().to_string();
    if ip.is_empty() || ip.len() > 64 { return Err(bad("invalid_ip", "IP 无效")); }
    if req.hours <= 0 { return Err(bad("invalid_hours", "封禁时长需大于 0")); }
    let until = now() + req.hours.clamp(1, 24 * 365 * 10) * 3600;
    let (reason, created) = (req.reason.trim().to_string(), now());
    db(&state, move |c| {
        c.execute("INSERT INTO ip_bans(ip,until,reason,created_at) VALUES(?1,?2,?3,?4) ON CONFLICT(ip) DO UPDATE SET until=?2, reason=?3, created_at=?4", params![ip, until, reason, created]).map_err(|_| internal("ip ban"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("IP 已封禁"))
}
async fn admin_ip_ban_delete(State(state): State<AppState>, h: HeaderMap, Path(ip): Path<String>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let n = db(&state, move |c| c.execute("DELETE FROM ip_bans WHERE ip=?1", params![ip]).map_err(|_| internal("unban"))).await?;
    if n == 0 { return Err(notfound("IP 不在封禁列表")); }
    Ok(ok_msg("已解除 IP 封禁"))
}
// ---------- federation: peers / server sync ----------
#[derive(Deserialize)] struct PeerReq { name: String, #[serde(default)] base_url: String, #[serde(default)] secret: String, #[serde(default)] enabled: Option<bool> }
async fn admin_peers(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    rdb(&state, |c| {
        let self_name = get_setting(c, "peer_name", "");
        let mut st = c.prepare("SELECT name,base_url,enabled,created_at,CASE WHEN enc_secret<>'' THEN 1 ELSE 0 END FROM peers ORDER BY name").map_err(|_| internal("q"))?;
        let data: Vec<serde_json::Value> = st.query_map([], |r| Ok(serde_json::json!({"name":r.get::<_,String>(0)?,"base_url":r.get::<_,String>(1)?,"enabled":r.get::<_,i64>(2)?==1,"created_at":r.get::<_,i64>(3)?,"has_secret":r.get::<_,i64>(4)?==1}))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"self_name":self_name})))
    }).await
}
async fn admin_peer_save(State(state): State<AppState>, h: HeaderMap, Json(req): Json<PeerReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) { return Err(bad("invalid_peer", "服务器名需为 1–64 位字母数字与 . _ -")); }
    let base_url = req.base_url.trim().trim_end_matches('/').to_string();
    if !(base_url.starts_with("https://") || base_url.starts_with("http://")) { return Err(bad("invalid_url", "对方地址需为 http(s)")); }
    let secret = req.secret.trim().to_string();
    if !secret.is_empty() && (secret.len() < 32 || secret.len() > 256 || secret.chars().any(|c| c.is_control())) { return Err(bad("weak_secret", "对方服务器密钥需为 32–256 位")); }
    let enabled = req.enabled.unwrap_or(true) as i64;
    let cipher = state.cipher.clone();
    let enc = if secret.is_empty() { String::new() } else { encrypt(&cipher, &secret) };
    db(&state, move |c| {
        if enc.is_empty() {
            let exists: i64 = c.query_row("SELECT COUNT(*) FROM peers WHERE name=?1", params![name], |r| r.get(0)).unwrap_or(0);
            if exists == 0 { return Err(bad("missing_secret", "首次添加互通服务器需填写共享密钥")); }
            c.execute("UPDATE peers SET base_url=?1, enabled=?2 WHERE name=?3", params![base_url, enabled, name]).map_err(|_| internal("peer save"))?;
        } else {
            c.execute("INSERT INTO peers(name,base_url,enc_secret,created_at,enabled) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(name) DO UPDATE SET base_url=?2, enc_secret=?3, enabled=?5", params![name, base_url, enc, now(), enabled]).map_err(|_| internal("peer save"))?;
        }
        Ok(())
    }).await?;
    Ok(ok_msg("互通服务器已保存"))
}
async fn admin_peer_delete(State(state): State<AppState>, h: HeaderMap, Path(name): Path<String>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let n = db(&state, move |c| c.execute("DELETE FROM peers WHERE name=?1", params![name]).map_err(|_| internal("peer del"))).await?;
    if n == 0 { return Err(notfound("互通服务器不存在")); }
    Ok(ok_msg("互通服务器已删除"))
}
async fn admin_peer_ping(State(state): State<AppState>, h: HeaderMap, Path(name): Path<String>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let t0 = Instant::now();
    peer_call(&state, &name, "POST", "/internal/peer/ping", &serde_json::json!({})).await.map_err(peer_err_to_app)?;
    Ok(Json(serde_json::json!({"ok":true,"latency_ms":(t0.elapsed().as_millis() as i64).max(1)})))
}
#[derive(Deserialize)] struct ServerCfgReq { #[serde(default)] peer_name: String, #[serde(default)] server_key: String, #[serde(default)] allow_inbound: bool, #[serde(default)] allow_transfer: bool }
async fn admin_server_get(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let key = get_server_key(&state).await?;
    rdb(&state, move |c| Ok(Json(serde_json::json!({
        "peer_name": get_setting(c, "peer_name", ""),
        "server_key": key,
        "allow_inbound": get_setting(c, "allow_inbound", "0") == "1",
        "allow_transfer": get_setting(c, "allow_transfer", "0") == "1",
    })))).await
}
async fn admin_server_save(State(state): State<AppState>, h: HeaderMap, Json(req): Json<ServerCfgReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let pn = req.peer_name.trim().to_string();
    if pn.len() > 64 || !pn.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) { return Err(bad("invalid_peer_name", "本服务器名称仅允许字母数字与 . _ -")); }
    let key = req.server_key.trim().to_string();
    if !key.is_empty() && (key.len() < 32 || key.len() > 256 || key.chars().any(|c| c.is_control())) { return Err(bad("weak_server_key", "服务器密钥需为 32–256 位且不含控制字符")); }
    let cipher = state.cipher.clone();
    let enc = if key.is_empty() { String::new() } else { encrypt(&cipher, &key) };
    db(&state, move |c| {
        set_setting(c, "peer_name", &pn).map_err(|_| internal("save"))?;
        set_setting(c, "allow_inbound", if req.allow_inbound { "1" } else { "0" }).map_err(|_| internal("save"))?;
        set_setting(c, "allow_transfer", if req.allow_transfer { "1" } else { "0" }).map_err(|_| internal("save"))?;
        if !enc.is_empty() { set_setting(c, "server_key_enc", &enc).map_err(|_| internal("save"))?; }
        Ok(())
    }).await?;
    Ok(ok_msg("服务器设置已保存"))
}
async fn admin_server_keygen(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let k = hex_lower(&rand_bytes(32));
    let e = encrypt(&state.cipher, &k);
    let k2 = k.clone();
    db(&state, move |c| { set_setting(c, "server_key_enc", &e).map_err(|_| internal("server key"))?; Ok(()) }).await?;
    Ok(Json(serde_json::json!({"ok":true,"server_key":k2,"message":"已生成新的服务器密钥，请同步更新互通服务器配置"})))
}
async fn user_transfer_peers(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let _ = require_user(&state, &h).await?;
    let enabled = allow_transfer_enabled(&state).await?;
    rdb(&state, move |c| {
        let mut st = c.prepare("SELECT name FROM peers WHERE enabled=1 ORDER BY name").map_err(|_| internal("q"))?;
        let data: Vec<serde_json::Value> = st.query_map([], |r| Ok(serde_json::json!({"name":r.get::<_,String>(0)?}))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"enabled":enabled})))
    }).await
}
#[derive(Deserialize)] struct CrossPreviewReq { peer: String, to_uid: i64, amount: i64, #[serde(default)] note: String }
async fn user_cross_preview(State(state): State<AppState>, h: HeaderMap, Json(req): Json<CrossPreviewReq>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    if !allow_transfer_enabled(&state).await? { return Err(err(StatusCode::FORBIDDEN, "transfer_disabled", "本服务器未开启跨服转账")); }
    let peer = req.peer.trim().to_string();
    if peer.is_empty() { return Err(bad("invalid_peer", "请选择目标服务器")); }
    if req.to_uid <= 0 { return Err(bad("invalid_uid", "目标用户 ID 无效")); }
    if req.amount <= 0 { return Err(bad("invalid_amount", "金额无效")); }
    let note = req.note.trim().chars().take(120).collect::<String>();
    let bal: i64 = rdb(&state, move |c| Ok(c.query_row("SELECT points FROM users WHERE id=?1", params![uid], |r| r.get(0)).unwrap_or(0))).await?;
    if bal < req.amount { return Err(err(StatusCode::PAYMENT_REQUIRED, "insufficient_balance", "余额不足")); }
    let res = peer_call(&state, &peer, "POST", "/internal/peer/resolve", &serde_json::json!({"uid":req.to_uid})).await.map_err(peer_err_to_app)?;
    let masked = res.get("masked").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if masked.is_empty() { return Err(bad("peer_bad_response", "目标服务器返回无效用户信息")); }
    let token = hex_lower(&rand_bytes(24));
    let exp = now() + 600;
    let (t2, p2) = (token.clone(), peer.clone());
    let (m2, n2) = (masked.clone(), note.clone());
    let (amount, to_uid) = (req.amount, req.to_uid);
    db(&state, move |c| {
        c.execute("INSERT INTO cross_quotes(token,user_id,peer,to_uid,to_masked,amount,note,expires_at,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)", params![t2, uid, p2, to_uid, m2, amount, n2, exp, now()]).map_err(|_| internal("quote"))?;
        Ok(())
    }).await?;
    Ok(Json(serde_json::json!({"quote_id":token,"peer":peer,"to_uid":req.to_uid,"to_masked":masked,"amount":amount,"note":note,"expires_in":600})))
}
#[derive(Deserialize)] struct CrossConfirmReq { quote_id: String }
async fn mark_cross_done(state: &AppState, txid: &str) {
    let t = txid.to_string();
    let _ = db(state, move |c| { c.execute("UPDATE cross_transfers SET status='done', last_error='', updated_at=?1 WHERE txid=?2 AND status='pending'", params![now(), t]).map_err(|_| internal("cross done"))?; Ok(()) }).await;
}
async fn refund_cross(state: &AppState, txid: &str, errmsg: &str) -> R<()> {
    let t = txid.to_string(); let em = errmsg.chars().take(200).collect::<String>();
    db(state, move |c| {
        let row: Option<(i64, i64, String, String)> = c.query_row("SELECT from_user_id,amount,peer,to_masked FROM cross_transfers WHERE txid=?1 AND status='pending'", params![t], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).ok();
        let (from, amount, peer, masked) = match row { Some(v) => v, None => return Ok(()) };
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let n = tx.execute("UPDATE cross_transfers SET status='refunded', last_error=?1, updated_at=?2 WHERE txid=?3 AND status='pending'", params![em, now(), t]).map_err(|_| internal("refund status"))?;
        if n > 0 { add_ledger(&tx, from, amount, "transfer_in", &format!("跨服转账退回 → {} · {}", peer, masked), 0)?; }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await
}
async fn retry_pending_cross(state: &AppState) {
    let rows: Vec<(String, String, i64, i64, String)> = rdb(state, |c| {
        let mut st = c.prepare("SELECT txid,peer,to_uid,amount,note FROM cross_transfers WHERE status='pending' ORDER BY created_at LIMIT 50").map_err(|_| internal("q"))?;
        let v: Vec<(String, String, i64, i64, String)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        Ok(v)
    }).await.unwrap_or_default();
    for (txid, peer, to_uid, amount, note) in rows {
        match peer_call(state, &peer, "POST", "/internal/peer/credit", &serde_json::json!({"txid":txid,"to_uid":to_uid,"amount":amount,"note":note})).await {
            Ok(_) => mark_cross_done(state, &txid).await,
            Err(PeerErr::Http(code, _)) if (400..500).contains(&code) => { let _ = refund_cross(state, &txid, "peer rejected").await; }
            Err(e) => { let t = txid.clone(); let em = e.message().chars().take(200).collect::<String>(); let _ = db(state, move |c| { c.execute("UPDATE cross_transfers SET last_error=?1, updated_at=?2 WHERE txid=?3 AND status='pending'", params![em, now(), t]).map_err(|_| internal("cross err"))?; Ok(()) }).await; }
        }
    }
}
async fn user_cross_confirm(State(state): State<AppState>, h: HeaderMap, Json(req): Json<CrossConfirmReq>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    if !allow_transfer_enabled(&state).await? { return Err(err(StatusCode::FORBIDDEN, "transfer_disabled", "本服务器未开启跨服转账")); }
    let token = req.quote_id.trim().to_string();
    if token.is_empty() { return Err(bad("invalid_quote", "确认信息无效")); }
    let nowi = now();
    let (peer, to_uid, masked, amount, note, txid) = db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let row = tx.query_row("SELECT peer,to_uid,to_masked,amount,note,used,expires_at FROM cross_quotes WHERE token=?1 AND user_id=?2", params![token, uid], |r| Ok((r.get::<_,String>(0)?, r.get::<_,i64>(1)?, r.get::<_,String>(2)?, r.get::<_,i64>(3)?, r.get::<_,String>(4)?, r.get::<_,i64>(5)?, r.get::<_,i64>(6)?))).map_err(|_| notfound("确认信息不存在或已过期"))?;
        let (peer, to_uid, masked, amount, note, used, exp) = row;
        if used != 0 { return Err(conflict("该确认已使用，请重新发起")); }
        if exp <= nowi { return Err(bad("quote_expired", "确认已过期，请重新发起")); }
        let bal: i64 = tx.query_row("SELECT points FROM users WHERE id=?1", params![uid], |r| r.get(0)).unwrap_or(0);
        if bal < amount { return Err(err(StatusCode::PAYMENT_REQUIRED, "insufficient_balance", "余额不足")); }
        let changed = tx.execute("UPDATE cross_quotes SET used=1 WHERE token=?1 AND used=0", params![token]).map_err(|_| internal("use quote"))?;
        if changed == 0 { return Err(conflict("该确认已使用，请重新发起")); }
        add_ledger(&tx, uid, -amount, "transfer_out", &format!("跨服转出 → {} · {}", peer, masked), 0)?;
        let txid = hex_lower(&rand_bytes(24));
        tx.execute("INSERT INTO cross_transfers(txid,from_user_id,peer,to_uid,to_masked,amount,note,status,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,?6,?7,'pending',?8,?8)", params![txid, uid, peer, to_uid, masked, amount, note, nowi]).map_err(|_| internal("cross tx"))?;
        tx.commit().map_err(|_| internal("commit"))?;
        Ok((peer, to_uid, masked, amount, note, txid))
    }).await?;
    let mut last_err = String::new();
    for attempt in 0..3 {
        match peer_call(&state, &peer, "POST", "/internal/peer/credit", &serde_json::json!({"txid":txid,"to_uid":to_uid,"amount":amount,"note":note})).await {
            Ok(_) => {
                mark_cross_done(&state, &txid).await;
                return Ok(Json(serde_json::json!({"ok":true,"status":"done","txid":txid,"to_masked":masked,"amount":amount,"peer":peer})));
            }
            Err(PeerErr::Http(code, txt)) if (400..500).contains(&code) => {
                let _ = refund_cross(&state, &txid, &format!("peer rejected {}", code)).await;
                return Ok(Json(serde_json::json!({"ok":false,"status":"refunded","txid":txid,"message":txt.chars().take(200).collect::<String>()})));
            }
            Err(e) => { last_err = e.message(); if attempt < 2 { tokio::time::sleep(Duration::from_millis(400)).await; } }
        }
    }
    let t2 = txid.clone(); let em = last_err.chars().take(200).collect::<String>();
    let _ = db(&state, move |c| { c.execute("UPDATE cross_transfers SET last_error=?1, updated_at=?2 WHERE txid=?3 AND status='pending'", params![em, now(), t2]).map_err(|_| internal("cross err"))?; Ok(()) }).await;
    Ok(Json(serde_json::json!({"ok":true,"status":"pending","txid":txid,"to_masked":masked,"amount":amount,"peer":peer,"message":"对方服务器暂未确认，系统会自动重试"})))
}
fn micro_usd_num(v: i64) -> String {
    let s = format!("{:.6}", v as f64 / 1_000_000.0);
    let t = s.trim_end_matches('0').trim_end_matches('.').to_string();
    if t.is_empty() { "0".into() } else { t }
}
fn price_terms(ip: i64, op: i64, cr: i64, cw: i64, cw12: i64) -> String {
    let mut parts: Vec<String> = Vec::new();
    if ip > 0 { parts.push(format!("p * {}", micro_usd_num(ip))); }
    if op > 0 { parts.push(format!("c * {}", micro_usd_num(op))); }
    if cr > 0 { parts.push(format!("cr * {}", micro_usd_num(cr))); }
    if cw > 0 { parts.push(format!("cc * {}", micro_usd_num(cw))); }
    if cw12 > 0 { parts.push(format!("cc12h * {}", micro_usd_num(cw12))); }
    if parts.is_empty() { "p * 0".into() } else { parts.join(" + ") }
}
fn tier_term(t: &ModelTier) -> String {
    format!("tier(\"{}\", {})", t.name.replace('"', "'"), price_terms(t.input_price, t.output_price, t.cache_read_price, t.cache_write_price, t.cache_write_12h_price))
}
fn tiers_billing_expr(tiers: &[ModelTier]) -> String {
    let mut sorted = tiers.to_vec();
    sorted.sort_by_key(|t| t.max_context.unwrap_or(i64::MAX));
    if sorted.is_empty() { return "tier(\"base\", p * 0)".into(); }
    let mut rest = tier_term(&sorted[sorted.len() - 1]);
    for i in (0..sorted.len().saturating_sub(1)).rev() {
        let t = &sorted[i];
        let m = t.max_context.unwrap_or(i64::MAX - 1);
        rest = format!("len <= {} ? {} : {}", m, tier_term(t), rest);
    }
    rest
}
async fn api_pricing(State(state): State<AppState>) -> R<Json<serde_json::Value>> {
    rdb(&state, |c| {
        let mut stmt = c.prepare("SELECT id,input_price,output_price,cache_read_price,cache_write_price,cache_write_12h_price,per_call_price,COALESCE(billing_mode,'token'),COALESCE(tiers,'[]'),COALESCE(enable_groups,'[]'),COALESCE(discount,0) FROM models WHERE enabled=1 AND (input_price>0 OR output_price>0 OR per_call_price>0) ORDER BY id").map_err(|_| internal("q"))?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?, r.get::<_,i64>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?, r.get::<_,i64>(6)?, r.get::<_,String>(7)?, r.get::<_,String>(8)?, r.get::<_,String>(9)?, r.get::<_,i64>(10)?))).map_err(|_| internal("q"))?;
        let mut data: Vec<serde_json::Value> = Vec::new();
        for row in rows.flatten() {
            let (id, ip0, op0, cr0, cw0, cw120, pc0, bm, tj, ej, disc) = row;
            let (ip, op, cr, cw, cw12, pc) = (apply_discount(ip0,disc), apply_discount(op0,disc), apply_discount(cr0,disc), apply_discount(cw0,disc), apply_discount(cw120,disc), apply_discount(pc0,disc));
            let tiers: Vec<ModelTier> = serde_json::from_str::<Vec<ModelTier>>(&tj).unwrap_or_default().into_iter().map(|mut t| { t.input_price=apply_discount(t.input_price,disc); t.output_price=apply_discount(t.output_price,disc); t.cache_read_price=apply_discount(t.cache_read_price,disc); t.cache_write_price=apply_discount(t.cache_write_price,disc); t.cache_write_12h_price=apply_discount(t.cache_write_12h_price,disc); t }).collect();
            let eg: Vec<String> = serde_json::from_str(&ej).unwrap_or_default();
            if bm == "per_call" && pc > 0 {
                data.push(serde_json::json!({"model_name":id,"quota_type":1,"model_price":micro_usd_num(pc).parse::<f64>().unwrap_or(0.0),"model_ratio":0,"completion_ratio":0,"cache_ratio":0,"billing_mode":"per_call","discount":disc,"enable_groups":eg}));
            } else if !tiers.is_empty() {
                data.push(serde_json::json!({"model_name":id,"quota_type":0,"model_price":0,"model_ratio":0,"completion_ratio":0,"cache_ratio":0,"billing_mode":"tiered_expr","billing_expr":tiers_billing_expr(&tiers),"discount":disc,"enable_groups":eg}));
            } else {
                data.push(serde_json::json!({"model_name":id,"quota_type":0,"model_price":0,"model_ratio":0,"completion_ratio":0,"cache_ratio":0,"billing_mode":"tiered_expr","billing_expr":format!("tier(\"base\", {})", price_terms(ip, op, cr, cw, cw12)),"discount":disc,"enable_groups":eg}));
            }
        }
        let mut gr = serde_json::Map::new(); let mut ug = serde_json::Map::new();
        if let Ok(mut gs) = c.prepare("SELECT name, ratio, COALESCE(description,'') FROM groups WHERE enabled=1") {
            if let Ok(rows) = gs.query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,f64>(1)?, r.get::<_,String>(2)?))) {
                for (n, ra, d) in rows.flatten() { gr.insert(n.clone(), serde_json::json!(ra)); ug.insert(n, serde_json::json!(d)); }
            }
        }
        Ok(Json(serde_json::json!({"success":true,"object":"list","data":data,"group_ratio":gr,"usable_group":ug,"pricing_version":"rust-gateway"})))
    }).await
}
fn export_channel_rows(c: &rusqlite::Connection, cipher: &[u8; 32]) -> Vec<serde_json::Value> {
    let mut out: Vec<serde_json::Value> = Vec::new();
    if let Ok(mut st) = c.prepare("SELECT id,name,provider,base_url,enc_key,models,enabled,created_at,priority,weight,tag FROM channels ORDER BY id") {
        if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,String>(1)?, r.get::<_,String>(2)?, r.get::<_,String>(3)?, r.get::<_,String>(4)?, r.get::<_,String>(5)?, r.get::<_,i64>(6)?, r.get::<_,i64>(7)?, r.get::<_,i64>(8)?, r.get::<_,i64>(9)?, r.get::<_,String>(10)?))) {
            for row in rows.flatten() {
                let (id, name, provider, base_url, enc, models, enabled, created_at, priority, weight, tag) = row;
                let key = decrypt(cipher, &enc).unwrap_or_default();
                out.push(serde_json::json!({"id":id,"name":name,"provider":provider,"base_url":base_url,"key":key,"models":models,"enabled":enabled==1,"created_at":created_at,"priority":priority,"weight":weight,"tag":tag}));
            }
        }
    }
    out
}
async fn admin_export_channels(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let cipher = state.cipher.clone();
    let channels = rdb(&state, move |c| Ok(export_channel_rows(c, &cipher))).await?;
    Ok(Json(serde_json::json!({"kind":"rust-gateway-channels","version":1,"exported_at":now(),"channels":channels})))
}
async fn admin_export_config(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let cipher = state.cipher.clone();
    let v = rdb(&state, move |c| {
        let mut settings = serde_json::Map::new();
        if let Ok(mut st) = c.prepare("SELECT key,value FROM settings") { if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?))) { for (k, val) in rows.flatten() { if k == "server_key_enc" || k == "peer_name" || k.starts_with("allow_") || k.starts_with("master_") || k == "server_role" { continue; } settings.insert(k, serde_json::json!(val)); } } }
        let mut meta = serde_json::Map::new();
        for k in ["default_markup_pct","spend_guard_pct","failure_fee_pct","log_limit","retention_days","ledger_limit","ledger_retention_days","default_key_concurrency","default_key_rpm","default_ip_rpm","market_budget_cap","platform_points","referral_reward_bp","marketplace_fee_pct"] {
            if let Ok(val) = c.query_row("SELECT value FROM meta WHERE key=?1", params![k], |r| r.get::<_,String>(0)) { meta.insert(k.to_string(), serde_json::json!(val)); }
        }
        let groups: Vec<serde_json::Value> = c.prepare("SELECT name,ratio,description,enabled FROM groups ORDER BY name").map_err(|_| internal("q"))?.query_map([], |r| Ok(serde_json::json!({"name":r.get::<_,String>(0)?,"ratio":r.get::<_,f64>(1)?,"description":r.get::<_,String>(2)?,"enabled":r.get::<_,i64>(3)?==1}))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        let models: Vec<serde_json::Value> = c.prepare("SELECT id,name,description,provider,input_price,output_price,enabled,cache_read_price,cache_write_price,offpeak_input_price,offpeak_output_price,offpeak_start,offpeak_end,cache_write_12h_price,enable_groups,tiers,billing_mode,per_call_price,category,COALESCE(discount,0) FROM models ORDER BY id").map_err(|_| internal("q"))?.query_map([], |r| Ok(serde_json::json!({
            "id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"description":r.get::<_,String>(2)?,"provider":r.get::<_,String>(3)?,
            "input_price":r.get::<_,i64>(4)?,"output_price":r.get::<_,i64>(5)?,"enabled":r.get::<_,i64>(6)?==1,"cache_read_price":r.get::<_,i64>(7)?,"cache_write_price":r.get::<_,i64>(8)?,
            "offpeak_input_price":r.get::<_,i64>(9)?,"offpeak_output_price":r.get::<_,i64>(10)?,"offpeak_start":r.get::<_,i64>(11)?,"offpeak_end":r.get::<_,i64>(12)?,"cache_write_12h_price":r.get::<_,i64>(13)?,
            "enable_groups":serde_json::from_str::<serde_json::Value>(&r.get::<_,String>(14)?).unwrap_or_else(|_| serde_json::json!([])),
            "tiers":serde_json::from_str::<serde_json::Value>(&r.get::<_,String>(15)?).unwrap_or_else(|_| serde_json::json!([])),
            "billing_mode":r.get::<_,String>(16)?,"per_call_price":r.get::<_,i64>(17)?,"category":r.get::<_,String>(18)?,"discount":r.get::<_,i64>(19)?
        }))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        let announcements: Vec<serde_json::Value> = c.prepare("SELECT title,content,level,pinned,enabled,created_at FROM announcements ORDER BY id").map_err(|_| internal("q"))?.query_map([], |r| Ok(serde_json::json!({"title":r.get::<_,String>(0)?,"content":r.get::<_,String>(1)?,"level":r.get::<_,String>(2)?,"pinned":r.get::<_,i64>(3)?==1,"enabled":r.get::<_,i64>(4)?==1,"created_at":r.get::<_,i64>(5)?}))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        let plans: Vec<serde_json::Value> = c.prepare("SELECT p.channel_id,COALESCE(ch.name,''),p.model,p.ratio,p.interval_minutes,p.enabled FROM price_sync_plans p LEFT JOIN channels ch ON ch.id=p.channel_id ORDER BY p.id").map_err(|_| internal("q"))?.query_map([], |r| Ok(serde_json::json!({"channel_id":r.get::<_,i64>(0)?,"channel_name":r.get::<_,String>(1)?,"model":r.get::<_,String>(2)?,"ratio":r.get::<_,f64>(3)?,"interval_minutes":r.get::<_,i64>(4)?,"enabled":r.get::<_,i64>(5)?==1}))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        let channels = export_channel_rows(c, &cipher);
        let model_bindings: Vec<serde_json::Value> = c.prepare("SELECT b.model_id, COALESCE(ch.name,''), b.upstream_model, b.enabled, b.priority FROM model_bindings b LEFT JOIN channels ch ON ch.id=b.channel_id ORDER BY b.model_id, ch.name").map_err(|_| internal("q"))?.query_map([], |r| Ok(serde_json::json!({"model_id":r.get::<_,String>(0)?,"channel_name":r.get::<_,String>(1)?,"upstream_model":r.get::<_,String>(2)?,"enabled":r.get::<_,i64>(3)?==1,"priority":r.get::<_,i64>(4)?}))).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        let mut peers: Vec<serde_json::Value> = Vec::new();
        if let Ok(mut st) = c.prepare("SELECT name,base_url,enc_secret,enabled,created_at FROM peers ORDER BY name") {
            if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,String>(2)?, r.get::<_,i64>(3)?, r.get::<_,i64>(4)?))) {
                for (name, base_url, enc_secret, enabled, created_at) in rows.flatten() { peers.push(serde_json::json!({"name":name,"base_url":base_url,"secret":decrypt(&cipher, &enc_secret).unwrap_or_default(),"enabled":enabled==1,"created_at":created_at})); }
            }
        }
        Ok(serde_json::json!({"kind":"rust-gateway-config","version":1,"exported_at":now(),"settings":settings,"meta":meta,"groups":groups,"models":models,"channels":channels,"model_bindings":model_bindings,"announcements":announcements,"price_sync_plans":plans,"peers":peers}))
    }).await?;
    Ok(Json(v))
}
async fn admin_export_backup(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let data_dir = state.data_dir.clone();
    let db_b64 = db(&state, move |c| {
        let tmp = env::temp_dir().join(format!("gw-export-{}.db", hex_lower(&rand_bytes(8))));
        let tstr = tmp.to_string_lossy().to_string();
        let _ = std::fs::remove_file(&tmp);
        c.execute("VACUUM INTO ?1", params![tstr]).map_err(|_| internal("vacuum"))?;
        let bytes = std::fs::read(&tmp).map_err(|_| internal("read backup"))?;
        let _ = std::fs::remove_file(&tmp);
        Ok(B64.encode(&bytes))
    }).await?;
    let key_bytes = std::fs::read(data_dir.join("secret.key")).map_err(|_| internal("read secret.key"))?;
    Ok(Json(serde_json::json!({
        "kind":"rust-gateway-backup","version":1,"exported_at":now(),
        "gateway_db_b64":db_b64,"secret_key_b64":B64.encode(&key_bytes),
        "restore":"停止目标服务；将 gateway_db_b64 解码写入 GATEWAY_DATA_DIR/gateway.db，将 secret_key_b64 解码写入 GATEWAY_DATA_DIR/secret.key；启动服务。"
    })))
}
fn import_setting_allowed(k: &str) -> bool {
    k == "logo" || k == "api_base_urls" || SITE_DEFAULTS.iter().any(|(kk, _)| *kk == k)
}
fn import_channels_tx(tx: &Connection, cipher: &[u8; 32], arr: &[serde_json::Value]) -> R<usize> {
    let mut n = 0usize;
    for v in arr {
        let name = v.get("name").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        if name.is_empty() || name.len() > 120 || name.chars().any(|c| c.is_control()) { continue; }
        let base_url = v.get("base_url").and_then(|x| x.as_str()).unwrap_or("").trim().trim_end_matches('/').to_string();
        if !(base_url.starts_with("https://") || base_url.starts_with("http://")) { continue; }
        let key = v.get("key").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        if key.len() > 4096 { continue; }
        let provider = v.get("provider").and_then(|x| x.as_str()).unwrap_or("openai").chars().take(40).collect::<String>();
        let models = match v.get("models") {
            Some(serde_json::Value::String(x)) => x.clone(),
            Some(serde_json::Value::Array(a)) => serde_json::to_string(a).unwrap_or_else(|_| "[]".into()),
            _ => "[]".into(),
        };
        if models.len() > 2_000_000 { continue; }
        let enabled = v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true) as i64;
        let priority = v.get("priority").and_then(|x| x.as_i64()).unwrap_or(0).clamp(-100000, 100000);
        let weight = v.get("weight").and_then(|x| x.as_i64()).unwrap_or(1).clamp(1, 100000);
        let tag = v.get("tag").and_then(|x| x.as_str()).unwrap_or("").chars().take(80).collect::<String>();
        let existing: Option<i64> = tx.query_row("SELECT id FROM channels WHERE name=?1 LIMIT 1", params![name], |r| r.get(0)).ok();
        match existing {
            Some(id) => {
                if key.is_empty() {
                    tx.execute("UPDATE channels SET provider=?1, base_url=?2, models=?3, enabled=?4, priority=?5, weight=?6, tag=?7 WHERE id=?8", params![provider, base_url, models, enabled, priority, weight, tag, id]).map_err(|_| internal("import channel"))?;
                } else {
                    let enc = encrypt(cipher, &key);
                    tx.execute("UPDATE channels SET provider=?1, base_url=?2, enc_key=?3, models=?4, enabled=?5, priority=?6, weight=?7, tag=?8 WHERE id=?9", params![provider, base_url, enc, models, enabled, priority, weight, tag, id]).map_err(|_| internal("import channel"))?;
                }
                n += 1;
            }
            None => {
                if key.is_empty() { continue; }
                let enc = encrypt(cipher, &key);
                tx.execute("INSERT INTO channels(name,provider,base_url,enc_key,models,enabled,created_at,priority,weight,tag) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)", params![name, provider, base_url, enc, models, enabled, now(), priority, weight, tag]).map_err(|_| internal("import channel"))?;
                n += 1;
            }
        }
    }
    Ok(n)
}
async fn admin_import_channels(State(state): State<AppState>, h: HeaderMap, Json(body): Json<serde_json::Value>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    if body.get("kind").and_then(|x| x.as_str()) != Some("rust-gateway-channels") { return Err(bad("invalid_import", "不是 rust-gateway-channels 导出文件")); }
    let arr = body.get("channels").and_then(|x| x.as_array()).cloned().ok_or_else(|| bad("invalid_import", "缺少 channels 数组"))?;
    if arr.len() > 5000 { return Err(bad("invalid_import", "渠道过多")); }
    let cipher = *state.cipher;
    let n = db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let n = import_channels_tx(&tx, &cipher, &arr)?;
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(n)
    }).await?;
    Ok(Json(serde_json::json!({"ok":true,"channels":n,"message":"渠道导入完成"})))
}
async fn admin_import_config(State(state): State<AppState>, h: HeaderMap, Json(body): Json<serde_json::Value>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    if body.get("kind").and_then(|x| x.as_str()) != Some("rust-gateway-config") { return Err(bad("invalid_import", "不是 rust-gateway-config 导出文件")); }
    let cipher = *state.cipher;
    let out = db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let mut n_settings = 0usize; let mut n_meta = 0usize; let mut n_groups = 0usize; let mut n_models = 0usize;
        let mut n_channels = 0usize; let mut n_ann = 0usize; let mut n_plans = 0usize; let mut n_peers = 0usize;
        // site settings (only whitelisted site keys; never server/federation secret settings)
        let mut logo_imported = false;
        if let Some(obj) = body.get("settings").and_then(|x| x.as_object()) {
            for (k, v) in obj {
                if !import_setting_allowed(k) { continue; }
                if let Some(val) = v.as_str() {
                    if val.len() > 4_000_000 { continue; }
                    set_setting(&tx, k, val).map_err(|_| internal("import setting"))?;
                    n_settings += 1;
                    if k == "logo" { logo_imported = true; }
                }
            }
        }
        if logo_imported { let _ = set_setting(&tx, "logo_updated", &now().to_string()); }
        // numeric operational meta
        if let Some(obj) = body.get("meta").and_then(|x| x.as_object()) {
            for k in ["default_markup_pct","spend_guard_pct","failure_fee_pct","log_limit","retention_days","ledger_limit","ledger_retention_days","default_key_concurrency","default_key_rpm","default_ip_rpm","market_budget_cap","platform_points","register_bonus","referral_reward_bp","marketplace_fee_pct"] {
                let val = obj.get(k).and_then(|v| v.as_str().and_then(|s| s.parse::<i64>().ok()).or_else(|| v.as_i64()));
                if let Some(x) = val {
                    // 显式 0 才是“不限”；导入里的负数/越界值不能变成 fail-open。
                    if k == "market_budget_cap" && !(0..=100_000_000).contains(&x) { continue; }
                    meta_set(&tx, k, x.clamp(-1_000_000_000, 1_000_000_000)).map_err(|_| internal("import meta"))?; n_meta += 1;
                }
            }
        }
        // groups
        if let Some(arr) = body.get("groups").and_then(|x| x.as_array()) {
            for g in arr {
                let name = g.get("name").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                if name.is_empty() || name.len() > 64 || name.chars().any(|c| c.is_control()) { continue; }
                let ratio = g.get("ratio").and_then(|x| x.as_f64()).unwrap_or(1.0).clamp(0.01, 10000.0);
                let desc = g.get("description").and_then(|x| x.as_str()).unwrap_or("").chars().take(500).collect::<String>();
                let enabled = g.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true) as i64;
                tx.execute("INSERT INTO groups(name,ratio,description,enabled) VALUES(?1,?2,?3,?4) ON CONFLICT(name) DO UPDATE SET ratio=?2, description=?3, enabled=?4", params![name, ratio, desc, enabled]).map_err(|_| internal("import group"))?;
                n_groups += 1;
            }
        }
        // models (full catalog upsert)
        if let Some(arr) = body.get("models").and_then(|x| x.as_array()) {
            for m in arr {
                let id = m.get("id").or_else(|| m.get("name")).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                if id.is_empty() || id.len() > 128 || id.chars().any(|c| c.is_control() || c == ',') { continue; }
                let name = m.get("name").and_then(|x| x.as_str()).unwrap_or(&id).chars().take(128).collect::<String>();
                let desc = m.get("description").and_then(|x| x.as_str()).unwrap_or("").chars().take(2000).collect::<String>();
                let provider = m.get("provider").and_then(|x| x.as_str()).unwrap_or("").chars().take(40).collect::<String>();
                let ip = m.get("input_price").and_then(|x| x.as_i64()).unwrap_or(0).clamp(0, 1_000_000_000_000_000);
                let op = m.get("output_price").and_then(|x| x.as_i64()).unwrap_or(0).clamp(0, 1_000_000_000_000_000);
                let cr = m.get("cache_read_price").and_then(|x| x.as_i64()).unwrap_or(0).clamp(0, 1_000_000_000_000_000);
                let cw = m.get("cache_write_price").and_then(|x| x.as_i64()).unwrap_or(0).clamp(0, 1_000_000_000_000_000);
                let cw12 = m.get("cache_write_12h_price").and_then(|x| x.as_i64()).unwrap_or(0).clamp(0, 1_000_000_000_000_000);
                let oip = m.get("offpeak_input_price").and_then(|x| x.as_i64()).unwrap_or(0).clamp(0, 1_000_000_000_000_000);
                let oop = m.get("offpeak_output_price").and_then(|x| x.as_i64()).unwrap_or(0).clamp(0, 1_000_000_000_000_000);
                let os = m.get("offpeak_start").and_then(|x| x.as_i64()).unwrap_or(0).clamp(0, 23);
                let oe = m.get("offpeak_end").and_then(|x| x.as_i64()).unwrap_or(0).clamp(0, 23);
                let pc = m.get("per_call_price").and_then(|x| x.as_i64()).unwrap_or(0).clamp(0, 1_000_000_000_000_000);
                let enabled = m.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true) as i64;
                let bmode = if m.get("billing_mode").and_then(|x| x.as_str()) == Some("per_call") { "per_call" } else { "token" };
                let category = m.get("category").and_then(|x| x.as_str()).unwrap_or("通用").chars().take(40).collect::<String>();
                let disc = m.get("discount").and_then(|x| x.as_i64()).unwrap_or(0).clamp(0, 100);
                let groups_json = match m.get("enable_groups") {
                    Some(serde_json::Value::Array(a)) => serde_json::to_string(&a.iter().filter_map(|x| x.as_str().map(|s| s.chars().take(64).collect::<String>())).collect::<Vec<_>>()).unwrap_or_else(|_| "[]".into()),
                    Some(serde_json::Value::String(s)) => { let v: Vec<String> = serde_json::from_str(s).unwrap_or_default(); serde_json::to_string(&v).unwrap_or_else(|_| "[]".into()) }
                    _ => "[]".into(),
                };
                let mut tiers: Vec<serde_json::Value> = Vec::new();
                if let Some(arr) = m.get("tiers").and_then(|x| x.as_array()) {
                    for t in arr.iter().take(32) {
                        let tn = t.get("name").and_then(|x| x.as_str()).unwrap_or("").chars().take(64).collect::<String>();
                        if tn.is_empty() { continue; }
                        let mut o = serde_json::Map::new();
                        o.insert("name".into(), serde_json::json!(tn));
                        if let Some(mx) = t.get("max_context").and_then(|x| x.as_i64()) { if mx > 0 { o.insert("max_context".into(), serde_json::json!(mx)); } }
                        for k in ["input_price","output_price","cache_read_price","cache_write_price","cache_write_12h_price"] {
                            let val = t.get(k).and_then(|x| x.as_i64()).unwrap_or(0).clamp(0, 1_000_000_000_000_000);
                            o.insert(k.into(), serde_json::json!(val));
                        }
                        tiers.push(serde_json::Value::Object(o));
                    }
                } else if let Some(st) = m.get("tiers").and_then(|x| x.as_str()) {
                    if let Ok(serde_json::Value::Array(a)) = serde_json::from_str::<serde_json::Value>(st) { tiers = a.into_iter().take(32).collect(); }
                }
                let tj = serde_json::to_string(&tiers).unwrap_or_else(|_| "[]".into());
                tx.execute("INSERT INTO models(id,name,description,provider,input_price,output_price,enabled,cache_read_price,cache_write_price,offpeak_input_price,offpeak_output_price,offpeak_start,offpeak_end,cache_write_12h_price,enable_groups,tiers,billing_mode,per_call_price,category,currency,minor_digits,discount) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,'USD',0,?20) ON CONFLICT(id) DO UPDATE SET name=excluded.name, description=excluded.description, provider=excluded.provider, input_price=excluded.input_price, output_price=excluded.output_price, enabled=excluded.enabled, cache_read_price=excluded.cache_read_price, cache_write_price=excluded.cache_write_price, offpeak_input_price=excluded.offpeak_input_price, offpeak_output_price=excluded.offpeak_output_price, offpeak_start=excluded.offpeak_start, offpeak_end=excluded.offpeak_end, cache_write_12h_price=excluded.cache_write_12h_price, enable_groups=excluded.enable_groups, tiers=excluded.tiers, billing_mode=excluded.billing_mode, per_call_price=excluded.per_call_price, category=excluded.category, currency='USD', minor_digits=0, discount=excluded.discount", params![id, name, desc, provider, ip, op, enabled, cr, cw, oip, oop, os, oe, cw12, groups_json, tj, bmode, pc, category, disc]).map_err(|_| internal("import model"))?;
                n_models += 1;
            }
        }
        // channels
        if let Some(arr) = body.get("channels").and_then(|x| x.as_array()).take() {
            n_channels += import_channels_tx(&tx, &cipher, arr)?;
        }
        // model -> channel bindings (source channels); channel matched by name, model must exist
        let mut n_bindings = 0usize;
        if let Some(arr) = body.get("model_bindings").and_then(|x| x.as_array()) {
            for b in arr {
                let mid = b.get("model_id").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                let cname = b.get("channel_name").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                let up = b.get("upstream_model").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                if mid.is_empty() || cname.is_empty() || up.is_empty() || mid.len() > 128 || up.len() > 128 { continue; }
                let cid: Option<i64> = tx.query_row("SELECT id FROM channels WHERE name=?1 LIMIT 1", params![cname], |r| r.get(0)).ok();
                let cid = match cid { Some(v) => v, None => continue };
                let has_model: i64 = tx.query_row("SELECT COUNT(*) FROM models WHERE id=?1", params![mid], |r| r.get(0)).unwrap_or(0);
                if has_model == 0 { continue; }
                let enabled = b.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true) as i64;
                let prio = b.get("priority").and_then(|x| x.as_i64()).unwrap_or(0).clamp(-100000, 100000);
                tx.execute("INSERT INTO model_bindings(model_id,channel_id,upstream_model,enabled,priority,missing_since,created_at) VALUES(?1,?2,?3,?4,?5,0,?6) ON CONFLICT(model_id,channel_id) DO UPDATE SET upstream_model=?3, enabled=?4, priority=?5, missing_since=0", params![mid, cid, up, enabled, prio, now()]).map_err(|_| internal("import binding"))?;
                n_bindings += 1;
            }
        }
        // announcements (skip exact duplicates by title + created_at)
        if let Some(arr) = body.get("announcements").and_then(|x| x.as_array()) {
            for a in arr {
                let title = a.get("title").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                let content = a.get("content").and_then(|x| x.as_str()).unwrap_or("").to_string();
                if title.is_empty() || title.len() > 200 || content.len() > 50000 { continue; }
                let level = match a.get("level").and_then(|x| x.as_str()) { Some("warn") => "warn", Some("success") => "success", _ => "info" };
                let pinned = a.get("pinned").and_then(|x| x.as_bool()).unwrap_or(false) as i64;
                let enabled = a.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true) as i64;
                let created = a.get("created_at").and_then(|x| x.as_i64()).unwrap_or(0).max(1);
                let dup: i64 = tx.query_row("SELECT COUNT(*) FROM announcements WHERE title=?1 AND created_at=?2", params![title, created], |r| r.get(0)).unwrap_or(0);
                if dup > 0 { continue; }
                tx.execute("INSERT INTO announcements(title,content,level,pinned,enabled,created_at) VALUES(?1,?2,?3,?4,?5,?6)", params![title, content, level, pinned, enabled, created]).map_err(|_| internal("import ann"))?;
                n_ann += 1;
            }
        }
        // price sync plans (match channel by name)
        if let Some(arr) = body.get("price_sync_plans").and_then(|x| x.as_array()) {
            for p in arr {
                let cname = p.get("channel_name").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                if cname.is_empty() { continue; }
                let cid: Option<i64> = tx.query_row("SELECT id FROM channels WHERE name=?1 LIMIT 1", params![cname], |r| r.get(0)).ok();
                let cid = match cid { Some(v) => v, None => continue };
                let model = p.get("model").and_then(|x| x.as_str()).unwrap_or("").chars().take(128).collect::<String>();
                let ratio = p.get("ratio").and_then(|x| x.as_f64()).unwrap_or(1.0).clamp(0.01, 100.0);
                let iv = p.get("interval_minutes").and_then(|x| x.as_i64()).unwrap_or(60).clamp(1, 43200);
                let enabled = p.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true) as i64;
                let _ = tx.execute("DELETE FROM price_sync_plans WHERE channel_id=?1 AND model=?2", params![cid, model]);
                tx.execute("INSERT INTO price_sync_plans(channel_id,model,ratio,interval_minutes,enabled,created_at) VALUES(?1,?2,?3,?4,?5,?6)", params![cid, model, ratio, iv, enabled, now()]).map_err(|_| internal("import plan"))?;
                n_plans += 1;
            }
        }
        // peers (remote server entries; local server key is never imported)
        if let Some(arr) = body.get("peers").and_then(|x| x.as_array()) {
            for p in arr {
                let name = p.get("name").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                let base_url = p.get("base_url").and_then(|x| x.as_str()).unwrap_or("").trim().trim_end_matches('/').to_string();
                let secret = p.get("secret").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) { continue; }
                if !(base_url.starts_with("https://") || base_url.starts_with("http://")) { continue; }
                if secret.len() < 32 || secret.len() > 256 || secret.chars().any(|c| c.is_control()) { continue; }
                let enabled = p.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true) as i64;
                let enc = encrypt(&cipher, &secret);
                tx.execute("INSERT INTO peers(name,base_url,enc_secret,created_at,enabled) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(name) DO UPDATE SET base_url=?2, enc_secret=?3, enabled=?5", params![name, base_url, enc, now(), enabled]).map_err(|_| internal("import peer"))?;
                n_peers += 1;
            }
        }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(serde_json::json!({"ok":true,"settings":n_settings,"meta":n_meta,"groups":n_groups,"models":n_models,"channels":n_channels,"bindings":n_bindings,"announcements":n_ann,"plans":n_plans,"peers":n_peers}))
    }).await?;
    Ok(Json(out))
}
async fn admin_create_user(State(state): State<AppState>, h: HeaderMap, Json(req): Json<AdminUserReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    username_ok(&req.username)?;
    password_ok(&req.password, &req.username)?;
    if let Some(v) = req.vip_level { if !(0..=100).contains(&v) { return Err(bad("invalid_vip", "VIP 等级需在 0–100")); } }
    let (username, email, pw, points, vip_level) = (req.username.trim().to_string(), req.email, req.password, req.points, req.vip_level.unwrap_or(0));
    let gname = if req.group_name.trim().is_empty() { "default".to_string() } else { req.group_name.trim().to_string() };
    db(&state, move |c| {
        let exists: i64 = c.query_row("SELECT COUNT(*) FROM users WHERE username=?1 COLLATE NOCASE", params![username], |r| r.get(0)).unwrap_or(0);
        if exists > 0 { return Err(err(StatusCode::CONFLICT, "user_exists", "用户名已被占用，请更换")); }
        let gn: i64 = c.query_row("SELECT COUNT(*) FROM groups WHERE name=?1", params![gname], |r| r.get(0)).unwrap_or(0);
        if gn == 0 { return Err(bad("unknown_group", "分组不存在")); }
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        tx.execute("INSERT INTO users(username,email,password_hash,role,points,must_change,active,created_at,last_active,group_name,vip_level) VALUES(?1,?2,?3,0,0,0,1,?4,?4,?5,?6)", params![username, email, hash_password(&pw), now(), gname, vip_level]).map_err(|e| {
            if e.to_string().contains("UNIQUE") { err(StatusCode::CONFLICT, "user_exists", "用户名已被占用，请更换") } else { internal("create") }
        })?;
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
    if let Some(v) = req.vip_level { if !(0..=100).contains(&v) { return Err(bad("invalid_vip", "VIP 等级需在 0–100")); } }
    if req.password.len() > 128 { return Err(bad("weak_password", "密码过长")); }
    let email = req.email.trim().to_string();
    db(&state, move |c| {
        let (username, cur_role, cur_vip): (String, i64, i64) = c.query_row("SELECT username,role,COALESCE(vip_level,0) FROM users WHERE id=?1", params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|_| notfound("用户不存在"))?;
        let vip_level = req.vip_level.unwrap_or(cur_vip);
        let new_role = req.role.unwrap_or(cur_role);
        if new_role != cur_role {
            if id == admin { return Err(bad("self_role", "不能修改自己的角色")); }
            if cur_role == ROLE_ADMIN && new_role == ROLE_USER {
                let admins: i64 = c.query_row("SELECT COUNT(*) FROM users WHERE role=1 AND active=1", [], |r| r.get(0)).unwrap_or(0);
                if admins <= 1 { return Err(err(StatusCode::CONFLICT, "last_admin", "至少保留一个管理员")); }
            }
        }
        let gname = req.group_name.trim().to_string();
        if !gname.is_empty() {
            let gn: i64 = c.query_row("SELECT COUNT(*) FROM groups WHERE name=?1", params![gname], |r| r.get(0)).unwrap_or(0);
            if gn == 0 { return Err(bad("unknown_group", "分组不存在")); }
        }
        if !req.password.is_empty() {
            password_ok(&req.password, &username)?;
            let hash = hash_password(&req.password);
            if gname.is_empty() {
                c.execute("UPDATE users SET email=?1, role=?2, password_hash=?3, must_change=1, vip_level=?5 WHERE id=?4", params![email, new_role, hash, id, vip_level]).map_err(|_| internal("update user"))?;
            } else {
                c.execute("UPDATE users SET email=?1, role=?2, password_hash=?3, must_change=1, group_name=?5, vip_level=?6 WHERE id=?4", params![email, new_role, hash, id, gname, vip_level]).map_err(|_| internal("update user"))?;
            }
            c.execute("DELETE FROM sessions WHERE user_id=?1", params![id]).map_err(|_| internal("session revoke"))?;
        } else if gname.is_empty() {
            c.execute("UPDATE users SET email=?1, role=?2, vip_level=?4 WHERE id=?3", params![email, new_role, id, vip_level]).map_err(|_| internal("update user"))?;
        } else {
            c.execute("UPDATE users SET email=?1, role=?2, group_name=?4, vip_level=?5 WHERE id=?3", params![email, new_role, id, gname, vip_level]).map_err(|_| internal("update user"))?;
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
        Ok(Json(serde_json::json!({"platform_points":meta_get(c,"platform_points"),"users":users,"active_listings":listings,"purchases":purchases,"total_user_points":total_points,"fee_percent":marketplace_fee_pct(c)})))
    }).await
}
async fn admin_all_listings(State(state): State<AppState>, h: HeaderMap, Query(q): Query<ListQuery>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let search = q.q.unwrap_or_default().trim().to_string();
    let limit = q.limit.unwrap_or(100).clamp(1, 10_000);
    rdb(&state, move |c| {
        let mut stmt = c.prepare("SELECT l.id,l.title,l.price,l.status,l.created_at,u.username,l.seller_id,l.model,COALESCE(l.usage,0),COALESCE(l.kind,'free') FROM listings l JOIN users u ON u.id=l.seller_id WHERE (?1='' OR instr(lower(l.title),lower(?1))>0 OR instr(lower(u.username),lower(?1))>0 OR instr(lower(l.model),lower(?1))>0 OR instr(lower(l.status),lower(?1))>0 OR CAST(l.id AS TEXT)=?1 OR CAST(l.seller_id AS TEXT)=?1) ORDER BY l.id DESC LIMIT ?2").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![search, limit], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"title":r.get::<_,String>(1)?,"price":r.get::<_,i64>(2)?,"status":r.get::<_,String>(3)?,"created_at":r.get::<_,i64>(4)?,"seller":r.get::<_,String>(5)?,"seller_id":r.get::<_,i64>(6)?,"model":r.get::<_,String>(7)?,"usage":r.get::<_,i64>(8)?,"kind":r.get::<_,String>(9)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"total":data.len(),"limit":limit,"q":search})))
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
fn seo_public_path(path: &str) -> bool { SEO_PUBLIC_PATHS.contains(&path) }
fn seo_canonical_path(path: &str) -> &str {
    if path.is_empty() || path == "/index.html" { return "/"; }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}
fn seo_origin(urls: &[String], h: &HeaderMap) -> String {
    if let Ok(v) = env::var("GATEWAY_PUBLIC_URL") {
        let v = v.trim().trim_end_matches('/');
        if v.starts_with("https://") || v.starts_with("http://") { return v.to_string(); }
    }
    for u in urls {
        let u = u.trim();
        let (scheme, rest) = if let Some(r) = u.strip_prefix("https://") { ("https", r) }
            else if let Some(r) = u.strip_prefix("http://") { ("http", r) } else { continue };
        if let Some(host) = rest.split('/').next().filter(|x| !x.is_empty()) {
            return format!("{}://{}", scheme, host);
        }
    }
    let raw = h.get("host").and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    let host: String = raw.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']')).collect();
    let host = if host.is_empty() { "localhost".to_string() } else { host };
    let proto = h.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).filter(|v| *v == "https" || *v == "http").unwrap_or("https");
    format!("{}://{}", proto, host)
}
async fn index_html(state: &AppState, path: &str, h: &HeaderMap) -> String {
    let (name, title, desc, kw, urls) = rdb(state, |c| Ok((
        get_setting(c, "site_name", "Rust Gateway"),
        get_setting(c, "seo_title", ""),
        get_setting(c, "seo_description", ""),
        get_setting(c, "seo_keywords", ""),
        parse_api_urls(&get_setting(c, "api_base_urls", "")),
    ))).await.unwrap_or_else(|_| ("Rust Gateway".into(), "".into(), "".into(), "".into(), Vec::new()));
    let name = if name.trim().is_empty() { "Rust Gateway".to_string() } else { name };
    let title = if title.trim().is_empty() { format!("{} · AI API 网关", name) } else { title };
    let path = seo_canonical_path(path);
    let origin = seo_origin(&urls, h);
    let canonical = format!("{}{}", origin, path);
    let robots = if seo_public_path(path) { "index,follow" } else { "noindex,nofollow" };
    let ld = serde_json::json!({
        "@context": "https://schema.org",
        "@graph": [
            {"@type": "WebSite", "name": &name, "url": &canonical, "description": &desc, "inLanguage": "zh-CN"},
            {"@type": "SoftwareApplication", "name": &name, "applicationCategory": "DeveloperApplication", "operatingSystem": "Web", "description": &desc, "url": &canonical}
        ]
    });
    let jsonld = serde_json::to_string(&ld).unwrap_or_default().replace('<', "\\u003c");
    include_str!("../web/index.html")
        .replace("__SITE_NAME__", &html_escape(&name))
        .replace("__SEO_TITLE__", &html_escape(&title))
        .replace("__SEO_DESC__", &html_escape(&desc))
        .replace("__SEO_KEYWORDS__", &html_escape(&kw))
        .replace("__SEO_ROBOTS__", robots)
        .replace("__SEO_CANONICAL__", &html_escape(&canonical))
        .replace("__SEO_JSONLD__", &jsonld)
}
async fn home(State(state): State<AppState>, h: HeaderMap) -> Html<String> { Html(index_html(&state, "/", &h).await) }
async fn spa_fallback(State(state): State<AppState>, uri: axum::http::Uri, h: HeaderMap) -> Response {
    let p = uri.path();
    if p.starts_with("/api") || p.starts_with("/admin") || p.starts_with("/v1") {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error":{"code":"not_found","message":"接口不存在"}}))).into_response();
    }
    Html(index_html(&state, p, &h).await).into_response()
}
async fn robots_txt(State(state): State<AppState>, h: HeaderMap) -> Response {
    let urls = rdb(&state, |c| Ok(parse_api_urls(&get_setting(c, "api_base_urls", "")))).await.unwrap_or_default();
    let origin = seo_origin(&urls, &h);
    let body = format!("User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api\nDisallow: /v1\nDisallow: /v1beta\nDisallow: /console\nDisallow: /login\nDisallow: /register\nSitemap: {}/sitemap.xml\n", origin);
    let mut resp = Response::new(axum::body::Body::from(body));
    resp.headers_mut().insert(axum::http::header::CONTENT_TYPE, axum::http::HeaderValue::from_static("text/plain; charset=utf-8"));
    resp.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("public, max-age=3600"));
    resp
}
async fn sitemap_xml(State(state): State<AppState>, h: HeaderMap) -> Response {
    let urls = rdb(&state, |c| Ok(parse_api_urls(&get_setting(c, "api_base_urls", "")))).await.unwrap_or_default();
    let origin = seo_origin(&urls, &h);
    let items = SEO_PUBLIC_PATHS.iter().map(|p| {
        let prio = if *p == "/" { "1.0" } else if *p == "/pricing" { "0.9" } else { "0.8" };
        format!("<url><loc>{}{}</loc><changefreq>daily</changefreq><priority>{}</priority></url>", html_escape(&origin), p, prio)
    }).collect::<Vec<_>>().join("\n");
    let body = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n{}\n</urlset>\n", items);
    let mut resp = Response::new(axum::body::Body::from(body));
    resp.headers_mut().insert(axum::http::header::CONTENT_TYPE, axum::http::HeaderValue::from_static("application/xml; charset=utf-8"));
    resp.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("public, max-age=3600"));
    resp
}
async fn setup_status(State(state): State<AppState>) -> Json<serde_json::Value> {
    let must = db(&state, |c| Ok(c.query_row("SELECT must_change FROM users WHERE username='admin'", [], |r| r.get::<_,i64>(0)).unwrap_or(0))).await.unwrap_or(0);
    Json(serde_json::json!({"default_admin":true,"must_change":must==1}))
}

#[derive(Deserialize)] struct TlsSettingsReq { #[serde(default)] auto_renew: Option<bool> }
#[derive(Deserialize)] struct TlsCertReq { cert: String, key: String }
fn tls_cert_meta(pem: &str) -> Option<serde_json::Value> {
    let (_, p) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).ok()?;
    let cert = p.parse_x509().ok()?;
    let nb = cert.validity().not_before.timestamp();
    let na = cert.validity().not_after.timestamp();
    Some(serde_json::json!({
        "subject": cert.subject().to_string(),
        "issuer": cert.issuer().to_string(),
        "not_before": nb,
        "not_after": na,
        "days_left": (na - now()) / 86400
    }))
}
async fn admin_tls_get(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let mode = state.tls.get().map(|r| r.mode.clone()).unwrap_or_else(|| "off".into());
    let auto = state.tls_auto_renew.load(Ordering::Relaxed) && mode == "acme";
    let mut out = serde_json::json!({"mode":mode,"auto_renew":auto});
    if let Some(rt) = state.tls.get() {
        let pem = std::fs::read_to_string(&rt.cert_path).unwrap_or_default();
        out["cert"] = tls_cert_meta(&pem).unwrap_or(serde_json::Value::Null);
        out["domains"] = serde_json::json!(rt.domains);
        out["staging"] = serde_json::json!(rt.staging);
        out["cert_path"] = serde_json::json!(rt.cert_path.display().to_string());
    }
    Ok(Json(out))
}
async fn admin_tls_settings(State(state): State<AppState>, h: HeaderMap, Json(req): Json<TlsSettingsReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if let Some(v) = req.auto_renew {
        state.tls_auto_renew.store(v, Ordering::Relaxed);
        db(&state, move |c| { c.execute("INSERT INTO meta(key,value) VALUES('tls_auto_renew',?1) ON CONFLICT(key) DO UPDATE SET value=?1", params![if v { "1" } else { "0" }]).map_err(|_| internal("tls setting"))?; Ok(()) }).await?;
    }
    Ok(ok_msg("HTTPS 设置已保存"))
}
async fn admin_tls_renew(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let rt = state.tls.get().cloned().ok_or_else(|| bad("tls_disabled", "当前未启用内置 HTTPS"))?;
    if rt.mode != "acme" { return Err(bad("tls_manual_unavailable", "仅 ACME 模式支持手动续期")); }
    let _guard = state.tls_renew_lock.lock().await;
    acme_issue(&rt.domains, &rt.email, rt.staging, rt.directory.clone(), &rt.cert_path, &rt.key_path, &rt.account_path, rt.challenges.clone())
        .await.map_err(|e| bad("tls_renew_failed", format!("证书续期失败：{e}")))?;
    rt.config.reload_from_pem_file(&rt.cert_path, &rt.key_path).await.map_err(|e| bad("tls_reload_failed", format!("证书已签发但加载失败：{e}")))?;
    let pem = std::fs::read_to_string(&rt.cert_path).unwrap_or_default();
    Ok(Json(serde_json::json!({"ok":true,"message":"证书已续期并加载","cert":tls_cert_meta(&pem)})))
}
async fn admin_tls_cert(State(state): State<AppState>, h: HeaderMap, Json(req): Json<TlsCertReq>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    let rt = state.tls.get().ok_or_else(|| bad("tls_disabled", "当前未启用内置 HTTPS"))?;
    let cert = req.cert.trim().to_string();
    let key = req.key.trim().to_string();
    if cert.is_empty() || key.is_empty() || cert.len() > 262_144 || key.len() > 262_144 { return Err(bad("invalid_tls", "证书与私钥不能为空且需小于 256KB")); }
    if !cert.contains("BEGIN CERTIFICATE") || !key.contains("PRIVATE KEY") { return Err(bad("invalid_tls", "需粘贴 PEM 格式证书链与私钥")); }
    rt.config.reload_from_pem(cert.as_bytes().to_vec(), key.as_bytes().to_vec()).await.map_err(|e| bad("invalid_tls", format!("证书或私钥无效: {}", e)))?;
    write_private(&rt.cert_path, cert.as_bytes(), false).map_err(|_| internal("write cert"))?;
    write_private(&rt.key_path, key.as_bytes(), true).map_err(|_| internal("write key"))?;
    state.tls_auto_renew.store(false, Ordering::Relaxed);
    let _ = db(&state, |c| { c.execute("INSERT INTO meta(key,value) VALUES('tls_auto_renew','0') ON CONFLICT(key) DO UPDATE SET value='0'", []).map_err(|_| internal("tls setting"))?; Ok(()) }).await;
    Ok(Json(serde_json::json!({"ok":true,"message":"证书已更换，自动续期已关闭","cert":tls_cert_meta(&cert)})))
}

// ---------- HTTPS / ACME ----------
#[derive(Clone)]
struct AcmeHttpState { challenges: Arc<tokio::sync::Mutex<HashMap<String, String>>>, redirect_host: String }
async fn acme_challenge(Path(token): Path<String>, State(st): State<AcmeHttpState>) -> Response {
    let map = st.challenges.lock().await;
    match map.get(&token) {
        Some(v) => ([(axum::http::header::CONTENT_TYPE, "text/plain")], v.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
async fn acme_redirect(State(st): State<AcmeHttpState>, req: axum::extract::Request) -> Response {
    let pq = req.uri().path_and_query().map(|x| x.as_str()).unwrap_or("/");
    let loc = format!("https://{}{}", st.redirect_host, pq);
    (StatusCode::MOVED_PERMANENTLY, [(axum::http::header::LOCATION, loc)]).into_response()
}
fn acme_http_router(state: AcmeHttpState) -> Router {
    Router::new()
        .route("/.well-known/acme-challenge/{token}", get(acme_challenge))
        .fallback(acme_redirect)
        .with_state(state)
}
fn cert_needs_renew(cert: &std::path::Path) -> bool {
    match std::fs::metadata(cert).and_then(|m| m.modified()) {
        Ok(t) => t.elapsed().map(|d| d.as_secs() > 60 * 24 * 3600).unwrap_or(true),
        Err(_) => true,
    }
}
fn write_private(path: &std::path::Path, data: &[u8], private: bool) -> std::io::Result<()> {
    if let Some(dir) = path.parent() { std::fs::create_dir_all(dir)?; }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(if private { 0o600 } else { 0o644 }))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}
async fn acme_issue(
    domains: &[String], email: &str, staging: bool, directory: Option<String>,
    cert_path: &std::path::Path, key_path: &std::path::Path, account_path: &std::path::Path,
    challenges: Arc<tokio::sync::Mutex<HashMap<String, String>>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let dir_url = directory.unwrap_or_else(|| {
        if staging { LetsEncrypt::Staging.url().to_string() } else { LetsEncrypt::Production.url().to_string() }
    });
    let account = if account_path.exists() {
        let creds: AccountCredentials = serde_json::from_slice(&std::fs::read(account_path)?)?;
        Account::builder()?.from_credentials(creds).await?
    } else {
        let contact = if email.trim().is_empty() { Vec::new() } else { vec![format!("mailto:{}", email.trim())] };
        let contacts: Vec<&str> = contact.iter().map(|s| s.as_str()).collect();
        let (acct, creds) = Account::builder()?.create(
            &NewAccount { contact: &contacts, terms_of_service_agreed: true, only_return_existing: false },
            dir_url.clone(), None,
        ).await?;
        write_private(account_path, &serde_json::to_vec_pretty(&creds)?, true)?;
        acct
    };
    let ids: Vec<Identifier> = domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
    let mut order = account.new_order(&NewOrder::new(ids.as_slice())).await?;
    {
        let mut auths = order.authorizations();
        while let Some(res) = auths.next().await {
            let mut authz = res?;
            match authz.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                ref other => return Err(format!("ACME authorization status {:?}", other).into()),
            }
            let mut challenge = authz.challenge(ChallengeType::Http01).ok_or("no HTTP-01 challenge offered")?;
            let token = challenge.token.clone();
            let key_auth = challenge.key_authorization().as_str().to_string();
            challenges.lock().await.insert(token, key_auth);
            challenge.set_ready().await?;
        }
    }
    let status = order.poll_ready(&RetryPolicy::default()).await?;
    if status != OrderStatus::Ready { return Err(format!("ACME order not ready: {:?}", status).into()); }
    let key_pem = order.finalize().await?;
    let cert_pem = order.poll_certificate(&RetryPolicy::default()).await?;
    write_private(cert_path, cert_pem.as_bytes(), false)?;
    write_private(key_path, key_pem.as_bytes(), true)?;
    challenges.lock().await.clear();
    Ok(())
}
async fn tls_renew_loop(domains: Vec<String>, email: String, staging: bool, directory: Option<String>, cert_path: PathBuf, key_path: PathBuf, account_path: PathBuf, challenges: Arc<tokio::sync::Mutex<HashMap<String, String>>>, auto_renew: Arc<AtomicBool>, renew_lock: Arc<tokio::sync::Mutex<()>>, config: RustlsConfig) {
    let mut tick = tokio::time::interval(Duration::from_secs(12 * 3600));
    tick.tick().await;
    loop {
        tick.tick().await;
        if !auto_renew.load(Ordering::Relaxed) { continue; }
        if !cert_needs_renew(&cert_path) { continue; }
        let _guard = renew_lock.lock().await;
        match acme_issue(&domains, &email, staging, directory.clone(), &cert_path, &key_path, &account_path, challenges.clone()).await {
            Ok(()) => {
                tracing::info!("ACME certificate renewed");
                if let Err(e) = config.reload_from_pem_file(&cert_path, &key_path).await { tracing::warn!(error=%e, "TLS reload failed after renewal"); }
            }
            Err(e) => tracing::warn!(error=%e, "ACME renewal failed; existing certificate kept"),
        }
    }
}

async fn too_large_mw(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let path = req.uri().path().to_string();
    let content_length = req.headers().get(axum::http::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).map(|s| s.to_string());
    let resp = next.run(req).await;
    if resp.status() == StatusCode::PAYLOAD_TOO_LARGE {
        tracing::warn!(path=%path, content_length=?content_length, "request body too large");
        return (StatusCode::PAYLOAD_TOO_LARGE, Json(serde_json::json!({"error":{"code":"request_body_too_large","message":"请求体超过网关大小限制（GATEWAY_MAX_BODY_MB，默认 128MB）；这是 HTTP 请求体限制，不是上下文 token 限制"}}))).into_response();
    }
    resp
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt().with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))).with_target(false).compact().init();
    let addr: SocketAddr = env::var("GATEWAY_BIND").unwrap_or_else(|_| "127.0.0.1:3000".into()).parse()?;
    let max_body_mb = env::var("GATEWAY_MAX_BODY_MB").ok().and_then(|s| s.parse::<usize>().ok()).unwrap_or(128).clamp(1, 512);
    let max_body = max_body_mb * 1024 * 1024;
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
    let _ = recover_holds(&writer);
    let _ = expire_free_listings(&writer);
    let _ = run_retention(&writer);
    let readers_n = std::env::var("GATEWAY_DB_READERS").ok().and_then(|s| s.parse::<usize>().ok()).unwrap_or(8).clamp(2, 64);
    let mut readers = Vec::new();
    for _ in 0..readers_n { readers.push(Mutex::new(open_conn(&db_path)?)); }
    let _ = writer.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('tls_auto_renew','1')", []);
    let tls_auto_renew = Arc::new(AtomicBool::new(meta_get(&writer, "tls_auto_renew") != 0));
    let pool = Arc::new(DbPool { w: Mutex::new(writer), r: readers, rr: AtomicUsize::new(0) });
    let state = AppState {
        db: pool.clone(),
        cipher: Arc::new(cipher),
        captchas: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        http: reqwest::Client::builder().timeout(Duration::from_secs(30)).redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 3 { return attempt.error("too many redirects"); }
            if let Some(first) = attempt.previous().first() {
                if first.host_str() != attempt.url().host_str() { return attempt.error("cross-host redirect blocked"); }
            }
            attempt.follow()
        })).build()?,
        login_fails: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        inflight: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        rpm: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        ip_rpm: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        data_dir: Arc::new(data_dir.clone()),
        tls: Arc::new(std::sync::OnceLock::new()),
        tls_auto_renew: tls_auto_renew.clone(),
        tls_renew_lock: Arc::new(tokio::sync::Mutex::new(())),
        max_body,
        breakers: Arc::new(std::sync::Mutex::new(HashMap::new())),
    };
    let state_for_tls = state.clone();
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
                            let lim = meta_get(&tx, "log_limit");
                            let _ = trim_logs(&tx, if lim <= 0 { 200_000 } else { lim as usize });
                            let _ = tx.execute("DELETE FROM holds WHERE created_at < ?1", params![now() - 7200]);
                            let _ = tx.execute("DELETE FROM sessions WHERE expires_at < ?1", params![now()]);
                            let _ = tx.execute("DELETE FROM ip_bans WHERE until < ?1", params![now()]);
                            let _ = tx.commit();
                            let _ = c.execute_batch("PRAGMA optimize;");
                            let _ = c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
                        }
                    }
                }).await;
            }
        });
    }
    // price sync plan scheduler (checks every minute)
    {
        let state = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                let due: Vec<(i64, i64, String, f64)> = rdb(&state, |c| {
                    let mut st = c.prepare("SELECT id,channel_id,model,ratio FROM price_sync_plans WHERE enabled=1 AND (last_run_at=0 OR last_run_at + interval_minutes*60 <= ?1)").map_err(|_| internal("q"))?;
                    let rows = st.query_map(params![now()], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,String>(2)?, r.get::<_,f64>(3)?))).map_err(|_| internal("q"))?;
                    Ok(rows.filter_map(|x| x.ok()).collect())
                }).await.unwrap_or_default();
                for (pid, cid, model, ratio) in due {
                    let res = apply_plan_prices(&state, cid, ratio, &model).await;
                    let status = match res { Ok(n) => format!("ok:{}", n), Err(e) => format!("error:{}", e.msg) };
                    let _ = db(&state, move |c| c.execute("UPDATE price_sync_plans SET last_run_at=?1, last_status=?2 WHERE id=?3", params![now(), status, pid]).map_err(|_| internal("plan status"))).await;
                }
                retry_pending_cross(&state).await;
            }
        });
    }
    let api = Router::new()
        .route("/", get(home))
        .route("/robots.txt", get(robots_txt))
        .route("/sitemap.xml", get(sitemap_xml))
        .route("/healthz", get(health))
        .route("/api/setup/status", get(setup_status))
        .route("/api/site", get(site_public))
        .route("/api/groups", get(groups_public))
        .route("/site/logo", get(site_logo))
        .route("/vendor-icons/{name}", get(vendor_icon))
        .route("/api/metrics", get(public_metrics))
        .route("/api/captcha", get(captcha_new))
        .route("/api/login", post(login))
        .route("/api/register", post(register))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/change-password", post(change_password))
        .route("/api/announcements", get(announcements_public))
        .route("/api/downloads", get(public_downloads))
        .route("/api/rankings", get(rankings))
        .route("/api/user/keys", get(user_keys).post(user_create_key))
        .route("/api/user/keys/{id}/reveal", post(user_reveal_key))
        .route("/api/user/keys/{id}/ccswitch-link", post(user_ccswitch_link))
        .route("/api/user/keys/{id}", put(user_edit_key).delete(user_delete_key))
        .route("/api/user/keys/{id}/status", post(user_key_status))
        .route("/api/user/points", get(user_points))
        .route("/api/user/cdk/redeem", post(user_cdk_redeem))
        .route("/api/user/points/transfer", post(user_transfer))
        .route("/api/user/referral", get(user_referral))
        .route("/api/user/transfer/peers", get(user_transfer_peers))
        .route("/api/user/transfer/cross/preview", post(user_cross_preview))
        .route("/api/user/transfer/cross/confirm", post(user_cross_confirm))
        .route("/internal/peer/ping", post(internal_peer_ping))
        .route("/internal/peer/resolve", post(internal_peer_resolve))
        .route("/internal/peer/credit", post(internal_peer_credit))
        .route("/internal/peer/status", post(internal_peer_status))
        .route("/admin/peers", get(admin_peers).post(admin_peer_save))
        .route("/admin/peers/{name}", delete(admin_peer_delete))
        .route("/admin/peers/{name}/ping", post(admin_peer_ping))
        .route("/admin/server", get(admin_server_get).post(admin_server_save))
        .route("/admin/server/keygen", post(admin_server_keygen))
        .route("/admin/export/config", get(admin_export_config))
        .route("/admin/export/channels", get(admin_export_channels))
        .route("/admin/export/backup", get(admin_export_backup))
        .route("/admin/import/config", post(admin_import_config))
        .route("/admin/import/channels", post(admin_import_channels))
        .route("/api/user/bills", get(user_bills))
        .route("/api/user/stats", get(user_stats))
        .route("/api/data/self", get(user_quota_dates))
        .route("/api/log/self/stat", get(user_log_stat))
        .route("/api/market/official", get(market_official_list))
        .route("/api/market/free", get(market_free_list).post(market_free_create))
        .route("/api/market/players", get(market_players))
        .route("/api/market/players/{id}", get(market_player_detail))
        .route("/api/market/featured", post(market_set_featured))
        .route("/api/recharge/methods", get(recharge_methods_public))
        .route("/api/checkin", get(user_checkin_status).post(user_checkin))
        .route("/admin/recharge/methods", get(admin_recharge_methods).post(admin_recharge_save))
        .route("/admin/recharge/methods/{id}", delete(admin_recharge_delete))
        .route("/admin/checkin", get(admin_checkin_get).post(admin_checkin_save))
        .route("/api/market/price-preview", post(market_price_preview))
        .route("/api/pricing", get(api_pricing))
        .route("/api/market/upstream-models", post(market_upstream_models))
        .route("/api/market/free/{id}/renew", post(market_free_renew))
        .route("/api/market/free/{id}/vote", post(market_vote))
        .route("/admin/listings/{id}/status", post(admin_listing_status))
        .route("/admin/listings/batch", post(admin_listings_batch))
        .route("/admin/users/{id}/shop", post(admin_user_shop))
        .route("/api/market/listings/{id}", delete(market_remove))
        .route("/api/market/my-listings", get(market_my_listings))
        .route("/v1/models", get(public_models))
        .route("/api/plaza", get(public_plaza))
        .route("/api/free-plan", get(free_plan_public))
        .route("/admin/free-plan", get(admin_free_plan_get).post(admin_free_plan_save))
        .route("/admin/models", get(admin_models).put(admin_replace_catalog))
        .route("/admin/models/batch", post(admin_models_batch))
        .route("/admin/models/save", post(admin_save_model))
        .route("/admin/models/{id}/status", post(admin_model_status))
        .route("/admin/models/{id}/bindings", post(admin_model_bindings))
        .route("/admin/models/{id}/rename", post(admin_rename_model))
        .route("/admin/models/{id}", delete(admin_delete_model))
        .route("/admin/channels", get(admin_channels).post(admin_create_channel))
        .route("/admin/channels/{id}", put(admin_edit_channel).delete(admin_delete_channel))
        .route("/admin/channels/{id}/status", post(admin_channel_status))
        .route("/admin/channels/{id}/sync", post(admin_sync_channel))
        .route("/admin/channels/{id}/upstream-models", get(admin_channel_upstream_models))
        .route("/admin/channels/{id}/import-models", post(admin_channel_import))
        .route("/admin/channels/status/batch", post(admin_channels_batch_status))
        .route("/admin/channels/disabled", delete(admin_delete_disabled_channels))
        .route("/admin/channels/{id}/test", post(admin_channel_test))
        .route("/admin/channels/{id}/copy", post(admin_copy_channel))
        .route("/admin/channels/{id}/sync-prices", post(admin_sync_channel_prices))
        .route("/admin/users", get(admin_users).post(admin_create_user))
        .route("/admin/ops", get(admin_ops).post(admin_ops_save))
        .route("/admin/channels/{id}/plans", get(admin_channel_plans).post(admin_channel_plan_save))
        .route("/admin/plans/{id}/status", post(admin_plan_status))
        .route("/admin/plans/{id}", delete(admin_plan_delete))
        .route("/admin/logs/clear", post(admin_logs_clear))
        .route("/admin/price-audit", get(admin_price_audit))
        .route("/admin/users/{id}", put(admin_edit_user).delete(admin_delete_user))
        .route("/admin/users/{id}/status", post(admin_user_status))
        .route("/admin/users/{id}/ban", post(admin_user_ban))
        .route("/admin/users/batch", post(admin_users_batch))
        .route("/admin/ip-bans", get(admin_ip_bans).post(admin_ip_ban_save))
        .route("/admin/ip-bans/{ip}", delete(admin_ip_ban_delete))
        .route("/admin/users/{id}/points", post(admin_adjust_points))
        .route("/admin/cdk", get(admin_cdk_list).post(admin_cdk_create))
        .route("/admin/cdk/{id}", delete(admin_cdk_delete))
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
        .route("/admin/site", get(admin_site_get).put(admin_site_update))
        .route("/admin/tls", get(admin_tls_get).post(admin_tls_settings))
        .route("/admin/tls/renew", post(admin_tls_renew))
        .route("/admin/tls/cert", post(admin_tls_cert))
        .route("/admin/groups", get(admin_groups).post(admin_group_save))
        .route("/admin/groups/{name}", delete(admin_group_delete))
        .route("/admin/site/logo", put(admin_site_logo).delete(admin_site_logo_delete))
        .route("/admin/privacy/cleanup", post(privacy_cleanup))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(60)));
    // relay proxy: long-lived SSE must NOT be bound by the 60s API timeout
    let proxy = Router::new()
        .route("/v1/chat/completions", post(proxy_chat))
        .route("/v1/{*path}", any(proxy_generic))
        .route("/v1beta/{*path}", any(proxy_generic))
        // 站点根路径别名：客户端 Base URL 不带 /v1 也能直接按协议调用
        .route("/chat/completions", post(proxy_chat))
        .route("/responses", any(proxy_generic))
        .route("/messages", any(proxy_generic))
        .route("/models", get(public_models))
        .route("/images/generations", any(proxy_generic))
        .route("/mj/{*path}", any(proxy_generic));
    let mw_state = state.clone();
    let app = api.merge(proxy)
        // Bytes/Json extractors otherwise keep Axum's 2 MiB default and reject
        // large chat payloads before GATEWAY_MAX_BODY_MB is consulted.
        .layer(axum::extract::DefaultBodyLimit::max(max_body))
        .layer(RequestBodyLimitLayer::new(max_body))
        .layer(axum::middleware::from_fn_with_state(mw_state, ip_ban_mw))
        .layer(axum::middleware::from_fn(too_large_mw))
        .fallback(get(spa_fallback))
        .layer(CompressionLayer::new())
        .with_state(state);
    let tls_mode = env::var("GATEWAY_TLS").unwrap_or_default().to_ascii_lowercase();
    if tls_mode == "acme" || tls_mode == "files" {
        let tls_addr: SocketAddr = env::var("GATEWAY_TLS_BIND").unwrap_or_else(|_| "0.0.0.0:443".into()).parse()?;
        let tls_dir = data_dir.join("tls");
        std::fs::create_dir_all(&tls_dir)?;
        let cert_path = env::var_os("GATEWAY_TLS_CERT").map(PathBuf::from).unwrap_or_else(|| tls_dir.join("cert.pem"));
        let key_path = env::var_os("GATEWAY_TLS_KEY").map(PathBuf::from).unwrap_or_else(|| tls_dir.join("key.pem"));
        let account_path = tls_dir.join("acme-account.json");
        let challenges: Arc<tokio::sync::Mutex<HashMap<String, String>>> = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let mut domains: Vec<String> = Vec::new();
        let mut email = String::new();
        let mut staging = false;
        let mut directory: Option<String> = None;
        if tls_mode == "acme" {
            domains = env::var("GATEWAY_ACME_DOMAINS").unwrap_or_default().split(',').map(|x| x.trim().trim_end_matches('.').to_string()).filter(|x| !x.is_empty()).collect();
            if domains.is_empty() { return Err("GATEWAY_ACME_DOMAINS is required (comma-separated public domains)".into()); }
            if domains.iter().any(|d| d.parse::<std::net::IpAddr>().is_ok() || d.contains('/') || d.contains(' ')) { return Err("GATEWAY_ACME_DOMAINS must be public DNS names".into()); }
            email = env::var("GATEWAY_ACME_EMAIL").unwrap_or_default();
            staging = env::var("GATEWAY_ACME_STAGING").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false);
            directory = env::var("GATEWAY_ACME_DIRECTORY").ok().filter(|v| !v.trim().is_empty());
            let http_addr: SocketAddr = env::var("GATEWAY_ACME_HTTP_BIND").unwrap_or_else(|_| "0.0.0.0:80".into()).parse()?;
            let http_state = AcmeHttpState { challenges: challenges.clone(), redirect_host: domains[0].clone() };
            let http_listener = TcpListener::bind(http_addr).await?;
            tokio::spawn(async move { if let Err(e) = axum::serve(http_listener, acme_http_router(http_state)).await { tracing::warn!(error=%e, "ACME HTTP listener stopped"); } });
            if cert_needs_renew(&cert_path) {
                tracing::info!(domains=?domains, staging=%staging, "requesting ACME certificate");
                acme_issue(&domains, &email, staging, directory.clone(), &cert_path, &key_path, &account_path, challenges.clone()).await.map_err(|e| format!("ACME issuance failed: {e}"))?;
            }
        }
        let config = RustlsConfig::from_pem_file(&cert_path, &key_path).await.map_err(|e| format!("load TLS cert/key failed: {e}"))?;
        let rt = TlsRuntime { config: config.clone(), cert_path: cert_path.clone(), key_path: key_path.clone(), mode: tls_mode.clone(), domains: domains.clone(), email: email.clone(), staging, directory: directory.clone(), account_path: account_path.clone(), challenges: challenges.clone() };
        let _ = state_for_tls.tls.set(Arc::new(rt));
        if tls_mode == "acme" {
            let domains2 = domains.clone();
            let email2 = email.clone();
            let directory2 = directory.clone();
            let config2 = config.clone();
            let challenges2 = challenges.clone();
            let cert2 = cert_path.clone(); let key2 = key_path.clone(); let account2 = account_path.clone();
            let auto2 = state_for_tls.tls_auto_renew.clone();
            let lock2 = state_for_tls.tls_renew_lock.clone();
            tokio::spawn(async move { tls_renew_loop(domains2, email2, staging, directory2, cert2, key2, account2, challenges2, auto2, lock2, config2).await; });
        }
        tracing::info!(address=%tls_addr, mode=%tls_mode, "gateway listening (https)");
        let handle = axum_server::Handle::new();
        let h2 = handle.clone();
        tokio::spawn(async move { shutdown().await; h2.graceful_shutdown(Some(Duration::from_secs(5))); });
        axum_server::bind_rustls(tls_addr, config).handle(handle).serve(app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    } else {
        let listener = TcpListener::bind(addr).await?;
        tracing::info!(address=%addr, "gateway listening (sqlite WAL)");
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(shutdown()).await?;
    }
    Ok(())
}
async fn shutdown() { if let Err(e) = tokio::signal::ctrl_c().await { tracing::error!(error=%e, "shutdown signal"); } }

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn password_roundtrip() { let h = hash_password("Abc12345"); assert!(verify_password("Abc12345", &h)); assert!(!verify_password("wrong", &h)); }
    #[test] fn username_rules() {
        assert!(username_ok("测试用户").is_ok());
        assert!(username_ok("ab").is_ok());
        assert!(username_ok("用户_01").is_ok());
        assert!(username_ok("中文 名").is_err());
        assert!(username_ok("123456").is_err());
        assert!(username_ok("admin").is_err());
        assert!(username_ok("admin123").is_err());
        assert!(username_ok("a").is_err());
        assert!(username_ok(&"很".repeat(25)).is_err());
    }
    #[test] fn discount_off_math() {
        assert_eq!(apply_discount(100, 0), 100);
        assert_eq!(apply_discount(100, 20), 80);
        assert_eq!(apply_discount(100, 100), 0);
        assert!(discount_ok(0) && discount_ok(20) && discount_ok(100));
        assert!(!discount_ok(-1) && !discount_ok(101));
    }
    #[test] fn referral_bp_default_is_1_5_percent() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);").unwrap();
        assert_eq!(referral_bp(&c), 150);
        assert_eq!(referral_bp(&c) as f64 / 100.0, 1.5);
        c.execute("INSERT INTO meta(key,value) VALUES('referral_reward_bp','0')", []).unwrap();
        assert_eq!(referral_bp(&c), 0);
        c.execute("UPDATE meta SET value='15000' WHERE key='referral_reward_bp'", []).unwrap();
        assert_eq!(referral_bp(&c), 10_000);
    }
    #[test] fn password_rules() { assert!(password_ok("Abc12345", "bob").is_ok()); assert!(password_ok("short", "bob").is_err()); assert!(password_ok("admin", "bob").is_err()); assert!(password_ok("abcdefghij", "bob").is_err()); assert!(password_ok("abcdefghijkl", "bob").is_ok()); }
    #[test] fn encrypt_roundtrip() { let k = [7u8; 32]; let e = encrypt(&k, "sk-secret"); assert_eq!(decrypt(&k, &e).unwrap(), "sk-secret"); }
    #[test] fn fee_math() { let price = 100i64; let fee = price * FEE_PERCENT / 100; assert_eq!(fee, 15); assert_eq!(price - fee, 85); }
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
    #[test] fn ratio_to_usd_micro_cases() {
        assert_eq!(ratio_to_usd_micro(1.25, 4.0), Some((2_500_000, 10_000_000)));
        assert_eq!(ratio_to_usd_micro(0.005, 2.0), Some((10_000, 20_000)));
        assert_eq!(ratio_to_usd_micro(0.0, 4.0), None);
        assert_eq!(ratio_to_usd_micro(f64::NAN, 1.0), None);
        assert_eq!(ratio_to_usd_micro(1.0, 0.0), Some((2_000_000, 2_000_000)));
    }
    #[test] fn cost_cache_offpeak() {
        let p = PriceSet { input: 2_000_000, output: 8_000_000, cache_read: 500_000, cache_write: 2_500_000, cache_write_12h: 0, off_in: 1_000_000, off_out: 4_000_000, off_start: 23, off_end: 7 };
        // 1M prompt: 0.5M normal, 0.4M cached, 0.1M cache write; 0.5M completion, peak hour 12 -> 5,450,000 micro ($5.45)
        let u = Usage { prompt: 1_000_000, completion: 500_000, cached: 400_000, cache_write: 100_000, cache_write_12h: 0 };
        assert_eq!(compute_cost_micro(&p, 12, &u), 5_450_000);
        // off-peak hour 2 (window 23..7): input 1.0, output 4.0 -> 2,950,000 micro
        assert_eq!(compute_cost_micro(&p, 2, &u), 2_950_000);
        // hour 7 is outside window (end exclusive) -> peak
        assert_eq!(compute_cost_micro(&p, 7, &u), 5_450_000);
        // cache read falls back to input price when no dedicated cache price -> 6,050,000
        let p2 = PriceSet { cache_read: 0, ..p };
        assert_eq!(compute_cost_micro(&p2, 12, &u), 6_050_000);
        // 12h cache write has its own price: 0.3M normal*2 + 0.4M cached*0.5 + 0.1M cw*2.5 + 0.2M cw12*5 + 0.5M out*8
        let p3 = PriceSet { cache_write_12h: 5_000_000, ..p };
        let u3 = Usage { prompt: 1_000_000, completion: 500_000, cached: 400_000, cache_write: 100_000, cache_write_12h: 200_000 };
        assert_eq!(compute_cost_micro(&p3, 12, &u3), 6_050_000);
        // cached subset capped by prompt; zero usage costs zero
        let u0 = Usage { prompt: 0, completion: 0, cached: 0, cache_write: 0, cache_write_12h: 0 };
        assert_eq!(compute_cost_micro(&p, 12, &u0), 0);
    }
    #[test] fn tier_selection_by_context() {
        let tiers = vec![
            ModelTier { name: "0_272k".into(), max_context: Some(272000), input_price: 2_000_000, output_price: 10_000_000, cache_read_price: 100_000, cache_write_price: 2_500_000, cache_write_12h_price: 5_000_000 },
            ModelTier { name: "272k_plus".into(), max_context: None, input_price: 4_000_000, output_price: 15_000_000, cache_read_price: 200_000, cache_write_price: 5_000_000, cache_write_12h_price: 10_000_000 },
        ];
        assert_eq!(select_tier(&tiers, 100_000).unwrap().name, "0_272k");
        assert_eq!(select_tier(&tiers, 272_000).unwrap().name, "0_272k");
        assert_eq!(select_tier(&tiers, 272_001).unwrap().name, "272k_plus");
        assert_eq!(select_tier(&tiers, 900_000).unwrap().name, "272k_plus");
        assert!(select_tier(&[], 10).is_none());
    }
    #[test] fn parse_billing_expr_tiers() {
        let expr = "len <= 272000 ? tier(\"0_272k\", p * 2 + cr * 0.1 + cc * 2.5 + cc12h * 5 + c * 10) : tier(\"272k_plus\", p * 4 + cr * 0.2 + cc * 5 + cc12h * 10 + c * 15)";
        let t = parse_tiers_expr(expr);
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].name, "0_272k");
        assert_eq!(t[0].max_context, Some(272000));
        assert_eq!(t[0].input_price, 2_000_000);
        assert_eq!(t[0].output_price, 10_000_000);
        assert_eq!(t[0].cache_read_price, 100_000);
        assert_eq!(t[0].cache_write_price, 2_500_000);
        assert_eq!(t[0].cache_write_12h_price, 5_000_000);
        assert_eq!(t[1].name, "272k_plus");
        assert_eq!(t[1].max_context, None);
        assert_eq!(t[1].input_price, 4_000_000);
        let f = parse_tiers_expr("tier(\"base\", p * 2 + c * 8 + cr * 0.04)");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].max_context, None);
        assert_eq!(f[0].input_price, 2_000_000);
        assert_eq!(f[0].output_price, 8_000_000);
        assert_eq!(f[0].cache_read_price, 40_000);
    }
    #[test] fn parse_upstream_billing_exprs() {
        let e1 = parse_tiers_expr("len <= 272000 ? tier(\"0_272k\", p * 2 + cr * 0.1 + cc * 2.5 + cc12h * 5 + c * 10) : tier(\"272k_plus\", p * 4 + cr * 0.2 + cc * 5 + cc12h * 10 + c * 15)");
        assert_eq!(e1.len(), 2);
        assert_eq!(e1[0].max_context, Some(272000));
        assert_eq!(e1[0].input_price, 2_000_000);
        assert_eq!(e1[0].output_price, 10_000_000);
        assert_eq!(e1[0].cache_read_price, 100_000);
        assert_eq!(e1[0].cache_write_price, 2_500_000);
        assert_eq!(e1[0].cache_write_12h_price, 5_000_000);
        assert_eq!(e1[1].max_context, None);
        assert_eq!(e1[1].input_price, 4_000_000);
        assert_eq!(e1[1].output_price, 15_000_000);
        let e2 = parse_tiers_expr("((len >= 272000)) ? (tier(\"base\", p * 2 + c * 10 + cr * 0.1 + cc * 2.5 + cc12h * 5)) : (tier(\"base\", p * 1 + c * 5 + cr * 0.05 + cc * 1.25 + cc12h * 2.5))");
        assert_eq!(e2.len(), 2);
        assert_eq!(e2[0].max_context, Some(271999));
        assert_eq!(e2[0].input_price, 1_000_000);
        assert_eq!(e2[1].max_context, None);
        assert_eq!(e2[1].input_price, 2_000_000);
        let e3 = parse_tiers_expr("((len <= 272000)) ? (tier(\"base\", p * 8 + c * 40 + cr * 0.4)) : (tier(\"base\", p * 16 + c * 60 + cr * 0.8))");
        assert_eq!(e3.len(), 2);
        assert_eq!(e3[0].max_context, Some(272000));
        assert_eq!(e3[0].input_price, 8_000_000);
        assert_eq!(e3[1].max_context, None);
        assert_eq!(e3[1].input_price, 16_000_000);
    }
    #[test] fn mask_names() {
        assert_eq!(mask_name("alice"), "a***e");
        assert_eq!(mask_name("bob"), "b*b");
        assert_eq!(mask_name("ab"), "a*");
        assert_eq!(mask_name("x"), "*");
        assert_eq!(mask_name(""), "*");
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
        let base = 100i64;
        let charge = base * (100 + FEE_PERCENT) / 100;
        let seller = charge * 100 / (100 + FEE_PERCENT);
        assert_eq!(charge, 115);
        assert_eq!(seller, 100);
        assert_eq!(FREE_LISTING_DAYS, 30);
        assert_eq!(FREE_LISTING_CAP, 10_000);
        assert_eq!(FREE_SELLER_CAP, 1000);
        assert_eq!(FREE_USER_CAP, 10);
    }
    #[test] fn player_market_open_defaults_and_toggle() {
        let c = Connection::open_in_memory().unwrap();
        init_db(&c).unwrap();
        assert!(player_market_open(&c));
        set_setting(&c, "player_market_enabled", "0").unwrap();
        assert!(!player_market_open(&c));
        set_setting(&c, "player_market_enabled", "1").unwrap();
        assert!(player_market_open(&c));
    }
    #[test] fn checkin_config_defaults_off_and_flat_bonus() {
        let c = Connection::open_in_memory().unwrap();
        init_db(&c).unwrap();
        let (enabled, bonus) = checkin_config(&c);
        assert!(!enabled);
        assert_eq!(bonus, 0);
        set_setting(&c, "checkin_config", r#"{"enabled":true,"bonus":50000}"#).unwrap();
        let (enabled, bonus) = checkin_config(&c);
        assert!(enabled);
        assert_eq!(bonus, 50000);
        // 签到赠送只叠加到免费额度窗口，不改动余额（admin 已占 id=1，这里用 id=777）
        c.execute("INSERT INTO users(id,username,password_hash,role,points,active,created_at,last_active) VALUES(777,'u','x',0,0,1,1,1)", []).unwrap();
        let ws = free_window_start(free_plan_window_hours(&c), now());
        c.execute("INSERT INTO free_bonus(user_id,window_start,amount) VALUES(777,?1,50000)", params![ws]).unwrap();
        assert_eq!(free_bonus_of(&c, 777, ws), 50000);
        assert_eq!(free_quota_effective(&c, 777, ws), 50000);
        assert_eq!(c.query_row("SELECT points FROM users WHERE id=777", [], |r| r.get::<_,i64>(0)).unwrap(), 0);
    }
    #[test] fn player_bundles_rank_and_featured_fallback() {
        let c = Connection::open_in_memory().unwrap();
        init_db(&c).unwrap();
        let t = now();
        c.execute("INSERT INTO users(id,username,password_hash,role,points,active,created_at,last_active,shop_enabled,featured_listing_id) VALUES(50,'seller_demo','x',0,0,1,?1,?1,1,0)", params![t]).unwrap();
        c.execute("INSERT INTO listings(id,seller_id,kind,title,base_url,enc_key,model,usage,status,expires_at,created_at) VALUES(501,50,'free','t1','https://e/v1','x','m1',10,'active',?1,?2)", params![t + 86400, t]).unwrap();
        c.execute("INSERT INTO listings(id,seller_id,kind,title,base_url,enc_key,model,usage,status,expires_at,created_at) VALUES(502,50,'free','t2','https://e/v1','x','m2',50,'active',?1,?2)", params![t + 86400, t]).unwrap();
        c.execute("INSERT INTO relay_events(listing_id,channel_id,ok,created_at,model,latency_ms,duration_ms,tokens) VALUES(501,0,1,?1,'m1',1,2,10)", params![t - 10]).unwrap();
        c.execute("INSERT INTO relay_events(listing_id,channel_id,ok,created_at,model,latency_ms,duration_ms,tokens) VALUES(502,0,1,?1,'m2',1,2,20)", params![t - 10]).unwrap();
        let bundles = player_bundles_json(&c, 10, "", "popular").unwrap();
        assert_eq!(bundles[0]["seller_id"], 50);
        assert_eq!(bundles[0]["models"], 2);
        assert_eq!(bundles[0]["calls"], 2);
        assert_eq!(bundles[0]["featured_listing_id"], 502);
        assert_eq!(bundles[0]["featured_model"], "m2");
        let models = player_models_json(&c, 50, 0, t - 30 * 86400).unwrap();
        assert_eq!(models.len(), 2);
        assert_eq!(models[0]["model"], "m2");
        assert_eq!(models[0]["listing_id"], 502);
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
    #[test] fn public_ip_blocks_private_and_mapped_ranges() {
        for s in ["127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0", "100.64.0.1", "192.0.0.1", "192.88.99.1", "198.18.0.1", "240.0.0.1", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "2001:db8::1", "64:ff9b::1", "2002::1", "2001::1"] {
            assert!(!public_ip(s.parse::<IpAddr>().unwrap()), "{} should be blocked", s);
        }
        for s in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(public_ip(s.parse::<IpAddr>().unwrap()), "{} should be public", s);
        }
    }
    #[test] fn market_budget_cap_cases() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);").unwrap();
        assert_eq!(market_budget_cap(&c), 5_000_000);
        c.execute("INSERT INTO meta(key,value) VALUES('market_budget_cap','0')", []).unwrap();
        assert_eq!(market_budget_cap(&c), 0);
        c.execute("UPDATE meta SET value='1234567' WHERE key='market_budget_cap'", []).unwrap();
        assert_eq!(market_budget_cap(&c), 1_234_567);
        c.execute("UPDATE meta SET value='-5' WHERE key='market_budget_cap'", []).unwrap();
        assert_eq!(market_budget_cap(&c), 5_000_000);
        c.execute("UPDATE meta SET value='100000001' WHERE key='market_budget_cap'", []).unwrap();
        assert_eq!(market_budget_cap(&c), 5_000_000);
        c.execute("UPDATE meta SET value='bad' WHERE key='market_budget_cap'", []).unwrap();
        assert_eq!(market_budget_cap(&c), 5_000_000);
    }
    #[test] fn seo_public_paths_and_canonical_forms() {
        for p in ["/", "/pricing", "/rankings", "/market/official", "/market/free", "/downloads", "/terms"] {
            assert!(seo_public_path(p), "{} should be public", p);
        }
        for p in ["/console", "/login", "/register", "/admin", "/unknown"] {
            assert!(!seo_public_path(p), "{} should not be public", p);
        }
        assert_eq!(seo_canonical_path(""), "/");
        assert_eq!(seo_canonical_path("/index.html"), "/");
        assert_eq!(seo_canonical_path("/pricing/"), "/pricing");
        assert_eq!(seo_canonical_path("/console/"), "/console");
    }
}
