use axum::{extract::{Path, Query, State}, http::{HeaderMap, StatusCode}, response::{Html, IntoResponse, Response}, routing::{delete, get, post, put}, Json, Router};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{aead::{Aead, KeyInit}, ChaCha20Poly1305, Nonce};
use pbkdf2::pbkdf2_hmac;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, env, net::SocketAddr, path::PathBuf, sync::{Arc, Mutex}, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};
use tokio::net::TcpListener;
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};
use tracing_subscriber::EnvFilter;

const PBKDF2_ROUNDS: u32 = 100_000;
const ROLE_USER: i64 = 0;
const ROLE_ADMIN: i64 = 1;
const SESSION_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
const CAPTCHA_TTL: Duration = Duration::from_secs(300);
const FEE_PERCENT: i64 = 20;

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
#[derive(Clone)]
struct AppState {
    db: Arc<Mutex<Connection>>,
    cipher: Arc<[u8; 32]>,
    sessions: Arc<tokio::sync::Mutex<HashMap<String, (i64, Instant)>>>,
    captchas: Arc<tokio::sync::Mutex<HashMap<String, (String, Instant)>>>,
    http: reqwest::Client,
}
async fn db<F, T>(state: &AppState, f: F) -> R<T>
where F: FnOnce(&Connection) -> R<T> + Send + 'static, T: Send + 'static {
    let dbc = state.db.clone();
    tokio::task::spawn_blocking(move || {
        let conn = dbc.lock().map_err(|_| internal("db lock poisoned"))?;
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
        PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT DEFAULT '', password_hash TEXT NOT NULL, role INTEGER DEFAULT 0, points INTEGER DEFAULT 0, must_change INTEGER DEFAULT 0, active INTEGER DEFAULT 1, created_at INTEGER, last_active INTEGER);
        CREATE TABLE IF NOT EXISTS api_keys(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT, enc_key TEXT, prefix TEXT, active INTEGER DEFAULT 1, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS channels(id INTEGER PRIMARY KEY, name TEXT, provider TEXT, base_url TEXT, enc_key TEXT, models TEXT DEFAULT '[]', enabled INTEGER DEFAULT 1, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS models(id TEXT PRIMARY KEY, name TEXT, description TEXT DEFAULT '', input_price INTEGER DEFAULT 0, output_price INTEGER DEFAULT 0, currency TEXT DEFAULT 'CNY', minor_digits INTEGER DEFAULT 2, enabled INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY, user_id INTEGER, delta INTEGER, balance_after INTEGER, kind TEXT, note TEXT DEFAULT '', ref INTEGER DEFAULT 0, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS listings(id INTEGER PRIMARY KEY, seller_id INTEGER, title TEXT, base_url TEXT, enc_key TEXT, models TEXT DEFAULT '', price INTEGER, status TEXT DEFAULT 'active', created_at INTEGER);
        CREATE TABLE IF NOT EXISTS purchases(id INTEGER PRIMARY KEY, buyer_id INTEGER, listing_id INTEGER, price INTEGER, fee INTEGER, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS bills(id INTEGER PRIMARY KEY, user_id INTEGER, model TEXT, input_tokens INTEGER, output_tokens INTEGER, amount INTEGER, currency TEXT, minor_digits INTEGER DEFAULT 2, status TEXT DEFAULT 'recorded', created_at INTEGER);
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE INDEX IF NOT EXISTS idx_ledger_user ON ledger(user_id, id);
        CREATE INDEX IF NOT EXISTS idx_keys_user ON api_keys(user_id);
        CREATE INDEX IF NOT EXISTS idx_bills_user ON bills(user_id, id);
        CREATE INDEX IF NOT EXISTS idx_listings_status ON listings(status);
    ")?;
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
    if count == 0 {
        let t = now();
        conn.execute("INSERT INTO users(username,email,password_hash,role,points,must_change,active,created_at,last_active) VALUES('admin','',?1,1,0,1,1,?2,?2)", params![hash_password("admin"), t])?;
        conn.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('platform_points','0')", [])?;
        conn.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('register_bonus','0')", [])?;
    }
    Ok(())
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
#[derive(Deserialize)] struct KeyReq { name: String }
#[derive(Deserialize)] struct ChannelReq { name: String, provider: String, base_url: String, key: String, models: String, enabled: bool }
#[derive(Deserialize)] struct ModelReq { id: String, name: String, description: String, input_price: i64, output_price: i64, currency: String, minor_digits: i64, enabled: bool }
#[derive(Deserialize)] struct CatalogReq { models: Vec<ModelReq> }
#[derive(Deserialize)] struct TransferReq { to_username: String, amount: i64, note: String }
#[derive(Deserialize)] struct PointsReq { delta: i64, note: String }
#[derive(Deserialize)] struct ListingReq { title: String, base_url: String, key: String, models: String, price: i64 }
#[derive(Deserialize)] struct AdminUserReq { username: String, email: String, password: String, points: i64 }
#[derive(Deserialize)] struct BillReq { user_id: i64, model: String, input_tokens: i64, output_tokens: i64, amount: i64, currency: String }
#[derive(Deserialize)] struct ListQuery { limit: Option<i64>, days: Option<i64> }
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
    db(&state, move |c| {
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
    db(&state, move |c| {
        let mut stmt = c.prepare("SELECT id,name,prefix,active,created_at FROM api_keys WHERE user_id=?1 ORDER BY id DESC").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![uid], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"name":r.get::<_,String>(1)?,"prefix":r.get::<_,String>(2)?,"active":r.get::<_,i64>(3)?==1,"created_at":r.get::<_,i64>(4)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"total":data.len()})))
    }).await
}
async fn user_create_key(State(state): State<AppState>, h: HeaderMap, Json(req): Json<KeyReq>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    if req.name.trim().is_empty() || req.name.len() > 120 { return Err(bad("invalid_key", "令牌名称无效")); }
    let cipher = state.cipher.clone();
    let secret = format!("sk-{}", hex_lower(&rand_bytes(32)));
    let prefix: String = secret.chars().take(10).collect();
    let prefix_resp = prefix.clone();
    let enc = encrypt(&cipher, &secret);
    let name = req.name.trim().to_string();
    let id = db(&state, move |c| { c.execute("INSERT INTO api_keys(user_id,name,enc_key,prefix,active,created_at) VALUES(?1,?2,?3,?4,1,?5)", params![uid, name, enc, prefix, now()]).map_err(|_| internal("create key"))?; Ok(c.last_insert_rowid()) }).await?;
    Ok(Json(serde_json::json!({"id":id,"name":req.name.trim(),"prefix":prefix_resp,"secret":secret,"created_at":now()})))
}
async fn user_reveal_key(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    let cipher = state.cipher.clone();
    let enc = db(&state, move |c| c.query_row("SELECT enc_key FROM api_keys WHERE id=?1 AND user_id=?2", params![id, uid], |r| r.get::<_,String>(0)).map_err(|_| notfound("令牌不存在"))).await?;
    let secret = decrypt(&cipher, &enc)?;
    Ok(Json(serde_json::json!({"id":id,"secret":secret})))
}
async fn user_revoke_key(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<Msg>> {
    let uid = require_user(&state, &h).await?;
    let n = db(&state, move |c| c.execute("UPDATE api_keys SET active=0 WHERE id=?1 AND user_id=?2", params![id, uid]).map_err(|_| internal("revoke"))).await?;
    if n == 0 { return Err(notfound("令牌不存在")); }
    Ok(ok_msg("令牌已撤销"))
}

// ---------- points ----------
async fn user_points(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    db(&state, move |c| {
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

// ---------- marketplace ----------
async fn market_list(State(state): State<AppState>) -> R<Json<serde_json::Value>> {
    db(&state, |c| {
        let mut stmt = c.prepare("SELECT l.id,l.title,l.base_url,l.models,l.price,l.created_at,u.username FROM listings l JOIN users u ON u.id=l.seller_id WHERE l.status='active' ORDER BY l.id DESC").map_err(|_| internal("q"))?;
        let rows = stmt.query_map([], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"title":r.get::<_,String>(1)?,"base_url":r.get::<_,String>(2)?,"models":r.get::<_,String>(3)?,"price":r.get::<_,i64>(4)?,"created_at":r.get::<_,i64>(5)?,"seller":r.get::<_,String>(6)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"total":data.len(),"fee_percent":FEE_PERCENT})))
    }).await
}
async fn market_create(State(state): State<AppState>, h: HeaderMap, Json(req): Json<ListingReq>) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    if req.title.trim().is_empty() || req.title.len() > 120 { return Err(bad("invalid_listing", "标题无效")); }
    if req.price <= 0 { return Err(bad("invalid_price", "价格需为正整数积分")); }
    if !(req.base_url.starts_with("https://") || req.base_url.starts_with("http://")) { return Err(bad("invalid_url", "API 地址需为 http(s)")); }
    if req.key.trim().is_empty() { return Err(bad("invalid_key", "请填写 API Key")); }
    let cipher = state.cipher.clone();
    let enc = encrypt(&cipher, req.key.trim());
    let (title, base_url, models, price) = (req.title.trim().to_string(), req.base_url, req.models, req.price);
    let id = db(&state, move |c| { c.execute("INSERT INTO listings(seller_id,title,base_url,enc_key,models,price,status,created_at) VALUES(?1,?2,?3,?4,?5,?6,'active',?7)", params![uid, title, base_url, enc, models, price, now()]).map_err(|_| internal("create listing"))?; Ok(c.last_insert_rowid()) }).await?;
    Ok(Json(serde_json::json!({"id":id,"message":"上架成功"})))
}
async fn market_buy(State(state): State<AppState>, h: HeaderMap, Path(id): Path<i64>) -> R<Json<Msg>> {
    let uid = require_user(&state, &h).await?;
    db(&state, move |c| {
        let (seller, price, status): (i64, i64, String) = c.query_row("SELECT seller_id,price,status FROM listings WHERE id=?1", params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|_| notfound("商品不存在"))?;
        if status != "active" { return Err(conflict("商品已售出或已下架")); }
        if seller == uid { return Err(bad("self_buy", "不能购买自己的商品")); }
        let fee = price * FEE_PERCENT / 100;
        let seller_gets = price - fee;
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        add_ledger(&tx, uid, -price, "purchase", &format!("购买商品 #{}", id), id)?;
        add_ledger(&tx, seller, seller_gets, "sale", &format!("售出商品 #{}", id), id)?;
        let platform = meta_get(&tx, "platform_points") + fee;
        meta_set(&tx, "platform_points", platform).map_err(|_| internal("meta"))?;
        tx.execute("UPDATE listings SET status='sold' WHERE id=?1", params![id]).map_err(|_| internal("update listing"))?;
        tx.execute("INSERT INTO purchases(buyer_id,listing_id,price,fee,created_at) VALUES(?1,?2,?3,?4,?5)", params![uid, id, price, fee, now()]).map_err(|_| internal("purchase"))?;
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("购买成功，可在“我的购买”查看 Key"))
}
async fn market_my_purchases(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    let cipher = state.cipher.clone();
    db(&state, move |c| {
        let mut stmt = c.prepare("SELECT p.id,p.listing_id,p.price,p.fee,p.created_at,l.title,l.base_url,l.enc_key,l.models FROM purchases p JOIN listings l ON l.id=p.listing_id WHERE p.buyer_id=?1 ORDER BY p.id DESC").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![uid], |r| Ok((r.get::<_,i64>(0)?, r.get::<_,i64>(1)?, r.get::<_,i64>(2)?, r.get::<_,i64>(3)?, r.get::<_,i64>(4)?, r.get::<_,String>(5)?, r.get::<_,String>(6)?, r.get::<_,String>(7)?, r.get::<_,String>(8)?))).map_err(|_| internal("q"))?;
        let mut data = Vec::new();
        for row in rows.filter_map(|x| x.ok()) {
            let key = decrypt(&cipher, &row.7).unwrap_or_default();
            data.push(serde_json::json!({"id":row.0,"listing_id":row.1,"price":row.2,"fee":row.3,"created_at":row.4,"title":row.5,"base_url":row.6,"key":key,"models":row.8}));
        }
        Ok(Json(serde_json::json!({"data":data,"total":data.len()})))
    }).await
}
async fn market_my_listings(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    let uid = require_user(&state, &h).await?;
    db(&state, move |c| {
        let mut stmt = c.prepare("SELECT id,title,base_url,models,price,status,created_at FROM listings WHERE seller_id=?1 ORDER BY id DESC").map_err(|_| internal("q"))?;
        let rows = stmt.query_map(params![uid], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"title":r.get::<_,String>(1)?,"base_url":r.get::<_,String>(2)?,"models":r.get::<_,String>(3)?,"price":r.get::<_,i64>(4)?,"status":r.get::<_,String>(5)?,"created_at":r.get::<_,i64>(6)?}))).map_err(|_| internal("q"))?;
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

// ---------- models / channels ----------
async fn public_models(State(state): State<AppState>) -> R<Json<serde_json::Value>> {
    db(&state, |c| {
        let mut stmt = c.prepare("SELECT id,name,description,input_price,output_price,currency,minor_digits FROM models WHERE enabled=1 ORDER BY id").map_err(|_| internal("q"))?;
        let rows = stmt.query_map([], |r| Ok(serde_json::json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"description":r.get::<_,String>(2)?,"input_price_per_million":r.get::<_,i64>(3)?,"output_price_per_million":r.get::<_,i64>(4)?,"currency":r.get::<_,String>(5)?,"currency_minor_digits":r.get::<_,i64>(6)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"object":"list","data":data})))
    }).await
}
async fn admin_models(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    db(&state, |c| {
        let mut stmt = c.prepare("SELECT id,name,description,input_price,output_price,currency,minor_digits,enabled FROM models ORDER BY id").map_err(|_| internal("q"))?;
        let rows = stmt.query_map([], |r| Ok(serde_json::json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"description":r.get::<_,String>(2)?,"input_price":r.get::<_,i64>(3)?,"output_price":r.get::<_,i64>(4)?,"currency":r.get::<_,String>(5)?,"minor_digits":r.get::<_,i64>(6)?,"enabled":r.get::<_,i64>(7)?==1}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data})))
    }).await
}
fn currency_digits(cur: &str) -> R<i64> {
    match cur { "CNY" | "USD" | "EUR" => Ok(2), "JPY" => Ok(0), "KWD" => Ok(3), _ => Err(bad("invalid_currency", "不支持的币种")) }
}
async fn admin_save_model(State(state): State<AppState>, h: HeaderMap, Json(req): Json<ModelReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if req.id.trim().is_empty() || req.id.len() > 128 { return Err(bad("invalid_model", "模型 ID 无效")); }
    let digits = currency_digits(&req.currency)?;
    if req.input_price < 0 || req.output_price < 0 { return Err(bad("invalid_price", "价格不能为负")); }
    db(&state, move |c| {
        c.execute("INSERT INTO models(id,name,description,input_price,output_price,currency,minor_digits,enabled) VALUES(?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(id) DO UPDATE SET name=?2,description=?3,input_price=?4,output_price=?5,currency=?6,minor_digits=?7,enabled=?8",
            params![req.id.trim(), req.name, req.description, req.input_price, req.output_price, req.currency, digits, req.enabled as i64]).map_err(|_| internal("save model"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("模型已保存"))
}
async fn admin_replace_catalog(State(state): State<AppState>, h: HeaderMap, Json(req): Json<CatalogReq>) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    if req.models.len() > 512 { return Err(bad("too_many", "模型数量超过 512")); }
    db(&state, move |c| {
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        tx.execute("DELETE FROM models", []).map_err(|_| internal("clear"))?;
        for m in &req.models {
            let digits = currency_digits(&m.currency)?;
            tx.execute("INSERT INTO models(id,name,description,input_price,output_price,currency,minor_digits,enabled) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)", params![m.id, m.name, m.description, m.input_price, m.output_price, m.currency, digits, m.enabled as i64]).map_err(|_| internal("insert"))?;
        }
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("目录已保存"))
}
async fn admin_channels(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    db(&state, |c| {
        let mut stmt = c.prepare("SELECT id,name,provider,base_url,models,enabled,created_at FROM channels ORDER BY id").map_err(|_| internal("q"))?;
        let rows = stmt.query_map([], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"name":r.get::<_,String>(1)?,"provider":r.get::<_,String>(2)?,"base_url":r.get::<_,String>(3)?,"models":r.get::<_,String>(4)?,"enabled":r.get::<_,i64>(5)?==1,"created_at":r.get::<_,i64>(6)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"total":data.len()})))
    }).await
}
async fn admin_create_channel(State(state): State<AppState>, h: HeaderMap, Json(req): Json<ChannelReq>) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    if req.name.trim().is_empty() || req.base_url.is_empty() { return Err(bad("invalid_channel", "渠道名称/地址无效")); }
    let cipher = state.cipher.clone();
    let enc = encrypt(&cipher, req.key.trim());
    let (name, provider, base_url, models, enabled) = (req.name.trim().to_string(), req.provider, req.base_url, req.models, req.enabled as i64);
    let id = db(&state, move |c| { c.execute("INSERT INTO channels(name,provider,base_url,enc_key,models,enabled,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7)", params![name, provider, base_url, enc, models, enabled, now()]).map_err(|_| internal("create channel"))?; Ok(c.last_insert_rowid()) }).await?;
    Ok(Json(serde_json::json!({"id":id})))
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
    let (base_url, enc) = db(&state, move |c| c.query_row("SELECT base_url,enc_key FROM channels WHERE id=?1", params![id], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?))).map_err(|_| notfound("渠道不存在"))).await?;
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
            tx.execute("INSERT INTO models(id,name,enabled) VALUES(?1,?1,1) ON CONFLICT(id) DO NOTHING", params![mid]).map_err(|_| internal("insert model"))?;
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
    let cutoff = now() - days * 86400;
    db(state, move |c| {
        let (sql, has_user) = match uid_filter { Some(_) => ("SELECT id,user_id,model,input_tokens,output_tokens,amount,currency,minor_digits,status,created_at FROM bills WHERE user_id=?1 AND created_at>=?2 ORDER BY id DESC LIMIT ?3", true), None => ("SELECT id,user_id,model,input_tokens,output_tokens,amount,currency,minor_digits,status,created_at FROM bills WHERE created_at>=?1 ORDER BY id DESC LIMIT ?2", false) };
        let mut stmt = c.prepare(sql).map_err(|_| internal("q"))?;
        let map = |r: &rusqlite::Row| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"user_id":r.get::<_,i64>(1)?,"model":r.get::<_,String>(2)?,"input_tokens":r.get::<_,i64>(3)?,"output_tokens":r.get::<_,i64>(4)?,"amount":r.get::<_,i64>(5)?,"currency":r.get::<_,String>(6)?,"minor_digits":r.get::<_,i64>(7)?,"status":r.get::<_,String>(8)?,"created_at":r.get::<_,i64>(9)?}));
        let data: Vec<_> = if has_user { stmt.query_map(params![uid_filter.unwrap(), cutoff, limit], map) } else { stmt.query_map(params![cutoff, limit], map) }.map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data,"total":data.len()})))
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
    db(&state, |c| {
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
        tx.execute("DELETE FROM users WHERE id=?1", params![id]).map_err(|_| internal("del"))?;
        tx.execute("DELETE FROM api_keys WHERE user_id=?1", params![id]).map_err(|_| internal("del keys"))?;
        tx.execute("UPDATE bills SET user_id=0 WHERE user_id=?1", params![id]).map_err(|_| internal("anon bills"))?;
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(())
    }).await?;
    Ok(ok_msg("用户已注销，账单已去关联"))
}
async fn admin_platform(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    db(&state, |c| {
        let users: i64 = c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0)).unwrap_or(0);
        let listings: i64 = c.query_row("SELECT COUNT(*) FROM listings WHERE status='active'", [], |r| r.get(0)).unwrap_or(0);
        let purchases: i64 = c.query_row("SELECT COUNT(*) FROM purchases", [], |r| r.get(0)).unwrap_or(0);
        let total_points: i64 = c.query_row("SELECT COALESCE(SUM(points),0) FROM users", [], |r| r.get(0)).unwrap_or(0);
        Ok(Json(serde_json::json!({"platform_points":meta_get(c,"platform_points"),"users":users,"active_listings":listings,"purchases":purchases,"total_user_points":total_points,"fee_percent":FEE_PERCENT})))
    }).await
}
async fn admin_all_listings(State(state): State<AppState>, h: HeaderMap) -> R<Json<serde_json::Value>> {
    require_admin(&state, &h).await?;
    db(&state, |c| {
        let mut stmt = c.prepare("SELECT l.id,l.title,l.price,l.status,l.created_at,u.username FROM listings l JOIN users u ON u.id=l.seller_id ORDER BY l.id DESC").map_err(|_| internal("q"))?;
        let rows = stmt.query_map([], |r| Ok(serde_json::json!({"id":r.get::<_,i64>(0)?,"title":r.get::<_,String>(1)?,"price":r.get::<_,i64>(2)?,"status":r.get::<_,String>(3)?,"created_at":r.get::<_,i64>(4)?,"seller":r.get::<_,String>(5)?}))).map_err(|_| internal("q"))?;
        let data: Vec<_> = rows.filter_map(|x| x.ok()).collect();
        Ok(Json(serde_json::json!({"data":data})))
    }).await
}
async fn privacy_cleanup(State(state): State<AppState>, h: HeaderMap) -> R<Json<Msg>> {
    require_admin(&state, &h).await?;
    let removed = db(&state, |c| {
        let cutoff = now() - 365 * 86400;
        let tx = c.unchecked_transaction().map_err(|_| internal("tx"))?;
        let mut stmt = c.prepare("SELECT id FROM users WHERE role=0 AND points=0 AND last_active<?1").map_err(|_| internal("q"))?;
        let ids: Vec<i64> = stmt.query_map(params![cutoff], |r| r.get(0)).map_err(|_| internal("q"))?.filter_map(|x| x.ok()).collect();
        for id in &ids {
            tx.execute("DELETE FROM users WHERE id=?1", params![id]).ok();
            tx.execute("DELETE FROM api_keys WHERE user_id=?1", params![id]).ok();
            tx.execute("UPDATE bills SET user_id=0 WHERE user_id=?1", params![id]).ok();
        }
        let billcut = now() - 90 * 86400;
        tx.execute("DELETE FROM bills WHERE created_at<?1", params![billcut]).ok();
        tx.commit().map_err(|_| internal("commit"))?;
        Ok(ids.len())
    }).await?;
    Ok(ok_msg(&format!("清理完成：移除 {} 个无积分不活跃账户，账单保留 90 天", removed)))
}

// ---------- misc ----------
async fn health() -> Json<serde_json::Value> { Json(serde_json::json!({"status":"ok","version":env!("CARGO_PKG_VERSION")})) }
async fn home() -> Html<&'static str> { Html(include_str!("../web/index.html")) }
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
    let conn = Connection::open(data_dir.join("gateway.db"))?;
    init_db(&conn)?;
    let state = AppState {
        db: Arc::new(Mutex::new(conn)),
        cipher: Arc::new(cipher),
        sessions: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        captchas: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        http: reqwest::Client::builder().timeout(Duration::from_secs(30)).build()?,
    };
    let app = Router::new()
        .route("/", get(home))
        .route("/healthz", get(health))
        .route("/api/setup/status", get(setup_status))
        .route("/api/captcha", get(captcha_new))
        .route("/api/login", post(login))
        .route("/api/register", post(register))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/change-password", post(change_password))
        .route("/api/user/keys", get(user_keys).post(user_create_key))
        .route("/api/user/keys/{id}/reveal", post(user_reveal_key))
        .route("/api/user/keys/{id}", delete(user_revoke_key))
        .route("/api/user/points", get(user_points))
        .route("/api/user/points/transfer", post(user_transfer))
        .route("/api/user/bills", get(user_bills))
        .route("/api/market/listings", get(market_list).post(market_create))
        .route("/api/market/listings/{id}/buy", post(market_buy))
        .route("/api/market/listings/{id}", delete(market_remove))
        .route("/api/market/purchases", get(market_my_purchases))
        .route("/api/market/my-listings", get(market_my_listings))
        .route("/v1/models", get(public_models))
        .route("/admin/models", get(admin_models).put(admin_replace_catalog))
        .route("/admin/models/save", post(admin_save_model))
        .route("/admin/channels", get(admin_channels).post(admin_create_channel))
        .route("/admin/channels/{id}", delete(admin_delete_channel))
        .route("/admin/channels/{id}/sync", post(admin_sync_channel))
        .route("/admin/users", get(admin_users).post(admin_create_user))
        .route("/admin/users/{id}", delete(admin_delete_user))
        .route("/admin/users/{id}/points", post(admin_adjust_points))
        .route("/admin/bills", get(admin_bills).post(admin_add_bill))
        .route("/admin/platform", get(admin_platform))
        .route("/admin/market/listings", get(admin_all_listings))
        .route("/admin/privacy/cleanup", post(privacy_cleanup))
        .with_state(state)
        .layer(RequestBodyLimitLayer::new(2 * 1024 * 1024))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(60)));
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
}
