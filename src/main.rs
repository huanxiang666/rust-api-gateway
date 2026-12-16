use axum::{extract::{Path, Query, State}, http::{HeaderMap, StatusCode}, response::Html, routing::{delete, get, post}, Json, Router};
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{collections::HashMap, env, fs, net::SocketAddr, path::PathBuf, time::{Duration, Instant}};
use tokio::net::TcpListener;
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};
use tracing_subscriber::EnvFilter;

const MAX_CATALOG_BYTES: u64 = 1024 * 1024;
const PBKDF2_ROUNDS: u32 = 100_000;
const ROLE_USER: u8 = 0;
const ROLE_ADMIN: u8 = 1;
const SESSION_TTL: Duration = Duration::from_secs(7 * 24 * 3600);

#[derive(Clone)]
struct AppState {
    catalog: std::sync::Arc<tokio::sync::RwLock<CatalogCache>>,
    refresh_gate: std::sync::Arc<tokio::sync::Mutex<()>>,
    catalog_path: PathBuf,
    cache_ttl: Duration,
    admin_token: Option<String>,
    store: std::sync::Arc<tokio::sync::Mutex<LocalStore>>,
    store_path: PathBuf,
    sessions: std::sync::Arc<tokio::sync::Mutex<HashMap<String, (u64, Instant)>>>,
}

struct CatalogCache {
    models: Vec<ModelInfo>,
    loaded_at: Instant,
    retry_after: Instant,
}

#[derive(Deserialize)]
struct CatalogUpdate {
    models: Vec<ModelInfo>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct LocalStore {
    channels: Vec<Channel>,
    users: Vec<LocalUser>,
    keys: Vec<KeyRecord>,
    bills: Vec<BillRecord>,
    next_id: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct Channel {
    id: u64,
    name: String,
    provider: String,
    base_url: String,
    model_mapping: String,
    enabled: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct LocalUser {
    id: u64,
    username: String,
    email: String,
    group: String,
    quota_minor: i64,
    active: bool,
    #[serde(default)]
    role: u8,
    #[serde(default)]
    password_hash: String,
    created_at: u64,
    last_active_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct KeyRecord {
    id: u64,
    user_id: u64,
    name: String,
    prefix: String,
    digest: String,
    active: bool,
    created_at: u64,
}

#[derive(Serialize)]
struct KeyView {
    id: u64,
    user_id: u64,
    name: String,
    prefix: String,
    active: bool,
    created_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct BillRecord {
    id: u64,
    user_id: u64,
    model: String,
    input_tokens: u64,
    output_tokens: u64,
    amount_minor: u64,
    currency: String,
    #[serde(default)]
    currency_minor_digits: u8,
    status: String,
    created_at: u64,
}

#[derive(Deserialize)]
struct ChannelInput { name: String, provider: String, base_url: String, model_mapping: String, enabled: bool }
#[derive(Deserialize)]
struct UserInput { username: String, email: String, group: String, quota_minor: i64, password: Option<String> }
#[derive(Serialize)]
struct UserView { id: u64, username: String, email: String, group: String, quota_minor: i64, active: bool, role: u8, created_at: u64, last_active_at: u64 }

fn user_view(u: &LocalUser) -> UserView {
    UserView { id: u.id, username: u.username.clone(), email: u.email.clone(), group: u.group.clone(), quota_minor: u.quota_minor, active: u.active, role: u.role, created_at: u.created_at, last_active_at: u.last_active_at }
}
#[derive(Deserialize)]
struct KeyInput { user_id: u64, name: String }
#[derive(Deserialize)]
struct UserKeyInput { name: String }
#[derive(Deserialize)]
struct BillInput { user_id: u64, model: String, input_tokens: u64, output_tokens: u64, amount_minor: u64, currency: String }
#[derive(Serialize)]
struct CreatedKey { key: KeyView, secret: String }
#[derive(Deserialize)]
struct ListQuery { limit: Option<usize>, days: Option<u64> }
#[derive(Serialize)]
struct StoreList<T> { data: Vec<T>, total: usize }
#[derive(Serialize)]
struct Message { ok: bool, message: &'static str }

#[derive(Deserialize)]
struct SetupRequest { username: String, password: String }
#[derive(Deserialize)]
struct LoginRequest { username: String, password: String }
#[derive(Deserialize)]
struct RegisterRequest { username: String, password: String, email: String }
#[derive(Serialize)]
struct SetupStatus { needed: bool }
#[derive(Serialize)]
struct SessionInfo { token: String, role: u8, username: String, id: u64 }
#[derive(Serialize)]
struct MeInfo { id: u64, username: String, email: String, group: String, role: u8, quota_minor: i64 }

#[derive(Clone, Serialize, Deserialize)]
struct ModelInfo {
    id: String,
    name: String,
    description: String,
    input_price_per_million: u64,
    output_price_per_million: u64,
    currency: String,
    currency_minor_digits: u8,
    enabled: bool,
}

#[derive(Serialize)]
struct ModelList {
    object: &'static str,
    data: Vec<ModelInfo>,
    stale: bool,
}

#[derive(Serialize)]
struct Health {
    status: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct ApiError {
    error: ErrorBody,
}

#[derive(Serialize)]
struct ErrorBody {
    code: &'static str,
    message: String,
}

fn api_error(status: StatusCode, code: &'static str, message: impl Into<String>) -> (StatusCode, Json<ApiError>) {
    (status, Json(ApiError { error: ErrorBody { code, message: message.into() } }))
}

fn hash_password_with_salt(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, PBKDF2_ROUNDS, &mut out);
    out
}

fn encode_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).expect("system randomness unavailable");
    let hash = hash_password_with_salt(password, &salt);
    format!("pbkdf2${}${}${}", PBKDF2_ROUNDS, hex_lower(&salt), hex_lower(&hash))
}

fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2" { return false; }
    let rounds: u32 = match parts[1].parse() { Ok(r) => r, Err(_) => return false };
    if rounds > 10_000_000 { return false; }
    let salt = match hex_decode(parts[2]) { Some(s) => s, None => return false };
    let expected = match hex_decode(parts[3]) { Some(h) => h, None => return false };
    if salt.len() != 16 || expected.len() != 32 { return false; }
    let mut actual = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, rounds, &mut actual);
    constant_time_eq(&actual, &expected)
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 { return None; }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

async fn health() -> Json<Health> {
    Json(Health { status: "ok", version: env!("CARGO_PKG_VERSION") })
}

async fn home() -> Html<&'static str> {
    Html(include_str!("../web/index.html"))
}

async fn list_models(State(state): State<AppState>) -> Json<ModelList> {
    let visible = {
        let cache = state.catalog.read().await;
        cache.models.iter().filter(|model| model.enabled).cloned().collect()
    };
    let (is_stale, needs_refresh) = {
        let cache = state.catalog.read().await;
        let stale = cache.loaded_at.elapsed() >= state.cache_ttl;
        (stale, stale && Instant::now() >= cache.retry_after)
    };
    if needs_refresh {
        if let Ok(refresh_guard) = state.refresh_gate.clone().try_lock_owned() {
            let state = state.clone();
            tokio::spawn(async move {
            let _refresh = refresh_guard;
            let still_due = {
                let cache = state.catalog.read().await;
                cache.loaded_at.elapsed() >= state.cache_ttl && Instant::now() >= cache.retry_after
            };
            if !still_due { return; }
            let path = state.catalog_path.clone();
            let loaded = tokio::task::spawn_blocking(move || load_catalog(&path)).await;
            let mut cache = state.catalog.write().await;
            match loaded {
                Ok(Ok((models, _))) => {
                    cache.models = models;
                    cache.loaded_at = Instant::now();
                    cache.retry_after = Instant::now();
                }
                Ok(Err(_err)) => {
                    tracing::warn!("model catalog refresh failed; stale model cache retained");
                    cache.retry_after = Instant::now() + Duration::from_secs(5);
                }
                Err(err) => {
                    tracing::warn!(error = %err, "model catalog refresh task failed");
                    cache.retry_after = Instant::now() + Duration::from_secs(5);
                }
            }
            });
        }
    }
    Json(ModelList { object: "list", data: visible, stale: is_stale })
}

async fn admin_list_models(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<ModelList>, (StatusCode, Json<ApiError>)> {
    require_admin(&state,&headers).await?;let cache=state.catalog.read().await;Ok(Json(ModelList{object:"list",data:cache.models.clone(),stale:cache.loaded_at.elapsed()>=state.cache_ttl}))
}

async fn replace_catalog(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<CatalogUpdate>,
) -> Result<Json<ModelList>, (StatusCode, Json<ApiError>)> {
    require_admin(&state, &headers).await?;
    let _catalog_guard = state.refresh_gate.lock().await;
    if let Err(message) = validate_catalog(&payload.models) {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid_catalog", message));
    }
    let bytes = serde_json::to_vec(&payload.models).map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "catalog_encode_failed", "模型目录序列化失败"))?;
    if bytes.len() as u64 > MAX_CATALOG_BYTES {
        return Err(api_error(StatusCode::PAYLOAD_TOO_LARGE, "catalog_too_large", "模型目录超过 1 MiB 上限"));
    }
    let mut temp = state.catalog_path.clone();
    temp.set_extension(format!("{}.tmp", std::process::id()));
    fs::write(&temp, bytes).map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "catalog_write_failed", "模型目录写入失败"))?;
    replace_file(&temp, &state.catalog_path).map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "catalog_commit_failed", "模型目录原子替换失败"))?;
    {
        let mut cache = state.catalog.write().await;
        cache.models = payload.models.clone();
        cache.loaded_at = Instant::now();
        cache.retry_after = Instant::now();
    }
    Ok(Json(ModelList { object: "list", data: payload.models, stale: false }))
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    headers.get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|s| s.to_string())
}

async fn session_user(state: &AppState, headers: &HeaderMap) -> Option<LocalUser> {
    let token = bearer_token(headers)?;
    let mut sessions = state.sessions.lock().await;
    if let Some((uid, expires)) = sessions.get(&token).cloned() {
        if Instant::now() >= expires {
            sessions.remove(&token);
            return None;
        }
        let store = state.store.lock().await;
        if let Some(user) = store.users.iter().find(|u| u.id == uid) {
            if user.active { return Some(user.clone()); }
        }
    }
    None
}

async fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<(), (StatusCode, Json<ApiError>)> {
    if let Some(user) = session_user(state, headers).await {
        if user.role == ROLE_ADMIN { return Ok(()); }
    }
    if let Some(expected) = state.admin_token.as_deref() {
        if let Some(supplied) = bearer_token(headers) {
            if constant_time_eq(supplied.as_bytes(), expected.as_bytes()) {
                return Ok(());
            }
        }
    }
    Err(api_error(StatusCode::UNAUTHORIZED, "admin_access_denied", "需要管理员登录或有效管理令牌"))
}

async fn list_channels(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<StoreList<Channel>>, (StatusCode, Json<ApiError>)> {
    require_admin(&state, &headers).await?;
    let store=state.store.lock().await;
    Ok(Json(StoreList { total: store.channels.len(), data: store.channels.clone() }))
}

async fn create_channel(State(state): State<AppState>, headers: HeaderMap, Json(input): Json<ChannelInput>) -> Result<Json<Channel>, (StatusCode, Json<ApiError>)> {
    require_admin(&state, &headers).await?;
    if input.name.trim().is_empty() || input.name.len()>120 || input.provider.len()>80 || input.base_url.len()>500 || input.model_mapping.len()>4000 { return Err(api_error(StatusCode::BAD_REQUEST,"invalid_channel","渠道字段缺失或超长")); }
    if !input.base_url.starts_with("https://") && !input.base_url.starts_with("http://127.0.0.1") { return Err(api_error(StatusCode::BAD_REQUEST,"invalid_base_url","预览只接受 HTTPS 或 loopback 上游地址")); }
    let mut store=state.store.lock().await;
    let mut candidate=store.clone();
    candidate.next_id=candidate.next_id.checked_add(1).ok_or_else(||api_error(StatusCode::INTERNAL_SERVER_ERROR,"id_exhausted","ID 空间已耗尽"))?;
    let item=Channel{id:candidate.next_id,name:input.name.trim().into(),provider:input.provider,base_url:input.base_url,model_mapping:input.model_mapping,enabled:input.enabled};
    candidate.channels.push(item.clone());
    persist_store(&state.store_path,&candidate).map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR,"store_write_failed","渠道数据保存失败"))?;
    *store=candidate;
    Ok(Json(item))
}

async fn list_users(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<StoreList<UserView>>, (StatusCode, Json<ApiError>)> {
    require_admin(&state,&headers).await?; let store=state.store.lock().await;
    let data: Vec<UserView> = store.users.iter().map(user_view).collect();
    Ok(Json(StoreList{total:data.len(),data}))
}

async fn create_user(State(state): State<AppState>, headers: HeaderMap, Json(input): Json<UserInput>) -> Result<Json<UserView>, (StatusCode, Json<ApiError>)> {
    require_admin(&state,&headers).await?;
    if input.username.trim().is_empty() || input.username.len()>80 || input.email.len()>254 || input.group.len()>80 || input.quota_minor<0 { return Err(api_error(StatusCode::BAD_REQUEST,"invalid_user","用户字段无效")); }
    if let Some(pw) = &input.password { if pw.len() < 8 || pw.len() > 128 { return Err(api_error(StatusCode::BAD_REQUEST,"weak_password","密码长度需为 8–128 个字符")); } }
    let mut store=state.store.lock().await;
    if store.users.iter().any(|u|u.username.eq_ignore_ascii_case(input.username.trim())) { return Err(api_error(StatusCode::CONFLICT,"user_exists","用户名已存在")); }
    let mut candidate=store.clone();candidate.next_id=candidate.next_id.checked_add(1).ok_or_else(||api_error(StatusCode::INTERNAL_SERVER_ERROR,"id_exhausted","ID 空间已耗尽"))?;let now=now_epoch();
    let user=LocalUser{id:candidate.next_id,username:input.username.trim().into(),email:input.email,group:input.group,quota_minor:input.quota_minor,active:true,role:ROLE_USER,
        password_hash:input.password.as_deref().map(|pw|encode_password(pw)).unwrap_or_default(),
        created_at:now,last_active_at:now};
    candidate.users.push(user.clone());persist_store(&state.store_path,&candidate).map_err(|_|api_error(StatusCode::INTERNAL_SERVER_ERROR,"store_write_failed","用户数据保存失败"))?;*store=candidate;
    Ok(Json(user_view(&user)))
}

async fn list_keys(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<StoreList<KeyView>>, (StatusCode, Json<ApiError>)> {
    require_admin(&state,&headers).await?; let store=state.store.lock().await;
    let data=store.keys.iter().map(|k|KeyView{id:k.id,user_id:k.user_id,name:k.name.clone(),prefix:k.prefix.clone(),active:k.active,created_at:k.created_at}).collect();
    Ok(Json(StoreList{total:store.keys.len(),data}))
}

async fn create_key(State(state): State<AppState>, headers: HeaderMap, Json(input): Json<KeyInput>) -> Result<Json<CreatedKey>, (StatusCode, Json<ApiError>)> {
    require_admin(&state,&headers).await?; if input.name.trim().is_empty()||input.name.len()>120{return Err(api_error(StatusCode::BAD_REQUEST,"invalid_key","令牌名称无效"));}
    let mut store=state.store.lock().await; if !store.users.iter().any(|u|u.id==input.user_id&&u.active){return Err(api_error(StatusCode::NOT_FOUND,"user_not_found","用户不存在或已停用"));}
    let mut candidate=store.clone();candidate.next_id=candidate.next_id.checked_add(1).ok_or_else(||api_error(StatusCode::INTERNAL_SERVER_ERROR,"id_exhausted","ID 空间已耗尽"))?;let id=candidate.next_id;let mut random=[0u8;32];getrandom::getrandom(&mut random).map_err(|err|{tracing::error!(error=%err,"operating system random source failed");api_error(StatusCode::INTERNAL_SERVER_ERROR,"key_generation_failed","令牌生成失败")})?;
    let secret=format!("sk-{}",hex_lower(&random));let prefix=secret.chars().take(10).collect();let digest=sha256_hex(secret.as_bytes());let record=KeyRecord{id,user_id:input.user_id,name:input.name.trim().into(),prefix,digest,active:true,created_at:now_epoch()};
    candidate.keys.push(record.clone());persist_store(&state.store_path,&candidate).map_err(|_|api_error(StatusCode::INTERNAL_SERVER_ERROR,"store_write_failed","令牌数据保存失败"))?;*store=candidate;
    Ok(Json(CreatedKey{key:KeyView{id:record.id,user_id:record.user_id,name:record.name,prefix:record.prefix,active:record.active,created_at:record.created_at},secret}))
}

fn hex_lower(bytes:&[u8])->String { const H:&[u8]=b"0123456789abcdef";let mut out=String::with_capacity(bytes.len()*2);for b in bytes{out.push(H[(b>>4)as usize]as char);out.push(H[(b&15)as usize]as char);}out }
fn sha256_hex(bytes:&[u8])->String { use sha2::{Digest,Sha256};let digest=Sha256::digest(bytes);hex_lower(&digest) }

async fn revoke_key(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u64>) -> Result<Json<Message>,(StatusCode,Json<ApiError>)> {
    require_admin(&state,&headers).await?;let mut store=state.store.lock().await;let mut candidate=store.clone();let Some(key)=candidate.keys.iter_mut().find(|k|k.id==id)else{return Err(api_error(StatusCode::NOT_FOUND,"key_not_found","令牌不存在"));};key.active=false;persist_store(&state.store_path,&candidate).map_err(|_|api_error(StatusCode::INTERNAL_SERVER_ERROR,"store_write_failed","令牌状态保存失败"))?;*store=candidate;Ok(Json(Message{ok:true,message:"令牌已撤销"}))
}

async fn list_bills(State(state): State<AppState>, headers: HeaderMap, Query(query): Query<ListQuery>) -> Result<Json<StoreList<BillRecord>>, (StatusCode, Json<ApiError>)> {
    require_admin(&state,&headers).await?;let store=state.store.lock().await;let days=query.days.unwrap_or(7).clamp(1,90);let cutoff=now_epoch().saturating_sub(days*86400);let mut bills:Vec<_>=store.bills.iter().filter(|b|b.created_at>=cutoff).cloned().collect();bills.sort_by_key(|b|(std::cmp::Reverse(b.created_at),std::cmp::Reverse(b.id)));let total=bills.len();bills.truncate(query.limit.unwrap_or(100).clamp(1,500));Ok(Json(StoreList{data:bills,total}))
}

async fn create_bill(State(state): State<AppState>, headers: HeaderMap, Json(input): Json<BillInput>) -> Result<Json<BillRecord>, (StatusCode, Json<ApiError>)> {
    require_admin(&state,&headers).await?;if input.model.trim().is_empty()||input.model.len()>128||input.input_tokens>10_000_000_000||input.output_tokens>10_000_000_000||input.amount_minor>9_007_199_254_740_991{return Err(api_error(StatusCode::BAD_REQUEST,"invalid_bill","账单字段越界"));}
    let minor_digits=match input.currency.as_str(){"CNY"|"USD"|"EUR"=>2,"JPY"=>0,"KWD"=>3,_=>return Err(api_error(StatusCode::BAD_REQUEST,"invalid_bill_currency","不支持的账单币种"))};
    let mut store=state.store.lock().await;if !store.users.iter().any(|u|u.id==input.user_id){return Err(api_error(StatusCode::NOT_FOUND,"user_not_found","用户不存在"));}
    let mut candidate=store.clone();candidate.next_id=candidate.next_id.checked_add(1).ok_or_else(||api_error(StatusCode::INTERNAL_SERVER_ERROR,"id_exhausted","ID 空间已耗尽"))?;let bill=BillRecord{id:candidate.next_id,user_id:input.user_id,model:input.model,input_tokens:input.input_tokens,output_tokens:input.output_tokens,amount_minor:input.amount_minor,currency:input.currency,currency_minor_digits:minor_digits,status:"recorded".into(),created_at:now_epoch()};candidate.bills.push(bill.clone());
    let cutoff=now_epoch().saturating_sub(90*86400);candidate.bills.retain(|b|b.created_at>=cutoff);persist_store(&state.store_path,&candidate).map_err(|_|api_error(StatusCode::INTERNAL_SERVER_ERROR,"store_write_failed","账单数据保存失败"))?;*store=candidate;Ok(Json(bill))
}

async fn delete_user(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u64>) -> Result<Json<Message>,(StatusCode,Json<ApiError>)> {
    require_admin(&state,&headers).await?;let mut store=state.store.lock().await;
    let Some(user)=store.users.iter().find(|u|u.id==id) else{return Err(api_error(StatusCode::NOT_FOUND,"user_not_found","用户不存在"));};
    if user.quota_minor!=0{return Err(api_error(StatusCode::CONFLICT,"user_has_balance","账户余额不为零，不可注销"));}
    let mut candidate=store.clone();candidate.users.retain(|u|u.id!=id);candidate.keys.retain(|k|k.user_id!=id);for bill in candidate.bills.iter_mut().filter(|b|b.user_id==id){bill.user_id=0;}
    persist_store(&state.store_path,&candidate).map_err(|_|api_error(StatusCode::INTERNAL_SERVER_ERROR,"store_write_failed","注销变更保存失败"))?;*store=candidate;Ok(Json(Message{ok:true,message:"用户个人资料与令牌已删除，账单已去关联"}))
}

async fn privacy_cleanup(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Message>,(StatusCode,Json<ApiError>)> {
    require_admin(&state,&headers).await?;let mut store=state.store.lock().await;let mut candidate=store.clone();let cutoff=now_epoch().saturating_sub(365*86400);let ids:std::collections::HashSet<u64>=candidate.users.iter().filter(|u|u.quota_minor==0&&u.last_active_at<cutoff).map(|u|u.id).collect();candidate.users.retain(|u|!ids.contains(&u.id));candidate.keys.retain(|k|!ids.contains(&k.user_id));for bill in candidate.bills.iter_mut().filter(|b|ids.contains(&b.user_id)){bill.user_id=0;}let logcut=now_epoch().saturating_sub(90*86400);candidate.bills.retain(|b|b.created_at>=logcut);persist_store(&state.store_path,&candidate).map_err(|_|api_error(StatusCode::INTERNAL_SERVER_ERROR,"store_write_failed","隐私清理保存失败"))?;*store=candidate;Ok(Json(Message{ok:true,message:"清理完成：365天无额度账户去关联，账单仅保留90天"}))
}

fn validate_credentials(username: &str, password: &str) -> Result<(), (StatusCode, Json<ApiError>)> {
    let name = username.trim();
    if name.len() < 3 || name.len() > 32 {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid_username", "用户名需为 3–32 个字符"));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '@' || c == '.') {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid_username", "用户名仅支持字母、数字、_ - @ ."));
    }
    if password.len() < 8 || password.len() > 128 {
        return Err(api_error(StatusCode::BAD_REQUEST, "weak_password", "密码长度需为 8–128 个字符"));
    }
    Ok(())
}

async fn setup_status(State(state): State<AppState>) -> Json<SetupStatus> {
    let store = state.store.lock().await;
    let needed = !store.users.iter().any(|u| u.role == ROLE_ADMIN && !u.password_hash.is_empty());
    Json(SetupStatus { needed })
}

async fn setup_admin(State(state): State<AppState>, Json(req): Json<SetupRequest>) -> Result<Json<SessionInfo>, (StatusCode, Json<ApiError>)> {
    validate_credentials(&req.username, &req.password)?;
    let mut store = state.store.lock().await;
    if store.users.iter().any(|u| u.role == ROLE_ADMIN && !u.password_hash.is_empty()) {
        return Err(api_error(StatusCode::CONFLICT, "setup_completed", "初始化已完成，请直接登录"));
    }
    if store.users.iter().any(|u| u.username.eq_ignore_ascii_case(req.username.trim())) {
        return Err(api_error(StatusCode::CONFLICT, "user_exists", "用户名已存在"));
    }
    let mut candidate = store.clone();
    candidate.next_id = candidate.next_id.checked_add(1).ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "id_exhausted", "ID 空间已耗尽"))?;
    let now = now_epoch();
    let user = LocalUser {
        id: candidate.next_id, username: req.username.trim().into(), email: String::new(),
        group: "admin".into(), quota_minor: 0, active: true, role: ROLE_ADMIN,
        password_hash: encode_password(&req.password), created_at: now, last_active_at: now,
    };
    candidate.users.push(user.clone());
    persist_store(&state.store_path, &candidate).map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "store_write_failed", "管理员数据保存失败"))?;
    *store = candidate;
    let token = create_session(&state, user.id).await;
    Ok(Json(SessionInfo { token, role: user.role, username: user.username, id: user.id }))
}

async fn create_session(state: &AppState, user_id: u64) -> String {
    let mut raw = [0u8; 32];
    getrandom::getrandom(&mut raw).expect("system randomness unavailable");
    let token = hex_lower(&raw);
    state.sessions.lock().await.insert(token.clone(), (user_id, Instant::now() + SESSION_TTL));
    token
}

async fn login(State(state): State<AppState>, Json(req): Json<LoginRequest>) -> Result<Json<SessionInfo>, (StatusCode, Json<ApiError>)> {
    let store = state.store.lock().await;
    let user = store.users.iter().find(|u| u.username.eq_ignore_ascii_case(req.username.trim()))
        .filter(|u| u.active && !u.password_hash.is_empty())
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "invalid_credentials", "用户名或密码错误"))?;
    if !verify_password(&req.password, &user.password_hash) {
        return Err(api_error(StatusCode::UNAUTHORIZED, "invalid_credentials", "用户名或密码错误"));
    }
    let (id, role, username, last_active) = (user.id, user.role, user.username.clone(), user.last_active_at);
    drop(store);
    if now_epoch() - last_active > 300 {
        let mut store = state.store.lock().await;
        if let Some(u) = store.users.iter_mut().find(|u| u.id == id) { u.last_active_at = now_epoch(); }
        let candidate = store.clone();
        let _ = persist_store(&state.store_path, &candidate);
    }
    let token = create_session(&state, id).await;
    Ok(Json(SessionInfo { token, role, username, id }))
}

async fn register(State(state): State<AppState>, Json(req): Json<RegisterRequest>) -> Result<Json<SessionInfo>, (StatusCode, Json<ApiError>)> {
    validate_credentials(&req.username, &req.password)?;
    if req.email.len() > 254 {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid_email", "邮箱过长"));
    }
    let mut store = state.store.lock().await;
    if store.users.iter().any(|u| u.username.eq_ignore_ascii_case(req.username.trim())) {
        return Err(api_error(StatusCode::CONFLICT, "user_exists", "用户名已存在"));
    }
    let mut candidate = store.clone();
    candidate.next_id = candidate.next_id.checked_add(1).ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "id_exhausted", "ID 空间已耗尽"))?;
    let now = now_epoch();
    let user = LocalUser {
        id: candidate.next_id, username: req.username.trim().into(), email: req.email,
        group: "default".into(), quota_minor: 0, active: true, role: ROLE_USER,
        password_hash: encode_password(&req.password), created_at: now, last_active_at: now,
    };
    candidate.users.push(user.clone());
    persist_store(&state.store_path, &candidate).map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "store_write_failed", "用户数据保存失败"))?;
    *store = candidate;
    let token = create_session(&state, user.id).await;
    Ok(Json(SessionInfo { token, role: user.role, username: user.username, id: user.id }))
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Json<Message> {
    if let Some(token) = bearer_token(&headers) {
        state.sessions.lock().await.remove(&token);
    }
    Json(Message { ok: true, message: "已退出登录" })
}

async fn me(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<MeInfo>, (StatusCode, Json<ApiError>)> {
    let user = session_user(&state, &headers).await
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "not_authenticated", "请先登录"))?;
    Ok(Json(MeInfo { id: user.id, username: user.username, email: user.email, group: user.group, role: user.role, quota_minor: user.quota_minor }))
}

async fn user_list_keys(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<StoreList<KeyView>>, (StatusCode, Json<ApiError>)> {
    let user = session_user(&state, &headers).await
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "not_authenticated", "请先登录"))?;
    let store = state.store.lock().await;
    let data: Vec<KeyView> = store.keys.iter().filter(|k| k.user_id == user.id)
        .map(|k| KeyView { id: k.id, user_id: k.user_id, name: k.name.clone(), prefix: k.prefix.clone(), active: k.active, created_at: k.created_at })
        .collect();
    Ok(Json(StoreList { total: data.len(), data }))
}

async fn user_create_key(State(state): State<AppState>, headers: HeaderMap, Json(input): Json<UserKeyInput>) -> Result<Json<CreatedKey>, (StatusCode, Json<ApiError>)> {
    let user = session_user(&state, &headers).await
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "not_authenticated", "请先登录"))?;
    if input.name.trim().is_empty() || input.name.len() > 120 {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid_key", "令牌名称无效"));
    }
    let mut store = state.store.lock().await;
    let mut candidate = store.clone();
    candidate.next_id = candidate.next_id.checked_add(1).ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "id_exhausted", "ID 空间已耗尽"))?;
    let id = candidate.next_id;
    let mut random = [0u8; 32];
    getrandom::getrandom(&mut random).map_err(|err| { tracing::error!(error = %err, "operating system random source failed"); api_error(StatusCode::INTERNAL_SERVER_ERROR, "key_generation_failed", "令牌生成失败") })?;
    let secret = format!("sk-{}", hex_lower(&random));
    let prefix: String = secret.chars().take(10).collect();
    let digest = sha256_hex(secret.as_bytes());
    let record = KeyRecord { id, user_id: user.id, name: input.name.trim().into(), prefix, digest, active: true, created_at: now_epoch() };
    candidate.keys.push(record.clone());
    persist_store(&state.store_path, &candidate).map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "store_write_failed", "令牌数据保存失败"))?;
    *store = candidate;
    Ok(Json(CreatedKey { key: KeyView { id: record.id, user_id: record.user_id, name: record.name, prefix: record.prefix, active: record.active, created_at: record.created_at }, secret }))
}

async fn user_revoke_key(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u64>) -> Result<Json<Message>, (StatusCode, Json<ApiError>)> {
    let user = session_user(&state, &headers).await
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "not_authenticated", "请先登录"))?;
    let mut store = state.store.lock().await;
    let mut candidate = store.clone();
    let key = candidate.keys.iter_mut().find(|k| k.id == id && k.user_id == user.id)
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "key_not_found", "令牌不存在"))?;
    key.active = false;
    persist_store(&state.store_path, &candidate).map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "store_write_failed", "令牌状态保存失败"))?;
    *store = candidate;
    Ok(Json(Message { ok: true, message: "令牌已撤销" }))
}

async fn user_bills(State(state): State<AppState>, headers: HeaderMap, Query(query): Query<ListQuery>) -> Result<Json<StoreList<BillRecord>>, (StatusCode, Json<ApiError>)> {
    let user = session_user(&state, &headers).await
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "not_authenticated", "请先登录"))?;
    let store = state.store.lock().await;
    let days = query.days.unwrap_or(7).clamp(1, 90);
    let cutoff = now_epoch().saturating_sub(days * 86400);
    let mut bills: Vec<_> = store.bills.iter().filter(|b| b.user_id == user.id && b.created_at >= cutoff).cloned().collect();
    bills.sort_by_key(|b| (std::cmp::Reverse(b.created_at), std::cmp::Reverse(b.id)));
    let total = bills.len();
    bills.truncate(query.limit.unwrap_or(100).clamp(1, 500));
    Ok(Json(StoreList { data: bills, total }))
}

fn load_store(path: &PathBuf) -> Result<LocalStore, Box<dyn std::error::Error + Send + Sync>> {
    if !path.exists() { return Ok(LocalStore::default()); }
    let meta = fs::metadata(path)?;
    if meta.len() > 16 * 1024 * 1024 { return Err("local store exceeds 16 MiB limit".into()); }
    let data = fs::read(path)?;
    let store: LocalStore = serde_json::from_slice(&data)?;
    Ok(store)
}

fn persist_store(path: &PathBuf, store: &LocalStore) -> Result<(), std::io::Error> {
    let data = serde_json::to_vec(store).map_err(std::io::Error::other)?;
    if data.len() > 16 * 1024 * 1024 { return Err(std::io::Error::other("local store exceeds 16 MiB limit")); }
    let mut temp = path.clone();
    temp.set_extension(format!("{}.tmp", std::process::id()));
    fs::write(&temp, data)?;
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))?;
    }
    replace_file(&temp, path)
}

fn replace_file(temp: &PathBuf, target: &PathBuf) -> Result<(), std::io::Error> {
    #[cfg(windows)] {
        // LIMIT: 删除旧文件后重命名；小型单实例预览可用。生产数据须迁到具备事务替换语义的数据库。
        if target.exists() { fs::remove_file(target)?; }
    }
    fs::rename(temp, target)
}

fn now_epoch() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() { return false; }
    left.iter().zip(right).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

fn load_catalog(path: &PathBuf) -> Result<(Vec<ModelInfo>, bool), Box<dyn std::error::Error + Send + Sync>> {
    if !path.exists() {
        return Ok((Vec::new(), false));
    }
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_CATALOG_BYTES {
        return Err(format!("catalog exceeds {} byte limit", MAX_CATALOG_BYTES).into());
    }
    let content = fs::read_to_string(path)?;
    let catalog: Vec<ModelInfo> = serde_json::from_str(&content)?;
    validate_catalog(&catalog).map_err(std::io::Error::other)?;
    Ok((catalog, true))
}

fn validate_catalog(catalog: &[ModelInfo]) -> Result<(), String> {
    if catalog.len() > 512 {
        return Err("catalog must contain at most 512 models".into());
    }
    let mut ids = std::collections::HashSet::new();
    for model in catalog {
        if model.id.trim().is_empty() || model.id.len() > 128 || model.name.trim().is_empty() || model.name.len() > 160 || model.description.len() > 500 {
            return Err("model field exceeds allowed bounds".into());
        }
        if !ids.insert(model.id.as_str()) {
            return Err("model IDs must be unique".into());
        }
        let expected_digits = match model.currency.as_str() {
            "CNY" | "USD" | "EUR" => 2,
            "JPY" => 0,
            "KWD" => 3,
            _ => return Err("currency is not in the supported catalog".into()),
        };
        if model.currency_minor_digits != expected_digits {
            return Err("currency minor digits do not match the supported currency definition".into());
        }
        if model.input_price_per_million > 9_007_199_254_740_991 || model.output_price_per_million > 9_007_199_254_740_991 {
            return Err("price exceeds the exact integer range supported by browser clients".into());
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if env::args().nth(1).as_deref()==Some("admin-token") {
        let data_dir=env::var_os("GATEWAY_DATA_DIR").map(PathBuf::from).unwrap_or(env::current_dir()?.join("data"));
        fs::create_dir_all(&data_dir)?;
        let mut bytes=[0u8;32];getrandom::getrandom(&mut bytes).map_err(|err|std::io::Error::other(err.to_string()))?;
        let token=format!("adm-{}",hex_lower(&bytes));
        let path=data_dir.join("admin.token");
        let mut options=fs::OpenOptions::new();options.write(true).create_new(true);
        let mut file=options.open(&path)?;
        use std::io::Write as _;file.write_all(token.as_bytes())?;file.sync_all()?;
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt;fs::set_permissions(&path,fs::Permissions::from_mode(0o600))?; }
        println!("管理令牌已生成并写入 {}",path.display());
        return Ok(());
    }
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_target(false)
        .compact()
        .init();

    let addr: SocketAddr = env::var("GATEWAY_BIND").unwrap_or_else(|_| "127.0.0.1:3000".into()).parse()?;
    let data_dir = match env::var_os("GATEWAY_DATA_DIR") {
        Some(path) => PathBuf::from(path),
        None => {
            let working_data = env::current_dir()?.join("data");
            if working_data.join("models.json").exists() {
                working_data
            } else {
                env::current_exe()?.parent().unwrap_or_else(|| std::path::Path::new(".")).join("data")
            }
        }
    };
    fs::create_dir_all(&data_dir)?;
    let catalog_path = data_dir.join("models.json");
    let (catalog, _) = load_catalog(&catalog_path)?;
    let store_path=data_dir.join("gateway-store.json");
    let mut local_store=load_store(&store_path)?;
    let highest_id=local_store.channels.iter().map(|x|x.id).chain(local_store.users.iter().map(|x|x.id)).chain(local_store.keys.iter().map(|x|x.id)).chain(local_store.bills.iter().map(|x|x.id)).max().unwrap_or(0);
    local_store.next_id=local_store.next_id.max(highest_id);
    let cache_ttl = env::var("MODEL_CACHE_TTL_SECS").ok().and_then(|value| value.parse::<u64>().ok()).unwrap_or(60).clamp(1, 3600);
    let token_path=data_dir.join("admin.token");
    let admin_token = match env::var("GATEWAY_ADMIN_TOKEN") {
        Ok(token) if token.len() >= 24 && token.len() <= 256 => Some(token),
        _ if token_path.exists() => {
            let metadata=fs::metadata(&token_path)?;
            if metadata.len()>256 { return Err("admin token file exceeds 256 bytes".into()); }
            let token=fs::read_to_string(&token_path)?.trim().to_owned();
            if token.len()<24 { return Err("admin token must contain at least 24 characters".into()); }
            Some(token)
        }
        _ => None,
    };
    tracing::info!(catalog_models = catalog.len(), cache_ttl_secs = cache_ttl, admin_api_enabled = admin_token.is_some(), "catalog loaded");

    let app = Router::new()
        .route("/", get(home))
        .route("/healthz", get(health))
        .route("/v1/models", get(list_models))
        .route("/api/setup/status", get(setup_status))
        .route("/api/setup", post(setup_admin))
        .route("/api/login", post(login))
        .route("/api/register", post(register))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/user/keys", get(user_list_keys).post(user_create_key))
        .route("/api/user/keys/{id}", delete(user_revoke_key))
        .route("/api/user/bills", get(user_bills))
        .route("/admin/models", get(admin_list_models).put(replace_catalog))
        .route("/admin/channels", get(list_channels).post(create_channel))
        .route("/admin/users", get(list_users).post(create_user))
        .route("/admin/users/{id}", delete(delete_user))
        .route("/admin/keys", get(list_keys).post(create_key))
        .route("/admin/keys/{id}", delete(revoke_key))
        .route("/admin/bills", get(list_bills).post(create_bill))
        .route("/admin/privacy/cleanup", post(privacy_cleanup))
        .with_state(AppState {
            catalog: std::sync::Arc::new(tokio::sync::RwLock::new(CatalogCache { models: catalog, loaded_at: Instant::now(), retry_after: Instant::now() })),
            refresh_gate: std::sync::Arc::new(tokio::sync::Mutex::new(())),
            catalog_path,
            cache_ttl: Duration::from_secs(cache_ttl),
            admin_token,
            store: std::sync::Arc::new(tokio::sync::Mutex::new(local_store)),
            store_path,
            sessions: std::sync::Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        })
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(15)));

    let listener = TcpListener::bind(addr).await?;
    tracing::info!(address = %addr, "gateway listening");
    axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()).await?;
    Ok(())
}

async fn shutdown_signal() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        tracing::error!(error = %err, "failed to listen for shutdown signal");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(id: &str) -> ModelInfo {
        ModelInfo {
            id: id.into(), name: "Model A".into(), description: "".into(),
            input_price_per_million: 100, output_price_per_million: 200,
            currency: "USD".into(), currency_minor_digits: 2, enabled: true,
        }
    }

    #[test]
    fn catalog_rejects_duplicate_ids() {
        assert!(validate_catalog(&[model("same"), model("same")]).is_err());
    }

    #[test]
    fn catalog_rejects_invalid_currency_and_large_fields() {
        let mut invalid_currency = model("a");
        invalid_currency.currency = "usd".into();
        assert!(validate_catalog(&[invalid_currency]).is_err());
        let mut long_id = model("a");
        long_id.id = "x".repeat(129);
        assert!(validate_catalog(&[long_id]).is_err());
    }

    #[test]
    fn catalog_rejects_currency_digit_mismatch() {
        let mut jpy = model("jpy-model");
        jpy.currency = "JPY".into();
        jpy.currency_minor_digits = 2;
        assert!(validate_catalog(&[jpy]).is_err());
    }

    #[test]
    fn catalog_accepts_empty_catalog() {
        assert!(validate_catalog(&[]).is_ok());
    }

    #[test]
    fn local_store_persists_and_replaces_existing_file() {
        let path=std::env::temp_dir().join(format!("rust-gateway-store-test-{}-{}.json",std::process::id(),now_epoch()));
        let first=LocalStore{next_id:3,..LocalStore::default()};
        persist_store(&path,&first).expect("first store write");
        let second=LocalStore{next_id:4,..LocalStore::default()};
        persist_store(&path,&second).expect("replace existing store");
        let loaded=load_store(&path).expect("read persisted store");
        assert_eq!(loaded.next_id,4);
        fs::remove_file(&path).expect("remove test store");
    }

    #[test]
    fn generated_tokens_are_stored_as_sha256_digest_only() {
        let secret = "sk-test-token-material";
        let digest = sha256_hex(secret.as_bytes());
        assert_eq!(digest.len(), 64);
        assert_ne!(digest, secret);
        assert_eq!(hex_lower(&[0x00, 0x0f, 0xff]), "000fff");
    }

    #[test]
    fn constant_time_compare_requires_equal_bytes() {
        assert!(constant_time_eq(b"same", b"same"));
        assert!(!constant_time_eq(b"same", b"nope"));
        assert!(!constant_time_eq(b"same", b"same!"));
    }

    #[test]
    fn password_hash_roundtrip_rejects_wrong_password() {
        let stored = encode_password("correct horse battery");
        assert!(verify_password("correct horse battery", &stored));
        assert!(!verify_password("wrong password", &stored));
        assert!(!verify_password("", &stored));
        assert!(!verify_password("correct horse battery", "garbage"));
        assert!(!verify_password("correct horse battery", "pbkdf2$1000$abcd$deadbeef"));
    }

    #[test]
    fn hex_decode_rejects_odd_and_invalid() {
        assert_eq!(hex_decode("00ff").unwrap(), vec![0x00, 0xff]);
        assert!(hex_decode("0").is_none());
        assert!(hex_decode("zz").is_none());
    }
}
