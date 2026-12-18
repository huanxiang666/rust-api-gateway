-- Generated from SQLite schema (v0.16). PostgreSQL 14+; run once on an empty database.

CREATE TABLE users(id BIGSERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT DEFAULT '', password_hash TEXT NOT NULL, role INTEGER DEFAULT 0, points INTEGER DEFAULT 0, must_change INTEGER DEFAULT 0, active INTEGER DEFAULT 1, created_at INTEGER, last_active INTEGER, group_name TEXT DEFAULT 'default', shop_enabled INTEGER DEFAULT 1, deposit INTEGER DEFAULT 0);
CREATE TABLE api_keys(id BIGSERIAL PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT, enc_key TEXT, prefix TEXT, hash TEXT DEFAULT '', active INTEGER DEFAULT 1, created_at INTEGER, expired_at INTEGER DEFAULT 0, quota_limit INTEGER DEFAULT 0, quota_used INTEGER DEFAULT 0, model_limits TEXT DEFAULT '', last_used_at INTEGER DEFAULT 0, group_name TEXT DEFAULT 'default', listing_id INTEGER DEFAULT 0, max_concurrency INTEGER DEFAULT 0, rpm_limit INTEGER DEFAULT 0);
CREATE TABLE channels(id BIGSERIAL PRIMARY KEY, name TEXT, provider TEXT, base_url TEXT, enc_key TEXT, models TEXT DEFAULT '[]', enabled INTEGER DEFAULT 1, created_at INTEGER, priority INTEGER DEFAULT 0, weight INTEGER DEFAULT 1, tag TEXT DEFAULT '');
CREATE TABLE models(id TEXT PRIMARY KEY, name TEXT, description TEXT DEFAULT '', provider TEXT DEFAULT '', input_price INTEGER DEFAULT 0, output_price INTEGER DEFAULT 0, currency TEXT DEFAULT 'POINTS', minor_digits INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1, cache_read_price INTEGER DEFAULT 0, cache_write_price INTEGER DEFAULT 0, offpeak_input_price INTEGER DEFAULT 0, offpeak_output_price INTEGER DEFAULT 0, offpeak_start INTEGER DEFAULT 0, offpeak_end INTEGER DEFAULT 0, cache_write_12h_price INTEGER DEFAULT 0, enable_groups TEXT DEFAULT '[]', tiers TEXT DEFAULT '[]', billing_mode TEXT DEFAULT 'token', per_call_price INTEGER DEFAULT 0, category TEXT DEFAULT '通用');
CREATE TABLE ledger(id BIGSERIAL PRIMARY KEY, user_id INTEGER, delta INTEGER, balance_after INTEGER, kind TEXT, note TEXT DEFAULT '', ref INTEGER DEFAULT 0, created_at INTEGER);
CREATE TABLE announcements(id BIGSERIAL PRIMARY KEY, title TEXT, content TEXT, level TEXT DEFAULT 'info', pinned INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1, created_at INTEGER);
CREATE TABLE listings(id BIGSERIAL PRIMARY KEY, seller_id INTEGER, kind TEXT DEFAULT 'free', title TEXT, base_url TEXT, enc_key TEXT, model TEXT DEFAULT '', models TEXT DEFAULT '', price INTEGER DEFAULT 0, usage INTEGER DEFAULT 0, status TEXT DEFAULT 'active', expires_at INTEGER DEFAULT 0, created_at INTEGER, input_price INTEGER DEFAULT 0, output_price INTEGER DEFAULT 0, cache_read_price INTEGER DEFAULT 0, billing_mode TEXT DEFAULT 'token', per_call_price INTEGER DEFAULT 0, offpeak_input_price INTEGER DEFAULT 0, offpeak_output_price INTEGER DEFAULT 0, offpeak_start INTEGER DEFAULT 0, offpeak_end INTEGER DEFAULT 0, likes INTEGER DEFAULT 0, dislikes INTEGER DEFAULT 0);
CREATE TABLE purchases(id BIGSERIAL PRIMARY KEY, buyer_id INTEGER, listing_id INTEGER, price INTEGER, fee INTEGER, created_at INTEGER);
CREATE TABLE bills(id BIGSERIAL PRIMARY KEY, user_id INTEGER, model TEXT, input_tokens INTEGER, output_tokens INTEGER, amount INTEGER, currency TEXT, minor_digits INTEGER DEFAULT 2, status TEXT DEFAULT 'recorded', ref INTEGER DEFAULT 0, created_at INTEGER, cached_tokens INTEGER DEFAULT 0, cache_write_tokens INTEGER DEFAULT 0, cache_write_12h_tokens INTEGER DEFAULT 0);
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE relay_events(id BIGSERIAL PRIMARY KEY, listing_id INTEGER DEFAULT 0, channel_id INTEGER DEFAULT 0, ok INTEGER, created_at INTEGER, model TEXT DEFAULT '', latency_ms INTEGER DEFAULT 0, duration_ms INTEGER DEFAULT 0, tokens INTEGER DEFAULT 0);
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT DEFAULT '');
CREATE TABLE groups(name TEXT PRIMARY KEY, ratio REAL NOT NULL DEFAULT 1, description TEXT DEFAULT '', enabled INTEGER DEFAULT 1);
CREATE TABLE holds(id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, amount INTEGER NOT NULL, created_at INTEGER);
CREATE TABLE listing_votes(listing_id INTEGER NOT NULL, user_id INTEGER NOT NULL, vote INTEGER NOT NULL, created_at INTEGER, PRIMARY KEY(listing_id,user_id));
CREATE TABLE price_sync_plans(id BIGSERIAL PRIMARY KEY, channel_id INTEGER NOT NULL, model TEXT DEFAULT '', ratio REAL DEFAULT 1, interval_minutes INTEGER DEFAULT 60, enabled INTEGER DEFAULT 1, last_run_at INTEGER DEFAULT 0, last_status TEXT DEFAULT '', created_at INTEGER);
CREATE TABLE price_audit(id BIGSERIAL PRIMARY KEY, actor INTEGER DEFAULT 0, channel_id INTEGER DEFAULT 0, model TEXT, source TEXT, old_input INTEGER DEFAULT 0, new_input INTEGER DEFAULT 0, old_output INTEGER DEFAULT 0, new_output INTEGER DEFAULT 0, ratio REAL DEFAULT 1, created_at INTEGER);

CREATE INDEX idx_relay_time ON relay_events(created_at);
CREATE INDEX idx_relay_listing ON relay_events(listing_id, created_at);
CREATE INDEX idx_ledger_user ON ledger(user_id, id);
CREATE INDEX idx_keys_user ON api_keys(user_id);
CREATE INDEX idx_keys_hash ON api_keys(hash);
CREATE INDEX idx_bills_user ON bills(user_id, id);
CREATE INDEX idx_bills_time ON bills(created_at);
CREATE INDEX idx_listings_kind ON listings(kind, status, usage);
CREATE INDEX idx_bills_model_time ON bills(model, created_at);
CREATE INDEX idx_keys_hash_u ON api_keys(hash);
CREATE INDEX idx_holds_user ON holds(user_id);
CREATE INDEX idx_plans_due ON price_sync_plans(enabled, last_run_at);