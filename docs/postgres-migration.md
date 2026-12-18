# PostgreSQL 迁移包（v0.15）

## 当前状态（必须知道）

- **运行时仍是 SQLite**。本版**没有**把查询层切到 Postgres：代码使用 `rusqlite` 的同步 `Connection`/`Transaction`、`?N` 占位符、`last_insert_rowid()` 与 `PRAGMA`，直接换库会全面失效。
- 已提供可执行的数据迁移材料：
  - `deploy/postgres/schema.sql`：从当前 SQLite 结构生成，`INTEGER PRIMARY KEY` 已改为 `BIGSERIAL PRIMARY KEY`，共 17 表 + 12 索引。
  - `tools/sqlite_to_postgres.py`：把 SQLite 数据导出为 PostgreSQL 可执行的 `INSERT` 批量 SQL。
- 已用内置 PostgreSQL 16.2 实测：`schema.sql` 建 17 表 + 12 索引成功，SQLite 数据导入成功，`users/bills/listings` 行数与 SQLite 一致；`reset_sequences.sql` 已把 11 个整数 id 序列推进到最大值，导入后新增行不再冲突。
- **运行时仍未切换**：以下第 1–8 项完成前，生产继续用 SQLite。

## 迁移步骤（数据层）

```bash
# 1. 停服并备份
cp gateway.db gateway.db.bak-$(date +%s)

# 2. 建库与结构
createdb gateway
psql "$DATABASE_URL" -f deploy/postgres/schema.sql

# 3. 导出并导入
python3 tools/sqlite_to_postgres.py gateway.db > gateway_pg.sql
psql "$DATABASE_URL" -f gateway_pg.sql
psql "$DATABASE_URL" -f deploy/postgres/reset_sequences.sql

# 4. 校验（示例）
psql "$DATABASE_URL" -c "select count(*) from users; select count(*) from bills; select count(*) from listings;"
```

## 运行时切换还需要的代码工作（按顺序）

1. **连接层**：用 `tokio-postgres`/`sqlx` 替换 `rusqlite`；所有 `db(&state, |c| ...)` 闭包改为 async 查询，读写连接池分开。
2. **占位符**：`?1` → `$1`；可用一层 SQL 重写函数统一转换，或逐条改。
3. **自增 ID**：`last_insert_rowid()` → `INSERT ... RETURNING id`；涉及用户、令牌、账单、上架、计划等。
4. **事务**：`unchecked_transaction` → `BEGIN/COMMIT` 或 sqlx transaction；`add_ledger` 等函数签名改为 async。
5. **SQLite 专属**：`PRAGMA`、`COLLATE NOCASE`（改 `LOWER()`/`citext`）、`INSERT OR REPLACE`（改 `ON CONFLICT DO UPDATE`）、`AUTOINCREMENT`。
6. **预授权/并发**：`holds` 表与 `UPDATE ... WHERE points>=?` 在 PG 同样可用；多实例时改 `SELECT ... FOR UPDATE`。
7. **会话/限流**：内存 Map 换 Redis，否则多实例不一致。
8. **回归**：用现有 20 个单测 + 13 项 v15 live 测试在 Postgres 上重跑；未全绿不切。

## 建议的切换顺序

1. 先做双写影子库（只读回放账单/余额）验证一致性；
2. 再切读接口；
3. 最后切中转结算与预授权；
4. 保留 SQLite 回滚开关一个版本。

在完成第 1–8 项并在真实 Postgres 上回归通过前，生产仍用 SQLite + 单机部署（见 `docs/scaling.md`）。
