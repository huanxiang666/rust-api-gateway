#!/usr/bin/env python3
"""Export a gateway SQLite database to PostgreSQL COPY-friendly SQL.
Usage: python3 tools/sqlite_to_postgres.py /data/gateway.db > dump.sql
Then: psql "$DATABASE_URL" -f deploy/postgres/schema.sql && psql "$DATABASE_URL" -f dump.sql
"""
import sqlite3, sys

def q(v):
    if v is None: return 'NULL'
    if isinstance(v, (int, float)): return str(v)
    s = str(v).replace("'", "''")
    return "'" + s + "'"

def main(path):
    c = sqlite3.connect(path)
    c.execute("PRAGMA foreign_keys=OFF")
    tables = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    print("BEGIN;")
    for t in tables:
        cols = [r[1] for r in c.execute("PRAGMA table_info(%s)" % t)]
        if not cols: continue
        print("-- %s" % t)
        rows = c.execute("SELECT %s FROM %s" % (",".join('"%s"' % x for x in cols), t))
        batch = []
        for row in rows:
            batch.append("(" + ",".join(q(v) for v in row) + ")")
            if len(batch) >= 500:
                print("INSERT INTO %s (%s) VALUES %s;" % (t, ",".join('"%s"' % x for x in cols), ",".join(batch)))
                batch = []
        if batch:
            print("INSERT INTO %s (%s) VALUES %s;" % (t, ",".join('"%s"' % x for x in cols), ",".join(batch)))
    print("COMMIT;")

if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'gateway.db')
