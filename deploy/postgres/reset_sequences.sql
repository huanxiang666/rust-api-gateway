-- Reset BIGSERIAL sequences after importing explicit ids (integer id tables only).

SELECT setval(pg_get_serial_sequence('users','id'), COALESCE((SELECT MAX(id) FROM "users"),1));
SELECT setval(pg_get_serial_sequence('api_keys','id'), COALESCE((SELECT MAX(id) FROM "api_keys"),1));
SELECT setval(pg_get_serial_sequence('channels','id'), COALESCE((SELECT MAX(id) FROM "channels"),1));
SELECT setval(pg_get_serial_sequence('ledger','id'), COALESCE((SELECT MAX(id) FROM "ledger"),1));
SELECT setval(pg_get_serial_sequence('announcements','id'), COALESCE((SELECT MAX(id) FROM "announcements"),1));
SELECT setval(pg_get_serial_sequence('listings','id'), COALESCE((SELECT MAX(id) FROM "listings"),1));
SELECT setval(pg_get_serial_sequence('purchases','id'), COALESCE((SELECT MAX(id) FROM "purchases"),1));
SELECT setval(pg_get_serial_sequence('bills','id'), COALESCE((SELECT MAX(id) FROM "bills"),1));
SELECT setval(pg_get_serial_sequence('relay_events','id'), COALESCE((SELECT MAX(id) FROM "relay_events"),1));
SELECT setval(pg_get_serial_sequence('price_sync_plans','id'), COALESCE((SELECT MAX(id) FROM "price_sync_plans"),1));
SELECT setval(pg_get_serial_sequence('price_audit','id'), COALESCE((SELECT MAX(id) FROM "price_audit"),1));