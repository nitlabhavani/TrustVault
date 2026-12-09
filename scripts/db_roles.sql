-- Run ONCE as a database owner/superuser, AFTER the first deploy has created the tables.
-- Creates the runtime role the web app should connect with. It can read and write normal data but can only
-- INSERT/SELECT the audit tables (plus UPDATE on the single audit_head row, which writers use to take turns).
--   1. replace CHANGE_ME below (or run: ALTER ROLE trustvault_app PASSWORD '...';)
--   2. keep DATABASE_URL = trustvault_app and set MIGRATION_DATABASE_URL = the owner, so schema changes still work.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustvault_app') THEN
    CREATE ROLE trustvault_app LOGIN PASSWORD 'CHANGE_ME';
  END IF;
END $$;

GRANT USAGE ON SCHEMA public TO trustvault_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON users, sessions, documents, grants, rate_limits, otp_challenges, recovery_codes, login_events, notifications, integrity_verifications TO trustvault_app;
GRANT SELECT, INSERT ON audit_log, audit_checkpoints TO trustvault_app;
GRANT SELECT, UPDATE ON audit_head TO trustvault_app;
GRANT SELECT ON schema_migrations TO trustvault_app;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log, audit_checkpoints FROM trustvault_app;
REVOKE INSERT, DELETE, TRUNCATE ON audit_head FROM trustvault_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO trustvault_app;
