-- auth-service: token version for logout, password change, blocking and revoking access.
-- A JWT is accepted only if its token_version equals the value in this column.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 1;
