-- Members, their roles, and login sessions.
-- login is an ID for local accounts, or the email address that IAP reports.
CREATE TABLE users (
  id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  login             text NOT NULL,
  display_name      text NOT NULL DEFAULT '',
  role              text NOT NULL CHECK (role IN ('admin', 'editor', 'viewer')),
  password_hash     text,          -- NULL for IAP members
  -- Set while the password is an initial one issued by an admin: it must be changed, and it stops working after this time
  temporary_until   timestamptz,
  disabled_at       timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  last_login_at     timestamptz,
  created_by        text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX users_login ON users (lower(login));

-- Only a hash of the session token is stored
CREATE TABLE sessions (
  token_hash   bytea PRIMARY KEY,
  user_id      bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  ip           text NOT NULL DEFAULT '',
  user_agent   text NOT NULL DEFAULT ''
);
CREATE INDEX sessions_user ON sessions (user_id);

-- Failed and successful logins, for limiting password guessing
CREATE TABLE login_attempts (
  at    timestamptz NOT NULL DEFAULT now(),
  login text NOT NULL,
  ip    text NOT NULL DEFAULT '',
  ok    boolean NOT NULL
);
CREATE INDEX login_attempts_login ON login_attempts (lower(login), at);
CREATE INDEX login_attempts_ip ON login_attempts (ip, at);
