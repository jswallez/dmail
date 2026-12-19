-- Dmail engine schema. An account is its owner's own email; it owns any number of addresses on the domain.
CREATE TABLE accounts (
  id TEXT PRIMARY KEY,
  primary_email TEXT NOT NULL UNIQUE,
  key_hash TEXT,                       -- account key (dm_acct_), SHA-256 only
  key_hint TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE addresses (
  name TEXT PRIMARY KEY,               -- local part, lowercase
  account_id TEXT NOT NULL REFERENCES accounts(id),
  key_hash TEXT NOT NULL,              -- address key (dm_live_), SHA-256 only
  key_hint TEXT NOT NULL,
  expires_at INTEGER,                  -- NULL = active for ever (the self-hosted default)
  used_bytes INTEGER NOT NULL DEFAULT 0,
  quota_bytes INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  minted_by TEXT                       -- 'account_key' when an account key created it (rotated with that key)
);
CREATE INDEX addresses_account ON addresses(account_id);
CREATE UNIQUE INDEX addresses_key ON addresses(key_hash);
CREATE INDEX addresses_expires ON addresses(expires_at) WHERE expires_at IS NOT NULL;

-- Names nobody can take (system names; add your own).
CREATE TABLE reserved (
  name TEXT PRIMARY KEY,
  reason TEXT NOT NULL
);

CREATE TABLE messages (
  id TEXT PRIMARY KEY,
  address TEXT NOT NULL REFERENCES addresses(name),
  direction TEXT NOT NULL CHECK (direction IN ('in','out')),
  from_addr TEXT NOT NULL,
  to_addr TEXT NOT NULL,
  subject TEXT NOT NULL DEFAULT '',
  snippet TEXT NOT NULL DEFAULT '',
  size INTEGER NOT NULL,
  r2_key TEXT NOT NULL,                -- the raw .eml in R2
  message_id TEXT,
  read INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE INDEX messages_address_time ON messages(address, created_at DESC);

CREATE TABLE login_codes (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  code_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  used INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE INDEX login_codes_account ON login_codes(account_id, created_at DESC);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  expires_at INTEGER NOT NULL
);

-- OAuth 2.1 for MCP connectors (src/oauth.ts). Every secret is stored as SHA-256 only.

-- Apps registered through dynamic client registration (RFC 7591). secret_hash NULL = public client (PKCE only).
CREATE TABLE oauth_clients (
  id TEXT PRIMARY KEY,                 -- client_id, public
  secret_hash TEXT,
  name TEXT NOT NULL DEFAULT '',
  redirect_uris TEXT NOT NULL,         -- JSON array, matched exactly
  auth_method TEXT NOT NULL,           -- none | client_secret_post | client_secret_basic
  created_at INTEGER NOT NULL
);

-- An authorize page waiting for its sign-in; its id is the hidden field the Allow form sends back.
CREATE TABLE oauth_requests (
  id_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  state TEXT,
  code_challenge TEXT NOT NULL,
  resource TEXT,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);

-- One connected app on one account: a mailbox (address = local part) or every address (NULL).
CREATE TABLE oauth_grants (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  account_id TEXT NOT NULL REFERENCES accounts(id),
  address TEXT,
  revoked INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE INDEX oauth_grants_account ON oauth_grants(account_id);

-- Authorization codes: 10 minutes, single use. grant_id is set once exchanged (a replay revokes it).
CREATE TABLE oauth_codes (
  code_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  address TEXT,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  resource TEXT,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  grant_id TEXT
);

-- Access (dm_oat_, 1 hour) and refresh (dm_ort_, 90 days, rotated) tokens.
CREATE TABLE oauth_tokens (
  token_hash TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL REFERENCES oauth_grants(id),
  kind TEXT NOT NULL CHECK (kind IN ('access','refresh')),
  expires_at INTEGER NOT NULL,
  rotated_at INTEGER                   -- a refresh token already exchanged: presenting it again revokes the grant
);
CREATE INDEX oauth_tokens_grant ON oauth_tokens(grant_id);

-- Rate limits and daily caps (src/limits.ts): one row per key and window.
CREATE TABLE counters (
  key TEXT PRIMARY KEY,
  n INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX counters_expires ON counters(expires_at);
CREATE INDEX sessions_account ON sessions(account_id);
CREATE INDEX oauth_codes_account ON oauth_codes(account_id) WHERE used = 0;
CREATE INDEX oauth_requests_expires ON oauth_requests(expires_at);

-- Never sold: CA domain validation (administrator@, webmaster@…), legal and trust, company roles, mail plumbing.
INSERT INTO reserved (name, reason) VALUES
  ('2fa','system'), ('abuse','system'), ('account','system'), ('accounting','system'), ('accounts','system'),
  ('admin','system'), ('administrator','system'), ('alert','system'), ('alerts','system'), ('api','system'),
  ('app','system'), ('apps','system'), ('assets','system'), ('auth','system'), ('autoconfig','system'),
  ('autodiscover','system'), ('billing','system'), ('blog','system'), ('bounce','system'), ('bounces','system'),
  ('careers','system'), ('cdn','system'), ('ceo','system'), ('code','system'), ('codes','system'),
  ('compliance','system'), ('contact','system'), ('contacts','system'), ('copyright','system'),
  ('daemon','system'), ('dev','system'), ('developer','system'), ('developers','system'), ('dmca','system'),
  ('dns','system'), ('do-not-reply','system'), ('docs','system'), ('donotreply','system'), ('dpo','system'),
  ('email','system'), ('feedback','system'), ('finance','system'), ('founder','system'), ('founders','system'),
  ('fraud','system'), ('ftp','system'), ('gdpr','system'), ('hello','system'), ('help','system'),
  ('hey','system'), ('hostmaster','system'), ('hr','system'), ('imap','system'), ('info','system'),
  ('investors','system'), ('invoice','system'), ('invoices','system'), ('it','system'), ('jobs','system'),
  ('legal','system'), ('list','system'), ('lists','system'), ('listserv','system'), ('localhost','system'),
  ('login','system'), ('mail','system'), ('mailer-daemon','system'), ('mailerdaemon','system'),
  ('majordomo','system'), ('marketing','system'), ('mcp','system'), ('media','system'), ('moderator','system'),
  ('moderators','system'), ('mx','system'), ('news','system'), ('newsletter','system'), ('no-reply','system'),
  ('nobody','system'), ('noreply','system'), ('notification','system'), ('notifications','system'),
  ('notify','system'), ('null','system'), ('oauth','system'), ('official','system'), ('order','system'),
  ('orders','system'), ('otp','system'), ('owner','system'), ('partners','system'), ('partnerships','system'),
  ('password','system'), ('pay','system'), ('payment','system'), ('payments','system'), ('phishing','system'),
  ('pop','system'), ('pop3','system'), ('postmaster','system'), ('pr','system'), ('press','system'),
  ('privacy','system'), ('recovery','system'), ('refund','system'), ('refunds','system'), ('register','system'),
  ('report','system'), ('reports','system'), ('reset','system'), ('root','system'), ('safety','system'),
  ('sales','system'), ('secure','system'), ('security','system'), ('server','system'), ('signin','system'),
  ('signup','system'), ('smtp','system'), ('spam','system'), ('ssl-admin','system'), ('ssladmin','system'),
  ('staff','system'), ('static','system'), ('status','system'), ('subscribe','system'), ('support','system'),
  ('sysadmin','system'), ('system','system'), ('team','system'), ('terms','system'), ('test','system'),
  ('tos','system'), ('trust','system'), ('undefined','system'), ('unsubscribe','system'), ('updates','system'),
  ('verification','system'), ('verify','system'), ('webmaster','system'), ('welcome','system'),
  ('www','system');
