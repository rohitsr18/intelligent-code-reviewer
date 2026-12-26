-- Reference Cloud SQL (PostgreSQL) schema with Row Level Security (RLS) enabled
-- for migrating in-memory customer/admin auth, subscriptions, and payments to persistent storage.
-- Apply with a privileged migration role; connect app runtime using a non-superuser role
-- that sets `app.current_user_id` and `app.is_admin` per transaction (`SET LOCAL`).

CREATE TABLE IF NOT EXISTS customer_users (
  user_id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  email TEXT UNIQUE,
  phone TEXT UNIQUE,
  password_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_login_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS subscriptions (
  subscription_id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES customer_users(user_id) ON DELETE CASCADE,
  org_id TEXT NOT NULL,
  org_name TEXT NOT NULL,
  plan_tier TEXT NOT NULL,
  status TEXT NOT NULL,
  platform TEXT NOT NULL DEFAULT 'both',
  billing_cycle TEXT NOT NULL,
  country_code CHAR(2) NOT NULL,
  currency CHAR(3) NOT NULL,
  total_with_tax_minor BIGINT NOT NULL,
  seats INTEGER NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS payments (
  payment_id TEXT PRIMARY KEY,
  subscription_id TEXT REFERENCES subscriptions(subscription_id) ON DELETE SET NULL,
  owner_user_id TEXT REFERENCES customer_users(user_id) ON DELETE SET NULL,
  org_id TEXT NOT NULL,
  country_code CHAR(2) NOT NULL,
  currency CHAR(3) NOT NULL,
  total_minor BIGINT NOT NULL,
  status TEXT NOT NULL,
  provider TEXT NOT NULL,
  external_event_id TEXT UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE customer_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE customer_users FORCE ROW LEVEL SECURITY;
ALTER TABLE subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE subscriptions FORCE ROW LEVEL SECURITY;
ALTER TABLE payments ENABLE ROW LEVEL SECURITY;
ALTER TABLE payments FORCE ROW LEVEL SECURITY;

-- Default-deny unless transaction sets app.current_user_id or app.is_admin = 'true'.
CREATE POLICY customer_users_self_read ON customer_users
  FOR SELECT USING (
    user_id = current_setting('app.current_user_id', true)
    OR current_setting('app.is_admin', true) = 'true'
  );

CREATE POLICY subscriptions_owner_read ON subscriptions
  FOR SELECT USING (
    owner_user_id = current_setting('app.current_user_id', true)
    OR current_setting('app.is_admin', true) = 'true'
  );

CREATE POLICY subscriptions_owner_insert ON subscriptions
  FOR INSERT WITH CHECK (
    owner_user_id = current_setting('app.current_user_id', true)
    OR current_setting('app.is_admin', true) = 'true'
  );

CREATE POLICY payments_owner_read ON payments
  FOR SELECT USING (
    owner_user_id = current_setting('app.current_user_id', true)
    OR current_setting('app.is_admin', true) = 'true'
  );
