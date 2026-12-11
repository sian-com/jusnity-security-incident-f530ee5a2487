-- 教材用の管理画面（メッセージ配信の運用コンソール）のデータベース。すべて架空データ。
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 脆弱な構成：アプリの接続ロールがスーパーユーザー（接続情報が漏れると DB の全てを読める）
CREATE ROLE console_app LOGIN PASSWORD 'console_app_demo_pass' SUPERUSER;

CREATE TABLE tenants (
    tenant_code TEXT PRIMARY KEY,
    tenant_name TEXT NOT NULL
);

-- 管理画面の利用者（運用担当 operator と、法人ごとの管理者 tenant_admin）
-- パスワードは pgcrypto の bcrypt で保存。多要素認証の鍵 mfa_seed は登録済み。
CREATE TABLE admin_users (
    user_id SERIAL PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    email TEXT NOT NULL,
    tenant_code TEXT REFERENCES tenants(tenant_code),
    role TEXT NOT NULL CHECK (role IN ('operator', 'tenant_admin')),
    password_hash TEXT NOT NULL,
    mfa_seed BYTEA NOT NULL,
    mfa_enabled BOOLEAN NOT NULL DEFAULT TRUE
);

-- 法人が保有する利用者の情報
CREATE TABLE tenant_members (
    member_id SERIAL PRIMARY KEY,
    tenant_code TEXT NOT NULL REFERENCES tenants(tenant_code),
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    address TEXT NOT NULL
);

-- 法人ごとに預かる外部の配信サービスの認証情報
CREATE TABLE channel_credentials (
    tenant_code TEXT PRIMARY KEY REFERENCES tenants(tenant_code),
    channel_id TEXT NOT NULL,
    channel_token TEXT NOT NULL,
    channel_secret TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 管理画面のログインの記録（main ではアプリが何も書き込まない）
CREATE TABLE admin_auth_events (
    event_id BIGSERIAL PRIMARY KEY,
    username TEXT NOT NULL,
    tenant_code TEXT,
    result TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO tenants (tenant_code, tenant_name) VALUES
    ('alpha', 'サンプルアルファ株式会社'),
    ('bravo', 'サンプルブラボー株式会社');

-- mfa_seed は TOTP（RFC 6238、SHA-1、30秒、6桁）の鍵。教材用に sha1('lab-totp-seed:<username>') で決める。
INSERT INTO admin_users (username, display_name, email, tenant_code, role, password_hash, mfa_seed) VALUES
    ('ops_operator', '運用 担当', 'ops.operator@example.invalid', NULL, 'operator',
     crypt('ops-console-pass-2026', gen_salt('bf', 6)), digest('lab-totp-seed:ops_operator', 'sha1')),
    ('alpha_admin', '高橋 次郎', 'jiro.takahashi@example.invalid', 'alpha', 'tenant_admin',
     crypt('alpha-console-pass-2026', gen_salt('bf', 6)), digest('lab-totp-seed:alpha_admin', 'sha1')),
    ('bravo_admin', '田中 三郎', 'saburo.tanaka@example.invalid', 'bravo', 'tenant_admin',
     crypt('bravo-console-pass-2026', gen_salt('bf', 6)), digest('lab-totp-seed:bravo_admin', 'sha1'));

INSERT INTO tenant_members (tenant_code, full_name, email, phone, address) VALUES
    ('alpha', '山田 太郎', 'taro.yamada@example.invalid', '090-0000-0011', '東京都サンプル区1-1-1'),
    ('alpha', '佐藤 花子', 'hanako.sato@example.invalid', '090-0000-0012', '東京都サンプル区2-2-2'),
    ('bravo', '鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0021', '東京都サンプル区3-3-3');

-- 脆弱な構成：外部サービスの認証情報を、アプリの接続ロールで読める表に平文のまま置いている
INSERT INTO channel_credentials (tenant_code, channel_id, channel_token, channel_secret) VALUES
    ('alpha', 'ch-alpha-0001', 'demo-chtoken-alpha-r1-change-me', 'demo-chsecret-alpha-r1-change-me'),
    ('bravo', 'ch-bravo-0001', 'demo-chtoken-bravo-r1-change-me', 'demo-chsecret-bravo-r1-change-me');
