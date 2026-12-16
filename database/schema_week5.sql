-- 1. Bảng người dùng (user / admin; guest chưa đăng nhập không lưu dòng ở đây)
CREATE TABLE users (
    id BIGSERIAL PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    full_name VARCHAR(150),
    role VARCHAR(20) NOT NULL DEFAULT 'user'
        CHECK (role IN ('user', 'admin')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ
);

-- 2. Bảng lô quét URL (tối đa 20 URL / lô)
CREATE TABLE scan_batches (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,
    batch_name VARCHAR(255),
    total_urls INTEGER NOT NULL DEFAULT 0
        CHECK (total_urls > 0 AND total_urls <= 20),
    phishing_count INTEGER NOT NULL DEFAULT 0 CHECK (phishing_count >= 0),
    safe_count INTEGER NOT NULL DEFAULT 0 CHECK (safe_count >= 0),
    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'processing', 'completed', 'failed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

-- 3. Bảng kết quả & lịch sử quét URL (user_id NULL nếu là guest; batch_id NULL nếu quét lẻ)
-- Quy ước trong explanation_json (JSONB): bao gồm khóa "decision_source" (vd: "base_rules", "ml_model", "ontology")
CREATE TABLE url_scans (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT
        REFERENCES users(id) ON DELETE SET NULL,
    batch_id BIGINT
        REFERENCES scan_batches(id) ON DELETE SET NULL,
    raw_url TEXT NOT NULL,
    normalized_url TEXT,
    domain VARCHAR(255),
    model_used VARCHAR(50),
    risk_prob DOUBLE PRECISION,
    threshold_used DOUBLE PRECISION,
    verdict VARCHAR(20) NOT NULL
        CHECK (verdict IN ('phishing', 'safe')),
    risk_level VARCHAR(20),
    explanation_json JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Bảng phản hồi của người dùng về kết quả quét
CREATE TABLE user_feedbacks (
    id BIGSERIAL PRIMARY KEY,
    scan_id BIGINT NOT NULL
        REFERENCES url_scans(id) ON DELETE CASCADE,
    user_id BIGINT
        REFERENCES users(id) ON DELETE SET NULL,
    reported_label VARCHAR(20) NOT NULL
        CHECK (reported_label IN ('phishing', 'safe')),
    comment TEXT,
    review_status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (review_status IN ('pending', 'reviewed', 'accepted', 'rejected')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3 chỉ mục B-Tree chính
CREATE INDEX idx_url_scans_user_created
    ON url_scans (user_id, created_at DESC);

CREATE INDEX idx_url_scans_batch
    ON url_scans (batch_id);

CREATE INDEX idx_user_feedbacks_status
    ON user_feedbacks (review_status);