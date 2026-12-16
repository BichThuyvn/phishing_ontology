import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, List, Optional, Literal
from urllib.parse import urlparse

import bcrypt
import jwt
import psycopg
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, EmailStr, Field, field_validator

load_dotenv(dotenv_path=Path(__file__).resolve().parent / ".env")

DATABASE_URL = os.getenv("DATABASE_URL", "")
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "dev-secret-change-me")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_HOURS = int(os.getenv("ACCESS_TOKEN_EXPIRE_HOURS", "24"))
MAX_BATCH_URLS = 20

app = FastAPI(title="Phishing URL Detector - Auth, RBAC & Scan APIs (Step 3)")


# --- Schemas Auth ---
class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=6, max_length=128)
    full_name: Optional[str] = Field(default=None, max_length=150)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_hours: int
    user: dict



FeedbackStatus = Literal["reviewed", "accepted", "rejected"]
VerdictLabel = Literal["phishing", "safe"]


# --- Schemas Feedback (Bước 4) ---
class CreateFeedbackRequest(BaseModel):
    scan_id: int = Field(gt=0)
    reported_label: VerdictLabel
    comment: Optional[str] = Field(default=None, max_length=2000)


class ReviewFeedbackRequest(BaseModel):
    review_status: FeedbackStatus


# --- Schemas Scan (Bước 3) ---
class SingleScanRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)


class BatchScanRequest(BaseModel):
    batch_name: Optional[str] = Field(default=None, max_length=255)
    urls: List[str] = Field(min_length=1, max_length=MAX_BATCH_URLS)

    @field_validator("urls")
    @classmethod
    def validate_url_list_not_empty(cls, v: List[str]) -> List[str]:
        cleaned = [item.strip() for item in v if item and item.strip()]
        if len(cleaned) == 0:
            raise ValueError("Danh sách URL không được toàn khoảng trắng hoặc rỗng")
        if len(cleaned) > MAX_BATCH_URLS:
            raise ValueError(f"Mỗi lô chỉ được quét tối đa {MAX_BATCH_URLS} URL")
        return cleaned


# --- Password & JWT helpers ---
def hash_password(plain_password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(
        plain_password.encode("utf-8"),
        password_hash.encode("utf-8"),
    )


def create_access_token(user_id: int, role: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "role": role,
        "iat": now,
        "exp": now + timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS),
    }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def get_db():
    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        yield conn


# --- Auth & RBAC dependencies (Giữ nguyên HTTPBearer) ---
security = HTTPBearer(auto_error=False)


def get_current_user_optional(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    conn: psycopg.Connection = Depends(get_db),
) -> Optional[dict]:
    if credentials is None:
        return None

    token = credentials.credentials
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        user_id = int(payload["sub"])
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError, KeyError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token không hợp lệ hoặc đã hết hạn",
        )

    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, email, full_name, role, is_active
            FROM users
            WHERE id = %s
            """,
            (user_id,),
        )
        user = cur.fetchone()

    if not user or not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Tài khoản không tồn tại hoặc đã bị khóa",
        )

    return user


def require_roles(*allowed_roles: str) -> Callable:
    def _role_checker(
        current_user: Optional[dict] = Depends(get_current_user_optional),
    ) -> dict:
        if current_user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Vui lòng đăng nhập để sử dụng chức năng này",
            )
        if current_user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Bạn không có quyền truy cập tài nguyên này",
            )
        return current_user

    return _role_checker


# --- URL normalization & scoring helper (Bước 3) ---
SUSPICIOUS_KEYWORDS = ("login", "verify", "update", "secure", "account", "bank", "confirm")
SUSPICIOUS_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click")


def normalize_and_validate_url(raw_url: str) -> tuple[str, str]:
    cleaned = raw_url.strip()
    if not cleaned:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="URL không được để trống",
        )

    candidate = cleaned if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned) else f"http://{cleaned}"
    parsed = urlparse(candidate)

    if parsed.scheme.lower() not in ("http", "https"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Chỉ hỗ trợ URL giao thức http hoặc https",
        )

    host = (parsed.hostname or "").lower().strip(".")
    if not host or "." not in host:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"URL không có tên miền hợp lệ: {raw_url}",
        )

    path = parsed.path or "/"
    normalized = f"{parsed.scheme.lower()}://{host}{path}"
    if parsed.query:
        normalized = f"{normalized}?{parsed.query}"

    return normalized, host


def analyze_url_risk(raw_url: str, normalized_url: str, domain: str) -> dict:
    score = 0.12
    reasons: List[str] = []

    if len(normalized_url) > 75:
        score += 0.20
        reasons.append("URL dài bất thường (> 75 ký tự)")

    if domain.count("-") >= 2 or domain.count(".") >= 3:
        score += 0.22
        reasons.append("Tên miền có nhiều dấu gạch ngang hoặc nhiều cấp subdomain")

    if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 0.30
        reasons.append("Tên miền thuộc nhóm TLD thường bị lạm dụng trong lừa đảo")

    lower_target = normalized_url.lower()
    matched_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_target]
    if matched_kw:
        score += min(0.35, 0.15 * len(matched_kw))
        reasons.append(f"Chứa từ khóa nhạy cảm: {', '.join(matched_kw)}")

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        score += 0.40
        reasons.append("Sử dụng địa chỉ IP trực tiếp thay vì tên miền")

    risk_prob = round(min(0.99, max(0.01, score)), 4)
    threshold_used = 0.50
    verdict = "phishing" if risk_prob >= threshold_used else "safe"

    if risk_prob >= 0.75:
        risk_level = "high"
    elif risk_prob >= 0.50:
        risk_level = "medium"
    else:
        risk_level = "low"

    if not reasons:
        reasons.append("Không phát hiện dấu hiệu bất thường rõ rệt từ bộ luật cơ sở")

    explanation_json = {
        "decision_source": "base_rules",
        "risk_level": risk_level,
        "reasons": reasons,
        "raw_url": raw_url,
    }

    return {
        "model_used": "heuristic_v1",
        "risk_prob": risk_prob,
        "threshold_used": threshold_used,
        "verdict": verdict,
        "risk_level": risk_level,
        "explanation_json": explanation_json,
    }


def _insert_url_scan_row(
    cur: psycopg.Cursor,
    user_id: Optional[int],
    batch_id: Optional[int],
    raw_url: str,
    normalized_url: str,
    domain: str,
    analysis: dict,
) -> dict:
    cur.execute(
        """
        INSERT INTO url_scans (
            user_id, batch_id, raw_url, normalized_url, domain,
            model_used, risk_prob, threshold_used, verdict, risk_level,
            explanation_json
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING
            id, user_id, batch_id, raw_url, normalized_url, domain,
            model_used, risk_prob, threshold_used, verdict, risk_level,
            explanation_json, created_at
        """,
        (
            user_id,
            batch_id,
            raw_url,
            normalized_url,
            domain,
            analysis["model_used"],
            analysis["risk_prob"],
            analysis["threshold_used"],
            analysis["verdict"],
            analysis["risk_level"],
            Jsonb(analysis["explanation_json"]),
        ),
    )
    return cur.fetchone()


# --- Endpoints Auth ---
@app.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(data: RegisterRequest, conn: psycopg.Connection = Depends(get_db)):
    password_hashed = hash_password(data.password)
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO users (email, password_hash, full_name, role, is_active)
                VALUES (%s, %s, %s, 'user', TRUE)
                RETURNING id, email, full_name, role, is_active, created_at
                """,
                (data.email.lower().strip(), password_hashed, data.full_name),
            )
            created_user = cur.fetchone()
        conn.commit()
    except psycopg.errors.UniqueViolation:
        conn.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email đã được đăng ký",
        )

    return {"message": "Đăng ký thành công", "user": created_user}


@app.post("/auth/login", response_model=TokenResponse)

def login(data: LoginRequest, conn: psycopg.Connection = Depends(get_db)):
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, email, password_hash, full_name, role, is_active
            FROM users
            WHERE email = %s
            """,
            (data.email.lower().strip(),),
        )
        user = cur.fetchone()

    if not user or not verify_password(data.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email hoặc mật khẩu không đúng",
        )

    if not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tài khoản đang bị khóa",
        )

    token = create_access_token(user_id=user["id"], role=user["role"])
    return TokenResponse(
        access_token=token,
        expires_in_hours=ACCESS_TOKEN_EXPIRE_HOURS,
        user={
            "id": user["id"],
            "email": user["email"],
            "full_name": user["full_name"],
            "role": user["role"],
        },
    )


# --- Endpoint mẫu kiểm tra 3 nhóm guest / user / admin ---
@app.get("/rbac/probe")
def rbac_probe(current_user: Optional[dict] = Depends(get_current_user_optional)):
    if current_user is None:
        return {"effective_role": "guest", "message": "Đang truy cập ở chế độ khách"}
    return {
        "effective_role": current_user["role"],
        "user_id": current_user["id"],
        "email": current_user["email"],
    }


@app.get("/user/profile")
def user_profile(current_user: dict = Depends(require_roles("user", "admin"))):
    return {"message": "Truy cập khu vực thành viên thành công", "user": current_user}


@app.get("/admin/dashboard")
def admin_dashboard(current_user: dict = Depends(require_roles("admin"))):
    return {"message": "Chào mừng quản trị viên", "admin_id": current_user["id"]}


# --- Endpoints Scan (Bước 3) ---
@app.post("/scans/single", status_code=status.HTTP_201_CREATED)
def scan_single_url(
    payload: SingleScanRequest,
    current_user: Optional[dict] = Depends(get_current_user_optional),
    conn: psycopg.Connection = Depends(get_db),
):
    raw_url = payload.url.strip()
    normalized_url, domain = normalize_and_validate_url(raw_url)
    analysis = analyze_url_risk(raw_url, normalized_url, domain)
    user_id = current_user["id"] if current_user else None

    try:
        with conn.cursor() as cur:
            row = _insert_url_scan_row(
                cur=cur,
                user_id=user_id,
                batch_id=None,
                raw_url=raw_url,
                normalized_url=normalized_url,
                domain=domain,
                analysis=analysis,
            )
        conn.commit()
    except Exception as exc:
        conn.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Lỗi lưu kết quả quét: {exc}",
        )

    return {
        "mode": "single",
        "actor_role": current_user["role"] if current_user else "guest",
        "scan": row,
    }


@app.post("/scans/batch", status_code=status.HTTP_201_CREATED)
def scan_batch_urls(
    payload: BatchScanRequest,
    current_user: dict = Depends(require_roles("user", "admin")),
    conn: psycopg.Connection = Depends(get_db),
):
    urls = payload.urls
    if len(urls) == 0 or len(urls) > MAX_BATCH_URLS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Số lượng URL trong lô phải từ 1 đến {MAX_BATCH_URLS}",
        )

    prepared_items = []
    for raw_url in urls:
        normalized_url, domain = normalize_and_validate_url(raw_url)
        analysis = analyze_url_risk(raw_url, normalized_url, domain)
        prepared_items.append((raw_url, normalized_url, domain, analysis))

    phishing_count = sum(1 for _, _, _, a in prepared_items if a["verdict"] == "phishing")
    safe_count = sum(1 for _, _, _, a in prepared_items if a["verdict"] == "safe")
    total_urls = len(prepared_items)
    batch_name = (
        payload.batch_name.strip()
        if payload.batch_name and payload.batch_name.strip()
        else f"Batch {datetime.now().strftime('%Y-%m-%d %H:%M')}"
    )

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO scan_batches (
                    user_id, batch_name, total_urls, phishing_count, safe_count, status
                )
                VALUES (%s, %s, %s, %s, %s, 'processing')
                RETURNING
                    id, user_id, batch_name, total_urls, phishing_count, safe_count,
                    status, created_at, completed_at
                """,
                (current_user["id"], batch_name, total_urls, phishing_count, safe_count),
            )
            batch_row = cur.fetchone()
            batch_id = batch_row["id"]

            inserted_scans = []
            for raw_url, normalized_url, domain, analysis in prepared_items:
                scan_row = _insert_url_scan_row(
                    cur=cur,
                    user_id=current_user["id"],
                    batch_id=batch_id,
                    raw_url=raw_url,
                    normalized_url=normalized_url,
                    domain=domain,
                    analysis=analysis,
                )
                inserted_scans.append(scan_row)

            cur.execute(
                """
                UPDATE scan_batches
                SET status = 'completed', completed_at = NOW()
                WHERE id = %s
                RETURNING
                    id, user_id, batch_name, total_urls, phishing_count, safe_count,
                    status, created_at, completed_at
                """,
                (batch_id,),
            )
            completed_batch = cur.fetchone()
        conn.commit()
    except Exception as exc:
        conn.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Lỗi xử lý lô quét: {exc}",
        )

    return {
        "mode": "batch",
        "batch": completed_batch,
        "scans": inserted_scans,
    }


@app.get("/scans/batches/{batch_id}")
def get_batch_detail(
    batch_id: int,
    current_user: dict = Depends(require_roles("user", "admin")),
    conn: psycopg.Connection = Depends(get_db),
):
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                id, user_id, batch_name, total_urls, phishing_count, safe_count,
                status, created_at, completed_at
            FROM scan_batches
            WHERE id = %s
            """,
            (batch_id,),
        )
        batch = cur.fetchone()

        if not batch:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy lô quét")

        if current_user["role"] != "admin" and batch["user_id"] != current_user["id"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Bạn không có quyền xem lô quét này",
            )

        cur.execute(
            """
            SELECT
                id, user_id, batch_id, raw_url, normalized_url, domain,
                model_used, risk_prob, threshold_used, verdict, risk_level,
                explanation_json, created_at
            FROM url_scans
            WHERE batch_id = %s
            ORDER BY id ASC
            """,
            (batch_id,),
        )
        scans = cur.fetchall()

    return {"batch": batch, "scans": scans}


# --- Endpoints Feedback (Bước 4) ---
@app.post("/feedbacks", status_code=status.HTTP_201_CREATED)
def create_feedback(
    payload: CreateFeedbackRequest,
    current_user: dict = Depends(require_roles("user", "admin")),
    conn: psycopg.Connection = Depends(get_db),
):
    """
    Gửi phản hồi kết quả quét (review_status luôn khởi tạo là 'pending').
    """
    cleaned_comment = payload.comment.strip() if payload.comment else None

    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, user_id, verdict FROM url_scans WHERE id = %s",
                (payload.scan_id,),
            )
            scan = cur.fetchone()
            if not scan:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Không tìm thấy lượt quét tương ứng với scan_id",
                )

            cur.execute(
                """
                INSERT INTO user_feedbacks (
                    scan_id, user_id, reported_label, comment, review_status
                )
                VALUES (%s, %s, %s, %s, 'pending')
                RETURNING
                    id, scan_id, user_id, reported_label, comment,
                    review_status, created_at
                """,
                (
                    payload.scan_id,
                    current_user["id"],
                    payload.reported_label,
                    cleaned_comment,
                ),
            )
            feedback = cur.fetchone()
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception as exc:
        conn.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Lỗi lưu phản hồi: {exc}",
        )

    return {"message": "Gửi phản hồi thành công", "feedback": feedback}


@app.get("/feedbacks/me")
def list_my_feedbacks(
    current_user: dict = Depends(require_roles("user", "admin")),
    conn: psycopg.Connection = Depends(get_db),
):
    """
    Xem danh sách phản hồi do chính user/admin hiện tại gửi.
    """
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                f.id, f.scan_id, f.user_id, f.reported_label, f.comment,
                f.review_status, f.created_at,
                s.raw_url, s.domain, s.verdict AS current_verdict
            FROM user_feedbacks f
            JOIN url_scans s ON s.id = f.scan_id
            WHERE f.user_id = %s
            ORDER BY f.created_at DESC, f.id DESC
            """,
            (current_user["id"],),
        )
        rows = cur.fetchall()

    return {"count": len(rows), "feedbacks": rows}


@app.get("/feedbacks")
def list_all_feedbacks(
    review_status: Optional[str] = None,
    current_user: dict = Depends(require_roles("admin")),
    conn: psycopg.Connection = Depends(get_db),
):
    """
    Chỉ admin xem toàn bộ phản hồi (có thể lọc theo review_status).
    """
    allowed_filters = {"pending", "reviewed", "accepted", "rejected"}
    if review_status is not None and review_status not in allowed_filters:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="review_status lọc chỉ nhận: pending, reviewed, accepted, rejected",
        )

    query = """
        SELECT
            f.id, f.scan_id, f.user_id, u.email AS user_email,
            f.reported_label, f.comment, f.review_status, f.created_at,
            s.raw_url, s.domain, s.verdict AS current_verdict
        FROM user_feedbacks f
        JOIN url_scans s ON s.id = f.scan_id
        LEFT JOIN users u ON u.id = f.user_id
    """
    params = []
    if review_status is not None:
        query += " WHERE f.review_status = %s"
        params.append(review_status)
    query += " ORDER BY f.created_at DESC, f.id DESC"

    with conn.cursor() as cur:
        cur.execute(query, tuple(params))
        rows = cur.fetchall()

    return {"count": len(rows), "feedbacks": rows}


@app.patch("/feedbacks/{feedback_id}/review")
def review_feedback(
    feedback_id: int,
    payload: ReviewFeedbackRequest,
    current_user: dict = Depends(require_roles("admin")),
    conn: psycopg.Connection = Depends(get_db),
):
    """
    Chỉ admin duyệt phản hồi: chuyển từ 'pending' sang 'reviewed', 'accepted', hoặc 'rejected'.
    """
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, scan_id, user_id, reported_label, comment, review_status, created_at
                FROM user_feedbacks
                WHERE id = %s
                """,
                (feedback_id,),
            )
            existing = cur.fetchone()
            if not existing:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Không tìm thấy phản hồi cần duyệt",
                )

            cur.execute(
                """
                UPDATE user_feedbacks
                SET review_status = %s
                WHERE id = %s
                RETURNING
                    id, scan_id, user_id, reported_label, comment,
                    review_status, created_at
                """,
                (payload.review_status, feedback_id),
            )
            updated = cur.fetchone()
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception as exc:
        conn.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Lỗi cập nhật trạng thái phản hồi: {exc}",
        )

    return {
        "message": f"Đã cập nhật trạng thái phản hồi thành '{payload.review_status}'",
        "reviewed_by_admin_id": current_user["id"],
        "feedback": updated,
    }


# --- Endpoints Lịch sử quét URL (Bổ sung) ---
@app.get("/scans/me")
def list_my_scans(
    limit: int = 50,
    current_user: dict = Depends(require_roles("user", "admin")),
    conn: psycopg.Connection = Depends(get_db),
):
    """
    Xem lại toàn bộ lịch sử kiểm tra URL của chính tài khoản đang đăng nhập (bao gồm cả quét lẻ và quét lô).
    """
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                id, batch_id, raw_url, normalized_url, domain,
                model_used, risk_prob, verdict, risk_level,
                explanation_json, created_at
            FROM url_scans
            WHERE user_id = %s
            ORDER BY created_at DESC, id DESC
            LIMIT %s
            """,
            (current_user["id"], limit),
        )
        rows = cur.fetchall()

    return {"count": len(rows), "scans": rows}


@app.get("/scans")
def list_all_scans(
    verdict: Optional[str] = None,
    limit: int = 100,
    current_user: dict = Depends(require_roles("admin")),
    conn: psycopg.Connection = Depends(get_db),
):
    """
    Chỉ admin xem toàn bộ lịch sử quét trên hệ thống (kể cả của khách guest).
    Có thể lọc theo verdict: 'phishing' hoặc 'safe'.
    """
    if verdict is not None and verdict not in ("phishing", "safe"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="verdict chỉ nhận 'phishing' hoặc 'safe'",
        )

    query = """
        SELECT
            s.id, s.user_id, u.email AS user_email, s.batch_id,
            s.raw_url, s.domain, s.risk_prob, s.verdict, s.risk_level, s.created_at
        FROM url_scans s
        LEFT JOIN users u ON u.id = s.user_id
    """
    params = []
    if verdict is not None:
        query += " WHERE s.verdict = %s"
        params.append(verdict)

    query += " ORDER BY s.created_at DESC, s.id DESC LIMIT %s"
    params.append(limit)

    with conn.cursor() as cur:
        cur.execute(query, tuple(params))
        rows = cur.fetchall()

    return {"count": len(rows), "scans": rows}
