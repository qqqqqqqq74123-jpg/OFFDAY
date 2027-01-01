import datetime
import gzip
import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from flask import Flask, jsonify, request, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024  # 8 MB ceiling prevents OOM/DoS payloads

_RATE_BUCKETS = {}
_PG_TLS = threading.local()
_SNAP_CACHE = {}  # key -> (ts, payload)
_SNAP_TTL = 60.0
SESSION_TTL = 60 * 60 * 24 * 30  # 30 days


def _clear_snap_cache():
    _SNAP_CACHE.clear()


def _client_ip():
    fwd = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return fwd or request.remote_addr or "unknown"


def _rate_ok(name: str, limit: int, window_s: int = 60) -> bool:
    key = f"{name}:{_client_ip()}"
    now = time.time()
    hits = [t for t in _RATE_BUCKETS.get(key, []) if now - t < window_s]
    if len(hits) >= limit:
        _RATE_BUCKETS[key] = hits
        return False
    hits.append(now)
    _RATE_BUCKETS[key] = hits
    return True


def _hash_tok(tok: str) -> str:
    return hashlib.sha256(tok.encode("utf-8")).hexdigest()


@app.after_request
def _security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(self), microphone=(self), geolocation=(), payment=(), usb=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    # Long cache for static audio files so repeat opens are instant
    if request.path.endswith(".mp3"):
        resp.headers["Cache-Control"] = "public, max-age=86400"
    # Gzip compress HTML/JSON/text responses >= 512 bytes (cuts index.html ~4x)
    accept = request.headers.get("Accept-Encoding", "")
    if (
        "gzip" in accept
        and resp.status_code == 200
        and not resp.direct_passthrough
        and "Content-Encoding" not in resp.headers
        and resp.mimetype in ("text/html", "application/json", "text/css", "application/javascript", "text/plain")
    ):
        data = resp.get_data()
        if len(data) >= 512:
            compressed = gzip.compress(data, compresslevel=6)
            resp.set_data(compressed)
            resp.headers["Content-Encoding"] = "gzip"
            resp.headers["Content-Length"] = str(len(compressed))
            vary = resp.headers.get("Vary", "")
            if "Accept-Encoding" not in vary:
                resp.headers["Vary"] = f"{vary}, Accept-Encoding".strip(", ")
    return resp

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", ".")
DB_PATH = os.path.join(DATA_DIR, "haru_quest.db")
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip()
GEMINI_MODELS = [m.strip() for m in os.environ.get(
    "GEMINI_MODEL", "gemini-3.5-flash-lite,gemini-3.1-flash-lite,gemini-2.5-flash"
).split(",") if m.strip()]
for _fb_model in ("gemini-2.5-flash", "gemini-2.0-flash"):
    if _fb_model not in GEMINI_MODELS:
        GEMINI_MODELS.append(_fb_model)
USE_PG = bool(DATABASE_URL and DATABASE_URL.startswith(("postgres://", "postgresql://")))

if USE_PG:
    import psycopg2
    import psycopg2.extras
    PG_INTEGRITY = psycopg2.IntegrityError
else:
    PG_INTEGRITY = sqlite3.IntegrityError

_DB_INIT_DONE = False
REMOTE_BACKEND = os.environ.get("OFFDAY_REMOTE_URL", "https://offday-0035.onrender.com").rstrip("/")
USE_REMOTE_PROXY = (not USE_PG) and (not GEMINI_API_KEY) and (os.environ.get("OFFDAY_NO_PROXY") != "1")


@app.before_request
def _proxy_to_render_if_miniapp():
    if not USE_REMOTE_PROXY or not request.path.startswith("/api/"):
        return None
    if request.headers.get("X-Offday-Proxied") == "1":
        return None
    url = REMOTE_BACKEND + request.path
    if request.query_string:
        url += "?" + request.query_string.decode("utf-8", errors="ignore")
    headers = {
        "X-Offday-Proxied": "1",
        "Accept": "application/json",
    }
    if request.headers.get("X-Session"):
        headers["X-Session"] = request.headers["X-Session"]
    if request.content_type:
        headers["Content-Type"] = request.content_type
    data = request.get_data() if request.method in ("POST", "PUT", "PATCH", "DELETE") else None
    req = urllib.request.Request(url, data=data, headers=headers, method=request.method)
    timeout_s = 6 if request.path == "/api/load" else 9
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            body = resp.read()
            return app.response_class(body, status=resp.status, mimetype=resp.headers.get_content_type() or "application/json")
    except urllib.error.HTTPError as e:
        body = e.read()
        return app.response_class(body, status=e.code, mimetype="application/json")
    except Exception as e:
        print(f"[proxy] {request.method} {request.path} failed: {type(e).__name__}: {e}", flush=True)
        if request.path == "/api/load":
            return None  # Fall back to local snapshot so mini-app still opens smoothly
        if request.path == "/api/ai/verify":
            return jsonify({
                "ok": True,
                "passed": False,
                "score": 0,
                "reason": "AI 심사 서버 응답이 늦어지고 있어요. 잠시 후 다시 눌러 주세요.",
                "retryable": True,
            }), 504
        return jsonify({"ok": False, "error": "서버 연결이 잠시 원활하지 않아요. 잠시 후 다시 시도해 주세요."}), 502


_INDEX_CACHE = {"raw": None, "gz": None}


@app.get("/")
def serve_index():
    if _INDEX_CACHE["raw"] is None:
        with open(os.path.join(BASE_DIR, "index.html"), "rb") as f:
            raw = f.read()
        _INDEX_CACHE["raw"] = raw
        _INDEX_CACHE["gz"] = gzip.compress(raw, compresslevel=6)
    accept = request.headers.get("Accept-Encoding", "")
    if "gzip" in accept:
        resp = app.response_class(_INDEX_CACHE["gz"], mimetype="text/html")
        resp.headers["Content-Encoding"] = "gzip"
        resp.headers["Content-Length"] = str(len(_INDEX_CACHE["gz"]))
        resp.headers["Vary"] = "Accept-Encoding"
        resp.headers["Cache-Control"] = "no-cache"
        return resp
    resp = app.response_class(_INDEX_CACHE["raw"], mimetype="text/html")
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.get("/bgm-piano.mp3")
def serve_bgm_piano():
    return send_from_directory(BASE_DIR, "bgm-piano.mp3", mimetype="audio/mpeg")


@app.get("/bgm-rain.mp3")
def serve_bgm_rain():
    return send_from_directory(BASE_DIR, "bgm-rain.mp3", mimetype="audio/mpeg")


@app.get("/bgm-intro.mp3")
def serve_bgm_intro():
    return send_from_directory(BASE_DIR, "bgm-intro.mp3", mimetype="audio/mpeg")


@app.get("/manifest.json")
def serve_manifest():
    return send_from_directory(BASE_DIR, "manifest.json", mimetype="application/manifest+json")


@app.get("/sw.js")
def serve_sw():
    resp = send_from_directory(BASE_DIR, "sw.js", mimetype="application/javascript")
    resp.headers["Service-Worker-Allowed"] = "/"
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.get("/icon-192.png")
def serve_icon_192():
    return send_from_directory(BASE_DIR, "icon-192.png", mimetype="image/png")


@app.get("/icon-512.png")
def serve_icon_512():
    return send_from_directory(BASE_DIR, "icon-512.png", mimetype="image/png")


@app.get("/apple-touch-icon.png")
def serve_apple_icon():
    return send_from_directory(BASE_DIR, "apple-touch-icon.png", mimetype="image/png")

BLOCKED_WORDS = (
    "씨발", "시발", "씨팔", "시팔", "씨바", "시바", "병신", "ㅂㅅ", "ㅅㅂ", "ㅆㅂ", "ㅆㅃ",
    "존나", "ㅈㄴ", "존맛탱" if False else "졸라", "개새", "개색", "새끼", "ㅅㄲ", "미친놈", "미친년",
    "꺼져", "닥쳐", "죽어", "죽여", "뒤져", "디져", "ㅈㄹ", "지랄", "엠창", "느금", "니애미", "패드립",
    "찐따", "장애인", "바보멍청", "한남", "한녀", "틀딱", "급식충", "맘충",
    "자살", "자해", "목매", "투신", "수면제", "극단적 선택",
    "섹스", "ㅅㅅ", "야동", "성인", "조건만남", "조건", "성매매", "번개", "술친구", "자위",
    "야짤", "음란", "변태", "가슴", "엉덩이", "보지", "자지", "알몸", "벗은", "노출", "사진 팔",
    "담배", "마약", "대마", "떨", "본드", "도박", "토토", "바카라", "사설",
    "카톡", "카카오톡", "오픈채팅", "옵챗", "오픈톡", "디엠", "DM", "dm", "인스타", "라인", "텔레그램",
    "연락처", "전화번호", "번호줘", "번호 좀", "주소", "계좌", "송금", "돈 빌려", "선입금", "사기"
)
PHONE_RE = re.compile(r"01[016789][-\s._]?\d{3,4}[-\s._]?\d{4}")
LINK_RE = re.compile(r"(https?://|www\.|\.com\b|\.kr\b|\.net\b|\.io\b|t\.me/|open\.kakao|insta\.?gram)", re.I)
AT_RE = re.compile(r"@[A-Za-z0-9._]{3,}")
NORM_RE = re.compile(r"[\s.,_·•\-~^*!?/\\|\u200b-\u200d\ufeff]+")


def check_safety(text: str):
    if not text:
        return None
    low = text.lower()
    if PHONE_RE.search(text) or LINK_RE.search(text) or AT_RE.search(text):
        return "모두가 안전하게 쓸 수 있도록 연락처, 아이디, 외부 링크는 올릴 수 없어요."
    compact = NORM_RE.sub("", low)
    for w in BLOCKED_WORDS:
        wl = w.lower()
        wc = NORM_RE.sub("", wl)
        if wl in low or (len(wc) >= 2 and wc in compact):
            return "모두가 편안하게 쓸 수 있도록 부적절하거나 불편한 표현은 올릴 수 없어요."
    return None


def check_safety_ai(*texts):
    """Rule filter first, then Gemini AI content moderation for subtle abuse/unsafe content."""
    for t in texts:
        err = check_safety(str(t or ""))
        if err:
            return err
    joined = " / ".join(str(t or "").strip() for t in texts if str(t or "").strip())
    if len(joined) < 2 or not GEMINI_API_KEY:
        return None
    prompt = (
        "너는 초등학생부터 성인까지 함께 쓰는 건전한 하루 미션 앱 OFFDAY의 안전 검열 담당자야. "
        "아래 사용자가 올리려는 텍스트에 욕설, 비속어(초성·우회·띄어쓰기 변형 포함), 놀림·악플·혐오·왕따, "
        "성적 표현·그루밍·만남 유도, 자해·자살·폭력·범죄·도박·술·담배, 개인정보·외부 연락 유도·사기·광고·도배가 "
        "조금이라도 있으면 safe=false로 차단해. "
        "평범한 일상 응원, 미션 기록, 감탄사, 소소한 농담은 반드시 safe=true로 허용해.\n"
        f"텍스트: {joined[:400]}\n"
        '반드시 JSON만 반환: {"safe": true/false, "reason": "차단 시 친절하고 짧은 한국어 안내 (20자 내외)"}'
    )
    try:
        res = _call_gemini_json(prompt, temperature=0.05, timeout_s=14)
        if isinstance(res, dict):
            safe_val = res.get("safe")
            if safe_val is False or (isinstance(safe_val, str) and safe_val.strip().lower() == "false"):
                reason = str(res.get("reason") or "").strip()[:80]
                return reason or "모두가 편안하게 쓸 수 있도록 내용을 다듬어 주세요."
    except Exception:
        pass
    return None


def _ai_review_report(target_type, content_text, reason_text):
    """Review a reported post/message against the reporter's reason.
    Returns dict: {"verdict": "remove"|"keep"|"pending", "violation": bool, "confidence": int, "explanation": str}
    """
    rule_err = check_safety(str(content_text or ""))
    if rule_err:
        return {
            "verdict": "remove",
            "violation": True,
            "confidence": 100,
            "explanation": rule_err,
        }
    if not GEMINI_API_KEY:
        return {"verdict": "pending", "violation": False, "confidence": 0, "explanation": "신고가 접수되었어요."}
    kind_label = "피드 게시물" if target_type == "post" else "그룹 채팅 메시지"
    prompt = (
        f"당신은 건전한 하루 미션 앱 OFFDAY의 실시간 AI 보안·신고 심사관입니다.\n"
        f"아래 신고된 {kind_label}의 실제 내용과 신고 사유를 비교해 **진짜 위반인지, 오신고/장난 신고인지** 엄격하고 공정하게 판별하세요.\n"
        f"[신고 사유]: {reason_text[:200]}\n"
        f"[신고된 내용]: {content_text[:600]}\n\n"
        f"[판별 기준]\n"
        f"- 욕설·비속어(초성·우회 포함)·혐오·왕따·비하, 개인정보·연락처 노출, 외부 링크·만남 유도, 광고·스팸·도배, 선정적·폭력적·자해 내용, 사칭, 명백한 장난·허위 도배 → violation=true, verdict=\"remove\", confidence=75~100\n"
        f"- 평범한 일상 기록, 긍정적인 응원, 무해한 감탄, 사소한 오타 등 문제가 없는 정상 글이 억울하게 신고됨 → violation=false, verdict=\"keep\", confidence=70~100\n"
        f"반드시 JSON 객체 하나만 반환하세요:\n"
        f'{{"violation":true 또는 false,"verdict":"remove" 또는 "keep","confidence":0~100 정수,"explanation":"판별 이유 한 문장(한국어, 40자 내외)"}}'
    )
    try:
        res = _call_gemini_json(prompt, temperature=0.05, timeout_s=16)
        if not isinstance(res, dict):
            return {"verdict": "pending", "violation": False, "confidence": 0, "explanation": "신고가 접수되었어요."}
        v = res.get("violation")
        is_viol = (v is True) or (isinstance(v, str) and v.strip().lower() == "true")
        verdict = str(res.get("verdict", "")).strip().lower()
        try:
            conf = max(0, min(100, int(float(res.get("confidence", 0)))))
        except Exception:
            conf = 0
        expl = str(res.get("explanation") or "").strip()[:100]
        if is_viol and verdict == "remove" and conf >= 70:
            return {"verdict": "remove", "violation": True, "confidence": conf, "explanation": expl or "규정 위반으로 즉시 삭제했어요."}
        if not is_viol and conf >= 60:
            return {"verdict": "keep", "violation": False, "confidence": conf, "explanation": expl or "위반 내용이 없어 유지했어요."}
        return {"verdict": "pending", "violation": is_viol, "confidence": conf, "explanation": expl or "신고가 접수되었어요."}
    except Exception:
        return {"verdict": "pending", "violation": False, "confidence": 0, "explanation": "신고가 접수되었어요."}


class _PGConn:
    def __init__(self, dsn):
        if dsn.startswith("postgres://"):
            dsn = "postgresql://" + dsn[len("postgres://"):]
        self._dsn = dsn
        self._conn = self._get_warm()

    def _get_warm(self):
        c = getattr(_PG_TLS, "conn", None)
        if c is not None and not c.closed:
            return c
        c = psycopg2.connect(self._dsn, connect_timeout=10)
        _PG_TLS.conn = c
        return c

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if exc_type:
                self._conn.rollback()
            elif not self._conn.closed:
                # End read transaction cleanly so the connection stays warm and idle
                self._conn.rollback()
        except Exception:
            try:
                self._conn.close()
            except Exception:
                pass
            _PG_TLS.conn = None

    def _tr(self, sql):
        # escape literal % (e.g. LIKE 'seed_%') before turning ? into %s placeholders,
        # otherwise psycopg2 tries to read them as format specifiers
        s = sql.replace("%", "%%").replace("?", "%s")
        if "INSERT OR IGNORE" in s:
            s = s.replace("INSERT OR IGNORE", "INSERT") + " ON CONFLICT DO NOTHING"
        s = s.replace("MAX(0,", "GREATEST(0,")
        s = s.replace("MAX(leaders.xp,", "GREATEST(leaders.xp,")
        s = s.replace("MIN(goal,", "LEAST(goal,")
        return s

    def execute(self, sql, params=()):
        tr_sql = self._tr(sql)
        try:
            cur = self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
            cur.execute(tr_sql, params)
            return cur
        except (psycopg2.OperationalError, psycopg2.InterfaceError):
            _PG_TLS.conn = None
            self._conn = self._get_warm()
            cur = self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
            cur.execute(tr_sql, params)
            return cur

    def executescript(self, script):
        cur = self._conn.cursor()
        for stmt in script.split(";"):
            stmt = stmt.strip()
            if stmt:
                cur.execute(stmt)
        cur.close()

    def commit(self):
        self._conn.commit()
        _clear_snap_cache()


def get_conn():
    if USE_PG:
        return _PGConn(DATABASE_URL)
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    global _DB_INIT_DONE
    if _DB_INIT_DONE:
        return
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS posts (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                author TEXT NOT NULL,
                cat TEXT NOT NULL,
                tier TEXT NOT NULL,
                mission_title TEXT NOT NULL,
                score INTEGER NOT NULL,
                caption TEXT NOT NULL,
                label_time TEXT NOT NULL,
                clap INTEGER DEFAULT 0,
                fire INTEGER DEFAULT 0,
                spark INTEGER DEFAULT 0,
                created_at INTEGER NOT NULL,
                cert_tpl TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS post_reactions (
                post_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                PRIMARY KEY (post_id, user_id, kind)
            );
            CREATE TABLE IF NOT EXISTS comments (
                id TEXT PRIMARY KEY,
                post_id TEXT NOT NULL,
                who TEXT NOT NULL,
                text TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS leaders (
                user_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                xp INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS groups (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                tagline TEXT NOT NULL,
                cat TEXT NOT NULL,
                owner_id TEXT NOT NULL,
                owner_name TEXT NOT NULL,
                xp INTEGER DEFAULT 0,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS group_members (
                group_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                name TEXT NOT NULL,
                joined_at INTEGER NOT NULL,
                PRIMARY KEY (group_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS group_messages (
                id TEXT PRIMARY KEY,
                group_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                author TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS group_missions (
                id TEXT PRIMARY KEY,
                group_id TEXT NOT NULL,
                title TEXT NOT NULL,
                goal INTEGER NOT NULL,
                progress INTEGER DEFAULT 0,
                created_by TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS reports (
                id TEXT PRIMARY KEY,
                target_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                reporter_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                UNIQUE(target_type, target_id, reporter_id)
            );
            CREATE TABLE IF NOT EXISTS accounts (
                user_id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                display_name TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS user_profiles (
                user_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                bio TEXT DEFAULT '',
                banner_color TEXT DEFAULT '#2563eb',
                avatar_url TEXT DEFAULT '',
                badges_json TEXT DEFAULT '[]',
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS profile_likes (
                liker_id TEXT NOT NULL,
                target_name TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (liker_id, target_name)
            );
            """
        )
        conn.execute("DELETE FROM posts WHERE id LIKE 'seed_%' OR user_id LIKE 'seed_%'")
        conn.execute("DELETE FROM comments WHERE id LIKE 'c_seed_%' OR post_id LIKE 'seed_%'")
        conn.execute("DELETE FROM leaders WHERE user_id LIKE 'seed_%'")
        conn.commit()
    _DB_INIT_DONE = True


def hidden_ids(conn, target_type):
    rows = conn.execute(
        "SELECT target_id FROM reports WHERE target_type=? GROUP BY target_id HAVING COUNT(*) >= 3",
        (target_type,),
    ).fetchall()
    return {r["target_id"] for r in rows}


def _fmt_post_time(ts):
    try:
        ts_i = int(ts or 0)
    except (TypeError, ValueError):
        return "방금 전"
    if ts_i <= 0:
        return "방금 전"
    diff = max(0, int(time.time()) - ts_i)
    if diff < 60:
        return "방금 전"
    if diff < 3600:
        return f"{diff // 60}분 전"
    if diff < 18000:  # up to 5 hours
        return f"{diff // 3600}시간 전"
    # 5 hours or older: exact KST date & time
    dt = datetime.datetime.fromtimestamp(ts_i + 9 * 3600, tz=datetime.timezone.utc)
    return dt.strftime("%Y.%m.%d %H:%M")

def build_snapshot(current_user=None):
    init_db()
    cache_key = current_user or "__anon__"
    hit = _SNAP_CACHE.get(cache_key)
    if hit and (time.time() - hit[0]) < _SNAP_TTL:
        return hit[1]
    with get_conn() as conn:
        hide_posts = hidden_ids(conn, "post")
        hide_msgs = hidden_ids(conn, "gmsg")

        post_rows = conn.execute(
            "SELECT * FROM posts ORDER BY created_at DESC LIMIT 40"
        ).fetchall()
        cmt_rows = conn.execute(
            "SELECT * FROM comments ORDER BY created_at ASC"
        ).fetchall()
        leader_rows = conn.execute(
            "SELECT user_id, name, xp FROM leaders ORDER BY xp DESC LIMIT 20"
        ).fetchall()
        xp_by_uid = {l["user_id"]: int(l["xp"] or 0) for l in leader_rows}
        xp_by_name = {l["name"]: int(l["xp"] or 0) for l in leader_rows}
        missing_uids = list({p["user_id"] for p in post_rows if p["user_id"] and p["user_id"] not in xp_by_uid})
        if missing_uids:
            ph = ",".join("?" for _ in missing_uids)
            for row in conn.execute(f"SELECT user_id, name, xp FROM leaders WHERE user_id IN ({ph})", tuple(missing_uids)).fetchall():
                xp_by_uid[row["user_id"]] = int(row["xp"] or 0)
                if row["name"] and row["name"] not in xp_by_name:
                    xp_by_name[row["name"]] = int(row["xp"] or 0)
        group_rows = conn.execute(
            "SELECT * FROM groups ORDER BY xp DESC, created_at DESC LIMIT 30"
        ).fetchall()
        member_rows = conn.execute("SELECT * FROM group_members").fetchall()
        msg_rows = conn.execute(
            "SELECT * FROM group_messages ORDER BY created_at ASC LIMIT 200"
        ).fetchall()
        gm_rows = conn.execute(
            "SELECT * FROM group_missions ORDER BY created_at DESC"
        ).fetchall()

        my_display_name = None
        if current_user:
            _acc = conn.execute("SELECT display_name FROM accounts WHERE user_id = ?", (current_user,)).fetchone()
            if _acc:
                my_display_name = _acc["display_name"]
        cmt_map = {}
        for c in cmt_rows:
            cmt_map.setdefault(c["post_id"], []).append(
                {
                    "id": c["id"],
                    "who": c["who"],
                    "text": c["text"],
                    "isMine": bool(my_display_name and c["who"] == my_display_name),
                }
            )

        my_react_map = {}
        if current_user:
            r_rows = conn.execute(
                "SELECT post_id, kind FROM post_reactions WHERE user_id = ?",
                (current_user,),
            ).fetchall()
            for r in r_rows:
                my_react_map.setdefault(r["post_id"], []).append(r["kind"])

        posts = []
        for p in post_rows:
            if p["id"] in hide_posts:
                continue
            posts.append(
                {
                    "id": p["id"],
                    "author": p["author"],
                    "authorXp": xp_by_uid.get(p["user_id"], xp_by_name.get(p["author"], 0)),
                    "isMine": bool(current_user and p["user_id"] == current_user),
                    "cat": p["cat"],
                    "tier": p["tier"],
                    "missionTitle": p["mission_title"],
                    "score": p["score"],
                    "certTpl": (p["cert_tpl"] if "cert_tpl" in p.keys() else "") or "sky",
                    "caption": p["caption"],
                    "time": _fmt_post_time(p["created_at"]),
                    "createdAt": p["created_at"],
                    "likes": {"clap": p["clap"], "fire": p["fire"], "spark": p["spark"]},
                    "myLikes": my_react_map.get(p["id"], []),
                    "comments": cmt_map.get(p["id"], []),
                }
            )

        mem_count = {}
        my_groups = set()
        for m in member_rows:
            mem_count[m["group_id"]] = mem_count.get(m["group_id"], 0) + 1
            if current_user and m["user_id"] == current_user:
                my_groups.add(m["group_id"])

        msg_map = {}
        for msg in msg_rows:
            if msg["id"] in hide_msgs:
                continue
            msg_map.setdefault(msg["group_id"], []).append(
                {
                    "id": msg["id"],
                    "author": msg["author"],
                    "body": msg["body"],
                    "isMine": bool(current_user and msg["user_id"] == current_user),
                }
            )

        gm_map = {}
        for gm in gm_rows:
            gm_map.setdefault(gm["group_id"], []).append(
                {
                    "id": gm["id"],
                    "title": gm["title"],
                    "goal": gm["goal"],
                    "progress": gm["progress"],
                    "createdBy": gm["created_by"],
                }
            )

        groups = []
        for idx, g in enumerate(group_rows):
            groups.append(
                {
                    "id": g["id"],
                    "rank": idx + 1,
                    "name": g["name"],
                    "tagline": g["tagline"],
                    "cat": g["cat"],
                    "ownerName": g["owner_name"],
                    "xp": g["xp"],
                    "members": mem_count.get(g["id"], 0),
                    "joined": g["id"] in my_groups,
                    "messages": msg_map.get(g["id"], [])[-25:],
                    "missions": gm_map.get(g["id"], [])[:5],
                }
            )

        leaders = [
            {"userId": l["user_id"], "name": l["name"], "xp": l["xp"]}
            for l in leader_rows
        ]
    res = {"posts": posts, "leaders": leaders, "groups": groups}
    _SNAP_CACHE[cache_key] = (time.time(), res)
    return res


def current_uid(default="local_user"):
    tok = request.headers.get("X-Session", "").strip()
    if tok:
        h = _hash_tok(tok)
        cutoff = int(time.time()) - SESSION_TTL
        with get_conn() as conn:
            row = conn.execute(
                "SELECT user_id, created_at FROM sessions WHERE token IN (?, ?)",
                (h, tok),
            ).fetchone()
            if row:
                if row["created_at"] < cutoff:
                    conn.execute("DELETE FROM sessions WHERE token IN (?, ?)", (h, tok))
                    conn.commit()
                    return None
                return row["user_id"]
        return None
    hdr = request.headers.get("X-User", "").strip()
    if hdr and hdr != "local_user":
        return hdr
    return default


def require_member():
    uid = current_uid(None)
    if not uid:
        return None, (jsonify({"ok": False, "code": "login_required", "error": "로그인 후 이용할 수 있어요."}), 401)
    return uid, None


@app.post("/api/auth/register")
def auth_register():
    if not _rate_ok("register", 8, 300):
        return jsonify({"ok": False, "error": "요청이 너무 많아요. 잠시 후 다시 시도해 주세요."}), 429
    init_db()
    body = request.get_json(silent=True) or {}
    username = str(body.get("username", "")).strip().lower()
    password = str(body.get("password", ""))
    display_name = str(body.get("displayName", "")).strip()[:16] or username
    if not re.match(r"^[a-z0-9_.-]{3,20}$", username):
        return jsonify({"ok": False, "error": "아이디는 영문·숫자·밑줄 3~20자로 입력해 주세요."}), 400
    if len(password) < 8 or not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return jsonify({"ok": False, "error": "비밀번호는 영문과 숫자를 포함해 8자 이상으로 입력해 주세요."}), 400
    err = check_safety(display_name)
    if err:
        return jsonify({"ok": False, "error": err}), 400
    uid = f"u_{secrets.token_hex(8)}"
    pw_hash = generate_password_hash(password)
    tok = secrets.token_urlsafe(32)
    now = int(time.time())
    try:
        with get_conn() as conn:
            conn.execute(
                "INSERT INTO accounts (user_id, username, password_hash, display_name, created_at) VALUES (?,?,?,?,?)",
                (uid, username, pw_hash, display_name, now),
            )
            conn.execute(
                "INSERT INTO sessions (token, user_id, created_at) VALUES (?,?,?)",
                (_hash_tok(tok), uid, now),
            )
            conn.commit()
    except (sqlite3.IntegrityError, PG_INTEGRITY):
        return jsonify({"ok": False, "error": "이미 사용 중인 아이디예요."}), 409
    return jsonify({"ok": True, "token": tok, "user": {"userId": uid, "username": username, "displayName": display_name}})


@app.post("/api/auth/login")
def auth_login():
    if not _rate_ok("login", 12, 300):
        return jsonify({"ok": False, "error": "로그인 시도가 너무 많아요. 잠시 후 다시 시도해 주세요."}), 429
    init_db()
    body = request.get_json(silent=True) or {}
    username = str(body.get("username", "")).strip().lower()
    password = str(body.get("password", ""))
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM accounts WHERE username=?", (username,)).fetchone()
        if not row or not check_password_hash(row["password_hash"], password):
            return jsonify({"ok": False, "error": "아이디 또는 비밀번호가 맞지 않아요."}), 401
        tok = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO sessions (token, user_id, created_at) VALUES (?,?,?)",
            (_hash_tok(tok), row["user_id"], int(time.time())),
        )
        conn.commit()
    return jsonify({"ok": True, "token": tok, "user": {"userId": row["user_id"], "username": row["username"], "displayName": row["display_name"]}})


@app.get("/api/auth/me")
def auth_me():
    init_db()
    tok = request.headers.get("X-Session", "").strip()
    if not tok:
        return jsonify({"ok": False, "user": None})
    h = _hash_tok(tok)
    cutoff = int(time.time()) - SESSION_TTL
    with get_conn() as conn:
        row = conn.execute(
            """SELECT a.user_id, a.username, a.display_name, s.created_at
               FROM sessions s JOIN accounts a ON s.user_id = a.user_id
               WHERE s.token IN (?, ?)""",
            (h, tok),
        ).fetchone()
        if not row or row["created_at"] < cutoff:
            return jsonify({"ok": False, "user": None})
    return jsonify({"ok": True, "user": {"userId": row["user_id"], "username": row["username"], "displayName": row["display_name"]}})


@app.post("/api/auth/logout")
def auth_logout():
    init_db()
    tok = request.headers.get("X-Session", "").strip()
    if tok:
        h = _hash_tok(tok)
        with get_conn() as conn:
            conn.execute("DELETE FROM sessions WHERE token IN (?, ?)", (h, tok))
            conn.commit()
    return jsonify({"ok": True})


@app.get("/api/health")
def health():
    init_db()
    return jsonify({"ok": True, "db": "postgres" if USE_PG else "sqlite", "ai": bool(GEMINI_API_KEY)})


def _call_gemini_json(prompt_text, images=None, audio=None, temperature=0.4, timeout_s=16):
    if not GEMINI_API_KEY:
        return None
    parts = [{"text": prompt_text}]
    if images:
        for img in images[:6]:
            mime = img.get("mime_type", "image/jpeg")
            b64 = img.get("data", "")
            if mime in ("image/jpeg", "image/png", "image/webp", "image/gif") and b64:
                parts.append({"inline_data": {"mime_type": mime, "data": b64}})
    if isinstance(audio, dict) and audio.get("data"):
        a_mime = str(audio.get("mime_type", "audio/webm")).lower().split(";")[0].strip()
        if a_mime == "audio/m4a" or a_mime == "audio/x-m4a":
            a_mime = "audio/mp4"
        if a_mime in ("audio/webm", "audio/mp4", "audio/mpeg", "audio/mp3", "audio/wav", "audio/ogg", "audio/aac"):
            parts.append({"inline_data": {"mime_type": a_mime, "data": audio["data"]}})
    payload = {
        "contents": [{"parts": parts}],
        "generationConfig": {"temperature": temperature, "responseMimeType": "application/json"}
    }
    last_err = None
    for model in GEMINI_MODELS:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={GEMINI_API_KEY}"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            txt = data["candidates"][0]["content"]["parts"][0]["text"].strip()
            if txt.startswith("```"):
                txt = re.sub(r"^```(?:json)?\s*", "", txt)
                txt = re.sub(r"\s*```$", "", txt)
            return json.loads(txt)
        except Exception as e:
            print(f"[gemini] {model} failed: {type(e).__name__}: {e}", flush=True)
            last_err = e
    raise last_err


@app.post("/api/ai/verify")
def ai_verify():
    if not _rate_ok("ai_verify", 20, 60):
        return jsonify({"ok": False, "error": "잠시 후 다시 시도해 주세요."}), 429
    _, auth_err = require_member()
    if auth_err:
        return auth_err
    body = request.get_json(silent=True) or {}
    title = str(body.get("title", "")).strip()[:80]
    desc = str(body.get("desc", "")).strip()[:160]
    cat = str(body.get("cat", "")).strip()[:20]
    note = str(body.get("note", "")).strip()[:500]
    is_video = bool(body.get("isVideo"))
    lang = str(body.get("lang", "ko")).strip().lower()
    if lang not in ("ko", "en", "ja", "zh"):
        lang = "ko"
    lang_name = {"ko": "자연스러운 한국어", "en": "natural English", "ja": "自然な日本語", "zh": "自然的简体中文"}[lang]
    try:
        req_photos = max(1, min(6, int(body.get("requiredPhotos") or 1)))
    except Exception:
        req_photos = 1
    raw_images = body.get("images") or []
    parsed_images = []
    if isinstance(raw_images, list):
        for item in raw_images[:6]:
            if not isinstance(item, str) or not item.startswith("data:image/"):
                continue
            try:
                head, b64 = item.split(",", 1)
                mime = head.split(":", 1)[1].split(";", 1)[0].strip().lower()
                if mime not in ("image/jpeg", "image/png", "image/webp", "image/gif"):
                    continue
                if len(b64) > 1_800_000:
                    continue
                parsed_images.append({"mime_type": mime, "data": b64})
            except Exception:
                continue

    parsed_audio = None
    raw_audio = body.get("audio")
    if isinstance(raw_audio, str) and raw_audio.startswith("data:audio/"):
        try:
            a_head, a_b64 = raw_audio.split(",", 1)
            a_mime = a_head.split(":", 1)[1].split(";", 1)[0].strip().lower()
            if a_mime in ("audio/m4a", "audio/x-m4a"):
                a_mime = "audio/mp4"
            if a_mime in ("audio/webm", "audio/mp4", "audio/mpeg", "audio/mp3", "audio/wav", "audio/ogg", "audio/aac") and 0 < len(a_b64) <= 3_500_000:
                parsed_audio = {"mime_type": a_mime, "data": a_b64}
        except Exception:
            parsed_audio = None

    # Hard empty & multi-photo count guard before calling AI
    if req_photos > 1 and len(parsed_images) < req_photos and not is_video and not parsed_audio:
        return jsonify({
            "ok": True,
            "passed": False,
            "score": 0,
            "reason": f"이 미션은 사진 {req_photos}장을 올려야 해요! (현재 {len(parsed_images)}장 확인됨)",
            "observed": "",
        })
    if not parsed_images and not parsed_audio and len(note) < 8:
        msg = "영상 화면을 읽지 못했어요. 사진이나 구체적인 기록(8자 이상)을 함께 올려 주세요." if is_video else "미션 인증 사진·영상·녹음 파일이나 구체적인 기록(8자 이상)을 먼저 남겨 주세요."
        return jsonify({
            "ok": True,
            "passed": False,
            "score": 0,
            "reason": msg,
            "ai": False,
        })

    # Local nonsense / lazy text detector for fast reject
    def _is_junk_text(t):
        s = re.sub(r"[\s.,!?~^ㅋㅎㅠㅜㅇㄴㄹㄱㄷㅂㅅㅈㅊㅌㅍㅏㅓㅗㅜㅡㅣ]+", "", t)
        if len(s) < 6:
            return True
        if s in ("했음", "완료", "완료함", "미션완료", "끝", "다했음", "했어요", "인증", "인증함", "성공", "패스", "테스트", "test", "done"):
            return True
        return False

    if not parsed_images and _is_junk_text(note):
        return jsonify({
            "ok": True,
            "passed": False,
            "score": 15,
            "reason": "너무 짧거나 장난스러운 내용이에요. 실제로 무엇을 했는지 구체적으로 적어 주세요.",
            "ai": False,
        })

    if not GEMINI_API_KEY:
        return jsonify({
            "ok": True,
            "passed": False,
            "score": 0,
            "reason": "지금 AI 심사 서버가 연결돼 있지 않아요. 잠시 후 다시 시도해 주세요.",
            "ai": False,
            "retryable": True,
        })

    if parsed_audio and parsed_images:
        photo_info = f"첨부된 녹음 오디오 1개 + 인증 사진 {len(parsed_images)}장"
    elif parsed_audio:
        photo_info = "첨부된 음성/소리 녹음 오디오 1개 (반드시 오디오를 직접 듣고 말·노래·주변 소리를 판별하세요)"
    elif parsed_images and is_video:
        photo_info = f"첨부된 인증 동영상에서 추출한 주요 프레임 {len(parsed_images)}장"
    elif parsed_images:
        photo_info = f"첨부된 인증 사진 {len(parsed_images)}장"
    else:
        photo_info = "첨부 사진/영상/오디오 없음 (글로만 인증)"

    prompt = (
        f"당신은 하루 미션 앱 OFFDAY의 공정하고 똑똑한 AI 심사관이자 맞춤 수료증 디자이너입니다. "
        f"진짜로 미션을 해낸 사람은 억울하게 떨어뜨리지 않고, 대충 찍은 무관한 사진이나 장난·복사 글은 정확히 걸러 내세요.\n"
        f"IMPORTANT OUTPUT LANGUAGE: Write `reason`, `observed`, `certTheme.badgeText`, and `certTheme.tagline` strictly in {lang_name}. Keep `certTheme.sealText` as 1-2 short uppercase English words.\n\n"
        f"[미션 정보]\n"
        f"- 미션 제목: {title}\n"
        f"- 미션 설명: {desc}\n"
        f"- 분야: {cat}\n"
        f"- 요구 사진 수: {req_photos}장\n"
        f"- 첨부 자료: {photo_info}\n"
        f"- 사용자 기록: {note or '(작성 안 함)'}\n\n"
        f"[정확·공정 판정 규칙]\n"
        f"1. 먼저 첨부 이미지/영상 프레임/녹음 오디오(또는 글)에서 **실제로 확인되는 사물·장소·행동·들린 말/소리 핵심 디테일**을 객관적으로 `observed`에 1줄로 적으세요. 녹음 오디오는 무음·잡음만 있거나 미션과 다른 내용이면 미통과 처리하세요.\n"
        f"2. 사진이 여러 장일 때는 **모든 장을 함께 보고** 요구 수({req_photos}장)와 미션 취지에 맞는지 확인하세요. 완전히 똑같은 사진 반복이나 무관한 사진 섞기는 감점/미통과 처리하세요.\n"
        f"3. **확실히 무관하거나 무성의한 인증은 엄격하게 미통과(`matched:false, passed:false, score:0~50`)**: 검은 화면, 심하게 흔들려 식별 불가, 밈/스톡 이미지/게임 화면, 미션과 전혀 다른 물건·장소, 또는 사진 없이 '했음/완료/재밌었다/오늘 미션 끝/ㅋㅋ/asdf'처럼 대충 반복한 글.\n"
        f"4. **실제 수행의 자연스러운 간접 증거는 공정하게 인정**: 산책/걷기(야외 풍경, 하늘, 신발, 산책로, 걸음수/만보기 캡처), 음악 듣기(재생 화면, 이어폰, 감상 포인트), 그림/글쓰기(스케치북, 메모, 태블릿, 펜), 정리/청소(정돈된 책상·방), 공부(노트, 책, 문제 풀이), 스트레칭/휴식(매트, 물컵, 구체적인 감각·시간 기록). 실제 수행과 자연스럽게 이어지면 `matched:true, passed:true, score:70~100`을 주세요.\n"
        f"5. `reason`은 **왜 통과했는지**(실제로 본 장면/적은 디테일 언급) 또는 **왜 통과되지 않았는지**(부족한 점과 무엇을 올리면 통과할지) 한눈에 이해되게 1문장으로 친절하고 구체적으로 쓰세요.\n"
        f"6. `passed`가 `true`일 때는 이 미션의 분위기·계절·분야·색감에 **딱 어울리는 수료증 디자인 테마(`certTheme`)**도 직접 설계해 주세요. (예: 산책/자연=숲·하늘 톤, 음악/밤=딥 블루·바이올렛, 창작/그림=코랄·앰버, 공부/집중=인디고·슬레이트, 휴식/차=세이지·크림)\n\n"
        f"반드시 JSON 객체 하나만 반환하세요:\n"
        f'{{"observed":"실제로 확인된 내용 한 줄","matched":true 또는 false,"passed":true 또는 false,"score":0~100 정수,"reason":"통과/미통과 이유 1문장","certTheme":{{"badgeText":"미션 맞춤 짧은 타이틀(10자 이내)","tagline":"미션에 어울리는 감성 한 줄 칭찬(22자 이내)","primary":"#진한메인HEX","secondary":"#보조HEX","bg":"#밝은배경HEX","sealText":"UPPERCASE 1-2 WORDS"}}}}'
    )
    try:
        res = _call_gemini_json(prompt, images=parsed_images, audio=parsed_audio, temperature=0.1, timeout_s=24)
        if not isinstance(res, dict) or "passed" not in res:
            raise ValueError("bad_verify_output")
        def _to_bool(v):
            if isinstance(v, bool):
                return v
            if isinstance(v, str):
                return v.strip().lower() in ("true", "1", "yes")
            return bool(v)

        try:
            score = max(0, min(100, int(float(res.get("score", 0)))))
        except (TypeError, ValueError):
            score = 0
        raw_passed = _to_bool(res.get("passed"))
        matched = _to_bool(res.get("matched", raw_passed))
        # Strictly enforce all three gates so borderline/unrelated submissions never slip through
        passed = raw_passed and matched and score >= 70
        reason = str(res.get("reason", "")).strip()[:140]
        if not reason:
            reason = "미션 수행 내용을 확인했어요!" if passed else "올린 내용과 미션이 잘 맞지 않아요. 미션과 직접 관련된 사진이나 구체적인 기록을 올려 주세요."
        def _clean_hex(v, fallback):
            s = str(v or "").strip()
            return s if re.fullmatch(r"#[0-9a-fA-F]{6}", s) else fallback

        raw_theme = res.get("certTheme") if isinstance(res.get("certTheme"), dict) else {}
        cert_theme = {
            "badgeText": str(raw_theme.get("badgeText", "")).strip()[:18] or (title[:10] if title else "오늘의 완주"),
            "tagline": str(raw_theme.get("tagline", "")).strip()[:36] or "작은 실천이 오늘을 바꿨어요",
            "primary": _clean_hex(raw_theme.get("primary"), "#2563eb"),
            "secondary": _clean_hex(raw_theme.get("secondary"), "#0ea5e9"),
            "bg": _clean_hex(raw_theme.get("bg"), "#f0f7ff"),
            "sealText": re.sub(r"[^A-Z0-9 ]", "", str(raw_theme.get("sealText", "")).upper()).strip()[:14] or "VERIFIED",
        }
        return jsonify({
            "ok": True,
            "passed": passed,
            "matched": matched,
            "score": score,
            "reason": reason,
            "observed": str(res.get("observed", "")).strip()[:120],
            "certTheme": cert_theme if passed else None,
            "ai": True,
        })
    except Exception as e:
        print(f"[ai_verify] error: {type(e).__name__}: {e}", flush=True)
        # Fail closed! Never auto-pass unrelated submissions when AI errors or times out.
        return jsonify({
            "ok": True,
            "passed": False,
            "score": 0,
            "reason": "AI 확인 중 일시적인 오류가 났어요. 잠시 후 다시 눌러 주세요.",
            "ai": False,
            "retryable": True,
        })


@app.post("/api/ai/quiz")
def ai_quiz():
    if not _rate_ok("ai_quiz", 15, 60):
        return jsonify({"ok": False, "error": "잠시 후 다시 시도해 주세요."}), 429
    _, auth_err = require_member()
    if auth_err:
        return auth_err
    if not GEMINI_API_KEY:
        return jsonify({"ok": False, "error": "no_ai_key"}), 503
    body = request.get_json(silent=True) or {}
    grade = str(body.get("grade", "중1-2")).strip()[:20]
    subj = str(body.get("subject", "영어")).strip()[:20]
    diff = str(body.get("difficulty", "보통")).strip()[:12]
    scope = str(body.get("scope", "")).strip()[:80]
    prompt = (
        f"한국 학생을 위한 4지선다 퀴즈 1문제를 출제해 주세요.\n"
        f"학년·학기: {grade}\n과목: {subj}\n난이도: {diff}\n"
        f"공부 범위: {scope or '해당 학년 기본 범위'}\n"
        f"반드시 JSON 객체 하나만 반환하세요: "
        f'{{"q":"문제","a":["보기1","보기2","보기3","보기4"],"ans":0,"exp":"간단한 해설"}}\n'
        f"ans는 정답 인덱스(0~3 정수)입니다. 과도하게 길지 않고 정확하고 친절한 한국어로 작성하세요."
    )
    try:
        res = _call_gemini_json(prompt)
        if not res or not res.get("q") or not isinstance(res.get("a"), list) or len(res["a"]) != 4:
            return jsonify({"ok": False, "error": "bad_ai_output"}), 502
        ans = int(res.get("ans", 0))
        if ans < 0 or ans > 3:
            ans = 0
        return jsonify({
            "ok": True,
            "quiz": {
                "q": str(res["q"]).strip(),
                "a": [str(x).strip() for x in res["a"]],
                "ans": ans,
                "exp": str(res.get("exp", "")).strip(),
                "ai": True,
            }
        })
    except Exception:
        return jsonify({"ok": False, "error": "ai_unavailable"}), 502


@app.post("/api/ai/mission")
def ai_mission():
    if not _rate_ok("ai_mission", 15, 60):
        return jsonify({"ok": False, "error": "잠시 후 다시 시도해 주세요."}), 429
    _, auth_err = require_member()
    if auth_err:
        return auth_err
    if not GEMINI_API_KEY:
        return jsonify({"ok": False, "error": "no_ai_key"}), 503
    body = request.get_json(silent=True) or {}
    cats = body.get("cats") or ["outdoor", "creative"]
    custom_topic = str(body.get("customTopic", "")).strip()[:80]
    time_pref = str(body.get("time", "medium")).strip()[:16]
    raw_age = body.get("age")
    try:
        age = int(raw_age) if raw_age not in (None, "") else None
    except (TypeError, ValueError):
        age = None
    is_student = age is not None and 5 <= age <= 19
    exclude = [str(x)[:50] for x in (body.get("exclude") or [])][:80]
    user_seed = str(body.get("userSeed", "")).strip()[:64] or str(int(time.time() * 1000))
    import random as _rnd
    _angles = [
        "색감이나 빛 변화에 집중하기", "평소 안 쓰던 작은 물건 활용하기", "5~10분 안에 끝나는 기분 전환 챌린지",
        "오늘의 감정이나 기분과 연결하기", "소리와 리듬에 귀 기울이기", "숫자나 개수 목표가 있는 가벼운 미션",
        "기록으로 남기면 뿌듯한 작은 성취", "주변 공간의 숨은 디테일 찾기", "나를 위한 작은 보상처럼 느껴지는 활동",
        "집중력을 짧게 끌어올리는 미니 실험", "지난 일주일을 되돌아보는 가벼운 정리", "새로운 시선으로 익숙한 걸 다시 보기",
        "손을 직접 움직여 만드는 소소한 창작", "몸과 마음을 한결 가볍게 비우는 루틴", "누군가를 떠올리며 미소 짓게 되는 활동",
        "딱 하나만 바꿔 보는 하루 변주"
    ]
    focus_cat = _rnd.choice(cats) if isinstance(cats, list) and cats else "outdoor"
    angle_hint = _rnd.choice(_angles)
    lang = str(body.get("lang", "ko")).strip().lower()
    if lang not in ("ko", "en", "ja", "zh"):
        lang = "ko"
    lang_name = {"ko": "자연스러운 한국어", "en": "natural English", "ja": "自然な日本語", "zh": "自然的简体中文"}[lang]
    time_unit = {"ko": "분", "en": " min", "ja": "分", "zh": "分钟"}[lang]
    extra_line = f"\n직접 입력한 관심 주제(꼭 반영하세요!): {custom_topic}" if custom_topic else ""
    age_line = (
        f"\n대상: {age}세 학생 (학습·일상·취미 중심. 특히 '공부' 카테고리일 때는 과목/단원 복습·단어 외우기 같은 실제 학생 공부 미션만 제안하고, 다른 엉뚱한 내용은 섞지 마세요.)"
        if is_student else
        ("\n대상: 성인 (초·중·고 학교 공부·교과서·내신 미션은 절대 넣지 마세요. 단, 사용자가 직접 자격증·어학·시험 공부를 적었거나 '공부' 분야를 골랐다면 그 성인 자격증·학습 목표에 딱 맞는 공부 미션을 제안하고, 그 외에는 성인 일상에 도움이 되는 취미·산책·정리·휴식·창작 미션을 제안하세요.)" if age is not None else "")
    )
    prompt = (
        f"안전하게 실천할 수 있고, 재미있고 실제로 삶에 도움이 되는 하루 미션 1개를 만들어 주세요.\n"
        f"안전 규칙(필수): 밤·새벽 외출, 낯선 골목·멀리 이동, 모르는 사람에게 말 걸기, 불·칼·가위 등 위험한 도구, 높은 곳·차도·운동 위험, 술·담배·돈 쓰기, 신체에 무리가 가는 도전은 절대 금지합니다.{age_line}\n"
        f"관심 분야: {', '.join(str(c) for c in cats)} (이번 미션 핵심 추천 분야: {focus_cat}){extra_line}\n선호 시간: {time_pref}\n"
        f"개성 힌트(다른 사람과 겹치지 않게 창의적 각도로): {angle_hint} · 시드:{user_seed[-8:]}\n"
        f"아래 목록의 미션·비슷한 주제는 절대 반복하지 마세요: {', '.join(exclude) or '없음'}\n"
        f"반드시 JSON 객체 하나만 반환하세요: "
        f'{{"title":"mission title","desc":"short one-line description","cat":"outdoor|creative|music|photo|cafe|study|social|room 중 하나","tier":"easy|normal|hard|legend 중 하나","time":"e.g. 15{time_unit}","mins":15}}\n'
        f"IMPORTANT OUTPUT LANGUAGE: Write `title`, `desc`, and `time` strictly in {lang_name}, natural and authentic (not robotic)."
    )
    unsafe_re = re.compile(r"새벽|심야|골목|낯선|모르는\s*사람|헌팅|번호\s*따|칼|가위|불\s*쓰|가스|끓|튀기|높은\s*곳|옥상|지붕|차도|횡단|술|담배|전자담배|도박|내기|위험|굶기|단식|뛰어내|혼자\s*멀리")
    try:
        res = _call_gemini_json(prompt)
        if not res or not res.get("title"):
            return jsonify({"ok": False, "error": "bad_ai_output"}), 502
        combined = f"{res.get('title', '')} {res.get('desc', '')}"
        if unsafe_re.search(combined) or check_safety(combined):
            return jsonify({"ok": False, "error": "unsafe_filtered"}), 502
        cat = str(res.get("cat", "creative"))
        if cat not in ("outdoor", "creative", "music", "photo", "cafe", "study", "social", "room"):
            cat = "creative"
        tier = str(res.get("tier", "normal"))
        if tier not in ("easy", "normal", "hard", "legend"):
            tier = "normal"
        mins = max(5, min(90, int(res.get("mins", 15))))
        return jsonify({
            "ok": True,
            "mission": {
                "id": f"ai_{int(time.time() * 1000)}",
                "cat": cat,
                "tier": tier,
                "time": str(res.get("time", f"{mins}분"))[:10],
                "mins": mins,
                "title": str(res["title"]).strip()[:40],
                "desc": str(res.get("desc", "")).strip()[:80],
                "source": "ai",
            }
        })
    except Exception:
        return jsonify({"ok": False, "error": "ai_unavailable"}), 502


@app.post("/api/ai/frame")
def ai_frame():
    """Analyze a certificate photo and return smart focal crop (fx, fy), best template, and harmonious accent color."""
    init_db()
    if not _rate_ok("ai_frame", 30, 60):
        return jsonify({"ok": False, "error": "rate_limit"}), 429
    body = request.get_json(silent=True) or {}
    raw_img = str(body.get("image", "")).strip()
    mission_title = str(body.get("missionTitle", "")).strip()[:80]
    m = re.match(r"^data:(image/(?:jpeg|png|webp|gif));base64,(.+)$", raw_img, re.S)
    if not m:
        return jsonify({"ok": False, "error": "invalid_image"}), 400
    mime, b64 = m.group(1), m.group(2)
    if len(b64) > 3_500_000:
        return jsonify({"ok": False, "error": "image_too_large"}), 400

    prompt = (
        "You are a photo art director for a digital achievement certificate app. "
        "Look closely at the attached image and decide the best framing so the main subject "
        "(face, person, pet, food, object, or landmark) is NEVER cut off when cropped into a horizontal card (960x680) or square polaroid. "
        f"Mission title: {mission_title or '(none)'}. "
        "Return STRICT JSON only with these exact keys: "
        '{"fx": 0.5, "fy": 0.45, "tpl": "photo", "accent": "#2563eb", "note": "short reason in Korean"}. '
        "fx: horizontal focal point 0.0 (left) to 1.0 (right). "
        "fy: vertical focal point 0.0 (top) to 1.0 (bottom). "
        "tpl: 'photo' for wide scenic/dramatic shots, 'polaroid' for cozy/portrait/object/square-friendly shots. "
        "accent: a rich, pleasant 6-digit hex color matching the photo's mood. "
        "note: concise 10-25 char Korean description of what was aligned."
    )
    out = _call_gemini_json(prompt, images=[{"mime_type": mime, "data": b64}], temperature=0.2, timeout_s=14)
    if not isinstance(out, dict):
        return jsonify({"ok": True, "frame": {"fx": 0.5, "fy": 0.42, "tpl": "photo", "accent": "#2563eb", "note": "기본 중앙 구도로 맞췄어요"}, "fallback": True})

    def _clamp01(v, default):
        try:
            f = float(v)
            if f != f:
                return default
            return max(0.05, min(0.95, round(f, 3)))
        except Exception:
            return default

    fx = _clamp01(out.get("fx"), 0.5)
    fy = _clamp01(out.get("fy"), 0.42)
    tpl = out.get("tpl") if out.get("tpl") in ("photo", "polaroid") else "photo"
    accent = str(out.get("accent", "#2563eb")).strip()
    if not re.match(r"^#[0-9a-fA-F]{6}$", accent):
        accent = "#2563eb"
    note = str(out.get("note", "AI가 사진 구도를 맞췄어요")).strip()[:40]
    return jsonify({"ok": True, "frame": {"fx": fx, "fy": fy, "tpl": tpl, "accent": accent, "note": note}})


@app.post("/api/ai/translate")
def ai_translate():
    if not _rate_ok("ai_translate", 40, 60):
        return jsonify({"ok": False, "error": "rate_limit"}), 429
    body = request.get_json(silent=True) or {}
    text = str(body.get("text", "")).strip()[:500]
    mission_title = str(body.get("missionTitle", "")).strip()[:120]
    target_lang = str(body.get("lang", "ko")).strip().lower()
    lang_names = {"ko": "Korean", "en": "English", "ja": "Japanese", "zh": "Simplified Chinese"}
    if target_lang not in lang_names:
        target_lang = "ko"
    if not text and not mission_title:
        return jsonify({"ok": False, "error": "empty"}), 400
    if not GEMINI_API_KEY:
        return jsonify({"ok": False, "error": "no_key"}), 503
    prompt = (
        f"Translate the JSON fields naturally into {lang_names[target_lang]}. "
        "Keep tone warm, casual, and concise. Return ONLY valid JSON with keys \"missionTitle\" and \"text\".\n"
        + json.dumps({"missionTitle": mission_title, "text": text}, ensure_ascii=False)
    )
    try:
        data = _call_gemini_json(prompt, temperature=0.1, timeout_s=15)
        if not isinstance(data, dict):
            raise ValueError("bad_translate_output")
        return jsonify({
            "ok": True,
            "missionTitle": str(data.get("missionTitle", mission_title)).strip(),
            "text": str(data.get("text", text)).strip(),
        })
    except Exception as e:
        print(f"[ai_translate] error: {type(e).__name__}: {e}", flush=True)
        return jsonify({"ok": False, "error": "ai_unavailable"}), 502


@app.errorhandler(413)
def _err_too_large(_e):
    return jsonify({"ok": False, "error": "파일 크기가 너무 커요. (최대 8MB)"}), 413


@app.errorhandler(404)
def _err_not_found(_e):
    return jsonify({"ok": False, "error": "not_found"}), 404


@app.errorhandler(500)
def _err_internal(_e):
    return jsonify({"ok": False, "error": "server_error"}), 500


@app.get("/api/load")
def load():
    return jsonify(build_snapshot(None))


@app.get("/api/feed")
def feed():
    uid = current_uid(None)
    return jsonify(build_snapshot(uid))


@app.post("/api/posts")
def create_post():
    init_db()
    uid, auth_err = require_member()
    if auth_err:
        return auth_err
    body = request.get_json(silent=True) or {}
    author = str(body.get("author", "")).strip()[:20] or "참여자"
    cat = str(body.get("cat", "outdoor")).strip()[:20]
    tier = str(body.get("tier", "normal")).strip()
    if tier not in ("easy", "normal", "hard", "legend"):
        tier = "normal"
    title = str(body.get("missionTitle", "")).strip()[:80]
    caption = str(body.get("caption", "")).strip()[:300]
    score = max(0, min(100, int(body.get("score", 85))))
    cert_tpl = re.sub(r"[^a-zA-Z0-9_]", "", str(body.get("tpl", "") or "").strip())[:24] or "sky"
    if not title:
        return jsonify({"ok": False, "error": "미션 제목을 입력해 주세요."}), 400
    err = check_safety_ai(author, title, caption)
    if err:
        return jsonify({"ok": False, "error": err}), 400
    pid = f"p_{int(time.time() * 1000)}_{uid[-4:]}"
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO posts
               (id, user_id, author, cat, tier, mission_title, score, caption, label_time, clap, fire, spark, created_at, cert_tpl)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (pid, uid, author, cat, tier, title, score, caption, "방금 전", 0, 0, 0, int(time.time()), cert_tpl),
        )
        conn.commit()
    return jsonify({"ok": True, "id": pid, **build_snapshot(uid)})


@app.route("/api/posts/<post_id>", methods=["DELETE"])
@app.post("/api/posts/<post_id>/delete")
def delete_post(post_id):
    init_db()
    uid, auth_err = require_member()
    if auth_err:
        return auth_err
    with get_conn() as conn:
        row = conn.execute("SELECT id, user_id FROM posts WHERE id=?", (post_id,)).fetchone()
        if not row:
            return jsonify({"ok": False, "error": "게시물을 찾을 수 없어요."}), 404
        if row["user_id"] != uid:
            return jsonify({"ok": False, "error": "내가 올린 게시물만 삭제할 수 있어요."}), 403
        conn.execute("DELETE FROM comments WHERE post_id=?", (post_id,))
        conn.execute("DELETE FROM post_reactions WHERE post_id=?", (post_id,))
        conn.execute("DELETE FROM reports WHERE target_type='post' AND target_id=?", (post_id,))
        conn.execute("DELETE FROM posts WHERE id=?", (post_id,))
        conn.commit()
    return jsonify({"ok": True, "deletedId": post_id, **build_snapshot(uid)})


@app.post("/api/posts/<post_id>/react")
def react_post(post_id):
    init_db()
    uid = current_uid()
    body = request.get_json(silent=True) or {}
    kind = str(body.get("kind", "")).strip()
    if kind not in ("clap", "fire", "spark"):
        return jsonify({"ok": False, "error": "invalid_kind"}), 400
    with get_conn() as conn:
        post_row = conn.execute("SELECT user_id FROM posts WHERE id=?", (post_id,)).fetchone()
        if not post_row:
            return jsonify({"ok": False, "error": "not_found"}), 404
        if post_row["user_id"] == uid:
            return jsonify({"ok": False, "error": "내 글에는 공감할 수 없어요."}), 403
        exists = conn.execute(
            "SELECT 1 FROM post_reactions WHERE post_id=? AND user_id=? AND kind=?",
            (post_id, uid, kind),
        ).fetchone()
        if exists:
            conn.execute(
                "DELETE FROM post_reactions WHERE post_id=? AND user_id=? AND kind=?",
                (post_id, uid, kind),
            )
            conn.execute(
                f"UPDATE posts SET {kind} = MAX(0, {kind} - 1) WHERE id=?",
                (post_id,),
            )
        else:
            conn.execute(
                "INSERT INTO post_reactions (post_id, user_id, kind) VALUES (?,?,?)",
                (post_id, uid, kind),
            )
            conn.execute(
                f"UPDATE posts SET {kind} = {kind} + 1 WHERE id=?",
                (post_id,),
            )
        conn.commit()
    _clear_snap_cache()
    return jsonify({"ok": True, **build_snapshot(uid)})


@app.post("/api/comments/<comment_id>/delete")
def delete_comment(comment_id):
    init_db()
    uid, err = require_member()
    if err:
        return err
    with get_conn() as conn:
        acc = conn.execute("SELECT display_name FROM accounts WHERE user_id=?", (uid,)).fetchone()
        my_name = acc["display_name"] if acc else None
        row = conn.execute("SELECT who FROM comments WHERE id=?", (comment_id,)).fetchone()
        if not row:
            return jsonify({"ok": False, "error": "not_found"}), 404
        if not my_name or row["who"] != my_name:
            return jsonify({"ok": False, "error": "forbidden"}), 403
        conn.execute("DELETE FROM comments WHERE id=?", (comment_id,))
        conn.commit()
    _clear_snap_cache()
    return jsonify({"ok": True, **build_snapshot(uid)})


ALLOWED_BANNER_COLORS = {
    "#2563eb", "#7c3aed", "#0d9488", "#db2777",
    "#d97706", "#1e293b", "#0284c7", "#059669",
}


@app.post("/api/profile")
def save_profile():
    init_db()
    uid, err = require_member()
    if err:
        return err
    if not _rate_ok("profile_update", 25, 60):
        return jsonify({"ok": False, "error": "rate_limit"}), 429
    body = request.get_json(silent=True) or {}
    bio = str(body.get("bio", "")).strip()[:140]
    if bio:
        reason = check_safety(bio)
        if reason:
            return jsonify({"ok": False, "error": reason}), 400
    banner = str(body.get("bannerColor", "#2563eb")).strip().lower()
    if banner not in ALLOWED_BANNER_COLORS:
        banner = "#2563eb"
    avatar = str(body.get("avatarUrl", "")).strip()
    if avatar:
        valid_mime = (
            avatar.startswith("data:image/jpeg;base64,")
            or avatar.startswith("data:image/png;base64,")
            or avatar.startswith("data:image/webp;base64,")
        )
        if not valid_mime or len(avatar) > 95000:
            return jsonify({"ok": False, "error": "이미지 형식이나 크기를 확인해 주세요."}), 400
    raw_badges = body.get("badges", [])
    clean_badges = []
    if isinstance(raw_badges, list):
        for b in raw_badges[:30]:
            bs = str(b).strip()
            if re.match(r"^[a-zA-Z0-9_]{1,24}$", bs):
                clean_badges.append(bs)
    with get_conn() as conn:
        acc = conn.execute("SELECT display_name FROM accounts WHERE user_id=?", (uid,)).fetchone()
        display_name = (acc["display_name"] if acc else str(body.get("name", "")).strip()[:20]) or "참여자"
        now_ts = int(time.time())
        conn.execute(
            """INSERT INTO user_profiles (user_id, display_name, bio, banner_color, avatar_url, badges_json, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(user_id) DO UPDATE SET
                 display_name=excluded.display_name,
                 bio=excluded.bio,
                 banner_color=excluded.banner_color,
                 avatar_url=excluded.avatar_url,
                 badges_json=excluded.badges_json,
                 updated_at=excluded.updated_at""",
            (uid, display_name, bio, banner, avatar, json.dumps(clean_badges), now_ts),
        )
        conn.commit()
    _clear_snap_cache()
    # STRICT PRIVACY: never return age, username, password_hash, user_id, or sessions
    return jsonify({
        "ok": True,
        "profile": {
            "name": display_name,
            "bio": bio,
            "bannerColor": banner,
            "avatarUrl": avatar,
            "badges": clean_badges,
        },
    })


@app.get("/api/profile/liked")
def get_liked_profiles():
    init_db()
    uid, err = require_member()
    if err:
        return err
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT target_name, created_at FROM profile_likes WHERE liker_id = ? ORDER BY created_at DESC LIMIT 100",
            (uid,),
        ).fetchall()
        out = []
        for r in rows:
            tname = r["target_name"]
            prof = conn.execute(
                "SELECT bio, banner_color, avatar_url FROM user_profiles WHERE display_name = ? LIMIT 1",
                (tname,),
            ).fetchone()
            ldr = conn.execute(
                "SELECT xp FROM leaders WHERE name = ? ORDER BY xp DESC LIMIT 1",
                (tname,),
            ).fetchone()
            cnt_row = conn.execute(
                "SELECT COUNT(*) AS c FROM profile_likes WHERE target_name = ?",
                (tname,),
            ).fetchone()
            out.append({
                "name": tname,
                "bio": (prof["bio"] if prof else "") or "",
                "bannerColor": (prof["banner_color"] if prof else "#2563eb") or "#2563eb",
                "avatarUrl": (prof["avatar_url"] if prof else "") or "",
                "xp": int(ldr["xp"]) if ldr else 0,
                "likesCount": int(cnt_row["c"] if cnt_row else 0),
            })
    return jsonify({"ok": True, "profiles": out})


@app.post("/api/profile/<path:name>/like")
def toggle_profile_like(name):
    init_db()
    uid, err = require_member()
    if err:
        return err
    if not _rate_ok("profile_like", 60, 60):
        return jsonify({"ok": False, "error": "rate_limit"}), 429
    target = str(name or "").strip()[:40]
    if not target:
        return jsonify({"ok": False, "error": "invalid_name"}), 400
    with get_conn() as conn:
        exists = conn.execute(
            "SELECT 1 FROM profile_likes WHERE liker_id=? AND target_name=?",
            (uid, target),
        ).fetchone()
        if exists:
            conn.execute(
                "DELETE FROM profile_likes WHERE liker_id=? AND target_name=?",
                (uid, target),
            )
            liked = False
        else:
            conn.execute(
                "INSERT INTO profile_likes (liker_id, target_name, created_at) VALUES (?, ?, ?)",
                (uid, target, int(time.time())),
            )
            liked = True
        cnt_row = conn.execute(
            "SELECT COUNT(*) AS c FROM profile_likes WHERE target_name=?",
            (target,),
        ).fetchone()
        conn.commit()
    return jsonify({"ok": True, "liked": liked, "likesCount": int(cnt_row["c"] if cnt_row else 0)})


@app.get("/api/profile/<path:name>")
def get_public_profile(name):
    init_db()
    if not _rate_ok("profile_view", 80, 60):
        return jsonify({"ok": False, "error": "rate_limit"}), 429
    target = str(name or "").strip()[:40]
    if not target:
        return jsonify({"ok": False, "error": "invalid_name"}), 400
    viewer_uid = current_uid(None)
    with get_conn() as conn:
        hide_posts = hidden_ids(conn, "post")
        like_cnt_row = conn.execute(
            "SELECT COUNT(*) AS c FROM profile_likes WHERE target_name = ?",
            (target,),
        ).fetchone()
        likes_count = int(like_cnt_row["c"] if like_cnt_row else 0)
        liked_by_me = False
        if viewer_uid:
            liked_by_me = bool(conn.execute(
                "SELECT 1 FROM profile_likes WHERE liker_id = ? AND target_name = ?",
                (viewer_uid, target),
            ).fetchone())
        prof = conn.execute(
            "SELECT display_name, bio, banner_color, avatar_url, badges_json FROM user_profiles WHERE display_name = ? LIMIT 1",
            (target,),
        ).fetchone()
        ldr = conn.execute(
            "SELECT xp FROM leaders WHERE name = ? ORDER BY xp DESC LIMIT 1",
            (target,),
        ).fetchone()
        p_rows = conn.execute(
            "SELECT id, cat, tier, mission_title, score, caption, clap, fire, spark, created_at FROM posts WHERE author = ? ORDER BY created_at DESC LIMIT 30",
            (target,),
        ).fetchall()
    bio = (prof["bio"] if prof else "") or ""
    banner = (prof["banner_color"] if prof else "#2563eb") or "#2563eb"
    avatar = (prof["avatar_url"] if prof else "") or ""
    try:
        badges = json.loads(prof["badges_json"]) if prof and prof["badges_json"] else []
        if not isinstance(badges, list):
            badges = []
    except Exception:
        badges = []
    xp = int(ldr["xp"]) if ldr else 0
    posts_out = []
    certs_out = []
    for r in p_rows:
        if r["id"] in hide_posts:
            continue
        posts_out.append({
            "id": r["id"],
            "cat": r["cat"],
            "tier": r["tier"],
            "missionTitle": r["mission_title"],
            "score": int(r["score"] or 0),
            "certTpl": (r["cert_tpl"] if "cert_tpl" in r.keys() else "") or "sky",
            "caption": r["caption"] or "",
            "clap": int(r["clap"] or 0),
            "fire": int(r["fire"] or 0),
            "spark": int(r["spark"] or 0),
            "createdAt": int(r["created_at"] or 0),
        })
        certs_out.append({
            "missionTitle": r["mission_title"],
            "tier": r["tier"],
            "score": int(r["score"] or 0),
            "cat": r["cat"],
            "createdAt": int(r["created_at"] or 0),
        })
    # STRICT PRIVACY ALLOW-LIST: age, birthday, email, username, password_hash, user_id, session are NEVER exposed
    return jsonify({
        "ok": True,
        "profile": {
            "name": target,
            "bio": bio,
            "bannerColor": banner,
            "avatarUrl": avatar,
            "xp": xp,
            "badges": badges[:30],
            "posts": posts_out,
            "certs": certs_out,
            "likesCount": likes_count,
            "likedByMe": liked_by_me,
        },
    })


@app.post("/api/posts/<post_id>/comment")
def comment_post(post_id):
    init_db()
    uid = current_uid()
    body = request.get_json(silent=True) or {}
    who = str(body.get("who", "")).strip()[:20] or "참여자"
    text = str(body.get("text", "")).strip()[:160]
    if not text:
        return jsonify({"ok": False, "error": "내용을 입력해 주세요."}), 400
    err = check_safety_ai(who, text)
    if err:
        return jsonify({"ok": False, "error": err}), 400
    now_ts = int(time.time())
    cid = f"c_{int(time.time() * 1000)}_{uid[-4:]}"
    with get_conn() as conn:
        dup = conn.execute(
            "SELECT 1 FROM comments WHERE post_id=? AND who=? AND text=? AND created_at >= ? LIMIT 1",
            (post_id, who, text, now_ts - 5),
        ).fetchone()
        if not dup:
            conn.execute(
                "INSERT INTO comments (id, post_id, who, text, created_at) VALUES (?,?,?,?,?)",
                (cid, post_id, who, text, now_ts),
            )
            conn.commit()
    _clear_snap_cache()
    return jsonify({"ok": True, **build_snapshot(uid)})


@app.post("/api/leader")
def update_leader():
    init_db()
    uid = current_uid()
    body = request.get_json(silent=True) or {}
    name = str(body.get("name", "")).strip()[:20] or "참여자"
    xp = max(0, int(body.get("xp", 0)))
    err = check_safety(name)
    if err:
        return jsonify({"ok": False, "error": err}), 400
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO leaders (user_id, name, xp) VALUES (?,?,?)
               ON CONFLICT(user_id) DO UPDATE SET name=excluded.name, xp=MAX(leaders.xp, excluded.xp)""",
            (uid, name, xp),
        )
        conn.commit()
    _clear_snap_cache()
    return jsonify({"ok": True, **build_snapshot(uid)})


@app.post("/api/groups")
def create_group():
    init_db()
    uid, auth_err = require_member()
    if auth_err:
        return auth_err
    body = request.get_json(silent=True) or {}
    name = str(body.get("name", "")).strip()[:24]
    tagline = str(body.get("tagline", "")).strip()[:60]
    cat = str(body.get("cat", "outdoor")).strip()[:20]
    owner_name = str(body.get("ownerName", "")).strip()[:20] or "참여자"
    if len(name) < 2:
        return jsonify({"ok": False, "error": "그룹 이름을 2자 이상 입력해 주세요."}), 400
    err = check_safety_ai(name, tagline, owner_name)
    if err:
        return jsonify({"ok": False, "error": err}), 400
    gid = f"g_{int(time.time() * 1000)}_{uid[-4:]}"
    now = int(time.time())
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO groups (id, name, tagline, cat, owner_id, owner_name, xp, created_at) VALUES (?,?,?,?,?,?,?,?)",
            (gid, name, tagline or "함께 하루를 챙기는 모임", cat, uid, owner_name, 0, now),
        )
        conn.execute(
            "INSERT OR IGNORE INTO group_members (group_id, user_id, name, joined_at) VALUES (?,?,?,?)",
            (gid, uid, owner_name, now),
        )
        conn.commit()
    return jsonify({"ok": True, "id": gid, **build_snapshot(uid)})


@app.post("/api/groups/<group_id>/join")
def toggle_join(group_id):
    init_db()
    uid, auth_err = require_member()
    if auth_err:
        return auth_err
    body = request.get_json(silent=True) or {}
    name = str(body.get("name", "")).strip()[:20] or "참여자"
    with get_conn() as conn:
        exists = conn.execute(
            "SELECT 1 FROM group_members WHERE group_id=? AND user_id=?",
            (group_id, uid),
        ).fetchone()
        if exists:
            conn.execute(
                "DELETE FROM group_members WHERE group_id=? AND user_id=?",
                (group_id, uid),
            )
        else:
            conn.execute(
                "INSERT INTO group_members (group_id, user_id, name, joined_at) VALUES (?,?,?,?)",
                (group_id, uid, name, int(time.time())),
            )
        conn.commit()
    _clear_snap_cache()
    return jsonify({"ok": True, **build_snapshot(uid)})


@app.post("/api/groups/<group_id>/messages")
def group_message(group_id):
    init_db()
    uid, auth_err = require_member()
    if auth_err:
        return auth_err
    body = request.get_json(silent=True) or {}
    author = str(body.get("author", "")).strip()[:20] or "참여자"
    text = str(body.get("body", "")).strip()[:160]
    if not text:
        return jsonify({"ok": False, "error": "메시지를 입력해 주세요."}), 400
    err = check_safety_ai(author, text)
    if err:
        return jsonify({"ok": False, "error": err}), 400
    mid = f"gm_{int(time.time() * 1000)}_{uid[-4:]}"
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO group_messages (id, group_id, user_id, author, body, created_at) VALUES (?,?,?,?,?,?)",
            (mid, group_id, uid, author, text, int(time.time())),
        )
        conn.execute("UPDATE groups SET xp = xp + 5 WHERE id=?", (group_id,))
        conn.commit()
    _clear_snap_cache()
    return jsonify({"ok": True, **build_snapshot(uid)})


@app.post("/api/groups/<group_id>/missions")
def add_group_mission(group_id):
    init_db()
    uid, auth_err = require_member()
    if auth_err:
        return auth_err
    body = request.get_json(silent=True) or {}
    title = str(body.get("title", "")).strip()[:60]
    goal = max(2, min(100, int(body.get("goal", 10))))
    who = str(body.get("createdBy", "")).strip()[:20] or "참여자"
    if len(title) < 2:
        return jsonify({"ok": False, "error": "미션 제목을 2자 이상 입력해 주세요."}), 400
    err = check_safety(title) or check_safety(who)
    if err:
        return jsonify({"ok": False, "error": err}), 400
    mid = f"gms_{int(time.time() * 1000)}_{uid[-4:]}"
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO group_missions (id, group_id, title, goal, progress, created_by, created_at) VALUES (?,?,?,?,?,?,?)",
            (mid, group_id, title, goal, 0, who, int(time.time())),
        )
        conn.commit()
    _clear_snap_cache()
    return jsonify({"ok": True, **build_snapshot(uid)})


@app.post("/api/groups/<group_id>/missions/<mission_id>/check")
def check_group_mission(group_id, mission_id):
    init_db()
    uid, auth_err = require_member()
    if auth_err:
        return auth_err
    with get_conn() as conn:
        conn.execute(
            "UPDATE group_missions SET progress = MIN(goal, progress + 1) WHERE id=? AND group_id=?",
            (mission_id, group_id),
        )
        conn.execute("UPDATE groups SET xp = xp + 50 WHERE id=?", (group_id,))
        conn.commit()
    _clear_snap_cache()
    return jsonify({"ok": True, **build_snapshot(uid)})


@app.post("/api/rename")
def rename_user():
    init_db()
    uid, auth_err = require_member()
    if auth_err:
        return auth_err
    body = request.get_json(silent=True) or {}
    old_name = str(body.get("oldName", "")).strip()[:20]
    new_name = str(body.get("newName", "")).strip()[:20]
    if not new_name:
        return jsonify({"ok": False, "error": "새 닉네임을 입력해 주세요."}), 400
    err = check_safety(new_name)
    if err:
        return jsonify({"ok": False, "error": err}), 400
    with get_conn() as conn:
        conn.execute("UPDATE posts SET author=? WHERE user_id=?", (new_name, uid))
        conn.execute("UPDATE leaders SET name=? WHERE user_id=?", (new_name, uid))
        conn.execute("UPDATE groups SET owner_name=? WHERE owner_id=?", (new_name, uid))
        conn.execute("UPDATE group_members SET name=? WHERE user_id=?", (new_name, uid))
        conn.execute("UPDATE group_messages SET author=? WHERE user_id=?", (new_name, uid))
        if old_name:
            conn.execute("UPDATE comments SET who=? WHERE who=?", (new_name, old_name))
            conn.execute("UPDATE group_missions SET created_by=? WHERE created_by=?", (new_name, old_name))
        conn.commit()
    _clear_snap_cache()
    return jsonify({"ok": True, **build_snapshot(uid)})


@app.post("/api/report")
def report_item():
    init_db()
    uid, auth_err = require_member()
    if auth_err:
        return auth_err
    body = request.get_json(silent=True) or {}
    ttype = str(body.get("targetType", "")).strip()
    tid = str(body.get("targetId", "")).strip()
    reason = str(body.get("reason", "부적절한 내용")).strip()[:60]
    detail = str(body.get("detail", "")).strip()[:160]
    full_reason = f"{reason}: {detail}" if detail else reason
    if ttype not in ("post", "gmsg") or not tid:
        return jsonify({"ok": False, "error": "잘못된 요청이에요."}), 400

    # Fetch target content so AI can verify report vs actual text immediately
    content_text = ""
    with get_conn() as conn:
        if ttype == "post":
            prow = conn.execute("SELECT author, mission_title, caption FROM posts WHERE id=?", (tid,)).fetchone()
            if not prow:
                return jsonify({"ok": False, "error": "이미 삭제되었거나 없는 게시물이에요."}), 404
            content_text = f"작성자: {prow['author']} / 미션: {prow['mission_title']} / 본문: {prow['caption']}"
        else:
            mrow = conn.execute("SELECT author, body FROM group_messages WHERE id=?", (tid,)).fetchone()
            if not mrow:
                return jsonify({"ok": False, "error": "이미 삭제되었거나 없는 메시지이에요."}), 404
            content_text = f"작성자: {mrow['author']} / 내용: {mrow['body']}"

        rid = f"rp_{int(time.time() * 1000)}_{uid[-4:]}"
        conn.execute(
            "INSERT OR IGNORE INTO reports (id, target_type, target_id, reporter_id, reason, created_at) VALUES (?,?,?,?,?,?)",
            (rid, ttype, tid, uid, full_reason[:200], int(time.time())),
        )
        conn.commit()

    review = _ai_review_report(ttype, content_text, full_reason)
    removed = False
    if review["verdict"] == "remove":
        with get_conn() as conn:
            if ttype == "post":
                conn.execute("DELETE FROM comments WHERE post_id=?", (tid,))
                conn.execute("DELETE FROM post_reactions WHERE post_id=?", (tid,))
                conn.execute("DELETE FROM posts WHERE id=?", (tid,))
            else:
                conn.execute("DELETE FROM group_messages WHERE id=?", (tid,))
            conn.commit()
        removed = True
    elif review["verdict"] == "keep":
        # Avoid letting false reports auto-hide harmless content by clearing this report row
        with get_conn() as conn:
            conn.execute("DELETE FROM reports WHERE id=?", (rid,))
            conn.commit()

    _clear_snap_cache()
    return jsonify({
        "ok": True,
        "aiVerdict": review["verdict"],
        "aiRemoved": removed,
        "aiExplanation": review["explanation"],
        "aiConfidence": review["confidence"],
        **build_snapshot(uid),
    })
