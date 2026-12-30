import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.request
from flask import Flask, jsonify, request, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

_RATE_BUCKETS = {}
_PG_TLS = threading.local()
_SNAP_CACHE = {}  # key -> (ts, payload)
_SNAP_TTL = 15.0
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
    return resp

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", ".")
DB_PATH = os.path.join(DATA_DIR, "haru_quest.db")
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip()
GEMINI_MODELS = [m.strip() for m in os.environ.get(
    "GEMINI_MODEL", "gemini-3.5-flash-lite,gemini-3.1-flash-lite"
).split(",") if m.strip()]
USE_PG = bool(DATABASE_URL and DATABASE_URL.startswith(("postgres://", "postgresql://")))

if USE_PG:
    import psycopg2
    import psycopg2.extras
    PG_INTEGRITY = psycopg2.IntegrityError
else:
    PG_INTEGRITY = sqlite3.IntegrityError

_DB_INIT_DONE = False


@app.get("/")
def serve_index():
    return send_from_directory(BASE_DIR, "index.html")

BLOCKED_WORDS = (
    "씨발", "시발", "병신", "ㅂㅅ", "ㅅㅂ", "존나", "ㅈㄴ", "개새", "새끼", "꺼져", "죽어",
    "자살", "자해", "섹스", "야동", "성인", "조건만남", "번개", "술친구", "담배", "마약",
    "카톡", "카카오톡", "오픈채팅", "옵챗", "디엠", "DM", "dm", "인스타", "라인", "텔레그램",
    "연락처", "전화번호", "번호줘", "번호 좀", "주소", "계좌", "송금", "돈 빌려", "알몸", "사진 팔"
)
PHONE_RE = re.compile(r"01[016789][-\s]?\d{3,4}[-\s]?\d{4}")
LINK_RE = re.compile(r"(https?://|www\.|\.com\b|\.kr\b|\.net\b|t\.me/|open\.kakao)", re.I)
AT_RE = re.compile(r"@[A-Za-z0-9._]{3,}")


def check_safety(text: str):
    if not text:
        return None
    low = text.lower()
    if PHONE_RE.search(text) or LINK_RE.search(text) or AT_RE.search(text):
        return "모두가 안전하게 쓸 수 있도록 연락처, 아이디, 외부 링크는 올릴 수 없어요."
    for w in BLOCKED_WORDS:
        if w.lower() in low:
            return "모두가 편안하게 쓸 수 있도록 개인 연락·부적절한 표현은 올릴 수 없어요."
    return None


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
                created_at INTEGER NOT NULL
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

        cmt_map = {}
        for c in cmt_rows:
            cmt_map.setdefault(c["post_id"], []).append(
                {"id": c["id"], "who": c["who"], "text": c["text"]}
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
                    "isMine": bool(current_user and p["user_id"] == current_user),
                    "cat": p["cat"],
                    "tier": p["tier"],
                    "missionTitle": p["mission_title"],
                    "score": p["score"],
                    "caption": p["caption"],
                    "time": p["label_time"],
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


def _call_gemini_json(prompt_text):
    if not GEMINI_API_KEY:
        return None
    payload = {
        "contents": [{"parts": [{"text": prompt_text}]}],
        "generationConfig": {"temperature": 0.7, "responseMimeType": "application/json"}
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
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            txt = data["candidates"][0]["content"]["parts"][0]["text"]
            return json.loads(txt)
        except Exception as e:
            last_err = e
    raise last_err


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
    exclude = [str(x)[:50] for x in (body.get("exclude") or [])][:20]
    extra_line = f"\n직접 입력한 관심 주제(꼭 반영하세요!): {custom_topic}" if custom_topic else ""
    age_line = (
        f"\n대상: {age}세 학생 (학습·일상·취미 중심. 특히 '공부' 카테고리일 때는 과목/단원 복습·단어 외우기 같은 실제 학생 공부 미션만 제안하고, 다른 엉뚱한 내용은 섞지 마세요.)"
        if is_student else
        ("\n대상: 성인 (초·중·고 학교 공부·교과서·내신 미션은 절대 넣지 마세요. 단, 사용자가 직접 자격증·어학·시험 공부를 적었거나 '공부' 분야를 골랐다면 그 성인 자격증·학습 목표에 딱 맞는 공부 미션을 제안하고, 그 외에는 성인 일상에 도움이 되는 취미·산책·정리·휴식·창작 미션을 제안하세요.)" if age is not None else "")
    )
    prompt = (
        f"안전하게 실천할 수 있고, 재미있고 실제로 삶에 도움이 되는 하루 미션 1개를 만들어 주세요.\n"
        f"안전 규칙(필수): 밤·새벽 외출, 낯선 골목·멀리 이동, 모르는 사람에게 말 걸기, 불·칼·가위 등 위험한 도구, 높은 곳·차도·운동 위험, 술·담배·돈 쓰기, 신체에 무리가 가는 도전은 절대 금지합니다.{age_line}\n"
        f"관심 분야: {', '.join(str(c) for c in cats)}{extra_line}\n선호 시간: {time_pref}\n"
        f"다음 미션과 겹치지 않게 만드세요: {', '.join(exclude) or '없음'}\n"
        f"반드시 JSON 객체 하나만 반환하세요: "
        f'{{"title":"미션 제목(20자 내외)","desc":"한 줄 설명(40자 내외)","cat":"outdoor|creative|music|photo|cafe|study|social|room 중 하나","tier":"easy|normal|hard|legend 중 하나","time":"예: 15분","mins":15}}\n'
        f"AI 티 없이 자연스럽고 담백한 한국어로 작성하세요."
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
    if not title:
        return jsonify({"ok": False, "error": "미션 제목을 입력해 주세요."}), 400
    err = check_safety(author) or check_safety(title) or check_safety(caption)
    if err:
        return jsonify({"ok": False, "error": err}), 400
    pid = f"p_{int(time.time() * 1000)}_{uid[-4:]}"
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO posts
               (id, user_id, author, cat, tier, mission_title, score, caption, label_time, clap, fire, spark, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (pid, uid, author, cat, tier, title, score, caption, "방금 전", 0, 0, 0, int(time.time())),
        )
        conn.commit()
    return jsonify({"ok": True, "id": pid, **build_snapshot(uid)})


@app.post("/api/posts/<post_id>/react")
def react_post(post_id):
    init_db()
    uid = current_uid()
    body = request.get_json(silent=True) or {}
    kind = str(body.get("kind", "")).strip()
    if kind not in ("clap", "fire", "spark"):
        return jsonify({"ok": False, "error": "invalid_kind"}), 400
    with get_conn() as conn:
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
    return jsonify({"ok": True, **build_snapshot(uid)})


@app.post("/api/posts/<post_id>/comment")
def comment_post(post_id):
    init_db()
    uid = current_uid()
    body = request.get_json(silent=True) or {}
    who = str(body.get("who", "")).strip()[:20] or "참여자"
    text = str(body.get("text", "")).strip()[:160]
    if not text:
        return jsonify({"ok": False, "error": "내용을 입력해 주세요."}), 400
    err = check_safety(who) or check_safety(text)
    if err:
        return jsonify({"ok": False, "error": err}), 400
    cid = f"c_{int(time.time() * 1000)}_{uid[-4:]}"
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO comments (id, post_id, who, text, created_at) VALUES (?,?,?,?,?)",
            (cid, post_id, who, text, int(time.time())),
        )
        conn.commit()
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
    err = check_safety(name) or check_safety(tagline) or check_safety(owner_name)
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
    err = check_safety(author) or check_safety(text)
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
    if ttype not in ("post", "gmsg") or not tid:
        return jsonify({"ok": False, "error": "잘못된 요청이에요."}), 400
    rid = f"rp_{int(time.time() * 1000)}_{uid[-4:]}"
    with get_conn() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO reports (id, target_type, target_id, reporter_id, reason, created_at) VALUES (?,?,?,?,?,?)",
            (rid, ttype, tid, uid, reason, int(time.time())),
        )
        conn.commit()
    return jsonify({"ok": True, **build_snapshot(uid)})
