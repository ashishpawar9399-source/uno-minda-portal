import json
import os
import sqlite3
import uuid
from datetime import datetime
from functools import wraps
from pathlib import Path
from flask import Flask, jsonify, render_template, request, send_from_directory, session
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", BASE_DIR / "data"))
UPLOAD_DIR = DATA_DIR / "uploads"
LOGIN_REPORTS_DIR = DATA_DIR / "login_reports"
DB_PATH = DATA_DIR / "portal.db"

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
LOGIN_REPORTS_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_EXT = {"png", "jpg", "jpeg", "webp", "svg"}

app = Flask(__name__, template_folder=str(BASE_DIR / "templates"))
app.secret_key = os.environ.get("SECRET_KEY", "change-this-in-production-key")
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXT


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS branding (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            company_name TEXT NOT NULL,
            tagline TEXT NOT NULL,
            logo_url TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            role TEXT NOT NULL,
            display_name TEXT NOT NULL,
            password_hash TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS lines_tbl (
            id TEXT PRIMARY KEY,
            code TEXT NOT NULL,
            name TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS stations_tbl (
            id TEXT PRIMARY KEY,
            line_id TEXT NOT NULL,
            num TEXT NOT NULL,
            name TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS questions_tbl (
            id TEXT PRIMARY KEY,
            station_id TEXT NOT NULL,
            text TEXT NOT NULL,
            img_url TEXT NOT NULL DEFAULT '',
            opts_json TEXT NOT NULL,
            ans INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS matrix_tbl (
            operator_id TEXT NOT NULL,
            station_id TEXT NOT NULL,
            level TEXT NOT NULL,
            PRIMARY KEY (operator_id, station_id)
        );
        CREATE TABLE IF NOT EXISTS results_tbl (
            id TEXT PRIMARY KEY,
            emp_id TEXT NOT NULL,
            op_username TEXT NOT NULL,
            op_name TEXT NOT NULL,
            station_name TEXT NOT NULL,
            pct INTEGER NOT NULL,
            level TEXT NOT NULL,
            created_at TEXT NOT NULL,
            review_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS login_logs_tbl (
            log_id TEXT PRIMARY KEY,
            role TEXT NOT NULL,
            username TEXT NOT NULL,
            emp_id TEXT NOT NULL,
            date_str TEXT NOT NULL,
            login_time TEXT NOT NULL,
            logout_time TEXT NOT NULL DEFAULT '',
            report_file TEXT NOT NULL
        );
        """
    )

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cur.execute(
        """
        INSERT OR IGNORE INTO branding (id, company_name, tagline, logo_url, updated_at)
        VALUES (1, 'UNO MINDA', 'Skill Evaluation & Matrix Portal', '', ?)
        """,
        (now,),
    )

    default_users = [
        ("admin", "admin", "Administrator", generate_password_hash("admin")),
        ("OP1", "operator", "Operator One", generate_password_hash("1234")),
        ("OP2", "operator", "Operator Two", generate_password_hash("1234")),
    ]
    for u, r, dn, ph in default_users:
        cur.execute(
            "INSERT OR IGNORE INTO users (username, role, display_name, password_hash) VALUES (?, ?, ?, ?)",
            (u, r, dn, ph),
        )

    cur.execute("INSERT OR IGNORE INTO lines_tbl (id, code, name) VALUES ('L1', 'L-01', 'Assembly Line 1')")
    cur.execute("INSERT OR IGNORE INTO stations_tbl (id, line_id, num, name) VALUES ('S1', 'L1', 'ST-1', 'Sub-Assembly')")
    cur.execute("INSERT OR IGNORE INTO stations_tbl (id, line_id, num, name) VALUES ('S2', 'L1', 'ST-2', 'Quality Check')")
    cur.execute(
        """
        INSERT OR IGNORE INTO questions_tbl (id, station_id, text, img_url, opts_json, ans)
        VALUES ('Q1', 'S1', 'Standard safety check before starting?', '', ?, 0)
        """,
        (json.dumps(["Yes, always check", "Skip", "Later", "None"]),),
    )
    cur.execute("INSERT OR IGNORE INTO matrix_tbl VALUES ('OP1', 'S1', 'L3')")
    cur.execute("INSERT OR IGNORE INTO matrix_tbl VALUES ('OP1', 'S2', 'L2')")
    cur.execute("INSERT OR IGNORE INTO matrix_tbl VALUES ('OP2', 'S1', 'L2')")
    cur.execute("INSERT OR IGNORE INTO matrix_tbl VALUES ('OP2', 'S2', 'L1')")

    conn.commit()
    conn.close()


init_db()


def login_required(role=None):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = session.get("user")
            if not user:
                return jsonify({"error": "Unauthorized"}), 401
            if role and user.get("role") != role:
                return jsonify({"error": "Forbidden"}), 403
            return fn(*args, **kwargs)
        return wrapper
    return decorator


@app.route("/")
def home():
    return render_template("index.html")


@app.get("/uploads/<path:filename>")
def uploaded_file(filename):
    return send_from_directory(UPLOAD_DIR, filename)


@app.get("/api/branding")
def get_branding():
    conn = get_db()
    row = conn.execute("SELECT company_name, tagline, logo_url, updated_at FROM branding WHERE id = 1").fetchone()
    conn.close()
    return jsonify(dict(row))


@app.post("/api/auth/login")
def auth_login():
    data = request.get_json(force=True) or {}
    role = str(data.get("role", "operator")).strip().lower()
    username = str(data.get("username", "")).strip()
    emp_id = str(data.get("emp_id", "")).strip().upper()
    password = str(data.get("password", ""))

    if not username or not emp_id or not password:
        return jsonify({"error": "Username, Employee ID and Password are required"}), 400

    conn = get_db()
    user = conn.execute(
        "SELECT username, role, display_name, password_hash FROM users WHERE LOWER(username) = LOWER(?) AND role = ?",
        (username, role),
    ).fetchone()
    if not user or not check_password_hash(user["password_hash"], password):
        conn.close()
        return jsonify({"error": "Invalid credentials"}), 401

    now = datetime.now()
    date_str = now.strftime("%Y-%m-%d")
    time_str = now.strftime("%H:%M:%S")
    stamp = now.strftime("%Y%m%d_%H%M%S")
    log_id = f"LOG-{stamp}-{uuid.uuid4().hex[:6]}"
    day_dir = LOGIN_REPORTS_DIR / date_str
    day_dir.mkdir(parents=True, exist_ok=True)
    rel_file = f"{date_str}/{stamp}_{role}_{emp_id}_{user['username']}.txt"
    report_file = f"login_reports/{rel_file}"

    (LOGIN_REPORTS_DIR / rel_file).write_text(
        f"Log ID: {log_id}\nRole: {role}\nUsername: {user['username']}\nEmployee ID: {emp_id}\nDate: {date_str}\nLogin Time: {time_str}\nLogout Time: Active\n",
        encoding="utf-8",
    )

    conn.execute(
        """
        INSERT INTO login_logs_tbl (log_id, role, username, emp_id, date_str, login_time, logout_time, report_file)
        VALUES (?, ?, ?, ?, ?, ?, '', ?)
        """,
        (log_id, role, user["username"], emp_id, date_str, time_str, report_file),
    )
    conn.commit()
    conn.close()

    session_user = {
        "username": user["username"],
        "role": user["role"],
        "display_name": user["display_name"],
        "emp_id": emp_id,
        "log_id": log_id,
    }
    session["user"] = session_user
    return jsonify({"ok": True, "user": session_user})


@app.post("/api/auth/logout")
def auth_logout():
    user = session.get("user")
    if user:
        time_str = datetime.now().strftime("%H:%M:%S")
        conn = get_db()
        row = conn.execute(
            "SELECT report_file FROM login_logs_tbl WHERE log_id = ?",
            (user.get("log_id", ""),),
        ).fetchone()
        conn.execute(
            "UPDATE login_logs_tbl SET logout_time = ? WHERE log_id = ? AND logout_time = ''",
            (time_str, user.get("log_id", "")),
        )
        conn.commit()
        conn.close()
        if row:
            txt_path = DATA_DIR / row["report_file"]
            if txt_path.exists():
                txt_path.write_text(
                    txt_path.read_text(encoding="utf-8").replace("Logout Time: Active", f"Logout Time: {time_str}"),
                    encoding="utf-8",
                )
    session.pop("user", None)
    return jsonify({"ok": True})


@app.get("/api/auth/me")
def auth_me():
    return jsonify({"user": session.get("user")})


@app.post("/api/admin/branding")
@login_required("admin")
def update_branding():
    company_name = (request.form.get("company_name") or "").strip() or "UNO MINDA"
    tagline = (request.form.get("tagline") or "").strip() or "Skill Evaluation & Matrix Portal"
    logo_url = (request.form.get("logo_url") or "").strip()
    file = request.files.get("logo_file")

    if file and file.filename:
        if not allowed_file(file.filename):
            return jsonify({"error": "Unsupported image format"}), 400
        ext = file.filename.rsplit(".", 1)[1].lower()
        fname = f"logo_{uuid.uuid4().hex[:10]}.{ext}"
        file.save(UPLOAD_DIR / fname)
        logo_url = f"/uploads/{fname}"

    conn = get_db()
    cur_row = conn.execute("SELECT logo_url FROM branding WHERE id = 1").fetchone()
    final_logo = logo_url or (cur_row["logo_url"] if cur_row else "")
    updated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "UPDATE branding SET company_name = ?, tagline = ?, logo_url = ?, updated_at = ? WHERE id = 1",
        (company_name, tagline, final_logo, updated_at),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "company_name": company_name, "tagline": tagline, "logo_url": final_logo, "updated_at": updated_at})


@app.post("/api/admin/change-password")
@login_required("admin")
def change_password():
    data = request.get_json(force=True) or {}
    target_role = str(data.get("target_role", "")).strip().lower()
    target_username = str(data.get("target_username", "")).strip()
    new_password = str(data.get("new_password", ""))

    if len(new_password) < 4:
        return jsonify({"error": "Password must be at least 4 characters"}), 400

    conn = get_db()
    if target_role == "admin":
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE role = 'admin'",
            (generate_password_hash(new_password),),
        )
    else:
        existing = conn.execute("SELECT username FROM users WHERE LOWER(username) = LOWER(?)", (target_username,)).fetchone()
        if existing:
            conn.execute(
                "UPDATE users SET password_hash = ? WHERE username = ?",
                (generate_password_hash(new_password), existing["username"]),
            )
        else:
            display = str(data.get("display_name") or target_username).strip()
            conn.execute(
                "INSERT INTO users (username, role, display_name, password_hash) VALUES (?, 'operator', ?, ?)",
                (target_username, display, generate_password_hash(new_password)),
            )
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.get("/api/portal-data")
@login_required()
def portal_data():
    conn = get_db()
    branding = dict(conn.execute("SELECT company_name, tagline, logo_url, updated_at FROM branding WHERE id = 1").fetchone())
    lines = [dict(r) for r in conn.execute("SELECT id, code, name FROM lines_tbl").fetchall()]
    stations = [dict(r) for r in conn.execute("SELECT id, line_id, num, name FROM stations_tbl").fetchall()]
    operators = [dict(r) for r in conn.execute("SELECT username AS id, display_name AS name FROM users WHERE role = 'operator' ORDER BY username").fetchall()]
    questions = []
    for r in conn.execute("SELECT id, station_id, text, img_url, opts_json, ans FROM questions_tbl").fetchall():
        questions.append({
            "id": r["id"],
            "stationId": r["station_id"],
            "text": r["text"],
            "img": r["img_url"],
            "opts": json.loads(r["opts_json"]),
            "ans": r["ans"],
        })
    matrix = {}
    for r in conn.execute("SELECT operator_id, station_id, level FROM matrix_tbl").fetchall():
        matrix.setdefault(r["operator_id"], {})[r["station_id"]] = r["level"]

    user = session["user"]
    if user["role"] == "admin":
        res_rows = conn.execute("SELECT * FROM results_tbl ORDER BY created_at DESC").fetchall()
        logs = [dict(r) for r in conn.execute("SELECT * FROM login_logs_tbl ORDER BY date_str DESC, login_time DESC LIMIT 200").fetchall()]
    else:
        res_rows = conn.execute("SELECT * FROM results_tbl WHERE op_username = ? ORDER BY created_at DESC", (user["username"],)).fetchall()
        logs = []

    results = []
    for r in res_rows:
        results.append({
            "id": r["id"],
            "empId": r["emp_id"],
            "opName": r["op_name"],
            "stName": r["station_name"],
            "pct": r["pct"],
            "level": r["level"],
            "date": r["created_at"],
            "review": json.loads(r["review_json"]),
        })
    conn.close()
    return jsonify({"branding": branding, "lines": lines, "stations": stations, "operators": operators, "questions": questions, "matrix": matrix, "results": results, "login_logs": logs})


@app.post("/api/admin/lines")
@login_required("admin")
def add_line():
    data = request.get_json(force=True) or {}
    lid = f"L-{uuid.uuid4().hex[:6]}"
    conn = get_db()
    conn.execute("INSERT INTO lines_tbl VALUES (?, ?, ?)", (lid, data["code"].strip(), data["name"].strip()))
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "id": lid})


@app.post("/api/admin/stations")
@login_required("admin")
def add_station():
    data = request.get_json(force=True) or {}
    sid = f"S-{uuid.uuid4().hex[:6]}"
    conn = get_db()
    conn.execute("INSERT INTO stations_tbl VALUES (?, ?, ?, ?)", (sid, data["line_id"], data["num"].strip(), data["name"].strip()))
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "id": sid})


@app.post("/api/admin/questions")
@login_required("admin")
def add_question():
    station_id = (request.form.get("station_id") or "").strip()
    text = (request.form.get("text") or "").strip()
    opts = json.loads(request.form.get("opts_json") or "[]")
    ans = int(request.form.get("ans") or 0)
    img_url = ""
    file = request.files.get("img_file")
    if file and file.filename and allowed_file(file.filename):
        ext = file.filename.rsplit(".", 1)[1].lower()
        fname = f"q_{uuid.uuid4().hex[:10]}.{ext}"
        file.save(UPLOAD_DIR / fname)
        img_url = f"/uploads/{fname}"

    qid = f"Q-{uuid.uuid4().hex[:6]}"
    conn = get_db()
    conn.execute(
        "INSERT INTO questions_tbl VALUES (?, ?, ?, ?, ?, ?)",
        (qid, station_id, text, img_url, json.dumps(opts), ans),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "id": qid, "img": img_url})


@app.post("/api/admin/matrix")
@login_required("admin")
def set_matrix():
    data = request.get_json(force=True) or {}
    conn = get_db()
    conn.execute(
        "INSERT OR REPLACE INTO matrix_tbl (operator_id, station_id, level) VALUES (?, ?, ?)",
        (data["operator_id"], data["station_id"], data["level"]),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.post("/api/quiz/submit")
@login_required()
def submit_quiz():
    user = session["user"]
    data = request.get_json(force=True) or {}
    st_id = data.get("station_id", "")
    answers = data.get("answers", {})

    conn = get_db()
    rows = conn.execute("SELECT * FROM questions_tbl WHERE station_id = ?", (st_id,)).fetchall()
    if not rows:
        rows = conn.execute("SELECT * FROM questions_tbl").fetchall()
    if not rows:
        conn.close()
        return jsonify({"error": "No questions"}), 400

    ok = 0
    review = []
    for r in rows:
        chosen = answers.get(r["id"])
        is_ok = chosen == r["ans"]
        if is_ok:
            ok += 1
        review.append({"text": r["text"], "img": r["img_url"], "isOk": is_ok})

    pct = round((ok / len(rows)) * 100)
    level = "L4" if pct >= 90 else "L3" if pct >= 75 else "L2" if pct >= 60 else "L1"
    st_row = conn.execute("SELECT num, name FROM stations_tbl WHERE id = ?", (st_id,)).fetchone()
    st_name = f"{st_row['num']} {st_row['name']}" if st_row else "Station"

    rep_id = f"R-{uuid.uuid4().hex[:6].upper()}"
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        """
        INSERT INTO results_tbl (id, emp_id, op_username, op_name, station_name, pct, level, created_at, review_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (rep_id, user["emp_id"], user["username"], user["display_name"], st_name, pct, level, created_at, json.dumps(review)),
    )
    if st_id:
        conn.execute(
            "INSERT OR REPLACE INTO matrix_tbl (operator_id, station_id, level) VALUES (?, ?, ?)",
            (user["username"], st_id, level),
        )
    conn.commit()
    conn.close()

    return jsonify({
        "ok": True,
        "report": {
            "id": rep_id,
            "empId": user["emp_id"],
            "opName": user["display_name"],
            "stName": st_name,
            "pct": pct,
            "level": level,
            "date": created_at,
            "review": review,
        },
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
