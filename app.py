import os, csv, io, secrets, time
from datetime import datetime, timezone
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, Response, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
import sqlite3

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DATABASE_PATH", os.path.join(APP_DIR, "objections.db"))
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=1800,
    MAX_CONTENT_LENGTH=64 * 1024,
)

SUBJECTS = ["برمجة حاسوب", "مشاريع", "مجالات مغناطيسية", "معالج دقيق", "إشارات"]
OBJECTION_TYPES = ["درجة الحضور", "درجة السعي", "درجة الكوز", "درجة المد", "درجة الواجب", "درجة التقرير", "درجة السمنر"]
STATUSES = ["جديد", "قيد المراجعة", "مقبول", "مرفوض"]

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as con:
        con.execute("""
        CREATE TABLE IF NOT EXISTS objections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_name TEXT NOT NULL,
            student_number TEXT NOT NULL,
            department TEXT NOT NULL,
            stage TEXT NOT NULL,
            subject TEXT NOT NULL,
            objection_type TEXT NOT NULL,
            recorded_grade TEXT NOT NULL,
            claimed_grade TEXT NOT NULL,
            reason TEXT NOT NULL,
            notes TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'جديد',
            created_at TEXT NOT NULL
        )""")
        con.execute("""
        CREATE TABLE IF NOT EXISTS admin (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            password_hash TEXT NOT NULL
        )""")
        # Set the administrator password only on first run; never overwrite it.
        initial = os.environ.get("ADMIN_PASSWORD")
        row = con.execute("SELECT id FROM admin WHERE id=1").fetchone()
        if not row and initial:
            con.execute("INSERT INTO admin (id, password_hash) VALUES (1, ?)",
                        (generate_password_hash(initial),))

init_db()

# Simple per-IP login throttling; resets after 15 minutes.
_login_attempts = {}
def login_limited(ip):
    now = time.time()
    attempts = [t for t in _login_attempts.get(ip, []) if now - t < 900]
    _login_attempts[ip] = attempts
    return len(attempts) >= 8

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]
app.jinja_env.globals["csrf_token"] = csrf_token

@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")
        if not sent or not expected or not secrets.compare_digest(sent, expected):
            abort(400, "طلب غير صالح. حدّث الصفحة وحاول مجدداً.")

def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return redirect(url_for("admin_login"))
        return fn(*args, **kwargs)
    return wrapped

@app.route("/")
def index():
    return render_template("index.html", subjects=SUBJECTS, types=OBJECTION_TYPES)

@app.route("/submit", methods=["POST"])
def submit():
    fields = {
        "student_name": request.form.get("student_name", "").strip(),
        "student_number": request.form.get("student_number", "").strip(),
        "department": request.form.get("department", "").strip(),
        "stage": request.form.get("stage", "").strip(),
        "subject": request.form.get("subject", "").strip(),
        "objection_type": request.form.get("objection_type", "").strip(),
        "recorded_grade": request.form.get("recorded_grade", "").strip(),
        "claimed_grade": request.form.get("claimed_grade", "").strip(),
        "reason": request.form.get("reason", "").strip(),
        "notes": request.form.get("notes", "").strip(),
    }
    required = ["student_name", "student_number", "department", "stage", "subject",
                "objection_type", "recorded_grade", "claimed_grade", "reason"]
    if any(not fields[k] for k in required):
        flash("يرجى ملء جميع الحقول المطلوبة.", "error")
        return redirect(url_for("index"))
    if fields["subject"] not in SUBJECTS or fields["objection_type"] not in OBJECTION_TYPES:
        abort(400)
    if any(len(fields[k]) > limit for k, limit in {
        "student_name":120, "student_number":40, "department":100, "stage":40,
        "recorded_grade":30, "claimed_grade":30, "reason":2000, "notes":2000
    }.items()):
        abort(400, "أحد الحقول أطول من الحد المسموح.")
    with db() as con:
        con.execute("""INSERT INTO objections
        (student_name, student_number, department, stage, subject, objection_type,
         recorded_grade, claimed_grade, reason, notes, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        tuple(fields[k] for k in ["student_name","student_number","department","stage",
            "subject","objection_type","recorded_grade","claimed_grade","reason","notes"]) +
            (datetime.now(timezone.utc).isoformat(timespec="seconds"),))
    flash("تم استلام اعتراضك وحفظه بنجاح. احتفظ برقمك الجامعي للمتابعة عبر الإدارة.", "success")
    return redirect(url_for("index"))

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        if login_limited(ip):
            flash("محاولات كثيرة. حاول بعد 15 دقيقة.", "error")
            return render_template("login.html")
        password = request.form.get("password", "")
        with db() as con:
            row = con.execute("SELECT password_hash FROM admin WHERE id=1").fetchone()
        if row and check_password_hash(row["password_hash"], password):
            session.clear()
            session["admin_logged_in"] = True
            session.permanent = True
            return redirect(url_for("dashboard"))
        _login_attempts.setdefault(ip, []).append(time.time())
        flash("الرمز السري غير صحيح، أو لم يتم إعداد كلمة مرور المؤسس بعد.", "error")
    return render_template("login.html")

@app.route("/admin/logout", methods=["POST"])
@admin_required
def admin_logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/admin")
@admin_required
def dashboard():
    subject = request.args.get("subject", "")
    status = request.args.get("status", "")
    q = request.args.get("q", "").strip()
    sql = "SELECT * FROM objections WHERE 1=1"
    params = []
    if subject in SUBJECTS:
        sql += " AND subject=?"; params.append(subject)
    if status in STATUSES:
        sql += " AND status=?"; params.append(status)
    if q:
        sql += " AND (student_name LIKE ? OR student_number LIKE ?)"
        params.extend([f"%{q}%", f"%{q}%"])
    sql += " ORDER BY id DESC"
    with db() as con:
        rows = con.execute(sql, params).fetchall()
        total = con.execute("SELECT COUNT(*) FROM objections").fetchone()[0]
        counts = {s: con.execute("SELECT COUNT(*) FROM objections WHERE status=?", (s,)).fetchone()[0] for s in STATUSES}
    return render_template("dashboard.html", rows=rows, subjects=SUBJECTS, statuses=STATUSES,
                           selected_subject=subject, selected_status=status, q=q, total=total, counts=counts)

@app.route("/admin/status/<int:objection_id>", methods=["POST"])
@admin_required
def update_status(objection_id):
    status = request.form.get("status", "")
    if status not in STATUSES:
        abort(400)
    with db() as con:
        cur = con.execute("UPDATE objections SET status=? WHERE id=?", (status, objection_id))
        if cur.rowcount == 0:
            abort(404)
    flash("تم تحديث حالة الاعتراض.", "success")
    return redirect(url_for("dashboard"))

@app.route("/admin/export.csv")
@admin_required
def export_csv():
    with db() as con:
        rows = con.execute("SELECT * FROM objections ORDER BY id DESC").fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["رقم","اسم الطالب","الرقم الجامعي","القسم","المرحلة","المادة","نوع الاعتراض",
                     "الدرجة المسجلة","الدرجة المطلوبة","سبب الاعتراض","ملاحظات","الحالة","تاريخ التقديم"])
    for r in rows:
        writer.writerow([r[k] for k in ["id","student_name","student_number","department","stage",
            "subject","objection_type","recorded_grade","claimed_grade","reason","notes","status","created_at"]])
    return Response("\ufeff" + output.getvalue(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition":"attachment; filename=student-objections.csv"})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
