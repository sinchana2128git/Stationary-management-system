import os
import sqlite3
import uuid
from datetime import datetime, timedelta
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_from_directory, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("DATA_DIR", os.path.join(BASE, "data"))
UPLOADS = os.path.join(DATA, "uploads")
DB_PATH = os.path.join(DATA, "app.db")
os.makedirs(UPLOADS, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "please-change-this-secret-key")
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024  # 20 MB per file
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

SHOPS = {1: "Stationery Shop 1", 2: "Stationery Shop 2"}
SHOP_LETTER = {1: "A", 2: "B"}


def now_ist():
    """India time, even if the server is in another country."""
    return datetime.utcnow() + timedelta(hours=5, minutes=30)


# ---------------------------------------------------------------- database
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'student',
            shop_id INTEGER
        );
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            shop_id INTEGER NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT,
            copies INTEGER NOT NULL DEFAULT 1,
            color TEXT NOT NULL DEFAULT 'Black & White',
            sides TEXT NOT NULL DEFAULT 'Single side',
            notes TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            token TEXT,
            pickup_time TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(student_id) REFERENCES users(id)
        );
        """
    )
    # Create the two owner accounts the first time.
    for shop_id in SHOPS:
        username = f"owner{shop_id}"
        exists = db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone()
        if not exists:
            pw = os.environ.get(f"OWNER{shop_id}_PASSWORD", f"owner{shop_id}pass")
            db.execute(
                "INSERT INTO users(name, username, password_hash, role, shop_id) VALUES (?,?,?,?,?)",
                (SHOPS[shop_id] + " Owner", username, generate_password_hash(pw), "owner", shop_id),
            )
    db.commit()
    db.close()


init_db()


# ---------------------------------------------------------------- helpers
def login_required(role=None):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if "user_id" not in session:
                return redirect(url_for("login"))
            if role and session.get("role") != role:
                abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco


def next_token(db, shop_id):
    today = now_ist().strftime("%Y-%m-%d")
    row = db.execute(
        "SELECT COUNT(*) c FROM orders WHERE shop_id=? AND token IS NOT NULL AND substr(created_at,1,10)=?",
        (shop_id, today),
    ).fetchone()
    return f"{SHOP_LETTER[shop_id]}-{row['c'] + 1:03d}"


def fmt_time(hhmm):
    try:
        return datetime.strptime(hhmm, "%H:%M").strftime("%I:%M %p")
    except (ValueError, TypeError):
        return hhmm or ""


app.jinja_env.filters["fmt_time"] = fmt_time


def student_orders():
    return get_db().execute(
        "SELECT * FROM orders WHERE student_id=? ORDER BY id DESC LIMIT 30", (session["user_id"],)
    ).fetchall()


def owner_orders():
    db = get_db()
    rows = db.execute(
        "SELECT o.*, u.name AS student_name, u.username AS student_usn FROM orders o "
        "JOIN users u ON u.id=o.student_id WHERE o.shop_id=? ORDER BY o.id DESC LIMIT 100",
        (session["shop_id"],),
    ).fetchall()
    active = [r for r in rows if r["status"] in ("pending", "scheduled", "ready")]
    active.sort(key=lambda r: (r["status"] != "pending", r["pickup_time"] or "99:99", r["id"]))
    done = [r for r in rows if r["status"] in ("collected", "cancelled")][:15]
    pending = sum(1 for r in active if r["status"] == "pending")
    return active, done, pending


# ---------------------------------------------------------------- auth
@app.route("/")
def home():
    if "user_id" not in session:
        return redirect(url_for("login"))
    return redirect(url_for("owner" if session["role"] == "owner" else "student"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form["name"].strip()
        username = request.form["username"].strip().upper()
        password = request.form["password"]
        if not name or not username or len(password) < 6:
            flash("Fill all boxes. Password must have at least 6 letters.", "error")
            return render_template("register.html")
        db = get_db()
        if db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            flash("This roll number is already registered. Please login.", "error")
            return render_template("register.html")
        db.execute(
            "INSERT INTO users(name, username, password_hash, role) VALUES (?,?,?, 'student')",
            (name, username, generate_password_hash(password)),
        )
        db.commit()
        flash("Account created. Please login.", "ok")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        user = get_db().execute(
            "SELECT * FROM users WHERE lower(username)=lower(?)", (username,)
        ).fetchone()
        if user and check_password_hash(user["password_hash"], request.form["password"]):
            session.clear()
            session.update(user_id=user["id"], name=user["name"], role=user["role"],
                           shop_id=user["shop_id"])
            return redirect(url_for("home"))
        flash("Wrong roll number or password.", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------- student
@app.route("/student")
@login_required("student")
def student():
    return render_template("student.html", orders=student_orders(), shops=SHOPS)


@app.route("/student/list")
@login_required("student")
def student_list():
    return render_template("student_list.html", orders=student_orders())


@app.route("/upload", methods=["POST"])
@login_required("student")
def upload():
    f = request.files.get("file")
    try:
        shop_id = int(request.form["shop_id"])
        copies = max(1, min(int(request.form.get("copies", 1)), 100))
    except (ValueError, KeyError):
        flash("Please check the form.", "error")
        return redirect(url_for("student"))
    if shop_id not in SHOPS or not f or not f.filename.lower().endswith(".pdf"):
        flash("Please choose a shop and a PDF file.", "error")
        return redirect(url_for("student"))
    if f.stream.read(5) != b"%PDF-":
        flash("This is not a real PDF file.", "error")
        return redirect(url_for("student"))
    f.stream.seek(0)
    stored = uuid.uuid4().hex + ".pdf"
    f.save(os.path.join(UPLOADS, stored))
    color = "Colour" if request.form.get("color") == "Colour" else "Black & White"
    sides = "Both sides" if request.form.get("sides") == "Both sides" else "Single side"
    db = get_db()
    db.execute(
        "INSERT INTO orders(student_id, shop_id, original_name, stored_name, copies, color, sides, notes, created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (session["user_id"], shop_id, os.path.basename(f.filename)[:120], stored, copies, color, sides,
         request.form.get("notes", "").strip()[:300], now_ist().strftime("%Y-%m-%d %H:%M")),
    )
    db.commit()
    flash("File sent to the shop. Wait for your token and time.", "ok")
    return redirect(url_for("student"))


@app.route("/student/cancel/<int:oid>", methods=["POST"])
@login_required("student")
def cancel(oid):
    db = get_db()
    o = db.execute("SELECT * FROM orders WHERE id=? AND student_id=?", (oid, session["user_id"])).fetchone()
    if o and o["status"] in ("pending", "scheduled"):
        remove_file(o)
        db.execute("UPDATE orders SET status='cancelled' WHERE id=?", (oid,))
        db.commit()
    return redirect(url_for("student"))


def remove_file(order):
    if order["stored_name"]:
        try:
            os.remove(os.path.join(UPLOADS, order["stored_name"]))
        except OSError:
            pass
        get_db().execute("UPDATE orders SET stored_name=NULL WHERE id=?", (order["id"],))


@app.route("/file/<int:oid>")
@login_required()
def file(oid):
    o = get_db().execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
    if not o or not o["stored_name"]:
        abort(404)
    allowed = (session["role"] == "student" and o["student_id"] == session["user_id"]) or \
              (session["role"] == "owner" and o["shop_id"] == session["shop_id"])
    if not allowed:
        abort(403)
    return send_from_directory(UPLOADS, o["stored_name"], download_name=o["original_name"])


# ---------------------------------------------------------------- owner
@app.route("/owner")
@login_required("owner")
def owner():
    active, done, pending = owner_orders()
    return render_template("owner.html", active=active, done=done, pending=pending,
                           shop_name=SHOPS[session["shop_id"]])


@app.route("/owner/list")
@login_required("owner")
def owner_list():
    active, done, pending = owner_orders()
    return render_template("owner_list.html", active=active, done=done, pending=pending)


@app.route("/owner/schedule/<int:oid>", methods=["POST"])
@login_required("owner")
def schedule(oid):
    db = get_db()
    o = db.execute("SELECT * FROM orders WHERE id=? AND shop_id=?", (oid, session["shop_id"])).fetchone()
    t = request.form.get("pickup_time", "")
    if o and o["status"] in ("pending", "scheduled") and len(t) == 5:
        token = o["token"] or next_token(db, o["shop_id"])
        db.execute("UPDATE orders SET status='scheduled', pickup_time=?, token=? WHERE id=?", (t, token, oid))
        db.commit()
    return redirect(url_for("owner"))


@app.route("/owner/status/<int:oid>/<new>", methods=["POST"])
@login_required("owner")
def set_status(oid, new):
    if new not in ("ready", "collected"):
        abort(400)
    db = get_db()
    o = db.execute("SELECT * FROM orders WHERE id=? AND shop_id=?", (oid, session["shop_id"])).fetchone()
    if o and o["status"] in ("scheduled", "ready"):
        db.execute("UPDATE orders SET status=? WHERE id=?", (new, oid))
        if new == "collected":
            remove_file(o)  # delete the PDF after pickup (privacy + saves space)
        db.commit()
    return redirect(url_for("owner"))
# ---------------------------------------------------------------- change password
@app.route("/change-password", methods=["GET", "POST"])
@login_required()
def change_password():
    if request.method == "POST":
        old = request.form["old_password"]
        new = request.form["new_password"]
        confirm = request.form["confirm_password"]
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
        if not check_password_hash(user["password_hash"], old):
            flash("Old password is wrong.", "error")
        elif len(new) < 8:
            flash("New password must have at least 8 letters.", "error")
        elif new != confirm:
            flash("The two new passwords are not the same.", "error")
        else:
            db.execute("UPDATE users SET password_hash=? WHERE id=?",
                       (generate_password_hash(new), session["user_id"]))
            db.commit()
            flash("Password changed.", "ok")
            return redirect(url_for("home"))
    return render_template("change_password.html")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)