import os
import random
import smtplib
import sqlite3
import threading
import zipfile
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from functools import wraps

from flask import Flask, jsonify, request, session
from flask_cors import CORS
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

# Secrets are read from Environment Variables (Safe for GitHub!)
SENDER_EMAIL = (
    os.environ.get("SENDER_EMAIL")
    or os.environ.get("EMAIL_ADDRESS")
    or os.environ.get("MAIL_USERNAME")
    or ""
)
APP_PASSWORD = (
    os.environ.get("APP_PASSWORD")
    or os.environ.get("EMAIL_PASSWORD")
    or os.environ.get("GMAIL_APP_PASSWORD")
    or os.environ.get("MAIL_PASSWORD")
    or ""
)


def send_otp_email(receiver_email, otp_code):
    if not SENDER_EMAIL or not APP_PASSWORD:
        print("Email Error: SENDER_EMAIL/EMAIL_ADDRESS or APP_PASSWORD/EMAIL_PASSWORD is not set in WSGI Environment Variables.")
        return False

    msg = MIMEMultipart("alternative")
    msg["Subject"] = "Shield Box - Verification OTP"
    msg["From"] = f"Shield Box <{SENDER_EMAIL}>"
    msg["To"] = receiver_email

    text_content = (
        f"Hello,\n\n"
        f"Your Shield Box verification OTP is: {otp_code}\n"
        f"Please enter this OTP on the website.\n\n"
        f"Regards,\nShield Box Team"
    )
    html_content = f"""
        <p>Hello,</p>
        <p>Your Shield Box verification OTP is: <b>{otp_code}</b></p>
        <p>Please enter this OTP on the website.</p>
        <p>Regards,<br>Shield Box Team</p>
    """
    msg.attach(MIMEText(text_content, "plain"))
    msg.attach(MIMEText(html_content, "html"))

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20) as server:
            server.login(SENDER_EMAIL, APP_PASSWORD)
            server.sendmail(SENDER_EMAIL, receiver_email, msg.as_string())
        print(f"OTP email sent successfully to {receiver_email}")
        return True
    except Exception as e:
        print(f"Gmail SMTP Error: {e}")
        return False


def send_otp_in_background(receiver_email, otp_code):
    thread = threading.Thread(
        target=send_otp_email,
        args=(receiver_email, otp_code),
        daemon=True
    )
    thread.start()


app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "shield-box-dev-secret-change-in-production")

# Required for cross-site session cookies between GitHub Pages and PythonAnywhere (HTTPS)
app.config["SESSION_COOKIE_SAMESITE"] = "None"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = True
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024  # 100 MB

# Supports local dev + live frontend URL
allowed_origins = [
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "https://puneethh-shettyy.github.io"
]
frontend_url = os.environ.get("FRONTEND_URL")
if frontend_url:
    allowed_origins.append(frontend_url.rstrip("/"))

CORS(
    app,
    supports_credentials=True,
    origins=allowed_origins
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "shieldbox.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            mobile TEXT,
            password_hash TEXT NOT NULL,
            otp_code TEXT,
            is_verified INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            filename TEXT NOT NULL,
            file_size TEXT,
            risk_level TEXT,
            findings TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    """)

    conn.commit()
    conn.close()


init_db()


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Please login first."}), 401
        return f(*args, **kwargs)
    return decorated


def analyze_apk_file(filepath, original_filename):
    size_bytes = os.path.getsize(filepath)
    size_mb = round(size_bytes / (1024 * 1024), 2)
    findings = []
    risk_score = 0
    has_manifest = False
    entry_count = 0

    suspicious_keywords = [
        "mod", "crack", "hack", "cheat", "free", "vip", "pro_unlocked",
        "keylogger", "spy", "stealer", "trojan", "payload", "bypass"
    ]
    lower_name = original_filename.lower()
    for kw in suspicious_keywords:
        if kw in lower_name:
            findings.append(f"Suspicious keyword found in filename: '{kw}'.")
            risk_score += 2

    if size_bytes < 50 * 1024:
        findings.append("APK file size is unusually small (possible dummy or dropper).")
        risk_score += 2

    try:
        with zipfile.ZipFile(filepath, "r") as apk_zip:
            names = apk_zip.namelist()
            entry_count = len(names)
            has_manifest = "AndroidManifest.xml" in names

            if not has_manifest:
                findings.append("Missing AndroidManifest.xml (invalid or tampered APK).")
                risk_score += 3

            dex_files = [n for n in names if n.endswith(".dex")]
            if not dex_files:
                findings.append("No DEX bytecode files found.")
                risk_score += 1

            meta_sig = [n for n in names if n.startswith("META-INF/") and (n.endswith(".RSA") or n.endswith(".DSA") or n.endswith(".EC"))]
            if not meta_sig:
                findings.append("APK appears unsigned (no certificate in META-INF).")
                risk_score += 2
    except zipfile.BadZipFile:
        findings.append("File is corrupted or not a valid ZIP/APK archive.")
        risk_score += 4

    if not findings:
        findings.append("Basic structural checks passed. No obvious red flags detected.")

    if risk_score >= 4:
        risk_level = "High Risk"
    elif risk_score >= 2:
        risk_level = "Medium Risk"
    else:
        risk_level = "Low Risk"

    return {
        "filename": original_filename,
        "file_size_mb": size_mb,
        "has_manifest": has_manifest,
        "entry_count": entry_count,
        "risk_level": risk_level,
        "findings": findings
    }


@app.route("/", methods=["GET"])
def home():
    return jsonify({"status": "Shield Box Backend Running"}), 200


@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    email = (data.get("email") or "").strip().lower()
    mobile = (data.get("mobile") or "").strip()
    password = data.get("password") or ""

    if not email or not password:
        return jsonify({"error": "Email and password are required."}), 400

    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters."}), 400

    otp = str(random.randint(100000, 999999))
    pw_hash = generate_password_hash(password)

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO users (email, mobile, password_hash, otp_code, is_verified) VALUES (?, ?, ?, ?, 0)",
            (email, mobile, pw_hash, otp)
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"error": "Email is already registered. Please login."}), 409
    conn.close()

    # Send OTP in background so request never times out
    send_otp_in_background(email, otp)

    return jsonify({
        "message": "OTP sent to your Gmail! Please verify.",
        "require_otp": True
    }), 201


@app.route("/api/verify-otp", methods=["POST"])
def verify_otp():
    data = request.get_json() or {}
    email = (data.get("email") or "").strip().lower()
    otp = (data.get("otp") or "").strip()

    if not email or not otp:
        return jsonify({"error": "Email and OTP are required."}), 400

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id, otp_code FROM users WHERE email = ?", (email,))
    user = cursor.fetchone()

    if not user:
        conn.close()
        return jsonify({"error": "User not found."}), 404

    if user["otp_code"] != otp:
        conn.close()
        return jsonify({"error": "Invalid OTP. Please try again."}), 400

    cursor.execute("UPDATE users SET is_verified = 1, otp_code = NULL WHERE id = ?", (user["id"],))
    conn.commit()
    conn.close()

    return jsonify({"message": "Account verified successfully! You can now login."}), 200


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not email or not password:
        return jsonify({"error": "Email and password are required."}), 400

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE email = ?", (email,))
    user = cursor.fetchone()
    conn.close()

    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid email or password."}), 401

    session["user_id"] = user["id"]
    session["email"] = user["email"]

    return jsonify({
        "message": "Login successful!",
        "email": user["email"],
        "mobile": user["mobile"],
        "is_verified": bool(user["is_verified"])
    }), 200


@app.route("/api/forgot-password", methods=["POST"])
def forgot_password():
    data = request.get_json() or {}
    email = (data.get("email") or "").strip().lower()
    if not email:
        return jsonify({"error": "Please enter your email."}), 400

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
    user = cursor.fetchone()
    if not user:
        conn.close()
        return jsonify({"error": "No account found with this email."}), 404

    otp = str(random.randint(100000, 999999))
    cursor.execute("UPDATE users SET otp_code = ? WHERE id = ?", (otp, user["id"]))
    conn.commit()
    conn.close()

    send_otp_in_background(email, otp)
    return jsonify({"message": "Password reset OTP sent to your email!"}), 200


@app.route("/api/reset-password", methods=["POST"])
def reset_password():
    data = request.get_json() or {}
    email = (data.get("email") or "").strip().lower()
    otp = (data.get("otp") or "").strip()
    new_password = data.get("new_password") or ""

    if not email or not otp or len(new_password) < 6:
        return jsonify({"error": "Valid email, OTP, and password (min 6 chars) required."}), 400

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id, otp_code FROM users WHERE email = ?", (email,))
    user = cursor.fetchone()

    if not user or user["otp_code"] != otp:
        conn.close()
        return jsonify({"error": "Invalid OTP."}), 400

    pw_hash = generate_password_hash(new_password)
    cursor.execute("UPDATE users SET password_hash = ?, otp_code = NULL WHERE id = ?", (pw_hash, user["id"]))
    conn.commit()
    conn.close()

    return jsonify({"message": "Password reset successful! You can now login."}), 200


@app.route("/api/profile", methods=["GET"])
def get_profile():
    if "user_id" not in session:
        return jsonify({"logged_in": False}), 200

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, email, mobile, is_verified, created_at FROM users WHERE id = ?",
        (session["user_id"],)
    )
    user = cursor.fetchone()
    conn.close()

    if not user:
        session.clear()
        return jsonify({"logged_in": False}), 200

    return jsonify({
        "logged_in": True,
        "id": user["id"],
        "email": user["email"],
        "mobile": user["mobile"],
        "is_verified": bool(user["is_verified"]),
        "created_at": user["created_at"]
    }), 200


@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"message": "Logged out successfully."}), 200


@app.route("/scan", methods=["POST"])
@login_required
def scan_apk():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded."}), 400

    file = request.files["file"]
    if not file.filename:
        return jsonify({"error": "No file selected."}), 400

    if not file.filename.lower().endswith(".apk"):
        return jsonify({"error": "Only .apk files are allowed."}), 400

    safe_name = secure_filename(file.filename)
    save_path = os.path.join(UPLOAD_FOLDER, safe_name)
    file.save(save_path)

    report = analyze_apk_file(save_path, file.filename)

    try:
        os.remove(save_path)
    except OSError:
        pass

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO scans (user_id, filename, file_size, risk_level, findings, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (
            session["user_id"],
            report["filename"],
            f"{report['file_size_mb']} MB",
            report["risk_level"],
            "; ".join(report["findings"]),
            now_str
        )
    )
    conn.commit()
    conn.close()

    return jsonify(report), 200


@app.route("/history", methods=["GET"])
@login_required
def get_history():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, filename, file_size, risk_level, findings, created_at FROM scans WHERE user_id = ? ORDER BY id DESC",
        (session["user_id"],)
    )
    rows = cursor.fetchall()
    conn.close()

    history = [
        {
            "id": row["id"],
            "filename": row["filename"],
            "file_size": row["file_size"],
            "risk_level": row["risk_level"],
            "findings": row["findings"],
            "created_at": row["created_at"]
        }
        for row in rows
    ]

    return jsonify({"history": history}), 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=True)
