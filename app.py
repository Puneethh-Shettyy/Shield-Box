import os
import random
import sqlite3
import threading
import zipfile
from datetime import datetime
from functools import wraps

from flask import Flask, jsonify, request, session
from flask_cors import CORS
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

# Secrets are read from Environment Variables (Safe for GitHub!)
SENDER_EMAIL = os.environ.get("SENDER_EMAIL", "")
SENDER_APP_PASSWORD = os.environ.get("SENDER_APP_PASSWORD", "")


def send_otp_email(receiver_email, otp_code):
    if not SENDER_EMAIL or not SENDER_APP_PASSWORD:
        print("Email Error: SENDER_EMAIL or SENDER_APP_PASSWORD is not set.")
        return False

    try:
        msg = MIMEMultipart()
        msg["From"] = SENDER_EMAIL
        msg["To"] = receiver_email
        msg["Subject"] = "Shield Box - Account Verification OTP"

        body = f"""Hello,

Your Shield Box verification OTP is: {otp_code}

Please enter this OTP on the website to verify your account.

Regards,
Shield Box Team"""
        msg.attach(MIMEText(body, "plain"))

        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=15) as server:
            server.login(SENDER_EMAIL, SENDER_APP_PASSWORD)
            server.send_message(msg)
        print(f"OTP email sent successfully to {receiver_email}")
        return True
    except Exception as e:
        print("Email Error:", e)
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
app.config["SESSION_COOKIE_SAMESITE"] = os.environ.get("COOKIE_SAMESITE", "Lax")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024  # 100 MB

# Supports local dev + optional live frontend URL via FRONTEND_URL env var
allowed_origins = ["http://127.0.0.1:8000", "http://localhost:8000", "https://puneethh-shettyy.github.io"]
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
