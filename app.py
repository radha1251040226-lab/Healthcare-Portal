from flask import Flask, render_template, request, session, redirect, send_from_directory, url_for, jsonify
from database import get_db_connection, init_db, hash_password
from encryption import encrypt_field, decrypt_record
from email_helper import (
    generate_otp,
    send_otp_email,
    send_otp_email_detailed,
    mask_email,
    load_env_file,
)
from werkzeug.utils import secure_filename
import os
import hashlib
import hmac
import time
from werkzeug.security import check_password_hash
import secrets
from datetime import date, datetime, timedelta
import random
import string
import re

load_env_file()

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or "healthcare-secret-key"
app.permanent_session_lifetime = timedelta(days=14)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Create users / records tables and choose MySQL or SQLite storage.
init_db()


def _as_datetime(value):
    """Normalize DB datetime values (MySQL datetime or SQLite text)."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value
    text = str(value).strip().replace(" ", "T")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        try:
            return datetime.strptime(str(value)[:19], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None


def _normalize_datetimes(rows, fields):
    """Convert SQLite text timestamp fields on row dicts to datetime objects."""
    for row in rows:
        for field in fields:
            if field in row:
                row[field] = _as_datetime(row[field])
    return rows


def notice(title, message, ok=False, back="/"):
    return render_template(
        "message.html",
        title=title,
        message=message,
        ok=ok,
        back=back,
    )


def access_denied():
    return notice(
        "Access denied",
        "This area belongs to another role.",
        back=home_for_role(),
    ), 403


CLINICIAN_ROLES = {"clinician", "doctor", "hospital"}
OWNER_ROLES = {"patient", "admin"}
ACCESSOR_ROLES = {"accessor"}
ENTER_ALIASES = {
    "clinician": "clinician",
    "doctor": "clinician",
    "hospital": "clinician",
    "patient": "patient",
    "admin": "patient",
    "accessor": "accessor",
}


def session_role():
    return (session.get("role") or "").strip().lower()


def is_clinician():
    return session_role() in CLINICIAN_ROLES


def is_owner():
    return session_role() in OWNER_ROLES


def is_accessor():
    return session_role() in ACCESSOR_ROLES


_RATE_LIMIT_BUCKETS = {}


def _check_rate_limit(key, limit=8, window_seconds=120):
    """Simple sliding-window rate limiter to protect auth and Health ID endpoints."""
    now = time.time()
    timestamps = [t for t in _RATE_LIMIT_BUCKETS.get(key, []) if now - t < window_seconds]
    if len(timestamps) >= limit:
        _RATE_LIMIT_BUCKETS[key] = timestamps
        return False
    timestamps.append(now)
    _RATE_LIMIT_BUCKETS[key] = timestamps
    return True


def _hash_otp(otp_code):
    return hashlib.sha256(f"{app.secret_key}:{otp_code}".encode("utf-8")).hexdigest()


BLOCKED_EMAIL_DOMAINS = {
    "demo.local",
    "localhost",
    "example.com",
    "example.org",
    "example.net",
}
BLOCKED_EMAIL_TLDS = (".local", ".localhost", ".invalid", ".test", ".example")


def _is_valid_real_email(email):
    """Validate deliverable email syntax and reject demo/reserved domains."""
    email = (email or "").strip().lower()
    if not re.match(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", email):
        return False
    domain = email.rsplit("@", 1)[-1]
    if domain in BLOCKED_EMAIL_DOMAINS or domain.endswith(BLOCKED_EMAIL_TLDS):
        return False
    if ".." in email or domain.startswith("-") or domain.endswith("-"):
        return False
    return True


def is_admin():
    if "user_id" not in session:
        return False
    return session_role() == "admin"


def _has_verified_patient_identity():
    if not session.get("identity_verified"):
        return False
    if session.get("identity_verified_user_id") != session.get("user_id"):
        return False
    verified_hid = (session.get("identity_verified_health_id") or "").strip().upper()
    session_hid = (session.get("health_id") or "").strip().upper()
    if not verified_hid or verified_hid != session_hid:
        return False
    verified_at = _as_datetime(session.get("identity_verified_at"))
    if not verified_at or (datetime.now() - verified_at).total_seconds() > 3600:
        session.pop("identity_verified", None)
        session.pop("identity_verified_user_id", None)
        session.pop("identity_verified_health_id", None)
        session.pop("identity_verified_at", None)
        return False
    return True


def _require_patient_verified():
    """Redirect unverified signed-in patients to My Health ID OTP verification first."""
    if is_owner() and not _has_verified_patient_identity():
        session["verify_notice"] = (
            "Please complete Patient Identity Verification (enter your Health ID and verify the 6-digit email OTP) "
            "to unlock your Patient Dashboard and Medical Records."
        )
        return redirect("/directory")
    return None


def _get_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.before_request
def _protect_csrf():
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and app.config.get("WTF_CSRF_ENABLED", True):
        expected = session.get("_csrf_token") or ""
        submitted = request.form.get("csrf_token") or request.headers.get("X-CSRFToken") or ""
        if not expected or not submitted or not hmac.compare_digest(str(submitted), str(expected)):
            return (
                notice(
                    "Security check failed",
                    "Missing or expired form security token. Please reload the page and try again.",
                    back=request.path or "/",
                ),
                403,
            )


def _clear_authorized_session():
    for key in (
        "authorized_request_id",
        "granted_health_id",
        "granted_permission",
        "authorized_until",
        "token_expiry",
        "granted_at",
    ):
        session.pop(key, None)


def _get_active_authorized_session(target_health_id=None, require_write=False, log_invalid=True):
    """
    Verify doctor/accessor authorization against the live database on every protected request.
    Enforces requester identity, single-use OTP completion, patient approval, non-revocation,
    and configurable session expiry.
    """
    if "user_id" not in session:
        return None

    req_id = session.get("authorized_request_id")
    granted_hid = (session.get("granted_health_id") or "").strip().upper()

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        row = None
        if req_id and granted_hid:
            cursor.execute("SELECT * FROM access_requests WHERE id = %s LIMIT 1", (req_id,))
            row = cursor.fetchone()
            if not row or row.get("requester_user_id") != session["user_id"]:
                _clear_authorized_session()
                return None

            row_hid = (row.get("health_id") or "").strip().upper()
            if target_health_id and row_hid != str(target_health_id).strip().upper():
                return None

            if row.get("revoked_at") or row.get("status") in ("revoked", "denied"):
                if log_invalid:
                    cursor.execute(
                        """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                           VALUES (%s, %s, %s, %s, %s)""",
                        ("ACCESS_BLOCKED_REVOKED", session["user_id"], row_hid, f"Blocked revoked session #{req_id}", 0),
                    )
                    connection.commit()
                _clear_authorized_session()
                return None

            if row.get("status") != "active" or not row.get("otp_used") or not row.get("patient_approved"):
                _clear_authorized_session()
                return None

            auth_until = _as_datetime(row.get("authorized_until"))
            if not auth_until or datetime.now() > auth_until:
                cursor.execute(
                    "UPDATE access_requests SET status = 'expired' WHERE id = %s AND status = 'active'",
                    (req_id,),
                )
                if log_invalid:
                    cursor.execute(
                        """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                           VALUES (%s, %s, %s, %s, %s)""",
                        ("SESSION_EXPIRED", session["user_id"], row_hid, f"Authorization session #{req_id} expired", 0),
                    )
                connection.commit()
                _clear_authorized_session()
                return None
        else:
            # Auto-discover active patient-approved authorization for this requester
            if target_health_id:
                cursor.execute(
                    """
                    SELECT * FROM access_requests
                    WHERE requester_user_id = %s
                      AND UPPER(health_id) = %s
                      AND status = 'active'
                      AND patient_approved = 1
                      AND otp_used = 1
                      AND revoked_at IS NULL
                    ORDER BY id DESC LIMIT 1
                    """,
                    (session["user_id"], str(target_health_id).strip().upper()),
                )
            else:
                cursor.execute(
                    """
                    SELECT * FROM access_requests
                    WHERE requester_user_id = %s
                      AND status = 'active'
                      AND patient_approved = 1
                      AND otp_used = 1
                      AND revoked_at IS NULL
                    ORDER BY id DESC LIMIT 1
                    """,
                    (session["user_id"],),
                )
            row = cursor.fetchone()
            if not row:
                return None
            auth_until = _as_datetime(row.get("authorized_until"))
            if not auth_until or datetime.now() > auth_until:
                cursor.execute(
                    "UPDATE access_requests SET status = 'expired' WHERE id = %s AND status = 'active'",
                    (row["id"],),
                )
                connection.commit()
                return None

            # Bind active session cleanly
            session["authorized_request_id"] = row["id"]
            session["granted_health_id"] = row["health_id"]
            session["granted_permission"] = row.get("permission") or "READ_WRITE"
            session["authorized_until"] = auth_until.isoformat()
            session["token_expiry"] = auth_until.isoformat()
            session["granted_at"] = datetime.now().isoformat()

        if require_write and row.get("permission") not in ("WRITE", "READ_WRITE"):
            return None

        return row
    finally:
        cursor.close()
        connection.close()


def _has_active_otp_grant(target_health_id=None):
    return bool(_get_active_authorized_session(target_health_id=target_health_id, log_invalid=False))


def home_for_role(role=None):
    role = (role or session_role()).strip().lower()
    if role in CLINICIAN_ROLES:
        return "/clinician-dashboard"
    if role in OWNER_ROLES:
        return "/patient-dashboard"
    if role in ACCESSOR_ROLES:
        return "/accessor-dashboard"
    selected = (session.get("selected_role") or "").strip().lower()
    if selected in {"patient", "doctor", "authority"}:
        return f"/role/{selected}"
    return "/"


@app.after_request
def add_security_headers(response):
    """Prevent browser history (bfcache) exposure of authenticated pages after logout."""
    if not request.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0, private"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    return response


@app.context_processor
def inject_navigation_context():
    """Provide consistent role-preserving fallback back_url for the top-left back arrow."""
    path = request.path or "/"
    selected = (session.get("selected_role") or "").strip().lower()
    signed_in = "user_id" in session

    if path.startswith("/role/"):
        back_url = "/#roles"
    elif path in {"/login", "/register"}:
        if selected in {"patient", "doctor", "authority"}:
            back_url = f"/role/{selected}"
        else:
            back_url = "/#roles"
    elif path in {"/patient-dashboard", "/clinician-dashboard", "/doctor-dashboard", "/hospital-dashboard", "/accessor-dashboard"}:
        back_url = "/"
    elif path == "/interaction":
        back_url = "/check-access"
    elif path == "/view-record":
        back_url = "/interaction"
    elif path.startswith("/store/"):
        back_url = "/store" if path != "/store/overview" else home_for_role()
    elif signed_in:
        back_url = home_for_role()
    elif selected in {"patient", "doctor", "authority"}:
        back_url = f"/role/{selected}"
    else:
        back_url = "/"

    return {"back_url": back_url, "home_for_role": home_for_role, "csrf_token": _get_csrf_token}


# =========================
# HOME — PUBLIC WELCOME PAGE
# =========================

@app.route("/")
def home():
    return render_template("landing.html")


@app.route("/welcome")
def welcome():
    return render_template("landing.html")


ROLE_PORTAL_ALIASES = {
    "patient": "patient",
    "doctor": "doctor",
    "clinician": "doctor",
    "hospital": "doctor",
    "authority": "authority",
    "government": "authority",
    "accessor": "authority",
    "new": "new",
}


@app.route("/role/<selected_role>")
def role_portal(selected_role):
    """Display ONLY the pre-login access options for the user's selected role."""
    normalized = ROLE_PORTAL_ALIASES.get((selected_role or "").strip().lower())
    if not normalized:
        return redirect("/#roles")
    if normalized == "new":
        session.pop("selected_role", None)
        return redirect("/register")

    # Authenticated users go straight to their role dashboard rather than pre-login cards
    if "user_id" in session:
        return redirect(home_for_role())

    session["selected_role"] = normalized
    return render_template(
        "role_portal.html",
        selected_role=normalized,
    )


ROLE_HOME = {
    "patient": "/patient-dashboard",
    "admin": "/patient-dashboard",
    "clinician": "/clinician-dashboard",
    "doctor": "/clinician-dashboard",
    "hospital": "/clinician-dashboard",
    "accessor": "/accessor-dashboard",
}


@app.route("/all")
def all_pages():
    """Restricted admin hub — public visitors and non-admins are routed to welcome or their role home."""
    if "user_id" not in session:
        return redirect("/")
    if not is_admin():
        return redirect(home_for_role())
    stats = {"users": 0, "patients": 0, "records": 0, "requests": 0, "alerts": 0, "today_checkups": 0}
    record_type_counts = []
    request_status_counts = []
    today_iso = date.today().isoformat()
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute("SELECT COUNT(*) AS cnt FROM users")
        stats["users"] = cursor.fetchone()["cnt"]
        cursor.execute("SELECT COUNT(*) AS cnt FROM users WHERE role IN ('patient', 'admin')")
        stats["patients"] = cursor.fetchone()["cnt"]
        cursor.execute("SELECT COUNT(*) AS cnt FROM medical_records")
        stats["records"] = cursor.fetchone()["cnt"]
        cursor.execute("SELECT COUNT(*) AS cnt FROM access_requests")
        stats["requests"] = cursor.fetchone()["cnt"]
        cursor.execute("SELECT COUNT(*) AS cnt FROM admin_alerts")
        stats["alerts"] = cursor.fetchone()["cnt"]
        cursor.execute("SELECT checkup_date FROM medical_records WHERE checkup_date IS NOT NULL")
        stats["today_checkups"] = sum(
            1 for r in cursor.fetchall() if str(r["checkup_date"])[:10] == today_iso
        )
        cursor.execute(
            "SELECT record_type, COUNT(*) AS cnt FROM medical_records GROUP BY record_type ORDER BY cnt DESC LIMIT 6"
        )
        record_type_counts = [
            {"label": row["record_type"] or "Other", "value": row["cnt"]}
            for row in cursor.fetchall()
        ]
        cursor.execute(
            "SELECT status, COUNT(*) AS cnt FROM access_requests GROUP BY status"
        )
        request_status_counts = [
            {"label": str(row["status"] or "pending").capitalize(), "value": row["cnt"]}
            for row in cursor.fetchall()
        ]
    finally:
        cursor.close()
        connection.close()

    return render_template(
        "all_pages.html",
        stats=stats,
        record_type_counts=record_type_counts,
        request_status_counts=request_status_counts,
        signed_in=session.get("name"),
        signed_role=session.get("role"),
    )


@app.route("/enter/<role>")
def enter_as_role(role):
    """Demo logins are disabled; users must sign in with a valid email account."""
    target_role = ENTER_ALIASES.get((role or "").strip().lower())
    if target_role:
        return redirect(f"/login?role={target_role}")
    return redirect("/login")


# =========================
# REGISTER
# =========================

def _generate_unique_health_id(cursor):
    """Generate a collision-checked permanent Health ID (e.g. HID-2026-XXXXXX) using secrets."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    for _ in range(25):
        suffix = "".join(secrets.choice(alphabet) for _ in range(6))
        candidate = f"HID-2026-{suffix}"
        cursor.execute("SELECT id FROM users WHERE UPPER(health_id) = %s LIMIT 1", (candidate,))
        if not cursor.fetchone():
            return candidate
    raise RuntimeError("Could not allocate a unique Health ID.")


@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = (request.form.get("name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        mobile = (request.form.get("mobile") or "").strip() or None
        gender = (request.form.get("gender") or "").strip() or None
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password")
        dob = (request.form.get("dob") or "").strip() or None
        role = (request.form.get("role") or "").strip()

        if len(name) < 2:
            return render_template("register.html", error="Please enter your full name.", prefill_role=role or "patient", form_data=request.form)

        # Strict email validation (OTPs are delivered to this email)
        if not _is_valid_real_email(email):
            return render_template(
                "register.html",
                error="Please enter a valid, real email address (demo/local domains are not accepted) because OTP codes are sent to your email.",
                prefill_role=role or "patient",
                form_data=request.form,
            )

        if mobile and not re.match(r"^[0-9+\-\s()]{7,20}$", mobile):
            return render_template(
                "register.html",
                error="Please enter a valid mobile number (7–20 digits).",
                prefill_role=role or "patient",
                form_data=request.form,
            )

        if confirm_password is not None and password != confirm_password:
            return render_template(
                "register.html",
                error="Password and Confirm Password do not match.",
                prefill_role=role or "patient",
                form_data=request.form,
            )

        # Password strength: min 8 chars, 1 upper, 1 digit, 1 special
        if (len(password) < 8
                or not re.search(r"[A-Z]", password)
                or not re.search(r"[0-9]", password)
                or not re.search(r"[^A-Za-z0-9]", password)):
            return render_template("register.html",
                error="Password must be 8+ chars with uppercase, number and special character.",
                prefill_role=role or "patient",
                form_data=request.form)

        hashed_password = hash_password(password)
        health_id = None

        if role not in {"patient", "clinician", "accessor"}:
            return render_template("register.html", error="Choose Patient, Doctor / Healthcare Professional, or Government Authority.", prefill_role="patient", form_data=request.form)

        try:
            connection = get_db_connection()
            cursor = connection.cursor()

            # Check duplicate email (case-insensitive)
            cursor.execute("SELECT id FROM users WHERE LOWER(email) = %s", (email,))
            if cursor.fetchone():
                cursor.close()
                connection.close()
                return render_template("register.html", error="An account with this email already exists.", prefill_role=role, form_data=request.form)

            if role == "patient":
                health_id = _generate_unique_health_id(cursor)

            cursor.execute(
                "INSERT INTO users (name, email, mobile, gender, password, role, dob, health_id) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                (name, email, mobile, gender, hashed_password, role, dob, health_id)
            )
            new_user_id = cursor.lastrowid
            if health_id:
                cursor.execute(
                    """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                       VALUES (%s, %s, %s, %s, %s)""",
                    ("PATIENT_REGISTERED", new_user_id, health_id, "New patient account registered with permanent Health ID", 1),
                )
            connection.commit()
            cursor.close()
            connection.close()
        except Exception as exc:
            print(f"[register] Failed to save user: {exc}")
            return render_template(
                "register.html",
                error="Could not save your account. Please try again.",
                prefill_role=role,
                form_data=request.form,
            )

        if role == "patient":
            # Establish a private authenticated session for the newly registered patient
            # (still requires Health ID + OTP verification in My Health ID before viewing Medical Records)
            session.clear()
            session["user_id"] = new_user_id
            session["name"] = name
            session["email"] = email
            session["role"] = role
            session["health_id"] = health_id

        return render_template(
            "register.html",
            success=True,
            role=role,
            prefill_role=role,
            generated_health_id=health_id,
            registered_name=name,
            registered_email=email,
        )

    req_role = (request.args.get("role") or "").strip().lower()
    role_map = {"patient": "patient", "doctor": "clinician", "clinician": "clinician", "authority": "accessor", "accessor": "accessor"}
    prefill_role = role_map.get(req_role, "patient")
    return render_template("register.html", prefill_role=prefill_role, form_data={})


# =========================
# LOGIN
# =========================

@app.route("/login", methods=["GET", "POST"])
def login():

    req_role = (request.args.get("role") or "").strip().lower()
    role_map = {"patient": "patient", "doctor": "doctor", "clinician": "doctor", "authority": "authority", "accessor": "authority"}
    prefill_role = role_map.get(req_role) or session.get("selected_role") or ""

    if request.method == "POST":

        if not _check_rate_limit(f"login:{request.remote_addr or 'local'}", limit=15, window_seconds=120):
            return render_template(
                "login.html",
                error="Too many login attempts. Please wait a couple of minutes and try again.",
                prefill_role=prefill_role,
            ), 429

        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        if not _is_valid_real_email(email):
            return render_template(
                "login.html",
                error="Please enter a valid, registered email address. Demo/local emails are not allowed.",
                prefill_email=email,
                prefill_role=prefill_role,
            ), 400

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        query = """
        SELECT id, name, email, password, role, health_id
        FROM users
        WHERE LOWER(email) = %s
        """

        cursor.execute(query, (email,))
        user = cursor.fetchone()

        cursor.close()
        connection.close()

        if user and _is_valid_real_email(user.get("email")) and check_password_hash(user["password"], password):

            session.clear()
            session.permanent = bool(request.form.get("remember"))
            session["user_id"]  = user["id"]
            session["name"]     = user["name"]
            session["email"]    = user["email"]
            session["role"]     = user["role"]
            session["health_id"]= user["health_id"]

            # Upgrade old slow hashes so the next sign-in is instant.
            if user["password"] and not str(user["password"]).startswith("pbkdf2:"):
                faster = hash_password(password)
                conn2 = get_db_connection()
                cur2 = conn2.cursor()
                cur2.execute("UPDATE users SET password = %s WHERE id = %s", (faster, user["id"]))
                conn2.commit()
                cur2.close()
                conn2.close()

            return redirect(home_for_role(user["role"]))

        # Wrong credentials — re-render with error
        return render_template("login.html",
            error="Invalid email or password. Please try again.",
            prefill_email=email,
            prefill_role=prefill_role,
        )

    return render_template("login.html", prefill_role=prefill_role)


# =========================
# PATIENT DASHBOARD
# =========================

@app.route("/patient-dashboard")
def patient_dashboard():

    if "user_id" not in session:
        return redirect("/login")

    if not is_owner():
        return access_denied()

    identity_verified = _has_verified_patient_identity()

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    cursor.execute(
        "SELECT id, name, email, mobile, gender, role, dob, health_id, created_at FROM users WHERE id = %s LIMIT 1",
        (session["user_id"],),
    )
    user_rows = _normalize_datetimes([r for r in [cursor.fetchone()] if r], ("created_at",))
    patient_profile = user_rows[0] if user_rows else {
        "name": session.get("name"),
        "email": session.get("email"),
        "mobile": None,
        "gender": None,
        "role": session.get("role"),
        "dob": None,
        "health_id": session.get("health_id"),
        "created_at": None,
    }

    # Fetch pending, active, and recent expired/revoked doctor authorizations (no plaintext OTP exposed)
    cursor.execute(
        """
        SELECT id, doctor_name, purpose, permission, token_expiry, authorized_until, revoked_at,
               status, flow_type, patient_approved, otp_used, session_duration_minutes, created_at
        FROM access_requests
        WHERE health_id = %s
        ORDER BY id DESC
        LIMIT 20
        """,
        (session["health_id"],),
    )
    all_requests = _normalize_datetimes(
        cursor.fetchall(),
        ("token_expiry", "authorized_until", "revoked_at", "created_at"),
    )

    now = datetime.now()
    pending_requests_list = []
    active_sessions = []
    past_sessions = []
    for req in all_requests:
        st = (req.get("status") or "").lower()
        tok_exp = req.get("token_expiry")
        auth_until = req.get("authorized_until")
        if st in ("pending", "otp_sent") and not req.get("revoked_at"):
            if tok_exp and now > tok_exp:
                past_sessions.append({**req, "effective_status": "expired"})
            else:
                pending_requests_list.append(req)
        elif st == "active" and not req.get("revoked_at") and auth_until and now <= auth_until:
            active_sessions.append(req)
        elif st == "revoked" or req.get("revoked_at"):
            past_sessions.append({**req, "effective_status": "revoked"})
        elif st == "denied":
            past_sessions.append({**req, "effective_status": "denied"})
        elif st in ("expired", "active", "approved"):
            past_sessions.append({**req, "effective_status": "expired"})

    # Fetch patient's own decrypted records (most recent first)
    cursor.execute(
        """
        SELECT mr.*, u_doc.name AS clinician_name
        FROM medical_records mr
        LEFT JOIN users u_doc ON mr.doctor_id = u_doc.id
        WHERE mr.patient_id = %s
        ORDER BY mr.upload_date DESC, mr.id DESC
        """,
        (session["user_id"],),
    )
    all_patient_records = _normalize_datetimes([decrypt_record(r) for r in cursor.fetchall()], ("upload_date",))
    cursor.close()
    connection.close()

    today_iso = date.today().isoformat()
    upcoming_appointments = []
    prescription_count = 0
    today_checkups = 0

    for rec in all_patient_records:
        rec["source_label"] = f"Dr. {rec['clinician_name']}" if rec.get("clinician_name") else "Self-Uploaded"
        if (rec.get("medicine") or "").strip():
            prescription_count += 1
        cdate = str(rec.get("checkup_date") or "")[:10]
        if cdate:
            if cdate == today_iso:
                today_checkups += 1
            if cdate >= today_iso:
                upcoming_appointments.append({
                    "checkup_date": cdate,
                    "record_type": rec.get("record_type") or "Consultation",
                    "clinician": rec["source_label"],
                })

    upcoming_appointments.sort(key=lambda item: item["checkup_date"])

    return render_template(
        "patient_dashboard.html",
        name=session["name"],
        email=session["email"],
        role="Patient",
        health_id=session["health_id"],
        patient_profile=patient_profile,
        verified_at=_as_datetime(session.get("identity_verified_at")),
        pending_requests_list=pending_requests_list,
        active_tokens=active_sessions,
        past_sessions=past_sessions[:6],
        record_count=len(all_patient_records),
        recent_records=all_patient_records[:4] if identity_verified else [],
        pending_count=len(pending_requests_list),
        today_checkups=today_checkups,
        appointment_count=len(upcoming_appointments),
        upcoming_appointments=upcoming_appointments[:5],
        prescription_count=prescription_count,
        identity_verified=identity_verified,
        is_admin_user=is_admin(),
        flash_msg=session.pop("flash", None),
        error_msg=session.pop("req_error", None),
    )


# =========================
# HOSPITAL & DOCTOR DASHBOARD
# =========================

@app.route("/clinician-dashboard")
@app.route("/doctor-dashboard")
@app.route("/hospital-dashboard")
def clinician_dashboard():

    if "user_id" not in session:
        return redirect("/login")

    if not is_clinician():
        return access_denied()

    active_auth = _get_active_authorized_session(log_invalid=False)

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    cursor.execute(
        "SELECT COUNT(*) AS cnt FROM medical_records WHERE doctor_id = %s OR hospital_id = %s",
        (session["user_id"], session["user_id"]),
    )
    uploaded_count = cursor.fetchone()["cnt"]

    cursor.execute(
        "SELECT COUNT(*) AS cnt FROM access_requests WHERE requester_user_id = %s",
        (session["user_id"],),
    )
    requests_made = cursor.fetchone()["cnt"]

    cursor.execute(
        """
        SELECT COUNT(*) AS cnt FROM access_requests
        WHERE requester_user_id = %s AND status IN ('pending', 'otp_sent', 'approved') AND revoked_at IS NULL
        """,
        (session["user_id"],),
    )
    pending_requests = cursor.fetchone()["cnt"]

    # Aggregate count only — no patient names, Health IDs, or personal details exposed
    cursor.execute("SELECT COUNT(*) AS cnt FROM users WHERE role IN ('patient', 'admin')")
    patient_count = cursor.fetchone()["cnt"]

    today_iso = date.today().isoformat()
    cursor.execute(
        "SELECT COUNT(*) AS cnt FROM medical_records WHERE (doctor_id = %s OR hospital_id = %s) AND checkup_date = %s",
        (session["user_id"], session["user_id"], today_iso),
    )
    today_checkups = cursor.fetchone()["cnt"]

    cursor.execute(
        """
        SELECT record_type, COUNT(*) AS cnt
        FROM medical_records
        WHERE doctor_id = %s OR hospital_id = %s
        GROUP BY record_type
        """,
        (session["user_id"], session["user_id"]),
    )
    record_type_counts = [
        {"label": row["record_type"] or "Other", "value": row["cnt"]}
        for row in cursor.fetchall()
    ]

    cursor.execute(
        """
        SELECT status, COUNT(*) AS cnt
        FROM access_requests
        WHERE requester_user_id = %s
        GROUP BY status
        """,
        (session["user_id"],),
    )
    request_status_counts = [
        {"label": str(row["status"] or "pending").replace("_", " ").capitalize(), "value": row["cnt"]}
        for row in cursor.fetchall()
    ]

    # Doctor's own recent audit activity only (never exposes patient medical content or OTPs)
    cursor.execute(
        """
        SELECT action, target_health_id, details, success, created_at
        FROM audit_log
        WHERE performed_by = %s
        ORDER BY created_at DESC, id DESC
        LIMIT 8
        """,
        (session["user_id"],),
    )
    recent_activity = _normalize_datetimes(cursor.fetchall(), ("created_at",))

    cursor.close()
    connection.close()

    return render_template(
        "doctor_dashboard.html",
        name=session["name"],
        email=session["email"],
        role="Hospital & Doctor",
        uploaded_count=uploaded_count,
        requests_made=requests_made,
        pending_requests=pending_requests,
        patient_count=patient_count,
        today_checkups=today_checkups,
        recent_activity=recent_activity,
        active_auth=active_auth,
        record_type_counts=record_type_counts,
        request_status_counts=request_status_counts,
    )


# =========================
# PART 2 - UPLOAD MEDICAL RECORD (PATIENT OTP AUTHORIZED)
# =========================


def _upload_auth_state(doctor_id):
    """Inspect current upload authorization & pending request status without leaking patient PII."""
    active_auth = _get_active_authorized_session(require_write=True, log_invalid=False)
    if active_auth:
        return {
            "unlocked": True,
            "status_label": "Authorization successful",
            "status_badge": "badge-green",
            "active_auth": active_auth,
            "pending_req": active_auth,
            "masked_email": session.get("upload_masked_email") or "",
            "cooldown_seconds": 0,
            "health_id": active_auth["health_id"],
        }

    pending_req = None
    req_id = session.get("pending_upload_req_id")
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        if req_id:
            cursor.execute(
                """
                SELECT * FROM access_requests
                WHERE id = %s AND requester_user_id = %s
                LIMIT 1
                """,
                (req_id, doctor_id),
            )
            pending_req = cursor.fetchone()
        if not pending_req:
            cursor.execute(
                """
                SELECT * FROM access_requests
                WHERE requester_user_id = %s AND flow_type = 'upload_record'
                ORDER BY id DESC LIMIT 1
                """,
                (doctor_id,),
            )
            pending_req = cursor.fetchone()
    finally:
        cursor.close()
        connection.close()

    if not pending_req:
        return {
            "unlocked": False,
            "status_label": "Awaiting patient verification",
            "status_badge": "badge-gray",
            "active_auth": None,
            "pending_req": None,
            "masked_email": "",
            "cooldown_seconds": 0,
            "health_id": (request.args.get("health_id") or "").strip().upper(),
        }

    status = (pending_req.get("status") or "").lower()
    exp = _as_datetime(pending_req.get("token_expiry"))
    now = datetime.now()
    cooldown = 0

    if status in ("denied", "revoked") or pending_req.get("revoked_at"):
        status_label = "Authorization rejected"
        status_badge = "badge-red"
    elif status == "expired" or (exp and exp <= now and status in ("otp_sent", "approved", "active")):
        status_label = "Authorization expired"
        status_badge = "badge-amber"
    elif status in ("otp_sent", "approved") and not pending_req.get("otp_used"):
        if exp and (exp - now).total_seconds() > 240:
            cooldown = int((exp - now).total_seconds() - 240)
        if pending_req.get("patient_approved"):
            status_label = "OTP sent"
            status_badge = "badge-teal"
        else:
            status_label = "Awaiting patient approval"
            status_badge = "badge-amber"
    else:
        status_label = "Awaiting patient verification"
        status_badge = "badge-gray"

    return {
        "unlocked": False,
        "status_label": status_label,
        "status_badge": status_badge,
        "active_auth": None,
        "pending_req": pending_req,
        "masked_email": session.get("upload_masked_email") or "",
        "cooldown_seconds": cooldown,
        "health_id": pending_req.get("health_id") or "",
    }


@app.route("/upload-record", methods=["GET", "POST"])
def upload_record():

    if "user_id" not in session:
        return redirect("/login")

    if not is_clinician():
        return access_denied()

    doctor_id = session["user_id"]
    error_msg = None
    info_msg = None
    status_code = 200
    form_data = {}

    if request.method == "POST":
        action = (request.form.get("action") or "upload_record").strip()
        form_data = request.form

        def render_upload(err=None, info=None, code=200):
            auth_ctx = _upload_auth_state(doctor_id)
            return (
                render_template(
                    "upload_record.html",
                    doctor_id=doctor_id,
                    prefill_health_id=auth_ctx["health_id"] or (request.form.get("health_id") or "").strip().upper(),
                    error=err,
                    info_msg=info,
                    form_data=form_data,
                    auth_ctx=auth_ctx,
                ),
                code,
            )

        if action in ("send_otp", "resend_otp"):
            if not _check_rate_limit(f"upload_send_otp:{doctor_id}:{request.remote_addr or 'local'}", limit=10, window_seconds=120):
                return render_upload(err="Too many OTP requests. Please wait a couple of minutes before trying again.", code=429)

            health_id = (request.form.get("health_id") or "").strip().upper()
            purpose = (request.form.get("purpose") or "Clinical medical record upload").strip()
            if action == "resend_otp" and not health_id:
                st = _upload_auth_state(doctor_id)
                health_id = st.get("health_id") or ""

            if not health_id or not re.match(r"^HID-[A-Z0-9-]{4,30}$", health_id):
                return render_upload(err="Please enter a valid Patient Health ID (e.g. HID-2026-XXXXXX).", code=400)

            connection = get_db_connection()
            cursor = connection.cursor(dictionary=True)
            try:
                cursor.execute(
                    """
                    SELECT id, name, email, health_id
                    FROM users
                    WHERE UPPER(health_id) = %s
                      AND role IN ('patient', 'admin')
                    LIMIT 1
                    """,
                    (health_id,),
                )
                patient = cursor.fetchone()
                if not patient or patient["id"] == doctor_id:
                    cursor.execute(
                        """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                           VALUES (%s, %s, %s, %s, %s)""",
                        ("UPLOAD_OTP_INVALID_HID", doctor_id, health_id, "Invalid or unauthorized Health ID for upload OTP", 0),
                    )
                    connection.commit()
                    return render_upload(err="Invalid Patient Health ID. No eligible registered patient found.", code=404)

                # Enforce 60-second resend cooldown
                cursor.execute(
                    """
                    SELECT id, token_expiry, status, otp_used, revoked_at
                    FROM access_requests
                    WHERE requester_user_id = %s
                      AND UPPER(health_id) = %s
                      AND flow_type = 'upload_record'
                      AND status IN ('otp_sent', 'approved')
                      AND otp_used = 0
                      AND revoked_at IS NULL
                    ORDER BY id DESC
                    LIMIT 1
                    """,
                    (doctor_id, patient["health_id"]),
                )
                latest_req = cursor.fetchone()
                if latest_req:
                    exp = _as_datetime(latest_req.get("token_expiry"))
                    if exp and (exp - datetime.now()).total_seconds() > 240:
                        wait_s = max(1, int((exp - datetime.now()).total_seconds() - 240))
                        return render_upload(err=f"Please wait {wait_s} seconds before resending another OTP.", code=429)

                otp_code = generate_otp(6)
                otp_hash = _hash_otp(otp_code)
                expiry = datetime.now() + timedelta(minutes=5)

                email_res = send_otp_email_detailed(
                    to_email=patient["email"],
                    otp_code=otp_code,
                    requester_name=patient["name"],
                    health_id=patient["health_id"],
                    permission="READ_WRITE",
                    valid_minutes=5,
                    purpose=f"Record Upload Authorization by Dr. {session.get('name', 'Clinician')} ({purpose})",
                )
                if not email_res["ok"]:
                    cursor.execute(
                        """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                           VALUES (%s, %s, %s, %s, %s)""",
                        ("UPLOAD_OTP_EMAIL_FAILED", doctor_id, patient["health_id"], email_res.get("code") or "smtp_error", 0),
                    )
                    connection.commit()
                    return render_upload(err=email_res["error"], code=503 if email_res.get("code") == "missing_config" else 502)

                # Invalidate any prior unused upload OTP requests for this doctor/patient pair
                cursor.execute(
                    """
                    UPDATE access_requests
                    SET status = 'expired', access_token = NULL, access_token_hash = NULL
                    WHERE requester_user_id = %s
                      AND UPPER(health_id) = %s
                      AND flow_type = 'upload_record'
                      AND status IN ('otp_sent', 'approved')
                      AND revoked_at IS NULL
                    """,
                    (doctor_id, patient["health_id"]),
                )

                cursor.execute(
                    """
                    INSERT INTO access_requests
                    (
                        health_id, patient_id, doctor_name, purpose, status, permission,
                        access_token, access_token_hash, token_expiry, otp_used, otp_attempts,
                        patient_approved, session_duration_minutes, flow_type,
                        requester_user_id, requester_email
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        patient["health_id"],
                        patient["id"],
                        session.get("name", "Clinician"),
                        purpose,
                        "otp_sent",
                        "READ_WRITE",
                        None,
                        otp_hash,
                        expiry,
                        0,
                        0,
                        0,
                        15,
                        "upload_record",
                        doctor_id,
                        session.get("email", ""),
                    ),
                )
                req_id = cursor.lastrowid
                cursor.execute(
                    """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                       VALUES (%s, %s, %s, %s, %s)""",
                    (
                        "UPLOAD_OTP_SENT",
                        doctor_id,
                        patient["health_id"],
                        f"Upload authorization request #{req_id} created; OTP emailed to {email_res['masked_email']}",
                        1,
                    ),
                )
                cursor.execute(
                    """INSERT INTO admin_alerts (alert_type, message, health_id, performed_by)
                       VALUES (%s, %s, %s, %s)""",
                    (
                        "ACCESS_REQUESTED",
                        f"Dr. {session.get('name', 'Clinician')} requested upload authorization for Health ID {patient['health_id']}.",
                        patient["health_id"],
                        doctor_id,
                    ),
                )
                connection.commit()
            finally:
                cursor.close()
                connection.close()

            session["pending_upload_req_id"] = req_id
            session["upload_masked_email"] = email_res["masked_email"]
            return render_upload(
                info=f"6-digit verification OTP sent to the patient's registered email ({email_res['masked_email']}). Awaiting explicit patient consent approval and OTP confirmation.",
                code=200,
            )

        elif action == "verify_otp":
            if not _check_rate_limit(f"upload_verify_otp:{doctor_id}:{request.remote_addr or 'local'}", limit=12, window_seconds=120):
                return render_upload(err="Too many OTP verification attempts. Please wait a couple of minutes.", code=429)

            entered_otp = (request.form.get("otp") or "").strip()
            req_id = request.form.get("request_id") or session.get("pending_upload_req_id")
            if not re.match(r"^\d{6}$", entered_otp):
                return render_upload(err="Please enter a valid 6-digit numeric OTP.", code=400)
            if not req_id:
                return render_upload(err="No pending patient verification request. Enter Health ID and send OTP first.", code=400)

            connection = get_db_connection()
            cursor = connection.cursor(dictionary=True)
            try:
                cursor.execute(
                    """
                    SELECT * FROM access_requests
                    WHERE id = %s AND requester_user_id = %s
                    LIMIT 1
                    """,
                    (req_id, doctor_id),
                )
                req_row = cursor.fetchone()
                if not req_row:
                    return render_upload(err="Authorization request not found for your doctor account.", code=403)

                hid = req_row["health_id"]
                if req_row.get("patient_id") == doctor_id:
                    return render_upload(err="A doctor cannot authorize their own patient record request.", code=403)

                if req_row.get("revoked_at") or req_row.get("status") in ("denied", "revoked"):
                    cursor.execute(
                        """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                           VALUES (%s, %s, %s, %s, %s)""",
                        ("UPLOAD_OTP_REJECTED", doctor_id, hid, f"Authorization rejected/revoked for request #{req_row['id']}", 0),
                    )
                    connection.commit()
                    return render_upload(err="Authorization was rejected or revoked by the patient.", code=403)

                if req_row.get("otp_used"):
                    cursor.execute(
                        """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                           VALUES (%s, %s, %s, %s, %s)""",
                        ("UPLOAD_OTP_REUSED", doctor_id, hid, f"Blocked reuse of OTP for request #{req_row['id']}", 0),
                    )
                    connection.commit()
                    return render_upload(err="This OTP has already been used. Request a new verification OTP.", code=403)

                exp = _as_datetime(req_row.get("token_expiry"))
                if not exp or datetime.now() > exp or req_row.get("status") == "expired":
                    cursor.execute(
                        "UPDATE access_requests SET status = 'expired', access_token_hash = NULL WHERE id = %s",
                        (req_row["id"],),
                    )
                    cursor.execute(
                        """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                           VALUES (%s, %s, %s, %s, %s)""",
                        ("UPLOAD_OTP_EXPIRED", doctor_id, hid, f"Expired OTP rejected for request #{req_row['id']}", 0),
                    )
                    connection.commit()
                    return render_upload(err="Verification OTP expired (5-minute window elapsed). Please request a new OTP.", code=400)

                if int(req_row.get("otp_attempts") or 0) >= 5:
                    cursor.execute(
                        "UPDATE access_requests SET status = 'expired', access_token_hash = NULL WHERE id = %s",
                        (req_row["id"],),
                    )
                    connection.commit()
                    return render_upload(err="Too many incorrect OTP attempts. Please request a new OTP.", code=429)

                if not req_row.get("patient_approved") or req_row.get("status") != "approved":
                    return render_upload(
                        err="Awaiting patient approval: the patient must explicitly approve your access request in their portal first.",
                        code=403,
                    )

                stored_hash = req_row.get("access_token_hash") or ""
                if not stored_hash or not hmac.compare_digest(_hash_otp(entered_otp), stored_hash):
                    new_attempts = int(req_row.get("otp_attempts") or 0) + 1
                    cursor.execute(
                        "UPDATE access_requests SET otp_attempts = %s WHERE id = %s",
                        (new_attempts, req_row["id"]),
                    )
                    cursor.execute(
                        """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                           VALUES (%s, %s, %s, %s, %s)""",
                        ("UPLOAD_OTP_FAILED", doctor_id, hid, f"Incorrect OTP attempt #{new_attempts} on request #{req_row['id']}", 0),
                    )
                    connection.commit()
                    remaining_tries = max(0, 5 - new_attempts)
                    return render_upload(err=f"Incorrect OTP. {remaining_tries} attempt(s) remaining.", code=401)

                duration_mins = int(req_row.get("session_duration_minutes") or 15)
                auth_until = datetime.now() + timedelta(minutes=duration_mins)
                cursor.execute(
                    """
                    UPDATE access_requests
                    SET status = 'active',
                        otp_used = 1,
                        access_token = NULL,
                        access_token_hash = NULL,
                        authorized_until = %s
                    WHERE id = %s
                    """,
                    (auth_until, req_row["id"]),
                )
                cursor.execute(
                    """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                       VALUES (%s, %s, %s, %s, %s)""",
                    (
                        "UPLOAD_AUTH_VERIFIED",
                        doctor_id,
                        hid,
                        f"Upload authorization #{req_row['id']} verified via single-use OTP ({duration_mins} min)",
                        1,
                    ),
                )
                connection.commit()
            finally:
                cursor.close()
                connection.close()

            session["authorized_request_id"] = req_row["id"]
            session["granted_health_id"] = req_row["health_id"]
            session["granted_permission"] = req_row.get("permission") or "READ_WRITE"
            session["authorized_until"] = auth_until.isoformat()
            session["token_expiry"] = auth_until.isoformat()
            session["granted_at"] = datetime.now().isoformat()
            session.pop("pending_upload_req_id", None)
            return render_upload(info="Authorization successful. You can now encrypt and upload the patient's medical record.", code=200)

        # Default action: Encrypt & Save Medical Record
        submitted_hid = (request.form.get("health_id") or "").strip().upper()
        auth_session = _get_active_authorized_session(require_write=True)
        if not auth_session:
            connection = get_db_connection()
            cursor = connection.cursor()
            try:
                cursor.execute(
                    """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                       VALUES (%s, %s, %s, %s, %s)""",
                    ("UNAUTHORIZED_UPLOAD_BLOCKED", doctor_id, submitted_hid or None, "Blocked upload without active OTP authorization", 0),
                )
                connection.commit()
            finally:
                cursor.close()
                connection.close()
            return render_upload(
                err="Patient OTP authorization is required (or has expired/been revoked) before uploading medical records.",
                code=403,
            )

        verified_hid = (auth_session.get("health_id") or "").strip().upper()
        if submitted_hid and submitted_hid != verified_hid:
            connection = get_db_connection()
            cursor = connection.cursor()
            try:
                cursor.execute(
                    """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                       VALUES (%s, %s, %s, %s, %s)""",
                    (
                        "IDOR_ATTEMPT_BLOCKED",
                        doctor_id,
                        submitted_hid,
                        f"Tampered Health ID {submitted_hid} rejected (authorized for {verified_hid})",
                        0,
                    ),
                )
                connection.commit()
            finally:
                cursor.close()
                connection.close()
            return render_upload(
                err="Security violation blocked: Patient Health ID cannot be altered after OTP authorization.",
                code=403,
            )

        record_type = (request.form.get("record_type") or "").strip()
        if not record_type:
            return render_upload(err="Please select a Record Type.", code=400)

        checkup_date = (request.form.get("checkup_date") or "").strip() or None
        disease = (request.form.get("disease") or "").strip()
        treatment = (request.form.get("treatment") or "").strip()
        medicine = (request.form.get("medicine") or "").strip()
        treatment_duration = (request.form.get("treatment_duration") or "").strip()

        enc_disease = encrypt_field(disease)
        enc_treatment = encrypt_field(treatment)
        enc_medicine = encrypt_field(medicine)
        enc_treatment_duration = encrypt_field(treatment_duration)

        medical_file = request.files.get("medical_file")
        if not medical_file or not medical_file.filename:
            return render_upload(err="Please select a medical file.", code=400)

        filename = secure_filename(medical_file.filename)
        if not filename:
            return render_upload(err="Invalid file name.", code=400)

        stem, ext = os.path.splitext(filename)
        filename = f"{stem}_{secrets.token_hex(4)}{ext}"
        file_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        medical_file.save(file_path)

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        try:
            patient_id = auth_session.get("patient_id")
            if not patient_id:
                cursor.execute(
                    "SELECT id FROM users WHERE UPPER(health_id) = %s AND role IN ('patient', 'admin') LIMIT 1",
                    (verified_hid,),
                )
                row = cursor.fetchone()
                patient_id = row["id"] if row else None

            if not patient_id or patient_id == doctor_id:
                if os.path.exists(file_path):
                    os.remove(file_path)
                return render_upload(err="Authorized patient account could not be resolved.", code=403)

            cursor.execute(
                """
                INSERT INTO medical_records
                (
                    patient_id, hospital_id, doctor_id, record_type, file_name, file_path,
                    checkup_date, disease, treatment, medicine, treatment_duration
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    patient_id,
                    doctor_id,
                    doctor_id,
                    record_type,
                    filename,
                    file_path,
                    checkup_date,
                    enc_disease,
                    enc_treatment,
                    enc_medicine,
                    enc_treatment_duration,
                ),
            )
            record_id = cursor.lastrowid
            cursor.execute(
                """INSERT INTO audit_log (action, performed_by, target_health_id, record_id, details, success)
                   VALUES (%s, %s, %s, %s, %s, %s)""",
                (
                    "RECORD_UPLOADED",
                    doctor_id,
                    verified_hid,
                    record_id,
                    f"Encrypted {record_type} uploaded under authorization #{auth_session['id']}",
                    1,
                ),
            )
            connection.commit()
        except Exception as exc:
            connection.rollback()
            if os.path.exists(file_path):
                os.remove(file_path)
            print(f"[upload_record] Failed to save record: {exc}")
            return render_upload(err="Could not save the medical record. Please check the entered details and try again.", code=500)
        finally:
            cursor.close()
            connection.close()

        return notice(
            "Record uploaded",
            f"The medical file was encrypted with AES-256-GCM and saved for authorized patient {verified_hid} (Authorization #{auth_session['id']}).",
            ok=True,
            back="/clinician-dashboard",
        )

    auth_ctx = _upload_auth_state(doctor_id)
    return render_template(
        "upload_record.html",
        doctor_id=doctor_id,
        prefill_health_id=auth_ctx["health_id"],
        error=error_msg,
        info_msg=info_msg,
        form_data=form_data,
        auth_ctx=auth_ctx,
    ), status_code


# =========================
# PART 2 - PATIENT MEDICAL RECORDS (UNIFIED HUB)
# =========================

RECORD_CATEGORIES = [
    ("summary", "Medical Summary"),
    ("diagnosis", "Diagnosis & Medical History"),
    ("prescriptions", "Prescriptions & Medicines"),
    ("reports", "Medical Reports & Documents"),
    ("treatments", "Treatment Records"),
]


def _classify_record_category(record_type):
    """Map stored record_type text to a clinical bucket for summary & filtering."""
    rt = (record_type or "").strip().lower()
    if any(k in rt for k in ("x-ray", "xray", "mri", "ct ", "ct scan", "ultrasound", "imaging", "scan", "radiology", "sonography", "ecg", "ekg", "echo", "mammogram")):
        return "imaging"
    if any(k in rt for k in ("vaccin", "immuniz", "booster", "flu shot", "tetanus")):
        return "vaccination"
    if any(k in rt for k in ("lab", "blood", "cbc", "urine", "pathology", "biopsy", "glucose", "thyroid", "lipid", "hba1c", "culture", "serology", "panel")):
        return "lab"
    if any(k in rt for k in ("prescrip", "rx", "medication", "medicine", "pharmacy", "refill")):
        return "prescription"
    return "consultation"


def _fetch_patient_records(patient_id):
    """Load, decrypt, sort chronologically (latest first), and organize all patient medical records."""
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT mr.*, u_doc.name AS clinician_name
            FROM medical_records mr
            LEFT JOIN users u_doc ON mr.doctor_id = u_doc.id
            WHERE mr.patient_id = %s
            ORDER BY mr.upload_date DESC, mr.id DESC
            """,
            (patient_id,),
        )
        raw_records = cursor.fetchall()
    finally:
        cursor.close()
        connection.close()

    records = _normalize_datetimes([decrypt_record(r) for r in raw_records], ("upload_date",))

    for rec in records:
        slug = _classify_record_category(rec.get("record_type"))
        rec["category_slug"] = slug
        rec["source_label"] = f"Dr. {rec['clinician_name']}" if rec.get("clinician_name") else "Self-Uploaded"
        upload_str = rec["upload_date"].strftime("%Y-%m-%d") if rec.get("upload_date") else ""
        rec["display_date"] = str(rec.get("checkup_date") or upload_str or "—")[:10]

        has_disease = bool((rec.get("disease") or "").strip())
        has_treatment = bool((rec.get("treatment") or "").strip())
        has_medicine = bool((rec.get("medicine") or "").strip())
        has_file = bool((rec.get("file_name") or "").strip())

        rec["in_diagnosis"] = has_disease or slug == "consultation"
        rec["in_prescriptions"] = has_medicine or slug == "prescription"
        rec["in_reports"] = has_file or slug in ("lab", "imaging", "vaccination", "consultation")
        rec["in_treatments"] = has_treatment or bool((rec.get("checkup_date") or "").strip())

    # Sort newest first by clinical date, then upload timestamp, then ID
    records.sort(
        key=lambda r: (
            r["display_date"] if r["display_date"] != "—" else "",
            r["upload_date"].isoformat() if r.get("upload_date") else "",
            int(r.get("id") or 0),
        ),
        reverse=True,
    )

    counts = {
        "summary": len(records),
        "diagnosis": sum(1 for r in records if r["in_diagnosis"]),
        "prescriptions": sum(1 for r in records if r["in_prescriptions"]),
        "reports": sum(1 for r in records if r["in_reports"]),
        "treatments": sum(1 for r in records if r["in_treatments"]),
    }

    latest_rec = records[0] if records else None
    summary = {
        "total_records": len(records),
        "total_prescriptions": counts["prescriptions"],
        "total_lab_reports": sum(1 for r in records if r["category_slug"] in ("lab", "imaging")),
        "total_consultations": sum(1 for r in records if r["category_slug"] == "consultation"),
        "latest_update": (
            {
                "title": latest_rec.get("disease") or latest_rec.get("record_type") or "Medical Update",
                "record_type": latest_rec.get("record_type") or "Record",
                "date": latest_rec.get("display_date") or "—",
                "doctor": latest_rec.get("source_label") or "Doctor",
            }
            if latest_rec
            else None
        ),
    }

    filters = {
        "types": sorted({(r.get("record_type") or "").strip() for r in records if (r.get("record_type") or "").strip()}),
        "diseases": sorted({(r.get("disease") or "").strip() for r in records if (r.get("disease") or "").strip()}),
        "doctors": sorted({r["source_label"] for r in records if r.get("source_label")}),
        "dates": sorted({r["display_date"] for r in records if r.get("display_date") and r["display_date"] != "—"}, reverse=True),
    }

    return records, counts, summary, filters


@app.route("/my-records", methods=["GET", "POST"])
def my_records():

    if "user_id" not in session:
        return redirect("/login")

    if not is_owner():
        return access_denied()

    gate = _require_patient_verified()
    if gate:
        return gate

    valid_tabs = {slug for slug, _ in RECORD_CATEGORIES} | {"upload"}
    active_tab = (request.args.get("tab") or "summary").strip().lower()
    if active_tab == "all":
        active_tab = "summary"
    elif active_tab == "lab":
        active_tab = "reports"
    elif active_tab == "prescription":
        active_tab = "prescriptions"
    elif active_tab == "consultation":
        active_tab = "diagnosis"
    elif active_tab in ("vaccination", "imaging"):
        active_tab = "reports"
    if active_tab not in valid_tabs:
        active_tab = "summary"

    upload_error = None
    form_data = {}

    if request.method == "POST":
        active_tab = "upload"
        form_data = request.form
        record_type = (request.form.get("record_type") or "").strip()
        checkup_date = (request.form.get("checkup_date") or "").strip() or None
        disease = (request.form.get("disease") or "").strip()
        treatment = (request.form.get("treatment") or "").strip()
        medicine = (request.form.get("medicine") or "").strip()
        treatment_duration = (request.form.get("treatment_duration") or "").strip()
        medical_file = request.files.get("medical_file")

        if not record_type:
            upload_error = "Please select a medical record category."
        elif not medical_file or not medical_file.filename:
            upload_error = "Please choose a medical file (PDF, image, or report) to upload."
        else:
            filename = secure_filename(medical_file.filename)
            if not filename:
                upload_error = "Invalid file name. Please rename the file and try again."
            else:
                stem, ext = os.path.splitext(filename)
                filename = f"{stem}_{secrets.token_hex(4)}{ext}"
                file_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
                medical_file.save(file_path)

                enc_disease = encrypt_field(disease)
                enc_treatment = encrypt_field(treatment)
                enc_medicine = encrypt_field(medicine)
                enc_treatment_duration = encrypt_field(treatment_duration)

                connection = get_db_connection()
                cursor = connection.cursor()
                try:
                    cursor.execute(
                        """
                        INSERT INTO medical_records
                        (
                            patient_id,
                            hospital_id,
                            doctor_id,
                            record_type,
                            file_name,
                            file_path,
                            checkup_date,
                            disease,
                            treatment,
                            medicine,
                            treatment_duration
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            session["user_id"],
                            None,
                            None,
                            record_type,
                            filename,
                            file_path,
                            checkup_date,
                            enc_disease,
                            enc_treatment,
                            enc_medicine,
                            enc_treatment_duration,
                        ),
                    )
                    cursor.execute(
                        """
                        INSERT INTO audit_log
                        (action, performed_by, target_health_id, details, success)
                        VALUES (%s, %s, %s, %s, %s)
                        """,
                        (
                            "PATIENT_RECORD_UPLOAD",
                            session["user_id"],
                            session.get("health_id"),
                            f"Patient uploaded {record_type} ({filename})",
                            1,
                        ),
                    )
                    connection.commit()
                except Exception as exc:
                    connection.rollback()
                    if os.path.exists(file_path):
                        os.remove(file_path)
                    print(f"[my_records] Failed to save patient record: {exc}")
                    upload_error = "Could not save your medical record. Please check the entered details and try again."
                finally:
                    cursor.close()
                    connection.close()

                if not upload_error:
                    session["flash"] = f"'{record_type}' encrypted and added to your Medical Records."
                    return redirect(url_for("my_records", tab="reports"))

    records, category_counts, summary, filters = _fetch_patient_records(session["user_id"])
    flash_msg = session.pop("flash", None)

    return render_template(
        "my_records.html",
        records=records,
        categories=RECORD_CATEGORIES,
        category_counts=category_counts,
        summary=summary,
        filters=filters,
        active_tab=active_tab,
        upload_error=upload_error,
        form_data=form_data,
        flash_msg=flash_msg,
    )


# =========================
# PART 2 - SERVE MEDICAL FILE
# =========================

@app.route("/uploads/<filename>")
def uploaded_file(filename):

    if "user_id" not in session:
        return redirect("/login")

    safe_name = os.path.basename(filename)
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT mr.patient_id, mr.hospital_id, mr.doctor_id, u.health_id
            FROM medical_records mr
            JOIN users u ON mr.patient_id = u.id
            WHERE mr.file_name = %s
            LIMIT 1
            """,
            (safe_name,),
        )
        rec = cursor.fetchone()
    finally:
        cursor.close()
        connection.close()

    if not rec:
        return notice("File not found", "The requested medical file does not exist.", back=home_for_role()), 404

    allowed = False
    audit_action = None
    if is_owner() and _has_verified_patient_identity() and rec["patient_id"] == session["user_id"]:
        allowed = True
    elif (is_clinician() or is_accessor()) and _has_active_otp_grant(rec["health_id"]):
        allowed = True
        audit_action = "RECORD_DOWNLOADED"

    if not allowed:
        return access_denied()

    if audit_action:
        conn2 = get_db_connection()
        cur2 = conn2.cursor()
        try:
            cur2.execute(
                """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                   VALUES (%s, %s, %s, %s, %s)""",
                (audit_action, session["user_id"], rec["health_id"], f"Downloaded authorized file: {safe_name}", 1),
            )
            conn2.commit()
        finally:
            cur2.close()
            conn2.close()

    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        safe_name
    )


# =========================
# PATIENT ACCESS MANAGEMENT (CENTRALIZED AUTHORIZATION)
# =========================

def _fetch_requester_requests(requester_id):
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT id, health_id, doctor_name, purpose, status, permission,
                   token_expiry, otp_used, patient_approved, session_duration_minutes,
                   authorized_until, revoked_at, flow_type, created_at
            FROM access_requests
            WHERE requester_user_id = %s
            ORDER BY id DESC
            LIMIT 25
            """,
            (requester_id,),
        )
        rows = _normalize_datetimes(cursor.fetchall(), ("created_at", "token_expiry", "authorized_until", "revoked_at"))
    finally:
        cursor.close()
        connection.close()

    now = datetime.now()
    for row in rows:
        st = (row.get("status") or "").lower()
        auth_until = row.get("authorized_until")
        tok_exp = row.get("token_expiry")
        if st == "active" and auth_until and now > auth_until:
            row["effective_status"] = "expired"
        elif st in ("approved", "otp_sent") and tok_exp and now > tok_exp and not row.get("otp_used"):
            row["effective_status"] = "expired"
        else:
            row["effective_status"] = st
    return rows


@app.route("/request-access", methods=["GET", "POST"])
def request_access():

    if "user_id" not in session:
        return redirect("/login")

    if not (is_accessor() or is_clinician()):
        return access_denied()

    error_msg = None
    info_msg = None
    sent = False
    status_code = 200
    default_perm = "READ_WRITE" if is_clinician() else "READ"

    if request.method == "POST":

        health_id = (request.form.get("health_id") or "").strip().upper()
        doctor_name = session.get("name", "Clinician").strip()
        purpose = (request.form.get("purpose") or "").strip()
        permission = (request.form.get("permission") or default_perm).strip()
        requester_id = session["user_id"]
        requester_email = session.get("email", "")

        try:
            duration_mins = int(request.form.get("session_duration") or 15)
        except ValueError:
            duration_mins = 15
        if duration_mins not in (5, 15, 30, 60):
            duration_mins = 15

        if permission not in ("READ", "WRITE", "READ_WRITE"):
            permission = default_perm

        if not health_id or not re.match(r"^HID-[A-Z0-9-]{4,30}$", health_id):
            error_msg = "Please enter a valid Patient Health ID (e.g. HID-2026-XXXXXX)."
            status_code = 400
        elif not purpose or len(purpose) < 3:
            error_msg = "Please enter a clear clinical or verification purpose."
            status_code = 400
        else:
            connection = get_db_connection()
            cursor = connection.cursor(dictionary=True)
            try:
                cursor.execute(
                    """
                    SELECT id, name, email, health_id FROM users
                    WHERE UPPER(health_id) = %s AND role IN ('patient', 'admin')
                    LIMIT 1
                    """,
                    (health_id,),
                )
                patient = cursor.fetchone()
                if not patient or patient["id"] == requester_id:
                    error_msg = "Invalid Patient Health ID or ineligible account."
                    status_code = 404
                else:
                    # Prevent duplicate pending/approved/active authorization sessions
                    cursor.execute(
                        """
                        SELECT id, status, token_expiry, authorized_until
                        FROM access_requests
                        WHERE requester_user_id = %s
                          AND UPPER(health_id) = %s
                          AND revoked_at IS NULL
                          AND status IN ('pending', 'otp_sent', 'approved', 'active')
                        ORDER BY id DESC
                        LIMIT 1
                        """,
                        (requester_id, patient["health_id"]),
                    )
                    existing = cursor.fetchone()
                    now = datetime.now()
                    is_dup = False
                    if existing:
                        st = existing["status"]
                        if st in ("pending", "otp_sent"):
                            exp = _as_datetime(existing.get("token_expiry"))
                            if st == "pending" or (exp and exp > now):
                                is_dup = True
                        elif st == "approved":
                            exp = _as_datetime(existing.get("token_expiry"))
                            is_dup = bool(exp and exp > now)
                        elif st == "active":
                            au = _as_datetime(existing.get("authorized_until"))
                            is_dup = bool(au and au > now)

                    if is_dup:
                        error_msg = "An active or pending authorization request already exists for this patient. Wait for patient OTP approval or end the existing session first."
                        status_code = 409
                    else:
                        otp_code = generate_otp(6)
                        otp_hash = _hash_otp(otp_code)
                        expiry = now + timedelta(minutes=5)
                        email_res = send_otp_email_detailed(
                            to_email=patient["email"],
                            otp_code=otp_code,
                            requester_name=patient["name"],
                            health_id=patient["health_id"],
                            permission=permission,
                            valid_minutes=5,
                            purpose=f"Patient Consent Authorization for {doctor_name} ({purpose})",
                        )
                        if not email_res["ok"]:
                            error_msg = email_res["error"]
                            status_code = 503 if email_res.get("code") == "missing_config" else 502
                        else:
                            cursor.execute(
                                """
                                INSERT INTO access_requests
                                (
                                    health_id, patient_id, doctor_name, purpose, status, permission,
                                    access_token, access_token_hash, token_expiry, otp_used, otp_attempts,
                                    patient_approved, session_duration_minutes, flow_type, requester_user_id, requester_email
                                )
                                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                                """,
                                (
                                    patient["health_id"],
                                    patient["id"],
                                    doctor_name,
                                    purpose,
                                    "otp_sent",
                                    permission,
                                    None,
                                    otp_hash,
                                    expiry,
                                    0,
                                    0,
                                    0,
                                    duration_mins,
                                    "record_access",
                                    requester_id,
                                    requester_email,
                                ),
                            )
                            new_req_id = cursor.lastrowid
                            cursor.execute(
                                """INSERT INTO audit_log
                                   (action, performed_by, target_health_id, details, success)
                                   VALUES (%s, %s, %s, %s, %s)""",
                                (
                                    "REQUEST_SUBMITTED",
                                    requester_id,
                                    patient["health_id"],
                                    f"Access request #{new_req_id} submitted by {doctor_name} ({permission}, {duration_mins}m); OTP emailed to {email_res['masked_email']}",
                                    1,
                                ),
                            )
                            cursor.execute(
                                """INSERT INTO admin_alerts
                                   (alert_type, message, health_id, performed_by)
                                   VALUES (%s, %s, %s, %s)""",
                                (
                                    "ACCESS_REQUESTED",
                                    f"{doctor_name} ({session.get('role', 'clinician')}) submitted access request #{new_req_id} for Health ID {patient['health_id']}.",
                                    patient["health_id"],
                                    requester_id,
                                ),
                            )
                            connection.commit()
                            sent = True
                            info_msg = f"Access request sent and a 6-digit approval OTP was emailed to the patient ({email_res['masked_email']}). Once the patient approves using that OTP, temporary access unlocks automatically."
            finally:
                cursor.close()
                connection.close()

    my_requests = _fetch_requester_requests(session["user_id"])
    active_auth = _get_active_authorized_session(log_invalid=False)
    return (
        render_template(
            "request_access.html",
            sent=sent,
            error_msg=error_msg,
            info_msg=info_msg,
            prefill_health_id=(request.args.get("health_id") or "").strip().upper(),
            default_perm=default_perm,
            my_requests=my_requests,
            active_auth=active_auth,
        ),
        status_code,
    )


# =========================
# PATIENT REQUESTS
# =========================

@app.route("/patient-requests")
def patient_requests():

    if "user_id" not in session:
        return redirect("/login")

    if not is_owner():
        return access_denied()

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    query = """
    SELECT *
    FROM access_requests
    WHERE health_id = %s
    ORDER BY id DESC
    """

    cursor.execute(query, (session["health_id"],))
    requests_list = _normalize_datetimes(cursor.fetchall(), ("created_at", "token_expiry", "authorized_until", "revoked_at"))

    cursor.execute(
        """
        SELECT al.action, al.details, al.success, al.created_at, u.name AS performer_name
        FROM audit_log al
        LEFT JOIN users u ON al.performed_by = u.id
        WHERE al.target_health_id = %s
        ORDER BY al.created_at DESC, al.id DESC
        LIMIT 25
        """,
        (session["health_id"],),
    )
    security_activity = _normalize_datetimes(cursor.fetchall(), ("created_at",))

    cursor.close()
    connection.close()

    consent_summary = {
        "pending": sum(1 for r in requests_list if r.get("status") in ("pending", "otp_sent")),
        "approved": sum(1 for r in requests_list if r.get("status") in ("approved", "active") and not r.get("revoked_at")),
        "rejected": sum(1 for r in requests_list if r.get("status") == "denied"),
        "revoked": sum(1 for r in requests_list if r.get("status") == "revoked" or r.get("revoked_at")),
    }

    return render_template(
        "patient_requests.html",
        access_requests=requests_list,
        security_activity=security_activity,
        consent_summary=consent_summary,
        flash_msg=session.pop("flash", None),
        error_msg=session.pop("req_error", None),
    )


# =========================
# APPROVE / DENY / REVOKE
# =========================

@app.route("/approve/<int:request_id>", methods=["POST"])
def approve(request_id):

    if "user_id" not in session:
        return redirect("/login")

    if not is_owner():
        return access_denied()

    entered_otp = (request.form.get("otp") or "").strip()

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute("SELECT * FROM access_requests WHERE id = %s", (request_id,))
        access_request = cursor.fetchone()

        if not access_request or (
            session.get("health_id") and access_request["health_id"] != session.get("health_id")
        ):
            return notice("Request not found", "That access request does not exist.", back="/patient-requests"), 404

        # Doctor / requester must never be able to approve their own request
        if access_request.get("requester_user_id") == session["user_id"]:
            return notice("Action blocked", "You cannot approve your own access request.", back="/patient-requests"), 403

        if access_request.get("revoked_at") or access_request.get("status") not in ("pending", "otp_sent"):
            return notice("Request closed", "This request has already been processed, expired, or revoked.", back="/patient-requests"), 400

        if access_request.get("otp_used"):
            return notice("OTP already used", "This verification OTP was already used. Ask the doctor to submit a new request.", back="/patient-requests"), 403

        requester_name = access_request.get("doctor_name", "Requester")
        permission = access_request.get("permission", "READ")
        health_id = access_request["health_id"]
        now = datetime.now()

        try:
            duration_mins = int(request.form.get("session_duration") or access_request.get("session_duration_minutes") or 15)
        except ValueError:
            duration_mins = 15
        if duration_mins not in (5, 15, 30, 60):
            duration_mins = 15

        exp = _as_datetime(access_request.get("token_expiry"))
        if not exp or now > exp:
            cursor.execute(
                "UPDATE access_requests SET status = 'expired', access_token = NULL, access_token_hash = NULL WHERE id = %s",
                (request_id,),
            )
            cursor.execute(
                """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                   VALUES (%s, %s, %s, %s, %s)""",
                ("OTP_EXPIRED", session["user_id"], health_id, f"Expired OTP on request #{request_id} rejected during patient approval", 0),
            )
            connection.commit()
            return notice("OTP expired", "The 6-digit approval OTP has expired (5 minutes). Ask the doctor to resend a new OTP.", back="/patient-requests"), 400

        attempts = int(access_request.get("otp_attempts") or 0)
        if attempts >= 5:
            cursor.execute(
                "UPDATE access_requests SET status = 'expired', access_token = NULL, access_token_hash = NULL WHERE id = %s",
                (request_id,),
            )
            connection.commit()
            return notice("Too many attempts", "Too many incorrect OTP attempts. Ask the doctor to request a new OTP.", back="/patient-requests"), 429

        stored_hash = access_request.get("access_token_hash") or ""
        if not re.match(r"^\d{6}$", entered_otp) or not stored_hash or not hmac.compare_digest(_hash_otp(entered_otp), stored_hash):
            new_attempts = attempts + 1
            if new_attempts >= 5:
                cursor.execute(
                    "UPDATE access_requests SET otp_attempts = %s, status = 'expired', access_token_hash = NULL WHERE id = %s",
                    (new_attempts, request_id),
                )
            else:
                cursor.execute(
                    "UPDATE access_requests SET otp_attempts = %s WHERE id = %s",
                    (new_attempts, request_id),
                )
            cursor.execute(
                """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                   VALUES (%s, %s, %s, %s, %s)""",
                ("PATIENT_APPROVAL_OTP_FAILED", session["user_id"], health_id, f"Incorrect patient approval OTP attempt #{new_attempts} on request #{request_id}", 0),
            )
            connection.commit()
            rem = max(0, 5 - new_attempts)
            status_code = 429 if new_attempts >= 5 else 401
            return notice("Incorrect OTP", f"The 6-digit OTP did not match. {rem} attempt(s) remaining.", back="/patient-requests"), status_code

        auth_until = now + timedelta(minutes=duration_mins)
        cursor.execute(
            """
            UPDATE access_requests
            SET status = 'active',
                patient_approved = 1,
                otp_used = 1,
                access_token = NULL,
                access_token_hash = NULL,
                session_duration_minutes = %s,
                authorized_until = %s
            WHERE id = %s
            """,
            (duration_mins, auth_until, request_id),
        )
        cursor.execute(
            """INSERT INTO audit_log
               (action, performed_by, target_health_id, details, success)
               VALUES (%s, %s, %s, %s, %s)""",
            (
                "ACCESS_APPROVED_BY_OTP",
                session["user_id"],
                health_id,
                f"Patient verified OTP and granted temporary access (#{request_id}) to {requester_name} ({permission}, {duration_mins}m)",
                1,
            ),
        )
        cursor.execute(
            """INSERT INTO admin_alerts
               (alert_type, message, health_id, performed_by)
               VALUES (%s, %s, %s, %s)""",
            (
                "ACCESS_APPROVED",
                f"Patient approved access request #{request_id} via OTP for {requester_name} (Health ID: {health_id}, {permission}).",
                health_id,
                session["user_id"],
            ),
        )
        connection.commit()
    finally:
        cursor.close()
        connection.close()

    return render_template(
        "approve_success.html",
        requester_name=requester_name,
        masked_email=mask_email(session.get("email") or ""),
        expiry=auth_until,
        permission=permission,
        duration_mins=duration_mins,
        health_id=health_id,
        request_id=request_id,
    )


@app.route("/deny/<int:request_id>", methods=["POST"])
def deny(request_id):

    if "user_id" not in session:
        return redirect("/login")

    if not is_owner():
        return access_denied()

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute("SELECT * FROM access_requests WHERE id = %s", (request_id,))
        access_request = cursor.fetchone()

        if not access_request or (
            session.get("health_id") and access_request["health_id"] != session.get("health_id")
        ):
            return notice("Request not found", "That access request does not exist.", back="/patient-requests"), 404

        denied_health_id = access_request["health_id"]
        denied_requester = access_request.get("doctor_name", "Unknown")

        cursor.execute(
            """
            UPDATE access_requests
            SET status = %s,
                patient_approved = 0,
                access_token = NULL,
                access_token_hash = NULL,
                revoked_by = %s
            WHERE id = %s
            """,
            ("denied", session.get("user_id"), request_id),
        )

        cursor.execute(
            """INSERT INTO audit_log
               (action, performed_by, target_health_id, details, success)
               VALUES (%s, %s, %s, %s, %s)""",
            (
                "ACCESS_DENIED",
                session.get("user_id"),
                denied_health_id,
                f"Access request #{request_id} rejected for {denied_requester}",
                1,
            ),
        )
        cursor.execute(
            """INSERT INTO admin_alerts
               (alert_type, message, health_id, performed_by)
               VALUES (%s, %s, %s, %s)""",
            (
                "ACCESS_DENIED",
                f"Patient rejected access request #{request_id} from {denied_requester} for Health ID {denied_health_id}.",
                denied_health_id,
                session.get("user_id"),
            ),
        )
        connection.commit()
    finally:
        cursor.close()
        connection.close()

    session["flash"] = "Access request rejected."
    return redirect("/patient-requests")


@app.route("/revoke/<int:request_id>", methods=["POST"])
def revoke(request_id):

    if "user_id" not in session:
        return redirect("/login")

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        cursor.execute("SELECT * FROM access_requests WHERE id = %s", (request_id,))
        req = cursor.fetchone()
        if not req:
            return notice("Request not found", "That authorization session does not exist.", back=home_for_role()), 404

        can_revoke = False
        if is_owner() and req.get("health_id") == session.get("health_id"):
            can_revoke = True
        elif (is_clinician() or is_accessor()) and req.get("requester_user_id") == session["user_id"]:
            can_revoke = True

        if not can_revoke:
            return access_denied()

        cursor.execute(
            """
            UPDATE access_requests
            SET status = 'revoked',
                revoked_at = %s,
                revoked_by = %s,
                access_token = NULL,
                access_token_hash = NULL
            WHERE id = %s
            """,
            (datetime.now(), session["user_id"], request_id),
        )
        cursor.execute(
            """INSERT INTO audit_log
               (action, performed_by, target_health_id, details, success)
               VALUES (%s, %s, %s, %s, %s)""",
            (
                "ACCESS_REVOKED",
                session["user_id"],
                req.get("health_id"),
                f"Authorization session #{request_id} revoked",
                1,
            ),
        )
        cursor.execute(
            """INSERT INTO admin_alerts
               (alert_type, message, health_id, performed_by)
               VALUES (%s, %s, %s, %s)""",
            (
                "ACCESS_REVOKED",
                f"Authorization #{request_id} for Health ID {req.get('health_id')} was revoked.",
                req.get("health_id"),
                session["user_id"],
            ),
        )
        connection.commit()
    finally:
        cursor.close()
        connection.close()

    if session.get("authorized_request_id") == request_id:
        _clear_authorized_session()
    if session.get("pending_upload_req_id") == request_id:
        session.pop("pending_upload_req_id", None)

    session["flash"] = "Authorization revoked immediately."
    return redirect("/patient-requests" if is_owner() else "/request-access")


# =========================
# CHECK ACCESS (CENTRALIZED OTP SESSION START)
# =========================

@app.route("/check-access", methods=["GET", "POST"])
def check_access():

    if "user_id" not in session:
        return redirect("/login")

    if not (is_clinician() or is_accessor()):
        return access_denied()

    if request.method == "POST":

        if not _check_rate_limit(f"check_access:{session['user_id']}:{request.remote_addr or 'local'}", limit=10, window_seconds=120):
            return notice("Too many attempts", "Please wait a couple of minutes before trying another OTP.", back="/request-access"), 429

        entered_token = (request.form.get("token") or "").strip()
        if not re.match(r"^\d{6}$", entered_token):
            return notice("Invalid token", "Please enter a valid 6-digit OTP.", back="/request-access"), 400

        token_hash = _hash_otp(entered_token)
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        try:
            # Bind verification strictly to THIS requester's approved unused OTPs
            cursor.execute(
                """
                SELECT * FROM access_requests
                WHERE requester_user_id = %s
                  AND revoked_at IS NULL
                  AND status IN ('approved', 'active')
                ORDER BY id DESC
                """,
                (session["user_id"],),
            )
            candidates = cursor.fetchall()
            matched = None
            now = datetime.now()

            for cand in candidates:
                cand_hash = cand.get("access_token_hash") or ""
                if cand_hash and hmac.compare_digest(token_hash, cand_hash):
                    matched = cand
                    break

            if not matched:
                # Increment attempt counter on active approved candidates for this user
                for cand in candidates:
                    if cand["status"] == "approved" and not cand.get("otp_used"):
                        attempts = int(cand.get("otp_attempts") or 0) + 1
                        if attempts >= 5:
                            cursor.execute(
                                "UPDATE access_requests SET otp_attempts = %s, status = 'expired', access_token_hash = NULL WHERE id = %s",
                                (attempts, cand["id"]),
                            )
                        else:
                            cursor.execute("UPDATE access_requests SET otp_attempts = %s WHERE id = %s", (attempts, cand["id"]))
                cursor.execute(
                    """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                       VALUES (%s, %s, %s, %s, %s)""",
                    ("OTP_VERIFY_FAILED", session["user_id"], None, "Invalid or unauthorized OTP entered", 0),
                )
                connection.commit()
                return notice("Invalid token", "That OTP is incorrect or belongs to another doctor/patient request.", back="/request-access"), 401

            if matched.get("patient_id") == session["user_id"]:
                return access_denied()

            if matched.get("otp_used"):
                cursor.execute(
                    """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                       VALUES (%s, %s, %s, %s, %s)""",
                    ("OTP_REUSE_BLOCKED", session["user_id"], matched["health_id"], f"Blocked reuse of OTP for request #{matched['id']}", 0),
                )
                connection.commit()
                return notice("OTP already used", "Each OTP can only be used once. Request a new authorization from the patient.", back="/request-access"), 403

            if not matched.get("patient_approved") or matched["status"] != "approved":
                return notice("Not approved yet", "This request requires explicit patient approval first.", back="/request-access"), 403

            if int(matched.get("otp_attempts") or 0) >= 5:
                cursor.execute("UPDATE access_requests SET status = 'expired', access_token_hash = NULL WHERE id = %s", (matched["id"],))
                connection.commit()
                return notice("OTP locked", "Too many incorrect attempts. Ask the patient to issue a new OTP.", back="/request-access"), 429

            token_expiry = _as_datetime(matched.get("token_expiry"))
            if token_expiry is None or now > token_expiry:
                cursor.execute("UPDATE access_requests SET status = 'expired', access_token_hash = NULL WHERE id = %s", (matched["id"],))
                cursor.execute(
                    """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                       VALUES (%s, %s, %s, %s, %s)""",
                    ("OTP_EXPIRED", session["user_id"], matched["health_id"], f"Expired OTP rejected on request #{matched['id']}", 0),
                )
                connection.commit()
                return notice("Token expired", "Verification OTP expired after 5 minutes. Ask the patient for a new authorization.", back="/request-access"), 400

            health_id = matched["health_id"]
            permission = matched.get("permission", "READ")
            duration_mins = int(matched.get("session_duration_minutes") or 15)
            auth_until = now + timedelta(minutes=duration_mins)

            cursor.execute(
                """
                UPDATE access_requests
                SET status = 'active',
                    otp_used = 1,
                    access_token = NULL,
                    access_token_hash = NULL,
                    authorized_until = %s
                WHERE id = %s
                """,
                (auth_until, matched["id"]),
            )
            cursor.execute(
                """INSERT INTO audit_log
                   (action, performed_by, target_health_id, details, success)
                   VALUES (%s, %s, %s, %s, %s)""",
                (
                    "OTP_VERIFIED_SESSION_STARTED",
                    session["user_id"],
                    health_id,
                    f"Single-use OTP verified for request #{matched['id']} | Permission: {permission} | {duration_mins}-min session",
                    1,
                ),
            )
            connection.commit()
        finally:
            cursor.close()
            connection.close()

        session["authorized_request_id"] = matched["id"]
        session["granted_health_id"] = health_id
        session["granted_permission"] = permission
        session["authorized_until"] = auth_until.isoformat()
        session["token_expiry"] = auth_until.isoformat()
        session["granted_at"] = now.isoformat()

        return redirect("/interaction")

    return redirect("/request-access#otp-verify")


# =========================
# VIEW RECORD
# =========================

@app.route("/view-record")
def view_record():

    if "user_id" not in session:
        return redirect("/login")

    if not (is_clinician() or is_accessor()):
        return access_denied()

    auth_session = _get_active_authorized_session()
    if not auth_session:
        return notice(
            "Authorization required",
            "No active patient authorization session found (it may have expired or been revoked).",
            back="/request-access",
        ), 403

    health_id = auth_session["health_id"]
    permission = auth_session.get("permission", "READ")

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        query = """
        SELECT mr.*
        FROM medical_records mr
        JOIN users u ON mr.patient_id = u.id
        WHERE UPPER(u.health_id) = %s
        ORDER BY mr.upload_date DESC
        """
        cursor.execute(query, (health_id.upper(),))
        raw_records = cursor.fetchall()

        cursor.execute(
            """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
               VALUES (%s, %s, %s, %s, %s)""",
            ("RECORD_VIEWED", session["user_id"], health_id, f"Viewed authorized records under session #{auth_session['id']}", 1),
        )
        connection.commit()
    finally:
        cursor.close()
        connection.close()

    # Decrypt sensitive fields before rendering
    records = _normalize_datetimes([decrypt_record(r) for r in raw_records], ("upload_date",))

    return render_template(
        "view_record.html",
        records=records,
        health_id=health_id,
        permission=permission,
        request_id=auth_session["id"],
    )


# =========================
# UPDATE RECORD
# =========================

@app.route("/update-record/<int:record_id>", methods=["POST"])
def update_record(record_id):

    if "user_id" not in session:
        return redirect("/login")

    if not (is_clinician() or is_accessor()):
        return access_denied()

    auth_session = _get_active_authorized_session(require_write=False)
    if not auth_session:
        return notice(
            "Authorization required",
            "Your authorization session is inactive, expired, or revoked.",
            back="/request-access",
        ), 403

    if auth_session.get("permission") not in ["WRITE", "READ_WRITE"]:
        return notice("Read-only access", "Your authorization does not allow editing this record.", back="/interaction"), 403

    disease = (request.form.get("disease") or "").strip()
    treatment = (request.form.get("treatment") or "").strip()
    medicine = (request.form.get("medicine") or "").strip()
    treatment_duration = (request.form.get("treatment_duration") or "").strip()
    checkup_date = (request.form.get("checkup_date") or "").strip() or None

    # Re-encrypt sensitive fields with AES-256-GCM before storing
    enc_disease            = encrypt_field(disease)
    enc_treatment          = encrypt_field(treatment)
    enc_medicine           = encrypt_field(medicine)
    enc_treatment_duration = encrypt_field(treatment_duration)

    connection = get_db_connection()
    cursor = connection.cursor()

    try:
        update_query = """
        UPDATE medical_records
        SET disease = %s,
            treatment = %s,
            medicine = %s,
            treatment_duration = %s,
            checkup_date = %s
        WHERE id = %s
          AND patient_id IN (SELECT id FROM users WHERE UPPER(health_id) = %s)
        """

        cursor.execute(
            update_query,
            (
                enc_disease,
                enc_treatment,
                enc_medicine,
                enc_treatment_duration,
                checkup_date,
                record_id,
                str(auth_session.get("health_id") or "").strip().upper(),
            ),
        )

        if cursor.rowcount == 0:
            connection.rollback()
            return notice("Record not found", "That medical record could not be updated or belongs to another patient.", back="/interaction"), 403

        # Audit log
        audit_query = """
        INSERT INTO audit_log
        (action, performed_by, target_health_id, record_id, details, success)
        VALUES (%s, %s, %s, %s, %s, %s)
        """
        cursor.execute(audit_query, (
            "RECORD_UPDATED", session["user_id"],
            auth_session.get("health_id"), record_id,
            f"Fields updated under authorization #{auth_session['id']}", 1
        ))

        # Admin alert — notify every admin about the change
        alert_msg = (
            f"{session.get('name','Someone')} ({session.get('role','user')}) "
            f"edited record #{record_id} for Health ID {auth_session.get('health_id','')}."
        )
        cursor.execute(
            """INSERT INTO admin_alerts
               (alert_type, message, health_id, record_id, performed_by)
               VALUES (%s, %s, %s, %s, %s)""",
            ("RECORD_EDITED", alert_msg,
             auth_session.get("health_id"), record_id, session["user_id"])
        )

        connection.commit()
    except Exception as exc:
        connection.rollback()
        print(f"[update_record] Failed to update record: {exc}")
        return notice("Update failed", "Could not save changes to the medical record.", back="/interaction"), 500
    finally:
        cursor.close()
        connection.close()

    session["flash"] = "Record updated successfully!"
    return redirect("/interaction")


# =========================
# CLEAR ACCESS
# =========================

@app.route("/clear-access")
def clear_access():
    _clear_authorized_session()
    return redirect(home_for_role())


# =========================
# INTERACTION PAGE
# =========================

@app.route("/interaction")
def interaction():

    if "user_id" not in session:
        return redirect("/login")

    if not (is_clinician() or is_accessor()):
        return access_denied()

    auth_session = _get_active_authorized_session()
    if not auth_session:
        return notice(
            "Authorization required",
            "Your authorized patient session is missing, expired, or revoked. Submit a request and verify the patient's OTP first.",
            back="/request-access",
        ), 403

    health_id = auth_session["health_id"]
    permission = auth_session.get("permission", "READ")
    token_expiry = str(auth_session.get("authorized_until") or "")

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        # Fetch and decrypt medical records strictly for the authorized patient
        records_query = """
        SELECT mr.*
        FROM medical_records mr
        JOIN users u ON mr.patient_id = u.id
        WHERE UPPER(u.health_id) = %s
        ORDER BY mr.upload_date DESC
        """
        cursor.execute(records_query, (health_id.upper(),))
        raw_records = cursor.fetchall()

        cursor.execute(
            """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
               VALUES (%s, %s, %s, %s, %s)""",
            ("RECORD_VIEWED", session["user_id"], health_id, f"Opened Interaction Workspace under authorization #{auth_session['id']}", 1),
        )
        connection.commit()

        # Fetch recent audit log entries for this session's health_id
        audit_query = """
        SELECT al.*, u.name AS performer_name
        FROM audit_log al
        LEFT JOIN users u ON al.performed_by = u.id
        WHERE al.target_health_id = %s
        ORDER BY al.created_at DESC
        LIMIT 10
        """
        cursor.execute(audit_query, (health_id,))
        audit_entries = _normalize_datetimes(cursor.fetchall(), ("created_at",))
    finally:
        cursor.close()
        connection.close()

    # Decrypt sensitive fields
    records = _normalize_datetimes([decrypt_record(r) for r in raw_records], ("upload_date",))
    audit_entries = _normalize_datetimes(audit_entries, ("created_at",))

    flash_msg = session.pop("flash", None)

    return render_template(
        "interaction.html",
        records=records,
        health_id=health_id,
        permission=permission,
        token_expiry=token_expiry,
        request_id=auth_session["id"],
        audit_entries=audit_entries,
        flash_msg=flash_msg,
        viewer_name=session.get("name", ""),
        viewer_role=session.get("role", "")
    )


# =========================
# ADMIN DASHBOARD
# =========================

@app.route("/admin-dashboard")
def admin_dashboard():

    if "user_id" not in session:
        return redirect("/login")

    if not is_admin():
        return access_denied()

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    # All users
    cursor.execute("SELECT id, name, email, role, health_id FROM users ORDER BY id DESC")
    all_users = cursor.fetchall()

    # Unread admin alerts (all types: ACCESS_REQUESTED, ACCESS_APPROVED, ACCESS_DENIED, RECORD_EDITED)
    cursor.execute("""
        SELECT al.*, u.name AS performer_name
        FROM admin_alerts al
        LEFT JOIN users u ON al.performed_by = u.id
        ORDER BY al.created_at DESC
        LIMIT 100
    """)
    alerts = _normalize_datetimes(cursor.fetchall(), ("created_at",))

    # Unread count
    cursor.execute("SELECT COUNT(*) AS cnt FROM admin_alerts WHERE is_read = 0")
    unread_count = cursor.fetchone()["cnt"]

    # Total stats
    cursor.execute("SELECT COUNT(*) AS cnt FROM medical_records")
    total_records = cursor.fetchone()["cnt"]

    cursor.execute("SELECT COUNT(*) AS cnt FROM access_requests")
    total_requests = cursor.fetchone()["cnt"]

    # Audit log entries (recent 50)
    cursor.execute("""
        SELECT al.*, u.name AS performer_name
        FROM audit_log al
        LEFT JOIN users u ON al.performed_by = u.id
        ORDER BY al.created_at DESC
        LIMIT 50
    """)
    audit_entries = _normalize_datetimes(cursor.fetchall(), ("created_at",))

    # Alert type breakdown for sidebar
    cursor.execute("""
        SELECT alert_type, COUNT(*) AS cnt
        FROM admin_alerts
        GROUP BY alert_type
    """)
    alert_breakdown = {row["alert_type"]: row["cnt"] for row in cursor.fetchall()}

    cursor.close()
    connection.close()

    return render_template(
        "admin_dashboard.html",
        name=session["name"],
        email=session["email"],
        role=session["role"],
        all_users=all_users,
        alerts=alerts,
        unread_count=unread_count,
        total_records=total_records,
        total_requests=total_requests,
        user_count=len(all_users),
        audit_entries=audit_entries,
        alert_breakdown=alert_breakdown,
    )


# =========================
# MARK ALERTS READ
# =========================

@app.route("/mark-alerts-read", methods=["POST"])
def mark_alerts_read():

    if "user_id" not in session or not is_admin():
        return access_denied() if "user_id" in session else redirect("/login")

    connection = get_db_connection()
    cursor = connection.cursor()
    cursor.execute("UPDATE admin_alerts SET is_read = 1 WHERE is_read = 0")
    connection.commit()
    cursor.close()
    connection.close()

    return redirect("/admin-dashboard")


# =========================
# CHECK EMAIL (AJAX)
# =========================

@app.route("/check-email")
def check_email():
    """AJAX endpoint — returns whether an email is valid and already registered."""
    email = request.args.get("email", "").strip().lower()
    if not email or not _is_valid_real_email(email):
        return jsonify({"exists": False, "valid": False})
    connection = get_db_connection()
    cursor = connection.cursor()
    cursor.execute("SELECT id FROM users WHERE LOWER(email) = %s", (email,))
    exists = cursor.fetchone() is not None
    cursor.close()
    connection.close()
    return jsonify({"exists": exists, "valid": True})


# =========================
# ACCESSOR DASHBOARD
# =========================

@app.route("/accessor-dashboard")
def accessor_dashboard():

    if "user_id" not in session:
        return redirect("/login")

    if not is_accessor():
        return access_denied()

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)

    # Access requests this accessor has made
    cursor.execute(
        "SELECT * FROM access_requests WHERE requester_user_id = %s ORDER BY created_at DESC",
        (session["user_id"],)
    )
    my_requests = _normalize_datetimes(cursor.fetchall(), ("created_at", "token_expiry"))

    cursor.close()
    connection.close()

    status_map = {"Pending": 0, "Approved": 0, "Denied": 0}
    for req in my_requests:
        lbl = str(req.get("status") or "pending").capitalize()
        status_map[lbl] = status_map.get(lbl, 0) + 1
    request_status_counts = [{"label": k, "value": v} for k, v in status_map.items() if v > 0]

    return render_template(
        "accessor_dashboard.html",
        name=session["name"],
        email=session["email"],
        role=session["role"],
        my_requests=my_requests,
        request_status_counts=request_status_counts,
    )


# =========================
# STORE DATA
# =========================

STORE_SECTIONS = {
    "overview": {
        "title": "All stored data",
        "blurb": "Every encrypted clinical field saved on this server.",
        "field": None,
        "icon": "📚",
    },
    "disease": {
        "title": "Disease",
        "blurb": "Diagnoses stored against each medical record.",
        "field": "disease",
        "icon": "🦠",
    },
    "medicine": {
        "title": "Medicine",
        "blurb": "Prescribed medicines for each checkup.",
        "field": "medicine",
        "icon": "💊",
    },
    "treatment": {
        "title": "Treatment",
        "blurb": "Treatment notes saved with the record.",
        "field": "treatment",
        "icon": "🩺",
    },
    "duration": {
        "title": "Duration",
        "blurb": "How long each treatment is planned to last.",
        "field": "treatment_duration",
        "icon": "⏱️",
    },
    "checkup": {
        "title": "Checkup dates",
        "blurb": "Visit dates attached to stored records.",
        "field": "checkup_date",
        "icon": "📅",
    },
    "files": {
        "title": "Files",
        "blurb": "Uploaded reports and supporting documents.",
        "field": "file_name",
        "icon": "📁",
    },
}


def _store_records():
    """Records this user is allowed to browse in Store Data (strict DB authorization for clinicians/accessors)."""
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    try:
        if is_owner():
            cursor.execute(
                "SELECT * FROM medical_records WHERE patient_id = %s ORDER BY upload_date DESC",
                (session["user_id"],),
            )
        elif is_clinician() or is_accessor():
            auth_session = _get_active_authorized_session(log_invalid=False)
            if not auth_session:
                return None
            health_id = auth_session["health_id"]
            cursor.execute(
                """
                SELECT mr.*
                FROM medical_records mr
                JOIN users u ON mr.patient_id = u.id
                WHERE UPPER(u.health_id) = %s
                ORDER BY mr.upload_date DESC
                """,
                (health_id.upper(),),
            )
        else:
            return []
        return _normalize_datetimes([decrypt_record(r) for r in cursor.fetchall()], ("upload_date",))
    finally:
        cursor.close()
        connection.close()


@app.route("/store")
@app.route("/store/<section>")
def store_data(section="overview"):
    if "user_id" not in session:
        return redirect("/login")

    gate = _require_patient_verified()
    if gate:
        return gate

    if section not in STORE_SECTIONS:
        return redirect("/store")

    if (is_accessor() or is_clinician()) and not _has_active_otp_grant():
        return notice(
            "Patient approval required",
            "Submit an access request, wait for patient approval, and verify the 6-digit OTP before opening stored data.",
            back="/request-access",
        ), 403

    records = _store_records()
    if records is None:
        return notice(
            "Patient approval required",
            "Stored data opens only during an active patient-approved OTP session.",
            back="/request-access",
        ), 403

    info = STORE_SECTIONS[section]
    field = info["field"]
    rows = records
    if field:
        rows = [r for r in records if r.get(field) not in (None, "")]

    return render_template(
        "store_section.html",
        section=section,
        sections=STORE_SECTIONS,
        info=info,
        rows=rows,
        field=field,
        role_label=session.get("role"),
        home=home_for_role(),
    )


# =========================
# PROFILE
# =========================

@app.route("/profile", methods=["GET", "POST"])
def profile():
    if "user_id" not in session:
        return redirect("/login")

    message = None
    error_msg = None
    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        if len(name) < 2:
            error_msg = "Please enter a valid display name (at least 2 characters)."
        else:
            connection = get_db_connection()
            cursor = connection.cursor()
            cursor.execute("UPDATE users SET name = %s WHERE id = %s", (name, session["user_id"]))
            connection.commit()
            cursor.close()
            connection.close()
            session["name"] = name
            message = "Profile settings saved."

    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    cursor.execute("SELECT dob, created_at FROM users WHERE id = %s", (session["user_id"],))
    user_meta = cursor.fetchone() or {}
    created_at = _as_datetime(user_meta.get("created_at"))
    cursor.execute("SELECT COUNT(*) AS cnt FROM medical_records WHERE patient_id = %s OR doctor_id = %s", (session["user_id"], session["user_id"]))
    my_record_count = cursor.fetchone()["cnt"]
    cursor.execute("SELECT COUNT(*) AS cnt FROM access_requests WHERE requester_user_id = %s OR health_id = %s", (session["user_id"], session.get("health_id") or ""))
    my_request_count = cursor.fetchone()["cnt"]
    cursor.close()
    connection.close()

    return render_template(
        "profile.html",
        name=session.get("name"),
        email=session.get("email"),
        role=session.get("role"),
        health_id=session.get("health_id"),
        dob=user_meta.get("dob"),
        created_at=created_at,
        my_record_count=my_record_count,
        my_request_count=my_request_count,
        message=message,
        error_msg=error_msg,
    )


@app.route("/help")
def help_page():
    return render_template("help.html")


@app.route("/directory", methods=["GET", "POST"])
def directory():
    """
    Privacy-focused Patient Identity Verification.
    Strictly protected against clinician/accessor direct access and public listing.
    Patients must authenticate, submit their own Health ID, and pass email OTP verification.
    """
    if "user_id" in session and (is_clinician() or is_accessor()):
        return access_denied()

    error_msg = None
    info_msg = session.pop("verify_notice", None)
    otp_pending = False
    masked_email = ""
    cooldown_seconds = 0
    prefill_health_id = ""
    status_code = 200

    challenge = session.get("identity_otp")
    if (
        challenge
        and "user_id" in session
        and challenge.get("user_id") == session.get("user_id")
    ):
        exp = _as_datetime(challenge.get("expires_at"))
        if exp and exp > datetime.now():
            otp_pending = True
            masked_email = challenge.get("masked_email") or ""
            prefill_health_id = challenge.get("health_id") or ""
            resend_at = _as_datetime(challenge.get("resend_at"))
            if resend_at and resend_at > datetime.now():
                cooldown_seconds = max(1, int((resend_at - datetime.now()).total_seconds()))
        else:
            session.pop("identity_otp", None)

    if request.method == "POST":
        if "user_id" not in session:
            return redirect("/login")

        if not is_owner():
            return access_denied()

        action = (request.form.get("action") or "send_otp").strip()
        rate_key = f"dir:{session['user_id']}:{request.remote_addr or 'local'}"
        if not _check_rate_limit(rate_key, limit=12, window_seconds=120):
            return render_template(
                "directory.html",
                error_msg="Too many verification attempts. Please wait a couple of minutes before trying again.",
                otp_pending=otp_pending,
                masked_email=masked_email,
                cooldown_seconds=cooldown_seconds,
                prefill_health_id=prefill_health_id,
                identity_verified=_has_verified_patient_identity(),
            ), 429

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        try:
            if action in ("send_otp", "resend_otp"):
                entered_hid = (request.form.get("health_id") or "").strip().upper()
                if action == "resend_otp" and not entered_hid:
                    entered_hid = prefill_health_id
                prefill_health_id = entered_hid

                challenge = session.get("identity_otp")
                if (
                    challenge
                    and challenge.get("user_id") == session["user_id"]
                    and challenge.get("health_id") == entered_hid
                ):
                    resend_at = _as_datetime(challenge.get("resend_at"))
                    if resend_at and resend_at > datetime.now():
                        cooldown_seconds = max(1, int((resend_at - datetime.now()).total_seconds()))
                        error_msg = f"Please wait {cooldown_seconds} seconds before requesting a new OTP."
                        status_code = 429
                        return render_template(
                            "directory.html",
                            error_msg=error_msg,
                            info_msg=info_msg,
                            otp_pending=otp_pending,
                            masked_email=masked_email,
                            cooldown_seconds=cooldown_seconds,
                            prefill_health_id=prefill_health_id,
                            identity_verified=_has_verified_patient_identity(),
                        ), status_code

                if not entered_hid or not re.match(r"^HID-[A-Z0-9-]{4,30}$", entered_hid):
                    error_msg = "Invalid Health ID or unauthorized verification attempt."
                    status_code = 400
                    cursor.execute(
                        """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                           VALUES (%s, %s, %s, %s, %s)""",
                        ("IDENTITY_VERIFY_FAILED", session["user_id"], None, "Malformed Health ID rejected", 0),
                    )
                    connection.commit()
                else:
                    # Enforce ownership in SQL: the Health ID must belong to the signed-in patient.
                    cursor.execute(
                        """
                        SELECT id, name, email, health_id
                        FROM users
                        WHERE id = %s
                          AND UPPER(health_id) = %s
                          AND role IN ('patient', 'admin')
                        """,
                        (session["user_id"], entered_hid),
                    )
                    matched_user = cursor.fetchone()
                    if not matched_user:
                        error_msg = "Invalid Health ID or you are not authorized to verify this Health ID."
                        status_code = 403
                        cursor.execute(
                            """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                               VALUES (%s, %s, %s, %s, %s)""",
                            ("IDENTITY_VERIFY_FAILED", session["user_id"], session.get("health_id"), "Mismatched or invalid Health ID attempt", 0),
                        )
                        connection.commit()
                    else:
                        otp_code = generate_otp(6)
                        email_res = send_otp_email_detailed(
                            to_email=matched_user["email"],
                            otp_code=otp_code,
                            requester_name=matched_user["name"],
                            health_id=matched_user["health_id"],
                            permission="SELF_READ",
                            valid_minutes=5,
                            purpose="Patient Identity Verification",
                        )

                        if not email_res["ok"]:
                            error_msg = email_res["error"]
                            status_code = 503 if email_res.get("code") == "missing_config" else 502
                            if action == "send_otp":
                                session.pop("identity_otp", None)
                                otp_pending = False
                            cursor.execute(
                                """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                                   VALUES (%s, %s, %s, %s, %s)""",
                                ("IDENTITY_OTP_EMAIL_FAILED", session["user_id"], matched_user["health_id"], email_res.get("code") or "smtp_error", 0),
                            )
                            connection.commit()
                        else:
                            now = datetime.now()
                            expiry = now + timedelta(minutes=5)
                            resend_at = now + timedelta(seconds=60)
                            masked_email = email_res["masked_email"]
                            session["identity_otp"] = {
                                "hash": _hash_otp(otp_code),
                                "health_id": matched_user["health_id"],
                                "user_id": matched_user["id"],
                                "masked_email": masked_email,
                                "expires_at": expiry.isoformat(),
                                "resend_at": resend_at.isoformat(),
                                "attempts": 0,
                            }
                            otp_pending = True
                            cooldown_seconds = 60
                            prefill_health_id = matched_user["health_id"]
                            cursor.execute(
                                """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                                   VALUES (%s, %s, %s, %s, %s)""",
                                ("IDENTITY_OTP_SENT", session["user_id"], matched_user["health_id"], f"Self-verification OTP sent to {masked_email}", 1),
                            )
                            connection.commit()
                            info_msg = f"A 6-digit verification OTP has been sent to {masked_email}. It expires in 5 minutes."

            elif action == "verify_otp":
                entered_otp = (request.form.get("otp") or "").strip()
                challenge = session.get("identity_otp")
                if not challenge or challenge.get("user_id") != session["user_id"]:
                    error_msg = "No active verification challenge. Enter your Health ID first to receive an OTP."
                    status_code = 400
                    otp_pending = False
                else:
                    exp = _as_datetime(challenge.get("expires_at"))
                    if not exp or datetime.now() > exp:
                        session.pop("identity_otp", None)
                        otp_pending = False
                        error_msg = "Verification OTP expired. Please request a new OTP."
                        status_code = 400
                    elif challenge.get("attempts", 0) >= 5:
                        session.pop("identity_otp", None)
                        otp_pending = False
                        error_msg = "Too many failed OTP attempts. Please request a new OTP."
                        status_code = 429
                    elif not re.match(r"^\d{6}$", entered_otp) or not hmac.compare_digest(_hash_otp(entered_otp), challenge["hash"]):
                        challenge["attempts"] = challenge.get("attempts", 0) + 1
                        remaining_tries = max(0, 5 - challenge["attempts"])
                        if challenge["attempts"] >= 5:
                            session.pop("identity_otp", None)
                            otp_pending = False
                            error_msg = "Incorrect OTP entered too many times. Please request a new OTP."
                            status_code = 429
                        else:
                            session["identity_otp"] = challenge
                            otp_pending = True
                            error_msg = f"Incorrect OTP. Please check the 6-digit code and try again ({remaining_tries} attempt(s) left)."
                            status_code = 401
                        cursor.execute(
                            """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                               VALUES (%s, %s, %s, %s, %s)""",
                            ("IDENTITY_OTP_FAILED", session["user_id"], challenge.get("health_id"), "Incorrect OTP entered", 0),
                        )
                        connection.commit()
                    else:
                        verified_hid = challenge["health_id"]
                        session.pop("identity_otp", None)
                        session["identity_verified"] = True
                        session["identity_verified_user_id"] = session["user_id"]
                        session["identity_verified_health_id"] = verified_hid
                        session["identity_verified_at"] = datetime.now().isoformat()
                        session["flash"] = "Identity verified via OTP. Your encrypted Medical Records are now unlocked."
                        cursor.execute(
                            """INSERT INTO audit_log (action, performed_by, target_health_id, details, success)
                               VALUES (%s, %s, %s, %s, %s)""",
                            ("IDENTITY_VERIFIED", session["user_id"], verified_hid, "Patient identity verified via OTP", 1),
                        )
                        connection.commit()
                        return redirect("/my-records")
            else:
                error_msg = "Unsupported verification action."
                status_code = 400
        finally:
            cursor.close()
            connection.close()

    return render_template(
        "directory.html",
        error_msg=error_msg,
        info_msg=info_msg,
        otp_pending=otp_pending,
        masked_email=masked_email,
        cooldown_seconds=cooldown_seconds,
        prefill_health_id=prefill_health_id,
        identity_verified=_has_verified_patient_identity(),
    ), status_code


# =========================
# LOGOUT
# =========================

@app.route("/logout")
def logout():

    session.clear()

    return redirect("/")


# =========================
# START SERVER
# =========================

if __name__ == "__main__":
    init_db()
    app.run(debug=True, host="127.0.0.1", port=5000)
