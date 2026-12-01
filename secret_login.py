"""
Secret Code Pass Looker
---------------------
Admin gives members two secret codes.
Members must enter both codes to log in.
After 3 failed attempts the account locks.
Admin must manually verify and unlock it.
"""

import hashlib
import hmac
import os
import smtplib
import sqlite3
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

from fastapi import FastAPI, Form, Request, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse
from fastapi.staticfiles import StaticFiles
import os
import shutil

app = FastAPI(title="Secret Code Pass Looker")

DB = "secret_login.db"
UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)
app.mount("/files", StaticFiles(directory=UPLOAD_DIR), name="files")
ADMIN_USER = os.getenv("ADMIN_USER", "admin")
ADMIN_PASS = os.getenv("ADMIN_PASS", "admin123")

def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS members (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                code1 TEXT NOT NULL,
                code2 TEXT NOT NULL,
                code1_hash TEXT NOT NULL,
                code2_hash TEXT NOT NULL,
                failed_attempts INTEGER DEFAULT 0,
                locked INTEGER DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        # Add plain code columns if table already existed
        try:
            conn.execute("ALTER TABLE members ADD COLUMN code1 TEXT;")
        except Exception:
            pass
        try:
            conn.execute("ALTER TABLE members ADD COLUMN code2 TEXT;")
        except Exception:
            pass
        conn.execute("""
            CREATE TABLE IF NOT EXISTS login_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                member_name TEXT,
                code1 TEXT,
                code2 TEXT,
                success INTEGER,
                message TEXT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        try:
            conn.execute("ALTER TABLE login_logs ADD COLUMN code1 TEXT;")
        except Exception:
            pass
        try:
            conn.execute("ALTER TABLE login_logs ADD COLUMN code2 TEXT;")
        except Exception:
            pass
        conn.execute("""
            CREATE TABLE IF NOT EXISTS pass_file (
                id INTEGER PRIMARY KEY,
                filename TEXT,
                original_name TEXT,
                uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS smtp_settings (
                id INTEGER PRIMARY KEY,
                host TEXT,
                port INTEGER DEFAULT 587,
                username TEXT,
                password TEXT,
                from_email TEXT,
                use_tls INTEGER DEFAULT 1
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS search_settings (
                id INTEGER PRIMARY KEY,
                google_key TEXT,
                serpapi_key TEXT
            )
        """)
        conn.execute("INSERT OR IGNORE INTO search_settings (id) VALUES (1)")
        conn.commit()

init_db()

def hash_code(code: str) -> str:
    return hashlib.sha256(code.strip().encode()).hexdigest()

def log_attempt(name: str, success: bool, message: str, code1: str = "", code2: str = ""):
    with db() as conn:
        conn.execute(
            "INSERT INTO login_logs (member_name, code1, code2, success, message) VALUES (?, ?, ?, ?, ?)",
            (name, code1, code2, 1 if success else 0, message)
        )
        conn.commit()

# ---------- Pages ----------

@app.get("/", response_class=HTMLResponse)
def home():
    return """
    <html><head><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Secret Code Pass Looker</title>
    <style>
      body { font-family: system-ui, sans-serif; background:#0f172a; color:#f1f5f9; display:flex; justify-content:center; align-items:center; min-height:100vh; margin:0; }
      .card { background:#1e293b; padding:32px; border-radius:16px; max-width:400px; width:90%; box-shadow:0 10px 30px rgba(0,0,0,.4); }
      h1 { margin:0 0 8px; font-size:24px; }
      p { color:#94a3b8; margin:0 0 24px; }
      a.btn { display:block; text-align:center; padding:14px; border-radius:10px; text-decoration:none; font-weight:700; margin-bottom:10px; }
      .primary { background:#10b981; color:#fff; }
      .secondary { background:#334155; color:#e2e8f0; }
    </style></head>
    <body>
      <div class="card">
        <h1>Secret Code Pass Looker</h1>
        <p>Members use the two codes given by the admin.</p>
        <a href="/login" class="btn primary">Member Login</a>
        <a href="/admin" class="btn secondary">Admin Panel</a>
      </div>
    </body></html>
    """

@app.get("/login", response_class=HTMLResponse)
def login_page(msg: str = None, locked: int = None):
    notice = ""
    if locked:
        notice = '''
        <div style="background:#7f1d1d; color:#fecaca; padding:14px; border-radius:10px; margin-bottom:16px; font-size:15px;">
          Too many failed attempts.<br>
          Your account is locked.<br><br>
          <b>Admin will verify manually and open it back.</b>
        </div>'''
    elif msg:
        notice = f'<div style="background:#451a03; color:#fdba74; padding:12px; border-radius:10px; margin-bottom:16px;">{msg}</div>'
    return f"""
    <html><head><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Secret Code Pass Looker — Login</title>
    <style>
      body {{ font-family: system-ui, sans-serif; background:#0f172a; color:#f1f5f9; display:flex; justify-content:center; align-items:center; min-height:100vh; margin:0; }}
      .card {{ background:#1e293b; padding:32px; border-radius:16px; max-width:400px; width:90%; }}
      label {{ display:block; margin:12px 0 6px; font-size:14px; color:#cbd5e1; }}
      input {{ width:100%; padding:12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box; font-size:16px; }}
      button {{ width:100%; margin-top:18px; padding:14px; background:#10b981; color:#fff; border:none; border-radius:10px; font-weight:700; font-size:16px; cursor:pointer; }}
      a {{ color:#94a3b8; font-size:13px; }}
    </style></head>
    <body>
      <div class="card">
        <h2 style="margin:0 0 16px;">Enter Secret Codes</h2>
        {notice}
        <form method="post" action="/login">
          <label>Your Name</label>
          <input name="name" required placeholder="Name given by admin">
          <label>Secret Code 1</label>
          <input name="code1" type="text" required>
          <label>Secret Code 2</label>
          <input name="code2" type="text" required>
          <button type="submit">Login</button>
        </form>
        <p style="margin-top:16px; text-align:center;"><a href="/">← Back</a></p>
      </div>
    </body></html>
    """

def error_page(title: str, detail: str):
    return HTMLResponse(f"""
    <html><head><meta name="viewport" content="width=device-width,initial-scale=1">
    <style>
      body {{ font-family: system-ui; background:#0f172a; color:#f1f5f9; display:flex; justify-content:center; align-items:center; min-height:100vh; margin:0; }}
      .card {{ background:#1e293b; padding:32px; border-radius:16px; max-width:480px; text-align:center; }}
      a {{ color:#6ee7b7; }}
    </style></head>
    <body>
      <div class="card">
        <h2 style="color:#f87171;">{title}</h2>
        <p style="color:#cbd5e1;">{detail}</p>
        <p><a href="javascript:history.back()">← Go back</a></p>
      </div>
    </body></html>
    """, status_code=400)

@app.post("/login")
async def do_login(request: Request):
    try:
        form = await request.form()
        name = str(form.get("name") or "").strip()
        code1 = str(form.get("code1") or "")
        code2 = str(form.get("code2") or "")
        if not name or not code1 or not code2:
            return RedirectResponse("/login?msg=Fill+name+and+both+codes", status_code=303)
        with db() as conn:
            member = conn.execute("SELECT * FROM members WHERE name = ?", (name,)).fetchone()
            if not member:
                log_attempt(name, False, "Unknown name", code1, code2)
                return RedirectResponse("/login?msg=Name+not+found", status_code=303)

            if member["locked"]:
                log_attempt(name, False, "Attempt while locked", code1, code2)
                return RedirectResponse("/login?locked=1", status_code=303)

            ok1 = hmac.compare_digest(member["code1_hash"], hash_code(code1))
            ok2 = hmac.compare_digest(member["code2_hash"], hash_code(code2))

            if ok1 and ok2:
                conn.execute("UPDATE members SET failed_attempts = 0 WHERE id = ?", (member["id"],))
                conn.commit()
                log_attempt(name, True, "Login success", code1, code2)
                return RedirectResponse(f"/welcome?name={name}", status_code=303)

            fails = member["failed_attempts"] + 1
            locked = 1 if fails >= 3 else 0
            conn.execute(
                "UPDATE members SET failed_attempts = ?, locked = ? WHERE id = ?",
                (fails, locked, member["id"])
            )
            conn.commit()

            if locked:
                log_attempt(name, False, f"Locked after {fails} failed attempts", code1, code2)
                return RedirectResponse("/login?locked=1", status_code=303)
            else:
                left = 3 - fails
                log_attempt(name, False, f"Wrong codes ({fails}/3)", code1, code2)
                return RedirectResponse(f"/login?msg=Wrong+codes.+{left}+tries+left", status_code=303)
    except Exception as e:
        return error_page("Login error", f"Something went wrong. Please try again. ({str(e)[:80]})")

@app.get("/welcome", response_class=HTMLResponse)
def welcome(name: str = ""):
    with db() as conn:
        pf = conn.execute("SELECT * FROM pass_file WHERE id = 1").fetchone()
    download = ""
    if pf and pf["filename"]:
        download = f'''
        <div style="margin:20px 0; padding:16px; background:#064e3b; border-radius:12px;">
          <p style="margin:0 0 10px; font-weight:700;">Your pass is ready</p>
          <a href="/download" style="display:inline-block; padding:12px 20px; background:#10b981; color:#fff; border-radius:8px; text-decoration:none; font-weight:700;">Download Pass</a>
        </div>'''
    return f"""
    <html><head><meta name="viewport" content="width=device-width,initial-scale=1">
    <style>
      body {{ font-family: system-ui; background:#0f172a; color:#f1f5f9; display:flex; justify-content:center; align-items:center; min-height:100vh; margin:0; }}
      .card {{ background:#1e293b; padding:40px; border-radius:16px; text-align:center; max-width:420px; }}
    </style></head>
    <body>
      <div class="card">
        <h1>Welcome, {name}</h1>
        <p>You are logged in successfully.</p>
        {download}
        <a href="/" style="color:#10b981;">Logout</a>
      </div>
    </body></html>
    """

@app.get("/download")
def download_pass():
    with db() as conn:
        pf = conn.execute("SELECT * FROM pass_file WHERE id = 1").fetchone()
    if not pf or not pf["filename"]:
        return HTMLResponse("<h2>No pass file uploaded yet.</h2>", status_code=404)
    path = os.path.join(UPLOAD_DIR, pf["filename"])
    if not os.path.isfile(path):
        return HTMLResponse("<h2>File missing.</h2>", status_code=404)
    return FileResponse(path, filename=pf["original_name"] or "pass")

# ---------- Admin ----------

@app.get("/admin", response_class=HTMLResponse)
def admin_login_page():
    return """
    <html><head><meta name="viewport" content="width=device-width,initial-scale=1">
    <style>
      body { font-family: system-ui; background:#0f172a; color:#f1f5f9; display:flex; justify-content:center; align-items:center; min-height:100vh; margin:0; }
      .card { background:#1e293b; padding:32px; border-radius:16px; max-width:380px; width:90%; }
      input { width:100%; padding:12px; margin:8px 0 14px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box; }
      button { width:100%; padding:14px; background:#3b82f6; color:#fff; border:none; border-radius:10px; font-weight:700; cursor:pointer; }
    </style></head>
    <body>
      <div class="card">
        <h2>Admin Login</h2>
        <form method="post" action="/admin/login">
          <label>Username</label><input name="username" required>
          <label>Password</label><input name="password" type="password" required>
          <button type="submit">Enter</button>
        </form>
      </div>
    </body></html>
    """

@app.post("/admin/login")
async def admin_login(request: Request):
    try:
        form = await request.form()
        username = str(form.get("username") or "").strip()
        password = str(form.get("password") or "")
        if username == ADMIN_USER and password == ADMIN_PASS:
            resp = RedirectResponse("/admin/panel", status_code=303)
            resp.set_cookie("admin", "ok", httponly=True, samesite="lax")
            return resp
        return RedirectResponse("/admin?error=1", status_code=303)
    except Exception as e:
        return error_page("Admin login error", f"Could not read the form. Install python-multipart, then restart. ({str(e)[:80]})")

def require_admin(request: Request):
    if request.cookies.get("admin") != "ok":
        return RedirectResponse("/admin", status_code=303)
    return None

@app.get("/admin/panel", response_class=HTMLResponse)
def admin_panel(request: Request, mail_msg: str = ""):
    if request.cookies.get("admin") != "ok":
        return RedirectResponse("/admin", status_code=303)
    try:
        with db() as conn:
            members = conn.execute("SELECT * FROM members ORDER BY id DESC").fetchall()
            logs = conn.execute("SELECT * FROM login_logs ORDER BY id DESC LIMIT 30").fetchall()
            smtp = conn.execute("SELECT * FROM smtp_settings WHERE id = 1").fetchone()
            search_keys = conn.execute("SELECT * FROM search_settings WHERE id = 1").fetchone()
    except Exception as e:
        return error_page("Admin error", f"Database problem. Delete secret_login.db and restart. ({str(e)[:120]})")
    if not smtp:
        smtp = {"host": "", "port": 587, "username": "", "password": "", "from_email": "", "use_tls": 1}
    if not search_keys:
        search_keys = {"google_key": "", "serpapi_key": ""}

    mail_note = f'<p style="color:#6ee7b7; margin-top:10px;">{mail_msg}</p>' if mail_msg else ""
    search_html = ""

    rows = ""
    for m in members:
        status = "LOCKED" if m["locked"] else "Active"
        color = "#f87171" if m["locked"] else "#6ee7b7"
        rows += f"""
        <tr>
          <td>{m['name']}</td>
          <td style="font-family:monospace; color:#fbbf24;">{m['code1'] or '—'}</td>
          <td style="font-family:monospace; color:#fbbf24;">{m['code2'] or '—'}</td>
          <td style="color:{color}; font-weight:700;">{status}</td>
          <td>{m['failed_attempts']}</td>
          <td>
            <form method="post" action="/admin/unlock" style="display:inline;">
              <input type="hidden" name="member_id" value="{m['id']}">
              <button type="submit" style="padding:6px 10px; background:#10b981; color:#fff; border:none; border-radius:6px; cursor:pointer;">Unlock</button>
            </form>
            <form method="post" action="/admin/delete" style="display:inline;">
              <input type="hidden" name="member_id" value="{m['id']}">
              <button type="submit" style="padding:6px 10px; background:#ef4444; color:#fff; border:none; border-radius:6px; cursor:pointer;">Delete</button>
            </form>
          </td>
        </tr>"""

    log_rows = "".join(
        f"<tr><td>{l['timestamp']}</td><td>{l['member_name']}</td><td style='font-family:monospace;color:#fbbf24;'>{l['code1'] or ''}</td><td style='font-family:monospace;color:#fbbf24;'>{l['code2'] or ''}</td><td>{'OK' if l['success'] else 'FAIL'}</td><td>{l['message']}</td></tr>"
        for l in logs
    )

    return f"""
    <html><head><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Secret Code Pass Looker — Admin</title>
    <style>
      body {{ font-family: system-ui; background:#0f172a; color:#f1f5f9; padding:24px; }}
      .box {{ background:#1e293b; padding:20px; border-radius:12px; margin-bottom:20px; }}
      table {{ width:100%; border-collapse:collapse; }}
      th, td {{ padding:10px; text-align:left; border-bottom:1px solid #334155; }}
      input {{ padding:10px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; margin-right:8px; }}
      button.add {{ padding:10px 16px; background:#10b981; color:#fff; border:none; border-radius:8px; font-weight:700; cursor:pointer; }}
      a {{ color:#94a3b8; }}
    </style></head>
    <body>
      <h1>Secret Code Pass Looker</h1>
      <p><a href="/admin/logout">Logout</a></p>

      <div class="box">
        <h3>Upload Pass File</h3>
        <form method="post" action="/admin/upload" enctype="multipart/form-data">
          <input type="file" name="passfile" required style="color:#cbd5e1;">
          <button class="add" type="submit">Upload</button>
        </form>
        <p style="color:#94a3b8; font-size:13px; margin-top:8px;">Members who enter the correct codes can download this file after login.</p>
      </div>

      <div class="box">
        <h3>Add Member + Secret Codes</h3>
        <form method="post" action="/admin/add">
          <input name="name" placeholder="Member name" required>
          <input name="code1" placeholder="Secret Code 1" required>
          <input name="code2" placeholder="Secret Code 2" required>
          <button class="add" type="submit">Create</button>
        </form>
        <p style="color:#94a3b8; font-size:13px; margin-top:8px;">Give the member these two codes. They need both to log in.</p>
      </div>

      <div class="box">
        <h3>Business Search</h3>
        <form method="post" action="/admin/save-search">
          <label>Google API Key</label>
          <input name="google_key" value="{search_keys['google_key'] or ''}" placeholder="Google API key" style="width:100%; padding:10px; margin:6px 0 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box;">
          <label>SerpAPI Key</label>
          <input name="serpapi_key" value="{search_keys['serpapi_key'] or ''}" placeholder="SerpAPI key" style="width:100%; padding:10px; margin:6px 0 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box;">
          <button class="add" type="submit">Save Keys</button>
        </form>
        <p style="color:#94a3b8; font-size:13px; margin-top:8px;">Keys are optional. Search works free without them (basic results). Add SerpAPI for richer results.</p>
        <hr style="border-color:#334155; margin:20px 0;">
        <form method="post" action="/admin/search-business">
          <label>Business type</label>
          <select name="business" style="width:100%; padding:10px; margin:6px 0 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff;">
            <option>Farm / Agriculture</option>
            <option>Restaurant</option>
            <option>Salon / Barber</option>
            <option>Clinic / Pharmacy</option>
            <option>School / Training</option>
            <option>Shop / Retail</option>
            <option>Hotel / Lodge</option>
            <option>Logistics / Transport</option>
            <option>Construction</option>
            <option>Other</option>
          </select>
          <label>Or type your own search</label>
          <input name="custom" placeholder="e.g. poultry farmers, solar installers, bakeries" style="width:100%; padding:10px; margin:6px 0 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box;">
          <label>Location</label>
          <label>Country</label>
          <input name="country" placeholder="e.g. Nigeria" style="width:100%; padding:10px; margin:6px 0 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box;">
          <label>State</label>
          <input name="state" placeholder="e.g. Osun" style="width:100%; padding:10px; margin:6px 0 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box;">
          <label>City / Town</label>
          <input name="city" placeholder="e.g. Osogbo" style="width:100%; padding:10px; margin:6px 0 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box;">
          <label>Or type location in one line</label>
          <input name="location" placeholder="e.g. Osogbo, Lagos" style="width:100%; padding:10px; margin:6px 0 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box;">
          <button class="add" type="submit">Search</button>
        </form>
        {search_html}
      </div>

      <div class="box">
        <h3>SMTP Mailer</h3>
        <form method="post" action="/admin/save-smtp">
          <label>SMTP Host</label>
          <input name="host" value="{smtp['host'] or ''}" placeholder="smtp.gmail.com" style="width:100%; padding:10px; margin:6px 0 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box;">
          <label>Port</label>
          <input name="port" type="number" value="{smtp['port'] or 587}" style="width:100%; padding:10px; margin:6px 0 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box;">
          <label>Username</label>
          <input name="username" value="{smtp['username'] or ''}" placeholder="your@email.com" style="width:100%; padding:10px; margin:6px 0 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box;">
          <label>Password</label>
          <input name="password" type="password" value="{smtp['password'] or ''}" placeholder="app password" style="width:100%; padding:10px; margin:6px 0 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box;">
          <label>From Email</label>
          <input name="from_email" value="{smtp['from_email'] or ''}" placeholder="your@email.com" style="width:100%; padding:10px; margin:6px 0 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box;">
          <label><input type="checkbox" name="use_tls" {"checked" if smtp["use_tls"] else ""}> Use TLS</label>
          <button class="add" type="submit">Save SMTP</button>
        </form>
        <hr style="border-color:#334155; margin:20px 0;">
        <h4>Send Email</h4>
        <form method="post" action="/admin/send-mail">
          <input name="to_email" placeholder="To email" required style="width:100%; padding:10px; margin:6px 0; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box;">
          <input name="subject" placeholder="Subject" required style="width:100%; padding:10px; margin:6px 0; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box;">
          <textarea name="body" placeholder="Message" required style="width:100%; min-height:100px; padding:10px; margin:6px 0; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; box-sizing:border-box;"></textarea>
          <button class="add" type="submit">Send</button>
        </form>
        {mail_note}
      </div>

      <div class="box">
        <h3>Members</h3>
        <table>
          <tr><th>Name</th><th>Code 1</th><th>Code 2</th><th>Status</th><th>Failed</th><th>Actions</th></tr>
          {rows or '<tr><td colspan="4">No members yet</td></tr>'}
        </table>
      </div>

      <div class="box">
        <h3>Login Logs</h3>
        <table>
          <tr><th>Time</th><th>Name</th><th>Secret 1</th><th>Secret 2</th><th>Result</th><th>Message</th></tr>
          {log_rows or '<tr><td colspan="6">No logs yet</td></tr>'}
        </table>
      </div>
    </body></html>
    """

@app.post("/admin/upload")
async def admin_upload(request: Request, passfile: UploadFile = File(...)):
    if request.cookies.get("admin") != "ok":
        return RedirectResponse("/admin", status_code=303)
    try:
        if not passfile or not passfile.filename:
            return RedirectResponse("/admin/panel?mail_msg=No+file+selected", status_code=303)
        ext = os.path.splitext(passfile.filename or "")[1] or ".bin"
        fname = f"pass{ext}"
        dest = os.path.join(UPLOAD_DIR, fname)
        content = await passfile.read()
        if not content:
            return RedirectResponse("/admin/panel?mail_msg=Empty+file", status_code=303)
        if len(content) > 15 * 1024 * 1024:
            return RedirectResponse("/admin/panel?mail_msg=File+too+large+(max+15MB)", status_code=303)
        with open(dest, "wb") as f:
            f.write(content)
        with db() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO pass_file (id, filename, original_name) VALUES (1, ?, ?)",
                (fname, passfile.filename or "pass")
            )
            conn.commit()
        return RedirectResponse("/admin/panel?mail_msg=Pass+file+uploaded", status_code=303)
    except Exception as e:
        return RedirectResponse(f"/admin/panel?mail_msg=Upload+error:+{str(e)[:80]}", status_code=303)


@app.post("/admin/save-search")
def save_search(request: Request, google_key: str = Form(""), serpapi_key: str = Form("")):
    if request.cookies.get("admin") != "ok":
        return RedirectResponse("/admin", status_code=303)
    try:
        with db() as conn:
            conn.execute(
                "UPDATE search_settings SET google_key=?, serpapi_key=? WHERE id=1",
                (google_key.strip(), serpapi_key.strip())
            )
            conn.commit()
        return RedirectResponse("/admin/panel?mail_msg=Search+keys+saved", status_code=303)
    except Exception as e:
        return RedirectResponse(f"/admin/panel?mail_msg=Save+error:+{str(e)[:80]}", status_code=303)

def classify_email(email: str) -> str:
    e = (email or "").lower()
    if not e or "@" not in e:
        return "hard"
    local = e.split("@")[0]
    hard_prefixes = ("noreply", "no-reply", "donotreply", "support", "help", "admin", "webmaster")
    medium_prefixes = ("info", "contact", "hello", "sales", "enquiries", "enquiry", "office")
    if any(local.startswith(p) for p in hard_prefixes):
        return "hard"
    if any(local.startswith(p) for p in medium_prefixes):
        return "medium"
    return "easy"

def email_provider(email: str) -> str:
    if not email or "@" not in email:
        return "No provider"
    domain = email.split("@")[-1].lower()
    known = {
        "gmail.com": "Gmail", "googlemail.com": "Gmail",
        "yahoo.com": "Yahoo", "yahoo.co.uk": "Yahoo",
        "outlook.com": "Outlook", "hotmail.com": "Outlook", "live.com": "Outlook",
        "icloud.com": "iCloud", "aol.com": "AOL",
        "proton.me": "Proton", "protonmail.com": "Proton", "zoho.com": "Zoho",
    }
    return known.get(domain, f"Custom ({domain})")

@app.post("/admin/search-business", response_class=HTMLResponse)
def search_business(
    request: Request,
    business: str = Form(...),
    location: str = Form(""),
    custom: str = Form(""),
    country: str = Form(""),
    state: str = Form(""),
    city: str = Form("")
):
    if request.cookies.get("admin") != "ok":
        return RedirectResponse("/admin", status_code=303)
    try:
        import urllib.parse, urllib.request, json, re
        with db() as conn:
            keys = conn.execute("SELECT * FROM search_settings WHERE id = 1").fetchone()
        if not keys or not keys["serpapi_key"]:
            # Free fallback: DuckDuckGo HTML (no key needed)
            place = ", ".join([p for p in [city, state, country, location] if p and p.strip()]) or "Nigeria"
            q = f"{(custom or business).strip()} in {place}"
            ddg = "https://html.duckduckgo.com/html/?" + urllib.parse.urlencode({"q": q})
            req = urllib.request.Request(ddg, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=25) as resp:
                html_text = resp.read().decode("utf-8", errors="ignore")
            titles = re.findall(r'class="result__a"[^>]*>(.*?)</a>', html_text)
            links = re.findall(r'class="result__a" href="([^"]+)"', html_text)
            snippets = re.findall(r'class="result__snippet"[^>]*>(.*?)</', html_text)
            results = []
            for i, title in enumerate(titles[:12]):
                results.append({
                    "title": re.sub("<.*?>", "", title),
                    "link": links[i] if i < len(links) else "",
                    "snippet": re.sub("<.*?>", "", snippets[i]) if i < len(snippets) else ""
                })
        else:
            place = ", ".join([p for p in [city, state, country, location] if p and p.strip()]) or "Nigeria"
            q = f"{(custom or business).strip()} in {place}"
            params = urllib.parse.urlencode({
                "engine": "google",
                "q": q,
                "api_key": keys["serpapi_key"],
                "num": 10
            })
            url = f"https://serpapi.com/search.json?{params}"
            with urllib.request.urlopen(url, timeout=25) as resp:
                data = json.loads(resp.read().decode())
            results = data.get("organic_results") or data.get("local_results") or []
        easy, medium, hard = [], [], []
        email_re = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
        for r in results[:15]:
            title = r.get("title") or r.get("name") or "Business"
            link = r.get("link") or r.get("website") or ""
            snippet = r.get("snippet") or r.get("description") or ""
            emails = email_re.findall(f"{title} {snippet} {link}")
            email = emails[0] if emails else ""
            provider = email_provider(email)
            level = classify_email(email)
            row = (
                f"<li><b>{title}</b><br>"
                f"Email: {email or 'No email found'}<br>"
                f"Provider: <b>{provider}</b><br>"
                f"<a href='{link}' target='_blank' style='color:#93c5fd;'>{link}</a></li>"
            )
            if level == "easy":
                easy.append(row)
            elif level == "medium":
                medium.append(row)
            else:
                hard.append(row)
        html = f"""
        <div style="margin-top:16px;">
          <h4 style="color:#6ee7b7;">Easy to email ({len(easy)})</h4>
          <ul>{''.join(easy) or '<li>None</li>'}</ul>
          <h4 style="color:#fbbf24;">Medium ({len(medium)})</h4>
          <ul>{''.join(medium) or '<li>None</li>'}</ul>
          <h4 style="color:#f87171;">Hard / no clear email ({len(hard)})</h4>
          <ul>{''.join(hard) or '<li>None</li>'}</ul>
        </div>"""
        # Re-render panel with results by storing in a simple way: redirect can't carry HTML easily,
        # so return a small results page.
        return HTMLResponse(f"""
        <html><head><meta name="viewport" content="width=device-width,initial-scale=1">
        <style>body{{font-family:system-ui;background:#0f172a;color:#f1f5f9;padding:24px;}} a{{color:#6ee7b7;}} li{{margin:10px 0;}}</style></head>
        <body>
          <h2>Search: {q}</h2>
          <p><a href="/admin/panel">← Back to admin</a></p>
          {html}
        </body></html>
        """)
    except Exception as e:
        return RedirectResponse(f"/admin/panel?mail_msg=Search+error:+{str(e)[:80]}", status_code=303)

@app.post("/admin/save-smtp")
def save_smtp(
    request: Request,
    host: str = Form(...),
    port: int = Form(587),
    username: str = Form(""),
    password: str = Form(""),
    from_email: str = Form(""),
    use_tls: str = Form(None)
):
    if request.cookies.get("admin") != "ok":
        return RedirectResponse("/admin", status_code=303)
    try:
        if not host.strip():
            return RedirectResponse("/admin/panel?mail_msg=SMTP+host+is+required", status_code=303)
        if port < 1 or port > 65535:
            return RedirectResponse("/admin/panel?mail_msg=Invalid+port", status_code=303)
        with db() as conn:
            conn.execute("""
                UPDATE smtp_settings
                SET host=?, port=?, username=?, password=?, from_email=?, use_tls=?
                WHERE id=1
            """, (host.strip(), port, username.strip(), password, from_email.strip(), 1 if use_tls else 0))
            conn.commit()
        return RedirectResponse("/admin/panel?mail_msg=SMTP+settings+saved", status_code=303)
    except Exception as e:
        return RedirectResponse(f"/admin/panel?mail_msg=Save+error:+{str(e)[:80]}", status_code=303)

@app.post("/admin/send-mail")
def send_mail(
    request: Request,
    to_email: str = Form(...),
    subject: str = Form(...),
    body: str = Form(...)
):
    if request.cookies.get("admin") != "ok":
        return RedirectResponse("/admin", status_code=303)
    with db() as conn:
        s = conn.execute("SELECT * FROM smtp_settings WHERE id = 1").fetchone()
    if not s or not s["host"] or not s["from_email"]:
        return RedirectResponse("/admin/panel?mail_msg=Save+SMTP+settings+first", status_code=303)
    if "@" not in to_email:
        return RedirectResponse("/admin/panel?mail_msg=Invalid+recipient+email", status_code=303)
    try:
        msg = MIMEMultipart()
        msg["From"] = s["from_email"]
        msg["To"] = to_email.strip()
        msg["Subject"] = subject
        msg.attach(MIMEText(body, "plain"))
        if s["use_tls"]:
            server = smtplib.SMTP(s["host"], s["port"], timeout=20)
            server.starttls()
        else:
            server = smtplib.SMTP(s["host"], s["port"], timeout=20)
        if s["username"]:
            server.login(s["username"], s["password"] or "")
        server.sendmail(s["from_email"], [to_email.strip()], msg.as_string())
        server.quit()
        return RedirectResponse("/admin/panel?mail_msg=Email+sent", status_code=303)
    except Exception as e:
        err = str(e)[:100].replace(" ", "+")
        return RedirectResponse(f"/admin/panel?mail_msg=Error:+{err}", status_code=303)

@app.post("/admin/add")
async def admin_add(request: Request):
    if request.cookies.get("admin") != "ok":
        return RedirectResponse("/admin", status_code=303)
    try:
        form = await request.form()
        name = str(form.get("name") or "").strip()
        code1 = str(form.get("code1") or "").strip()
        code2 = str(form.get("code2") or "").strip()
        if not name or not code1 or not code2:
            return RedirectResponse("/admin/panel?mail_msg=Name+and+both+codes+required", status_code=303)
        with db() as conn:
            conn.execute(
                "INSERT INTO members (name, code1, code2, code1_hash, code2_hash) VALUES (?, ?, ?, ?, ?)",
                (name, code1, code2, hash_code(code1), hash_code(code2))
            )
            conn.commit()
        return RedirectResponse("/admin/panel?mail_msg=Member+added", status_code=303)
    except Exception as e:
        return RedirectResponse(f"/admin/panel?mail_msg=Add+failed:+{str(e)[:80]}", status_code=303)

@app.post("/admin/unlock")
async def admin_unlock(request: Request):
    if request.cookies.get("admin") != "ok":
        return RedirectResponse("/admin", status_code=303)
    form = await request.form()
    member_id = int(form.get("member_id") or 0)
    with db() as conn:
        conn.execute("UPDATE members SET locked = 0, failed_attempts = 0 WHERE id = ?", (member_id,))
        conn.commit()
    return RedirectResponse("/admin/panel", status_code=303)

@app.post("/admin/delete")
async def admin_delete(request: Request):
    if request.cookies.get("admin") != "ok":
        return RedirectResponse("/admin", status_code=303)
    form = await request.form()
    member_id = int(form.get("member_id") or 0)
    with db() as conn:
        conn.execute("DELETE FROM members WHERE id = ?", (member_id,))
        conn.commit()
    return RedirectResponse("/admin/panel", status_code=303)

@app.get("/admin/logout")
def admin_logout():
    resp = RedirectResponse("/", status_code=303)
    resp.delete_cookie("admin")
    return resp

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8002)
"""
Run with:
  uvicorn secret_login:app --host 127.0.0.1 --port 8002 --reload
"""
