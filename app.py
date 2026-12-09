import os
import sqlite3
import datetime
import shortuuid
import requests
from PIL import Image
from flask import (
    Flask, render_template, request, redirect, url_for,
    send_file, session, flash, Response
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter
from reportlab.lib.utils import ImageReader

# ======================================================
# ------------- Configuration --------------------------
# ======================================================

ADMIN_PASS = os.environ.get("ADMIN_PASS", "admin")
DB_FILE = os.path.join("generated", "hits.db")
OUTDIR = "generated"
os.makedirs(OUTDIR, exist_ok=True)

# Use PostgreSQL when DATABASE_URL is set (persists across Render deploys);
# otherwise fall back to local SQLite for development.
DATABASE_URL = os.environ.get("DATABASE_URL")
IS_PG = bool(DATABASE_URL)
if IS_PG:
    import psycopg2
    import psycopg2.errors
    # Render/Heroku sometimes provide the legacy "postgres://" scheme.
    if DATABASE_URL.startswith("postgres://"):
        DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)
    PLACEHOLDER = "%s"
    INTEGRITY_ERRORS = (psycopg2.IntegrityError,)
else:
    PLACEHOLDER = "?"
    INTEGRITY_ERRORS = (sqlite3.IntegrityError,)

def _sql(s):
    """Queries are written with '?' placeholders; translate for Postgres."""
    return s.replace("?", PLACEHOLDER) if IS_PG else s

app = Flask(__name__, template_folder="templates", static_folder="static")
# Behind Render/Heroku the app sits behind a proxy. Trust one layer of
# X-Forwarded-* so url_for(_external=True) builds correct https links and
# request.remote_addr reflects the real visitor IP (for geolocation).
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.secret_key = os.environ.get("SECRET_KEY", "0dfa3925ee9eaa47254d57543825fdbdefbae718afe9e368790086cbccc9acdd")
# app.py (after app = Flask(...))
app.config["TEMPLATES_AUTO_RELOAD"] = True
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0

# Rate limiting
limiter = Limiter(key_func=get_remote_address, default_limits=["2000/day","200/hour"])
limiter.init_app(app)

# ======================================================
# ------------- Database Helpers -----------------------
# ======================================================

def get_conn():
    if IS_PG:
        return psycopg2.connect(DATABASE_URL)
    return sqlite3.connect(DB_FILE)

def init_db():
    serial = "SERIAL PRIMARY KEY" if IS_PG else "INTEGER PRIMARY KEY AUTOINCREMENT"
    real = "DOUBLE PRECISION" if IS_PG else "REAL"
    conn = get_conn()
    c = conn.cursor()
    c.execute(f'''
    CREATE TABLE IF NOT EXISTS hits (
        id {serial},
        doc_ref TEXT,
        user_id TEXT,
        ip TEXT,
        ua TEXT,
        ts TEXT,
        lat {real},
        lon {real},
        city TEXT,
        region TEXT,
        country TEXT
    )''')
    c.execute(f'''
    CREATE TABLE IF NOT EXISTS users (
        id {serial},
        username TEXT UNIQUE,
        password TEXT
    )''')
    c.execute(f'''
    CREATE TABLE IF NOT EXISTS documents (
        id {serial},
        doc_ref TEXT UNIQUE,
        user_id TEXT
    )''')
    conn.commit()
    conn.close()

def register_document(doc_ref, user_id):
    conn = get_conn()
    c = conn.cursor()
    if IS_PG:
        c.execute(
            "INSERT INTO documents (doc_ref, user_id) VALUES (%s, %s) "
            "ON CONFLICT (doc_ref) DO UPDATE SET user_id = EXCLUDED.user_id",
            (doc_ref, user_id),
        )
    else:
        c.execute("INSERT OR REPLACE INTO documents (doc_ref, user_id) VALUES (?, ?)", (doc_ref, user_id))
    conn.commit()
    conn.close()

def owner_of(doc_ref):
    conn = get_conn()
    c = conn.cursor()
    c.execute(_sql("SELECT user_id FROM documents WHERE doc_ref = ?"), (doc_ref,))
    row = c.fetchone()
    conn.close()
    return row[0] if row else "unknown"

def insert_hit(doc_ref, user_id, ip, ua, lat=None, lon=None, city=None, region=None, country=None):
    conn = get_conn()
    c = conn.cursor()
    c.execute(_sql('''
        INSERT INTO hits (doc_ref, user_id, ip, ua, ts, lat, lon, city, region, country)
        VALUES (?,?,?,?,?,?,?,?,?,?)
    '''), (doc_ref, user_id, ip, ua, datetime.datetime.now().isoformat()+"Z", lat, lon, city, region, country))
    conn.commit()
    conn.close()

def fetch_hits(limit=1000):
    conn = get_conn()
    c = conn.cursor()
    c.execute(_sql('SELECT * FROM hits ORDER BY id DESC LIMIT ?'), (limit,))
    rows = c.fetchall()
    conn.close()
    return rows

init_db()

# ======================================================
# ------------- Geolocation Helper ---------------------
# ======================================================

# Local MaxMind GeoLite2 database — no rate limits, used as a fallback when
# the ip-api.com free endpoint is unavailable or rate-limited (which happens
# often on shared hosts like Render that share an outbound IP).
GEO_DB_PATH = "GeoLite2-City.mmdb"
_geo_reader = None
try:
    import geoip2.database
    if os.path.exists(GEO_DB_PATH):
        _geo_reader = geoip2.database.Reader(GEO_DB_PATH)
except Exception:
    _geo_reader = None

def _geo_ipapi(ip):
    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,message,lat,lon,city,regionName,country",
            timeout=4,
        ).json()
        if r.get("status") == "success":
            return r.get("lat"), r.get("lon"), r.get("city"), r.get("regionName"), r.get("country")
    except Exception:
        pass
    return None

def _geo_local(ip):
    if not _geo_reader:
        return None
    try:
        c = _geo_reader.city(ip)
        return (
            c.location.latitude,
            c.location.longitude,
            c.city.name,
            c.subdivisions.most_specific.name,
            c.country.name,
        )
    except Exception:
        return None

def geo_ip(ip):
    # Try the online service first (best city-level data), then fall back to
    # the bundled local database so we still get country/coordinates when the
    # online service is rate-limited or blocked.
    result = _geo_ipapi(ip) or _geo_local(ip)
    return result if result else (None, None, None, None, None)

# ======================================================
# ------------- PDF Helper -----------------------------
# ======================================================

def create_pdf_with_clickable_image(image_path: str, pdf_path: str, page_size=letter, url: str = None):
    c = canvas.Canvas(pdf_path, pagesize=page_size)
    width, height = page_size
    img = ImageReader(image_path)
    iw, ih = img.getSize()
    margin = 36
    max_w, max_h = width-2*margin, height-2*margin
    scale = min(max_w/iw, max_h/ih)
    draw_w, draw_h = iw*scale, ih*scale
    x = (width-draw_w)/2
    y = (height-draw_h)/2
    c.drawImage(img, x, y, draw_w, draw_h, preserveAspectRatio=True, mask='auto')
    if url:
        c.linkURL(url, (x, y, x+draw_w, y+draw_h), relative=0)
    c.showPage()
    c.save()

# ======================================================
# ------------- Routes ---------------------------------
# ======================================================

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username").strip()
        password = request.form.get("password")
        confirm = request.form.get("confirm")

        if not username or not password:
            flash("All fields are required.", "error")
            return redirect(url_for("register"))

        if password != confirm:
            flash("Passwords do not match.", "error")
            return redirect(url_for("register"))

        hashed_pw = generate_password_hash(password)

        conn = get_conn()
        try:
            c = conn.cursor()
            c.execute(_sql("INSERT INTO users (username, password) VALUES (?, ?)"), (username, hashed_pw))
            conn.commit()
        except INTEGRITY_ERRORS:
            conn.rollback()
            flash("Username already taken.", "error")
            return redirect(url_for("register"))
        finally:
            conn.close()

        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")

        # Admin login
        if username == "admin" and password == ADMIN_PASS:
            session.clear()
            session["admin"] = True
            session["username"] = "admin"
            flash("Logged in as admin.", "success")
            return redirect(url_for("make"))

        # Normal user login
        conn = get_conn()
        c = conn.cursor()
        c.execute(_sql("SELECT id, password FROM users WHERE username = ?"), (username,))
        user = c.fetchone()
        conn.close()

        if user and check_password_hash(user[1], password):
            session.clear()
            session["user_id"] = user[0]
            session["username"] = username
            flash("Logged in successfully.", "success")
            return redirect(url_for("make"))

        flash("Invalid username or password.", "error")
        return redirect(url_for("login"))

    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))

@app.route("/make", methods=["GET","POST"])
def make():
    if not (session.get("admin") or session.get("user_id")):
        return redirect(url_for("login"))

    if request.method == "POST":
        file = request.files.get("image")
        base_image = Image.open(file.stream).convert("RGBA") if file and file.filename else Image.new("RGBA",(800,600),(255,255,255,255))
        doc_ref = shortuuid.uuid()[:8]

        # Remember who owns this document so clicks/views are logged to them.
        owner = "admin" if session.get("admin") else str(session.get("user_id"))
        register_document(doc_ref, owner)

        fname = f"document_{doc_ref}.png"
        fpath = os.path.join(OUTDIR,fname)
        base_image.save(fpath,"PNG")

        url = url_for('clickable_redirect', doc_ref=doc_ref, _external=True)
        pdf_name = f"document_{doc_ref}.pdf"
        pdf_path = os.path.join(OUTDIR,pdf_name)
        create_pdf_with_clickable_image(fpath, pdf_path, url=url)

        track_img_url = url_for("track_image", doc_ref=doc_ref, _external=True)
        view_url = url_for("view_image", doc_ref=doc_ref, _external=True)
        return render_template("made_file.html",
                               doc_ref=doc_ref,
                               file_url=url_for("download_generated", name=fname, _external=True),
                               file_kind="PNG",
                               view_url=view_url,
                               track_img_url=track_img_url,
                               img_tag=f'<img src="{track_img_url}" alt="">',
                               pdf_url=url_for("download_generated", name=pdf_name, _external=True),
                               dl_pdf_url=url_for("dl_pdf", doc_ref=doc_ref, pdfname=pdf_name, _external=True))
    return render_template("make.html")

def log_request_hit(doc_ref):
    """Record a hit for this request (IP / UA / geo / owner)."""
    ip = request.headers.get("X-Forwarded-For", request.remote_addr).split(",")[0].strip()
    ua = request.headers.get("User-Agent", "")
    lat, lon, city, region, country = geo_ip(ip)
    insert_hit(doc_ref, owner_of(doc_ref), ip, ua, lat, lon, city, region, country)

@app.route("/view/<doc_ref>")
@limiter.limit("120/minute")
def view_image(doc_ref):
    """Cover landing page: silently logs the visitor, then shows the uploaded
    image full-screen so the link looks like a normal shared photo."""
    log_request_hit(doc_ref)
    if not os.path.exists(os.path.join(OUTDIR, f"document_{doc_ref}.png")):
        return "Not found", 404
    img_url = url_for("inline_image", doc_ref=doc_ref)
    return render_template("view.html", img_url=img_url)

@app.route("/i/<doc_ref>.png")
def inline_image(doc_ref):
    """Serve the image inline WITHOUT logging (used by the /view page so the
    visit is counted once, by /view, not twice)."""
    path = os.path.join(OUTDIR, f"document_{doc_ref}.png")
    if not os.path.exists(path):
        return "Not found", 404
    return send_file(path, mimetype="image/png")

@app.route("/click/<doc_ref>")
@limiter.limit("60/minute")
def clickable_redirect(doc_ref):
    log_request_hit(doc_ref)
    return redirect("https://your-site.com/thank-you")

@app.route("/track/<doc_ref>.png")
@limiter.limit("120/minute")
def track_image(doc_ref):
    """Tracking-pixel style endpoint: logs the view, then serves the image.
    Share this URL (or an <img> tag pointing at it) instead of the raw file,
    so every view is logged back to the document's owner."""
    ip = request.headers.get("X-Forwarded-For", request.remote_addr).split(",")[0].strip()
    ua = request.headers.get("User-Agent","")
    lat,lon,city,region,country = geo_ip(ip)
    insert_hit(doc_ref, owner_of(doc_ref), ip, ua, lat, lon, city, region, country)

    path = os.path.join(OUTDIR, f"document_{doc_ref}.png")
    if not os.path.exists(path):
        # 1x1 transparent pixel fallback so the request still succeeds
        px = bytes.fromhex(
            "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4"
            "890000000a49444154789c6360000002000154a24f6f0000000049454e44ae426082"
        )
        resp = Response(px, mimetype="image/png")
    else:
        with open(path, "rb") as f:
            resp = Response(f.read(), mimetype="image/png")
    # Prevent caching so repeat views are re-fetched (and re-logged).
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    return resp

@app.route("/dl_pdf/<doc_ref>/<pdfname>")
def dl_pdf(doc_ref,pdfname):
    ip = request.headers.get("X-Forwarded-For", request.remote_addr).split(",")[0].strip()
    ua = request.headers.get("User-Agent","")
    lat,lon,city,region,country = geo_ip(ip)
    user_id = owner_of(doc_ref)
    insert_hit(doc_ref,user_id,ip,ua,lat,lon,city,region,country)
    path = os.path.join(OUTDIR,pdfname)
    if not os.path.exists(path):
        return "Not found",404
    return send_file(path,as_attachment=True,download_name=pdfname,mimetype="application/pdf")

@app.route("/download_generated/<name>")
def download_generated(name):
    path = os.path.join(OUTDIR,name)
    if not os.path.exists(path):
        return "Not found",404
    ext=name.lower().split(".")[-1]
    mime_map={"svg":"image/svg+xml","png":"image/png","pdf":"application/pdf"}
    return send_file(path,as_attachment=True,download_name=name,mimetype=mime_map.get(ext,"application/octet-stream"))

@app.route("/logs")
def logs():
    if not (session.get("admin") or session.get("user_id")):
        return redirect(url_for("login"))

    if session.get("admin"):
        rows = fetch_hits()
    else:
        user_id = session.get("user_id")
        conn = get_conn()
        c = conn.cursor()
        c.execute(_sql("SELECT * FROM hits WHERE user_id = ? ORDER BY id DESC LIMIT 1000"), (str(user_id),))
        rows = c.fetchall()
        conn.close()

    return render_template("logs.html", table_data=rows)

# ======================================================
# ------------- Run App --------------------------------
# ======================================================

if __name__=="__main__":
    app.run(host="0.0.0.0",port=5000, debug=True)
