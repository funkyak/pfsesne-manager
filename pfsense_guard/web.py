"""The web dashboard. Every page needs a login; every form carries a CSRF token. The pages only ask: the worker
(monitor.py) does the work, one thing at a time."""
import hmac
import ipaddress
import logging
import os
import re
import secrets
import time
from datetime import timedelta
from functools import wraps
from pathlib import Path

from flask import Flask, abort, flash, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from . import blocklist, store

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,59}$")
NEXT_RE = re.compile(r"/(?:[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)?")      # a page here: never //host or /\host
FAILS = {}                                                               # sign-in failures per address (5 in 5 min)
log = logging.getLogger("pfsense-guard")


def create_app(db_path=None):
    app = Flask(__name__)
    app.secret_key = store.secret_file("session.key")
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                      SESSION_COOKIE_SECURE=os.environ.get("GUARD_COOKIE_SECURE", "") == "1",
                      PERMANENT_SESSION_LIFETIME=timedelta(hours=12))
    app.config["DB_PATH"] = db_path

    def db():
        if "db" not in g:
            g.db = store.connect(app.config["DB_PATH"])
        return g.db

    @app.teardown_appcontext
    def _close(_exc):
        d = g.pop("db", None)
        if d is not None:
            d.close()

    first_admin(store.connect(db_path))

    def login_required(f):
        @wraps(f)
        def inner(*a, **k):
            if not session.get("user"):
                return redirect(url_for("login", next=request.path))
            if db().execute("SELECT 1 FROM users WHERE name = ? AND session_ver = ?",
                            (session["user"], session.get("ver", -1))).fetchone() is None:
                session.clear()
                return redirect(url_for("login"))
            return f(*a, **k)
        return inner

    @app.before_request
    def _csrf():
        session.setdefault("csrf", secrets.token_urlsafe(24))
        if request.method == "POST" and not hmac.compare_digest(request.form.get("csrf", ""), session["csrf"]):
            abort(400, "The form was out of date: go back, reload the page and try again.")

    @app.after_request
    def _headers(resp):
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self'; style-src 'self'; "
                                                   "img-src 'self' data:; frame-ancestors 'none'; form-action 'self'")
        return resp

    @app.context_processor
    def _ctx():
        alarms = []
        if session.get("user"):
            marks = ",".join("?" * len(store.ALARM))
            alarms = db().execute(f"SELECT name, state FROM firewalls WHERE mode != 'off' AND state IN ({marks}) "
                                  "ORDER BY name", store.ALARM).fetchall()
        return {"user": session.get("user"), "csrf": session.get("csrf", ""), "alarms": alarms, "alarm_states": store.ALARM}

    @app.get("/healthz")
    def healthz():
        return jsonify(ok=True)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            ip = request.remote_addr or ""
            recent = [t for t in FAILS.get(ip, []) if t > time.time() - 300]
            if len(recent) >= 5:
                flash("Too many wrong passwords: wait five minutes", "error")
                return render_template("login.html"), 429
            u = db().execute("SELECT * FROM users WHERE name = ?", (request.form.get("name", ""),)).fetchone()
            if u is not None and check_password_hash(u["password_hash"], request.form.get("password", "")):
                FAILS.pop(ip, None)
                session.clear()
                session.update(user=u["name"], ver=u["session_ver"], csrf=secrets.token_urlsafe(24))
                session.permanent = True
                nxt = request.args.get("next", "")
                return redirect(nxt if NEXT_RE.fullmatch(nxt) else url_for("dashboard"))
            FAILS[ip] = recent + [time.time()]
            flash("Wrong name or password", "error")
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        if session.get("user"):                    # ends every session of this user, copies of the cookie included
            with db():
                db().execute("UPDATE users SET session_ver = session_ver + 1 WHERE name = ?", (session["user"],))
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    @login_required
    def dashboard():
        fws = db().execute("SELECT * FROM firewalls ORDER BY name").fetchall()
        events = db().execute("SELECT * FROM events ORDER BY id DESC LIMIT 30").fetchall()
        return render_template("dashboard.html", fws=fws, events=events, modes=store.MODES)

    @app.post("/firewalls/<name>/<action>")
    @login_required
    def fw_action(name, action):
        fw = store.firewall(db(), name)
        if fw is None:
            abort(404)
        if action in ("check", "baseline"):
            with db():
                db().execute(f"UPDATE firewalls SET {action}_wanted = 1 WHERE id = ?", (fw["id"],))
            flash(f"{name}: {'a new baseline' if action == 'baseline' else 'a check'} asked for. The worker does it "
                  "within a few seconds")
        elif action == "mode":
            mode = request.form.get("mode", "")
            if mode not in store.MODES:
                abort(400)
            with db():
                db().execute("UPDATE firewalls SET mode = ? WHERE id = ?", (mode, fw["id"]))
            flash(f"{name}: {mode}")
        elif action == "delete":
            with db():
                db().execute("DELETE FROM firewalls WHERE id = ?", (fw["id"],))
            folder = store.DATA / "firewalls" / str(int(fw["id"]))
            if folder.exists():
                folder.rename(folder.with_name(f"deleted-{int(fw['id'])}-{store.now().replace(' ', '-').replace(':', '')}"))
            flash(f"{name} removed (its baselines and evidence stay in the data folder, as firewalls/deleted-*)")
        else:
            abort(404)
        return redirect(url_for("dashboard"))

    @app.route("/firewalls/new", methods=["GET", "POST"])
    @app.route("/firewalls/<name>/edit", methods=["GET", "POST"])
    @login_required
    def fw_edit(name=None):
        fw = store.firewall(db(), name) if name else None
        if name and fw is None:
            abort(404)
        form = dict(fw) if fw else {"port": 22, "user": "admin", "mode": "off", "every_sec": 60, "blocklist": 1}
        errors = []
        if request.method == "POST":
            f = request.form
            form = {k: f.get(k, "").strip() for k in ("name", "host", "port", "user", "key_file", "mode", "every_sec",
                                                    "sessions_ok")}
            form["blocklist"] = 1 if f.get("blocklist") else 0
            if not NAME_RE.match(form["name"]):
                errors.append("Name: letters, digits, . _ - (up to 60)")
            try:
                ipaddress.ip_address(form["host"])
            except ValueError:
                if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", form["host"]):
                    errors.append("Host: an IP address or a host name")
            if not form["port"].isdigit() or not 0 < int(form["port"]) < 65536:
                errors.append("Port: 1 to 65535")
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", form["user"]):
                errors.append("User: a pfSense user name")
            if form["mode"] not in store.MODES:
                errors.append("Mode: off, alert or revert")
            if not form["every_sec"].isdigit() or int(form["every_sec"]) < store.MIN_EVERY:
                errors.append(f"Check every {store.MIN_EVERY} seconds or more")
            for line in form["sessions_ok"].splitlines():
                try:
                    if line.strip():
                        ipaddress.ip_network(line.strip(), strict=False)
                except ValueError:
                    errors.append(f"Allowed sessions: {line.strip()[:40]} is not an address or network")
            if form["key_file"] and not Path(form["key_file"]).is_file():
                errors.append(f"Key file: {form['key_file']} is not a file in the container (mount your keys on /keys)")
            pw = f.get("password", "")
            if not form["key_file"] and not pw and not (fw and fw["password_enc"]):
                errors.append("Give a key file or a password")
            if fw and fw["password_enc"] and not pw and form["host"] != fw["host"]:
                errors.append("The address changed: enter the password again (it is never sent to a new address)")
            if not errors:
                enc = store.encrypt(pw) if pw else (fw["password_enc"] if fw else "")
                vals = (form["name"], form["host"], int(form["port"]), form["user"], form["key_file"], enc, form["mode"],
                        int(form["every_sec"]), form["sessions_ok"], form["blocklist"])
                try:
                    with db():
                        if fw:
                            db().execute("UPDATE firewalls SET name=?, host=?, port=?, user=?, key_file=?, password_enc=?, "
                                         "mode=?, every_sec=?, sessions_ok=?, blocklist=? WHERE id=?", vals + (fw["id"],))
                        else:
                            db().execute("INSERT INTO firewalls (name, host, port, user, key_file, password_enc, mode, "
                                         "every_sec, sessions_ok, blocklist, check_wanted) VALUES (?,?,?,?,?,?,?,?,?,?,1)",
                                         vals)
                except Exception as e:                 # noqa: BLE001  a duplicate name
                    errors.append(f"Not saved: {e}")
                else:
                    flash(f"{form['name']} saved" + ("" if fw else ": the worker checks it now. Take a baseline next"))
                    return redirect(url_for("dashboard"))
        return render_template("firewall.html", form=form, fw=fw, errors=errors, modes=store.MODES), 400 if errors else 200

    @app.get("/firewalls/<name>")
    @login_required
    def fw_page(name):
        fw = store.firewall(db(), name)
        if fw is None:
            abort(404)
        events = db().execute("SELECT * FROM events WHERE firewall = ? ORDER BY id DESC LIMIT 50", (name,)).fetchall()
        return render_template("firewall_page.html", fw=fw, events=events)

    @app.route("/blocklist", methods=["GET", "POST"])
    @login_required
    def blocklist_page():
        if request.method == "POST":
            entries, errors = blocklist.parse(request.form.get("entries", ""))
            note = request.form.get("note", "").strip()[:200]
            for e in errors:
                flash(e, "error")
            added = 0
            with db():
                for e in entries:
                    added += db().execute("INSERT OR IGNORE INTO blocklist (entry, note, added_by, added_at) VALUES "
                                          "(?, ?, ?, ?)", (e, note, session["user"], store.now())).rowcount
            if added:
                flash(f"{added} added. Preview, then push, to put the list on the firewalls")
            return redirect(url_for("blocklist_page"))
        rows = db().execute("SELECT * FROM blocklist ORDER BY added_at DESC, entry").fetchall()
        jobs = db().execute("SELECT * FROM jobs ORDER BY id DESC LIMIT 10").fetchall()
        fws = db().execute("SELECT name FROM firewalls WHERE blocklist = 1 ORDER BY name").fetchall()
        v6 = sum(1 for r in rows if ":" in r["entry"])
        return render_template("blocklist.html", rows=rows, jobs=jobs, fws=fws, v6=v6)

    @app.post("/blocklist/<int:entry_id>/remove")
    @login_required
    def blocklist_remove(entry_id):
        with db():
            db().execute("DELETE FROM blocklist WHERE id = ?", (entry_id,))
        flash("Removed. Push to take it off the firewalls")
        return redirect(url_for("blocklist_page"))

    @app.post("/blocklist/<kind>")
    @login_required
    def blocklist_job(kind):
        if kind not in ("preview", "push"):
            abort(404)
        target = request.form.get("firewall", "")
        if target and store.firewall(db(), target) is None:
            abort(400)
        if kind == "push" and request.form.get("confirm") != "yes":
            flash("Tick the box to confirm the push", "error")
            return redirect(url_for("blocklist_page"))
        store.add_job(db(), kind, target, session["user"])
        flash(f"{kind.capitalize()} asked for: the result shows below within a minute")
        return redirect(url_for("blocklist_page"))

    @app.route("/settings", methods=["GET", "POST"])
    @login_required
    def settings():
        if request.method == "POST":
            f, errs = request.form, []
            sl = f.get("syslog", "").strip()
            m = re.fullmatch(r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?|[0-9A-Fa-f:]+", sl) if sl else None
            if sl and (m is None or (m.group(2) and not 0 < int(m.group(2)) < 65536)):
                errs.append("Syslog: host, host:port (1-65535) or [IPv6]:port")
            for k, lo, hi in (("max_reverts_per_hour", 1, 20), ("deadman_minutes", 2, 30)):
                if not f.get(k, "").isdigit() or not lo <= int(f[k]) <= hi:
                    errs.append(f"{k.replace('_', ' ')}: {lo} to {hi}")
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,30}", f.get("alias", "")):
                errs.append("Alias: a pfSense alias name (letters, digits, _)")
            for line in f.get("never_block", "").splitlines():
                try:
                    if line.split("#")[0].strip():
                        ipaddress.ip_network(line.split("#")[0].strip(), strict=False)
                except ValueError:
                    errs.append(f"Never block: {line.strip()[:40]} is not an address or network")
            if errs:
                for e in errs:
                    flash(e, "error")
            else:
                for k in ("syslog", "max_reverts_per_hour", "deadman_minutes", "alias", "never_block"):
                    store.set_setting(db(), k, f.get(k, "").strip())
                flash("Settings saved")
            if f.get("new_password"):
                u = db().execute("SELECT * FROM users WHERE name = ?", (session["user"],)).fetchone()
                if not check_password_hash(u["password_hash"], f.get("old_password", "")):
                    flash("Password not changed: the current password is wrong", "error")
                elif len(f["new_password"]) < 12:
                    flash("Password not changed: use 12 characters or more", "error")
                else:
                    with db():
                        db().execute("UPDATE users SET password_hash = ?, session_ver = session_ver + 1 WHERE id = ?",
                                     (generate_password_hash(f["new_password"]), u["id"]))
                    session["ver"] = u["session_ver"] + 1          # this session stays; every other one ends
                    flash("Password changed: every other session is signed out")
            return redirect(url_for("settings"))
        s = {k: store.setting(db(), k) for k in store.DEFAULTS}
        return render_template("settings.html", s=s)

    @app.get("/api/status")
    @login_required
    def api_status():
        rows = db().execute("SELECT name, host, mode, state, last_run FROM firewalls ORDER BY name").fetchall()
        return jsonify(firewalls=[dict(r) for r in rows])

    return app


def first_admin(d):
    """The first start makes the user admin with GUARD_ADMIN_PASSWORD, or a random password written to
    <data>/admin-password.txt (mode 0600) and the log. There is no default password."""
    if d.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
        return
    pw = os.environ.get("GUARD_ADMIN_PASSWORD") or secrets.token_urlsafe(15)
    with d:
        d.execute("INSERT INTO users (name, password_hash) VALUES ('admin', ?)", (generate_password_hash(pw),))
    if not os.environ.get("GUARD_ADMIN_PASSWORD"):
        p = store.DATA / "admin-password.txt"
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(pw + "\n")
        log.warning("first start: user admin, password in %s", p)
