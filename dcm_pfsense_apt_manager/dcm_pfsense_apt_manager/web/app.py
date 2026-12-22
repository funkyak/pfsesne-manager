"""Web interface (Flask): Dashboard | Baseline | Logs | Settings, and the block list.
Sign-in is HTTP Basic (default admin / admin: change it in Settings). Every form also carries a CSRF token.
The pages only ask: the monitor (dcm-monitor) does the work."""
import hmac
import ipaddress
import re
import secrets

from flask import Flask, abort, flash, jsonify, redirect, render_template, request, session, url_for
from flask_httpauth import HTTPBasicAuth

from .. import config
from ..core import blocklist, engine, state

app = Flask(__name__)
auth = HTTPBasicAuth()


def _secret_key():
    p = config.data_dir() / ".session"
    if not p.exists():
        p.write_text(secrets.token_urlsafe(32))
        p.chmod(0o600)
    return p.read_text().strip()


app.secret_key = _secret_key()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict")


@auth.verify_password
def _verify(username, password):
    cfg = config.load()
    if config.check_web_login(cfg, username, password):
        return username
    return None


def db():
    from flask import g
    if "db" not in g:
        g.db = state.connect()
    return g.db


@app.teardown_appcontext
def _close(_exc):
    from flask import g
    d = g.pop("db", None)
    if d is not None:
        d.close()


@app.before_request
def _csrf():
    session.setdefault("csrf", secrets.token_urlsafe(24))
    if request.method == "POST" and not hmac.compare_digest(request.form.get("csrf", ""), session["csrf"]):
        abort(400, "The form was out of date: go back, reload the page and try again.")


@app.after_request
def _headers(resp):
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self'; style-src 'self'; "
                                               "img-src 'self' data:; frame-ancestors 'none'; form-action 'self'")
    return resp


@app.context_processor
def _ctx():
    cfg = config.load()
    s = state.status(db())
    default_pw = config.check_web_login(cfg, "admin", "admin")
    return {"csrf": session.get("csrf", ""), "st": s, "alarm": s["state"] in state.ALARM, "alarm_states": state.ALARM,
            "sound": cfg["alert_sound"], "default_pw": default_pw, "cfg": cfg}


@app.get("/")
@auth.login_required
def dashboard():
    events = db().execute("SELECT * FROM events ORDER BY id DESC LIMIT 15").fetchall()
    return render_template("dashboard.html", events=events, base=engine.baseline())


@app.post("/action/<what>")
@auth.login_required
def action(what):
    cfg = config.load()
    if what in ("check", "baseline"):
        if not cfg["pfsense_host"]:
            flash("Enter the firewall's details in Settings first", "error")
            return redirect(url_for("settings"))
        state.want(db(), what)
        flash("A new baseline is being captured" if what == "baseline" else "A check is running: the result shows here "
              "within a minute")
    elif what in ("enforce-on", "enforce-off"):
        cfg["enforcement_enabled"] = what == "enforce-on"
        config.save(cfg)
        state.log_event(db(), "settings", f"enforcement mode {'on' if cfg['enforcement_enabled'] else 'off'} "
                                          f"by {auth.current_user()}")
        flash(f"Enforcement mode {'on: changes are put back' if cfg['enforcement_enabled'] else 'off: changes are reported only'}")
    else:
        abort(404)
    return redirect(request.form.get("back") if request.form.get("back") in ("/", "/baseline") else url_for("dashboard"))


@app.get("/baseline")
@auth.login_required
def baseline_page():
    d = config.data_dir()
    old = sorted((p.name for p in (d / "baselines").glob("replaced-*")), reverse=True) if (d / "baselines").exists() else []
    ev = sorted((p.name for p in (d / "evidence").glob("changed-*")), reverse=True) if (d / "evidence").exists() else []
    return render_template("baseline.html", base=engine.baseline(), old=old[:20], evidence=ev[:20])


@app.get("/logs")
@auth.login_required
def logs():
    events = db().execute("SELECT * FROM events ORDER BY id DESC LIMIT 300").fetchall()
    return render_template("logs.html", events=events)


SETTINGS_TEXT = ("pfsense_host", "pfsense_username", "ssh_username", "ssh_key_path", "allowed_session_ips",
                 "syslog_host", "never_block", "blocklist_alias")
SETTINGS_INT = {"pfsense_web_port": (1, 65535), "ssh_port": (1, 65535), "check_interval": (30, 86400),
                "max_reverts_per_hour": (1, 20), "deadman_minutes": (2, 30), "syslog_port": (1, 65535)}
SETTINGS_BOOL = ("pfsense_verify_tls", "enforcement_enabled", "rule_lock", "alert_sound", "syslog_enabled")


@app.route("/settings", methods=["GET", "POST"])
@auth.login_required
def settings():
    cfg = config.load()
    if request.method == "POST":
        f, errs = request.form, []
        new = dict(cfg)
        for k in SETTINGS_TEXT:
            new[k] = f.get(k, "").strip()
        for k, (lo, hi) in SETTINGS_INT.items():
            v = f.get(k, "").strip()
            if not v.isdigit() or not lo <= int(v) <= hi:
                errs.append(f"{k.replace('_', ' ')}: a number from {lo} to {hi}")
            else:
                new[k] = int(v)
        for k in SETTINGS_BOOL:
            new[k] = f.get(k) == "on"
        new["enforcement_method"] = f.get("enforcement_method") if f.get("enforcement_method") in ("ssh", "webapi") else "ssh"
        new["syslog_level"] = f.get("syslog_level") if f.get("syslog_level") in ("INFO", "WARNING", "ERROR") else "WARNING"
        for k in ("pfsense_password", "ssh_password"):        # empty: keep the stored one
            if f.get(k):
                new[k] = f[k]
            if f.get("clear_" + k):
                new[k] = ""
        if new["pfsense_host"] and not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", new["pfsense_host"]):
            errs.append("Host: an IP address or host name")
        if new["pfsense_host"] != cfg["pfsense_host"] and cfg["pfsense_host"]:
            for k in ("pfsense_password", "ssh_password"):    # a stored password never goes to a new address
                if not f.get(k):
                    new[k] = ""
        for field in ("allowed_session_ips", "never_block"):
            for line in new[field].splitlines():
                x = line.split("#")[0].strip()
                if x:
                    try:
                        ipaddress.ip_network(x, strict=False)
                    except ValueError:
                        errs.append(f"{field.replace('_', ' ')}: {x[:40]} is not an address or network")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,30}", new["blocklist_alias"]):
            errs.append("Block list alias: letters, digits and _")
        if new["syslog_host"] and not re.fullmatch(r"\[?[A-Za-z0-9.:-]{1,253}\]?", new["syslog_host"]):
            errs.append("Syslog host: an IP address or host name")
        if f.get("new_password"):
            if not config.check_web_login(cfg, cfg["web_username"], f.get("current_password", "")):
                errs.append("Web password not changed: the current password is wrong")
            else:
                config.set_web_password(new, f["new_password"])
        if errs:
            for e in errs:
                flash(e, "error")
        else:
            config.save(new)
            state.log_event(db(), "settings", f"settings saved by {auth.current_user()}")
            flash("Settings saved" + (" and the web password changed: sign in again with the new one"
                                      if f.get("new_password") else ""))
        return redirect(url_for("settings"))
    return render_template("settings.html")


@app.route("/blocklist", methods=["GET", "POST"])
@auth.login_required
def blocklist_page():
    if request.method == "POST":
        entries, errors = blocklist.parse(request.form.get("entries", ""))
        note = request.form.get("note", "").strip()[:200]
        for e in errors:
            flash(e, "error")
        added = 0
        with db():
            for e in entries:
                added += db().execute("INSERT OR IGNORE INTO blocklist (entry, note, added_at) VALUES (?, ?, ?)",
                                      (e, note, state.now())).rowcount
        if added:
            flash(f"{added} added. Preview, then push, to put the list on the firewall")
        return redirect(url_for("blocklist_page"))
    rows = db().execute("SELECT * FROM blocklist ORDER BY added_at DESC, entry").fetchall()
    jobs = db().execute("SELECT * FROM jobs ORDER BY id DESC LIMIT 10").fetchall()
    v6 = sum(1 for r in rows if ":" in r["entry"])
    return render_template("blocklist.html", rows=rows, jobs=jobs, v6=v6)


@app.post("/blocklist/<int:entry_id>/remove")
@auth.login_required
def blocklist_remove(entry_id):
    with db():
        db().execute("DELETE FROM blocklist WHERE id = ?", (entry_id,))
    flash("Removed. Push to take it off the firewall")
    return redirect(url_for("blocklist_page"))


@app.post("/blocklist/job/<kind>")
@auth.login_required
def blocklist_job(kind):
    if kind not in ("preview", "push"):
        abort(404)
    if kind == "push" and request.form.get("confirm") != "yes":
        flash("Tick the box to confirm the push", "error")
        return redirect(url_for("blocklist_page"))
    state.add_job(db(), kind)
    flash(f"{kind.capitalize()} asked for: the result shows below within a minute")
    return redirect(url_for("blocklist_page"))


@app.get("/api/status")
@auth.login_required
def api_status():
    s = state.status(db())
    cfg = config.load()
    base = engine.baseline()
    return jsonify(host=cfg["pfsense_host"], enforcement=cfg["enforcement_enabled"], method=cfg["enforcement_method"],
                   state=s["state"], last_check=s["last_run"], baseline=base["taken"] if base else None,
                   alarm=s["state"] in state.ALARM)
