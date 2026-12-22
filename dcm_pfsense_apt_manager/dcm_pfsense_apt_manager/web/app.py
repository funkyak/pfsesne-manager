"""Web interface (Flask): Dashboard | Baselines | Logs | Settings | Hardening.
Sign-in is HTTP Basic (default admin / admin: change it in Settings). Every form also carries a CSRF token.
The pages only ask: the monitor (dcm-monitor) does the work."""
import hmac
import ipaddress
import re
import secrets

from flask import Flask, abort, flash, g, jsonify, redirect, render_template, request, session, url_for
from flask_httpauth import HTTPBasicAuth

from .. import __version__, config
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
    if config.check_web_login(config.load(), username, password):
        return username
    return None


def db():
    if "db" not in g:
        g.db = state.connect()
    return g.db


@app.teardown_appcontext
def _close(_exc):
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
                                               "img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; "
                                               "form-action 'self'")
    return resp


def baseline_status(s, base):
    """MATCHES, CHANGED, NONE or UNKNOWN (not scanned since the baseline)."""
    if base is None:
        return "NONE"
    if not s["state"] or s["state"] in ("busy", "no-baseline", "error"):
        return "UNKNOWN"
    if s["state"] == "reverted" and "over the Web API" in s["detail"]:
        return "UNKNOWN"                                 # pfSense is rebooting into it: the next scan proves it
    if s["state"] == "system-changed" or ("config differs from the baseline" in s["detail"] and s["state"] != "reverted"):
        return "CHANGED"
    return "MATCHES"


@app.context_processor
def _ctx():
    cfg = config.load()
    s = state.status(db())
    return {"csrf": session.get("csrf", ""), "st": s, "alarm": s["state"] in state.ALARM, "alarm_states": state.ALARM,
            "labels": state.LABELS, "sound": cfg["alert_sound"], "cfg": cfg, "version": __version__,
            "default_pw": config.check_web_login(cfg, "admin", "admin")}


@app.get("/")
@auth.login_required
def dashboard():
    events = db().execute("SELECT * FROM events ORDER BY id DESC LIMIT 8").fetchall()
    base = engine.baseline()
    return render_template("dashboard.html", events=events, base=base,
                           base_status=baseline_status(state.status(db()), base))


ACTIONS = {
    "scan": ("check", "Scan started: the result shows in Recent Activity"),
    "revert": ("revert", "Revert to baseline started: the result shows in Recent Activity"),
    "baseline": ("baseline", "Capturing a new baseline"),
    "reconnect": ("probe", "Reconnecting: the SSH and HTTP status update in a few seconds"),
}


@app.post("/action/<what>")
@auth.login_required
def action(what):
    cfg = config.load()
    back = request.form.get("back") if request.form.get("back") in ("/", "/baselines") else url_for("dashboard")
    if what in ACTIONS:
        if not cfg["pfsense_host"]:
            flash("Enter the firewall's details in Settings first", "danger")
            return redirect(url_for("settings"))
        if what == "revert" and engine.baseline() is None:
            flash("There is no baseline to revert to: capture one first", "danger")
            return redirect(back)
        want, msg = ACTIONS[what]
        state.want(db(), want)
        if what == "revert":
            state.log_event(db(), "request", f"revert to baseline asked for by {auth.current_user()}")
        flash(msg, "info")
    elif what in ("monitor-start", "monitor-stop", "enforce-on", "enforce-off"):
        key = "monitoring_enabled" if what.startswith("monitor") else "enforcement_enabled"
        on = what.endswith(("start", "on"))
        if on and not cfg["pfsense_host"]:
            flash("Enter the firewall's details in Settings first", "danger")
            return redirect(url_for("settings"))
        cfg[key] = on
        config.save(cfg)
        name = "monitoring" if key == "monitoring_enabled" else "enforcement mode"
        state.log_event(db(), "monitoring" if key == "monitoring_enabled" else "settings",
                        f"{name} {'started' if on else 'stopped'} by {auth.current_user()}")
        flash(f"{name.capitalize()} {'started' if on else 'stopped'}", "success" if on else "secondary")
    else:
        abort(404)
    return redirect(back)


@app.get("/baselines")
@auth.login_required
def baselines():
    d = config.data_dir()
    old = []
    if (d / "baselines").exists():
        for p in sorted((d / "baselines").glob("replaced-*"), reverse=True)[:30]:
            old.append({"name": p.name,
                        "id": (p / "id").read_text().strip() if (p / "id").exists() else "",
                        "taken": (p / "taken").read_text().strip() if (p / "taken").exists() else "",
                        "fp": (p / "fingerprint").read_text().strip() if (p / "fingerprint").exists() else ""})
    ev = sorted((p.name for p in (d / "evidence").glob("changed-*")), reverse=True)[:30] if (d / "evidence").exists() else []
    base = engine.baseline()
    return render_template("baselines.html", base=base, old=old, evidence=ev,
                           base_status=baseline_status(state.status(db()), base))


@app.get("/logs")
@auth.login_required
def logs():
    level = request.args.get("level", "all")
    q, args = "SELECT * FROM events", ()
    if level == "alerts":
        q += " WHERE state IN (%s)" % ",".join("?" * len(state.ALARM))
        args = state.ALARM
    elif level == "changes":
        q += " WHERE state NOT IN ('same', 'busy')"
    else:
        level = "all"
    rows = db().execute(q + " ORDER BY id DESC LIMIT 500", args).fetchall()
    return render_template("logs.html", events=rows, level=level)


# what each form may change
SECTIONS = {
    "settings": {
        "text": ("pfsense_host", "pfsense_username", "ssh_username", "ssh_key_path", "syslog_host"),
        "int": {"pfsense_web_port": (1, 65535), "ssh_port": (1, 65535), "check_interval": (10, 86400),
                "max_reverts_per_hour": (1, 20), "deadman_minutes": (2, 30), "syslog_port": (1, 65535)},
        "bool": ("pfsense_verify_tls", "enforcement_enabled", "alert_sound", "syslog_enabled"),
    },
    "hardening": {
        "text": ("allowed_session_ips", "never_block", "blocklist_alias"),
        "int": {},
        "bool": ("watch_sessions", "watch_users", "watch_files", "rule_lock"),
    },
}


def save_section(section):
    cfg = config.load()
    f, errs, new = request.form, [], dict(cfg)
    spec = SECTIONS[section]
    for k in spec["text"]:
        new[k] = f.get(k, "").strip()
    for k, (lo, hi) in spec["int"].items():
        v = f.get(k, "").strip()
        if not v.isdigit() or not lo <= int(v) <= hi:
            errs.append(f"{k.replace('_', ' ').capitalize()}: a number from {lo} to {hi}")
        else:
            new[k] = int(v)
    for k in spec["bool"]:
        new[k] = f.get(k) == "on"
    if section == "settings":
        new["enforcement_method"] = f.get("enforcement_method") if f.get("enforcement_method") in ("ssh", "webapi") else "ssh"
        new["syslog_level"] = f.get("syslog_level") if f.get("syslog_level") in ("INFO", "WARNING", "ERROR") else "WARNING"
        for k in ("pfsense_password", "ssh_password"):        # empty: keep the stored one
            if f.get(k):
                new[k] = f[k]
            if f.get("clear_" + k):
                new[k] = ""
        if new["pfsense_host"] and not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", new["pfsense_host"]):
            errs.append("PFSense host: an IP address or host name")
        if new["pfsense_host"] != cfg["pfsense_host"] and cfg["pfsense_host"]:
            for k in ("pfsense_password", "ssh_password"):    # a stored password never goes to a new address
                if not f.get(k):
                    new[k] = ""
        if new["syslog_host"] and not re.fullmatch(r"\[?[A-Za-z0-9.:-]{1,253}\]?", new["syslog_host"]):
            errs.append("Syslog host: an IP address or host name")
        if f.get("new_password"):
            if not config.check_web_login(cfg, cfg["web_username"], f.get("current_password", "")):
                errs.append("Web password not changed: the current password is wrong")
            else:
                config.set_web_password(new, f["new_password"])
    else:
        for field in ("allowed_session_ips", "never_block"):
            for line in new[field].splitlines():
                x = line.split("#")[0].strip()
                if x:
                    try:
                        ipaddress.ip_network(x, strict=False)
                    except ValueError:
                        errs.append(f"{field.replace('_', ' ').capitalize()}: {x[:40]} is not an address or network")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,30}", new["blocklist_alias"]):
            errs.append("Block list alias: letters, digits and _")
    if errs:
        for e in errs:
            flash(e, "danger")
        return
    config.save(new)
    state.log_event(db(), "settings", f"{section} saved by {auth.current_user()}")
    flash("Saved" + (": the web password is changed, sign in again with the new one" if f.get("new_password") else ""),
          "success")


@app.route("/settings", methods=["GET", "POST"])
@auth.login_required
def settings():
    if request.method == "POST":
        save_section("settings")
        return redirect(url_for("settings"))
    return render_template("settings.html")


@app.route("/hardening", methods=["GET", "POST"])
@auth.login_required
def hardening():
    if request.method == "POST":
        save_section("hardening")
        return redirect(url_for("hardening"))
    rows = db().execute("SELECT * FROM blocklist ORDER BY added_at DESC, entry").fetchall()
    jobs = db().execute("SELECT * FROM jobs ORDER BY id DESC LIMIT 10").fetchall()
    v6 = sum(1 for r in rows if ":" in r["entry"])
    return render_template("hardening.html", rows=rows, jobs=jobs, v6=v6)


@app.post("/blocklist")
@auth.login_required
def blocklist_add():
    entries, errors = blocklist.parse(request.form.get("entries", ""))
    note = request.form.get("note", "").strip()[:200]
    for e in errors:
        flash(e, "danger")
    added = 0
    with db():
        for e in entries:
            added += db().execute("INSERT OR IGNORE INTO blocklist (entry, note, added_at) VALUES (?, ?, ?)",
                                  (e, note, state.now())).rowcount
    if added:
        flash(f"{added} added. Preview, then push, to put the list on the firewall", "success")
    return redirect(url_for("hardening") + "#blocklist")


@app.post("/blocklist/<int:entry_id>/remove")
@auth.login_required
def blocklist_remove(entry_id):
    with db():
        db().execute("DELETE FROM blocklist WHERE id = ?", (entry_id,))
    flash("Removed. Push to take it off the firewall", "secondary")
    return redirect(url_for("hardening") + "#blocklist")


@app.post("/blocklist/job/<kind>")
@auth.login_required
def blocklist_job(kind):
    if kind not in ("preview", "push"):
        abort(404)
    if kind == "push" and request.form.get("confirm") != "yes":
        flash("Tick the box to confirm the push", "danger")
        return redirect(url_for("hardening") + "#blocklist")
    state.add_job(db(), kind)
    flash(f"{kind.capitalize()} asked for: the result shows below within a minute", "info")
    return redirect(url_for("hardening") + "#blocklist")


@app.get("/api/status")
@auth.login_required
def api_status():
    s = state.status(db())
    cfg = config.load()
    base = engine.baseline()
    return jsonify(host=cfg["pfsense_host"], monitoring=cfg["monitoring_enabled"], enforcement=cfg["enforcement_enabled"],
                   method=cfg["enforcement_method"], state=s["state"], last_check=s["last_run"],
                   baseline=base["taken"] if base else None, baseline_id=base["id"] if base else None,
                   baseline_status=baseline_status(s, base), http=s["http_status"], ssh=s["ssh_status"],
                   failures=s["failures"], alarm=s["state"] in state.ALARM)
