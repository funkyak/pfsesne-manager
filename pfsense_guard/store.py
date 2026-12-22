"""The guard's database (sqlite, in the data folder): firewalls, events, the block list, settings, users and jobs."""
import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DATA = Path(os.environ.get("GUARD_DATA_DIR", "/data"))
MODES = ("off", "alert", "revert")
MIN_EVERY = 30
# states that need a person: the banner, the tone, syslog warning
ALARM = ("changed", "fighting", "revert-failed", "no-baseline", "error", "session", "system-changed")
# worst first: a run's state is its worst finding. A config change (put back or not) outranks a session or a
# system change, so a revert's result is never hidden behind them.
STATES = ["revert-failed", "fighting", "no-baseline", "error", "reverted", "changed", "session", "system-changed",
          "busy", "baseline", "same"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS firewalls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,       -- never reused: a firewall's folder is firewalls/<id>
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    host TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 22,
    user TEXT NOT NULL DEFAULT 'admin',
    key_file TEXT NOT NULL DEFAULT '',          -- a private key inside the container (mounted read-only)
    password_enc TEXT NOT NULL DEFAULT '',      -- or a password, encrypted with the data folder's key
    mode TEXT NOT NULL DEFAULT 'off' CHECK (mode IN ('off', 'alert', 'revert')),
    every_sec INTEGER NOT NULL DEFAULT 60,
    sessions_ok TEXT NOT NULL DEFAULT '',       -- addresses or networks allowed to log in, one per line
    blocklist INTEGER NOT NULL DEFAULT 1,       -- gets the block list when it is pushed to every firewall
    baseline_wanted INTEGER NOT NULL DEFAULT 0,
    check_wanted INTEGER NOT NULL DEFAULT 0,
    last_run TEXT,
    state TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    evidence_fp TEXT NOT NULL DEFAULT '',       -- the config last kept as evidence (not fetched again)
    evidence_dir TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    firewall TEXT NOT NULL,
    state TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS reverts (
    id INTEGER PRIMARY KEY,
    at REAL NOT NULL,
    firewall TEXT NOT NULL,
    ok INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS blocklist (
    id INTEGER PRIMARY KEY,
    entry TEXT NOT NULL UNIQUE,
    note TEXT NOT NULL DEFAULT '',
    added_by TEXT NOT NULL,
    added_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('preview', 'push')),
    firewall TEXT NOT NULL,                     -- a name, or '' for every firewall with the block list on
    asked_by TEXT NOT NULL,
    asked_at TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'waiting',
    output TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    session_ver INTEGER NOT NULL DEFAULT 0      -- signing out or a new password ends every session of the user
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""
DEFAULTS = {"syslog": "", "max_reverts_per_hour": "3", "deadman_minutes": "5", "alias": "GUARD_BLOCK",
            "never_block": ""}


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def connect(path=None):
    path = Path(path or DATA / "guard.db")
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=15, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    return db


def setting(db, key):
    r = db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return r["value"] if r else DEFAULTS.get(key, "")


def set_setting(db, key, value):
    with db:
        db.execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                   (key, str(value)))


def firewall(db, name):
    return db.execute("SELECT * FROM firewalls WHERE name = ?", (name,)).fetchone()


def secret_file(name, nbytes=32):
    """A random secret kept in the data folder (made the first time, mode 0600)."""
    p = DATA / name
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(nbytes))
    return p.read_text().strip()


def _fernet():
    import base64
    import hashlib

    from cryptography.fernet import Fernet
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret_file("password.key").encode()).digest()))


def encrypt(text):
    return _fernet().encrypt(text.encode()).decode() if text else ""


def decrypt(token):
    return _fernet().decrypt(token.encode()).decode() if token else ""


def due(db, at=None):
    """(name, action) to run now: a wanted baseline, then a wanted check, then timers. A revert that failed is not
    tried again on the timer (it could lock the team out each time): a person presses Check now or takes a baseline."""
    at = at if at is not None else datetime.now(timezone.utc).timestamp()
    out = []
    for r in db.execute("SELECT * FROM firewalls ORDER BY name"):
        if r["baseline_wanted"]:
            out.append((r["name"], "baseline"))
            continue
        last = (datetime.strptime(r["last_run"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
                if r["last_run"] else 0)
        timed = r["mode"] != "off" and r["state"] != "revert-failed" and at - last >= r["every_sec"]
        if r["check_wanted"] or timed:
            out.append((r["name"], "enforce" if r["mode"] == "revert" else "check"))
    return out


def record(db, name, action, state, detail):
    """One run's result. An event when something new happened, not for every timed check that finds it again.
    Returns True when an event was added."""
    stamp = now()
    detail = detail[:8000]
    last = db.execute("SELECT state, detail FROM events WHERE firewall = ? ORDER BY id DESC LIMIT 1", (name,)).fetchone()
    new = action == "baseline" or state == "reverted" or last is None or (last["state"], last["detail"]) != (state, detail)
    with db:
        db.execute("UPDATE firewalls SET last_run = ?, state = ?, detail = ?, "
                   + ("baseline_wanted = 0" if action == "baseline" else "check_wanted = 0") + " WHERE name = ?",
                   (stamp, state, detail, name))
        if new:
            db.execute("INSERT INTO events (at, firewall, state, detail) VALUES (?, ?, ?, ?)", (stamp, name, state, detail))
    return new


def worst(states):
    states = [s if s in STATES else "error" for s in states] or ["error"]
    return min(states, key=STATES.index)


def reverts_last_hour(db, name, at):
    return db.execute("SELECT COUNT(*) FROM reverts WHERE firewall = ? AND at > ?", (name, at - 3600)).fetchone()[0]


def add_job(db, kind, fw, who):
    with db:
        return db.execute("INSERT INTO jobs (kind, firewall, asked_by, asked_at) VALUES (?, ?, ?, ?)",
                          (kind, fw, who, now())).lastrowid


def next_job(db):
    j = db.execute("SELECT * FROM jobs WHERE state = 'waiting' ORDER BY id LIMIT 1").fetchone()
    if j is not None:
        with db:
            db.execute("UPDATE jobs SET state = 'running' WHERE id = ?", (j["id"],))
    return j


def finish_job(db, job_id, ok, output):
    with db:
        db.execute("UPDATE jobs SET state = ?, output = ? WHERE id = ?", ("done" if ok else "failed", output[:20000], job_id))


def as_json(row):
    return json.dumps(dict(row)) if row is not None else "null"
