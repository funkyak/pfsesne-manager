"""The monitor's state (sqlite in the data dir): the latest status, every event (the audit trail), reverts, the block
list and the requests the web interface leaves for the monitor."""
import sqlite3
import time
from datetime import datetime, timezone

from .. import config

# states that need a person: the red banner, the alert sound, syslog WARNING
ALARM = ("changed", "fighting", "revert-failed", "no-baseline", "error", "session", "system-changed")
# worst first: a check's state is its worst finding. A config change (put back or not) outranks a session or a
# system change, so a revert's result is never hidden behind them.
STATES = ["revert-failed", "fighting", "no-baseline", "error", "reverted", "changed", "session", "system-changed",
          "busy", "baseline", "same"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS status (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_run TEXT,
    state TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    evidence_fp TEXT NOT NULL DEFAULT '',
    evidence_dir TEXT NOT NULL DEFAULT '',
    baseline_wanted INTEGER NOT NULL DEFAULT 0,
    check_wanted INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO status (id) VALUES (1);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    state TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS reverts (
    id INTEGER PRIMARY KEY,
    at REAL NOT NULL,
    ok INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS blocklist (
    id INTEGER PRIMARY KEY,
    entry TEXT NOT NULL UNIQUE,
    note TEXT NOT NULL DEFAULT '',
    added_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('preview', 'push')),
    asked_at TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'waiting',
    output TEXT NOT NULL DEFAULT ''
);
"""


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def connect():
    db = sqlite3.connect(config.data_dir() / "state.db", timeout=15, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    return db


def status(db):
    return db.execute("SELECT * FROM status WHERE id = 1").fetchone()


def want(db, what):
    col = {"baseline": "baseline_wanted", "check": "check_wanted"}[what]
    with db:
        db.execute(f"UPDATE status SET {col} = 1 WHERE id = 1")


def due(db, cfg, at=None):
    """What the monitor runs now: baseline (asked for), check or enforce (asked for, or the timer), or None.
    A revert that failed is not tried again on the timer (it could lock the team out each time)."""
    s = status(db)
    if s["baseline_wanted"]:
        return "baseline"
    if not cfg["pfsense_host"]:
        return None
    at = at if at is not None else time.time()
    last = (datetime.strptime(s["last_run"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
            if s["last_run"] else 0)
    timed = s["state"] != "no-baseline" and at - last >= max(30, int(cfg["check_interval"]))
    if s["check_wanted"] or timed:
        enforce = cfg["enforcement_enabled"] or cfg["rule_lock"]
        if s["state"] == "revert-failed" and not s["check_wanted"]:
            enforce = False                             # keep watching, but only a person starts another revert
        return "enforce" if enforce else "check"
    return None


def record(db, action, state, detail):
    """A check's result. An event when something new happened, not for every timed check that finds it again.
    Returns True when an event was added."""
    stamp, detail = now(), detail[:8000]
    last = db.execute("SELECT state, detail FROM events ORDER BY id DESC LIMIT 1").fetchone()
    new = action == "baseline" or state == "reverted" or last is None or (last["state"], last["detail"]) != (state, detail)
    with db:
        db.execute("UPDATE status SET last_run = ?, state = ?, detail = ?, "
                   + ("baseline_wanted = 0" if action == "baseline" else "check_wanted = 0") + " WHERE id = 1",
                   (stamp, state, detail))
        if new:
            db.execute("INSERT INTO events (at, state, detail) VALUES (?, ?, ?)", (stamp, state, detail))
    return new


def log_event(db, state, detail):
    with db:
        db.execute("INSERT INTO events (at, state, detail) VALUES (?, ?, ?)", (now(), state, detail[:8000]))


def worst(states):
    states = [s if s in STATES else "error" for s in states] or ["error"]
    return min(states, key=STATES.index)


def reverts_last_hour(db, at):
    return db.execute("SELECT COUNT(*) FROM reverts WHERE at > ?", (at - 3600,)).fetchone()[0]


def add_job(db, kind):
    with db:
        return db.execute("INSERT INTO jobs (kind, asked_at) VALUES (?, ?)", (kind, now())).lastrowid


def next_job(db):
    j = db.execute("SELECT * FROM jobs WHERE state = 'waiting' ORDER BY id LIMIT 1").fetchone()
    if j is not None:
        with db:
            db.execute("UPDATE jobs SET state = 'running' WHERE id = ?", (j["id"],))
    return j


def finish_job(db, job_id, ok, output):
    with db:
        db.execute("UPDATE jobs SET state = ?, output = ? WHERE id = ?", ("done" if ok else "failed", output[:20000], job_id))
