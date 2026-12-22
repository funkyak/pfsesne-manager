"""The monitor's state (sqlite in the data dir): the latest status, every scan and event (the activity log),
reverts, the block list and the requests the web interface leaves for the monitor."""
import sqlite3
import time
from datetime import datetime, timezone

from .. import config

# states that need a person: the red banner, the alert sound, syslog WARNING
ALARM = ("changed", "fighting", "revert-failed", "no-baseline", "error", "session", "system-changed")
# worst first: a scan's state is its worst finding. A config change (put back or not) outranks a session or a
# system change, so a revert's result is never hidden behind them.
STATES = ["revert-failed", "fighting", "no-baseline", "error", "reverted", "changed", "session", "system-changed",
          "busy", "baseline", "same"]
# how each state shows in Recent Activity and Logs: badge, Bootstrap colour, text, icon
LABELS = {
    "same": ("OK", "success", "No Changes", "check-circle"),
    "changed": ("CHANGED", "warning", "Changes detected", "exclamation-triangle"),
    "reverted": ("REVERTED", "info", "Reverted to baseline", "arrow-counterclockwise"),
    "revert-failed": ("FAILED", "danger", "Revert failed", "x-octagon"),
    "fighting": ("FIGHTING", "danger", "Changed again after reverts", "x-octagon"),
    "session": ("SESSION", "warning", "Unknown session", "person-exclamation"),
    "system-changed": ("SYSTEM", "warning", "Users, keys or PHP files changed", "file-earmark-diff"),
    "no-baseline": ("NO BASELINE", "secondary", "No baseline", "question-circle"),
    "baseline": ("BASELINE", "primary", "Baseline captured", "camera"),
    "error": ("ERROR", "danger", "Error", "x-circle"),
    "busy": ("BUSY", "secondary", "Busy", "hourglass"),
    "settings": ("INFO", "secondary", "Settings", "gear"),
    "request": ("INFO", "secondary", "Revert to baseline requested", "hand-index"),
    "monitoring": ("INFO", "secondary", "Monitoring", "activity"),
    "blocklist": ("BLOCKLIST", "info", "Block list", "slash-circle"),
    "agent": ("AGENT", "info", "Reconnect agent", "plug"),
}
KEEP_EVENTS = 5000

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
# columns added since the first release (added to an existing database on start)
STATUS_COLUMNS = {
    "revert_wanted": "INTEGER NOT NULL DEFAULT 0",
    "probe_wanted": "INTEGER NOT NULL DEFAULT 0",
    "http_status": "TEXT NOT NULL DEFAULT ''",      # online, offline or '' (not known yet)
    "ssh_status": "TEXT NOT NULL DEFAULT ''",
    "failures": "INTEGER NOT NULL DEFAULT 0",       # scans in a row that ended in error or revert-failed
    "revert_blocked": "INTEGER NOT NULL DEFAULT 0", # a revert failed: no timed revert until a person reverts or re-baselines
}


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def connect():
    db = sqlite3.connect(config.data_dir() / "state.db", timeout=15, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    have = {r["name"] for r in db.execute("PRAGMA table_info(status)")}
    with db:
        for col, decl in STATUS_COLUMNS.items():
            if col not in have:
                try:
                    db.execute(f"ALTER TABLE status ADD COLUMN {col} {decl}")
                except sqlite3.OperationalError as e:     # the web app and the monitor both start at once
                    if "duplicate column" not in str(e):
                        raise
    return db


def status(db):
    return db.execute("SELECT * FROM status WHERE id = 1").fetchone()


WANTS = {"baseline": "baseline_wanted", "check": "check_wanted", "revert": "revert_wanted", "probe": "probe_wanted"}


def want(db, what):
    with db:
        db.execute(f"UPDATE status SET {WANTS[what]} = 1 WHERE id = 1")


def due(db, cfg, at=None):
    """What the monitor runs now: baseline, probe (Reconnect Agent), revert (Revert to Baseline), check or enforce
    (Scan Now, or the timer while monitoring runs), or None.
    After a failed revert the timer keeps scanning but does not revert again: only a person starts another one."""
    s = status(db)
    if s["baseline_wanted"]:
        return "baseline"
    if not cfg["pfsense_host"]:
        return None
    if s["probe_wanted"]:
        return "probe"
    if s["revert_wanted"]:
        return "revert"
    enforce = cfg["enforcement_enabled"] or cfg["rule_lock"]
    if s["check_wanted"]:
        return "enforce" if enforce else "check"
    if not cfg["monitoring_enabled"] or s["state"] == "no-baseline":
        return None
    at = at if at is not None else time.time()
    last = (datetime.strptime(s["last_run"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
            if s["last_run"] else 0)
    if at - last < max(10, int(cfg["check_interval"])):
        return None
    return "enforce" if enforce and not s["revert_blocked"] else "check"


CLAIMS = {"baseline": "baseline_wanted", "probe": "probe_wanted", "revert": "revert_wanted",
          "check": "check_wanted", "enforce": "check_wanted"}


def claim(db, action):
    """The monitor has picked the request up: clear it now, so a click made while it runs is kept for next time."""
    with db:
        db.execute(f"UPDATE status SET {CLAIMS[action]} = 0 WHERE id = 1")


def record(db, action, state, detail):
    """A scan's result: the status, and a line in the activity log (every scan, as the dashboard lists them).
    Failures counts scans in a row that ended in error or revert-failed (a clean result resets it). A failed revert
    blocks timed reverts until a person reverts by hand or captures a new baseline."""
    stamp, detail = now(), detail[:8000]
    failed = state in ("error", "revert-failed")
    clean = state in ("same", "reverted", "baseline")
    blocked = ("1" if state == "revert-failed" else
               "0" if action in ("revert", "baseline") and state in ("reverted", "baseline", "same") else "revert_blocked")
    with db:
        db.execute(f"UPDATE status SET last_run = ?, state = ?, detail = ?, revert_blocked = {blocked}, "
                   "failures = CASE WHEN ? THEN failures + 1 WHEN ? THEN 0 ELSE failures END WHERE id = 1",
                   (stamp, state, detail, failed, clean))
        db.execute("INSERT INTO events (at, state, detail) VALUES (?, ?, ?)", (stamp, state, detail))
        db.execute("DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?", (KEEP_EVENTS,))


def set_links(db, http=None, ssh=None):
    with db:
        if http is not None:
            db.execute("UPDATE status SET http_status = ? WHERE id = 1", ("online" if http else "offline",))
        if ssh is not None:
            db.execute("UPDATE status SET ssh_status = ? WHERE id = 1", ("online" if ssh else "offline",))


def done_probe(db):
    with db:
        db.execute("UPDATE status SET probe_wanted = 0 WHERE id = 1")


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
