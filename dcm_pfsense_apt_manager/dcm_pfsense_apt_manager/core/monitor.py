"""The background monitoring daemon (the dcm-monitor service): timed checks, enforcement, baselines asked for on the
web interface, and block list jobs, one at a time. Every result goes to the audit trail (the Logs page), to the log
file, and to syslog when it is on."""
import logging
import logging.handlers
import os
import re
import socket
import time
import traceback
from pathlib import Path

from .. import config
from . import engine, state

log = logging.getLogger("dcm_pfsense_apt_manager.monitor")
TICK = 5
LEVELS = {"INFO": logging.INFO, "WARNING": logging.WARNING, "ERROR": logging.ERROR}


def file_logging():
    """logs/dcm-apt-manager.log (the compose file mounts ./logs on /app/logs)."""
    d = Path(os.getenv("DCM_LOG_DIR", "logs"))
    try:
        d.mkdir(parents=True, exist_ok=True)
        h = logging.handlers.RotatingFileHandler(d / "dcm-apt-manager.log", maxBytes=5_000_000, backupCount=5)
    except OSError:
        return
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logging.getLogger("dcm_pfsense_apt_manager").addHandler(h)


def syslog_handler(host, port):
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    h = logging.handlers.SysLogHandler(address=(host, int(port or 514)), socktype=socket.SOCK_DGRAM)
    if ":" in host:
        h.socket.close()
        h.socket = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    h.setFormatter(logging.Formatter("dcm-apt-manager: %(message)s"))
    return h


class Monitor:
    def __init__(self, db=None):
        self.db = db or state.connect()
        self._syslog, self._syslog_key = None, None

    def say(self, cfg, what, st, detail):
        first = detail.splitlines()[0] if detail else ""
        level = logging.WARNING if st in state.ALARM else logging.INFO
        msg = f"{what} {st} {first}"[:900]
        log.log(level, msg)
        if not cfg["syslog_enabled"] or not cfg["syslog_host"]:
            return
        if level < LEVELS.get(cfg["syslog_level"], logging.WARNING):
            return
        key = (cfg["syslog_host"], cfg["syslog_port"])
        try:
            if key != self._syslog_key:
                self._syslog_key, self._syslog = key, None
                self._syslog = syslog_handler(*key)
            self._syslog.handle(logging.LogRecord("dcm-apt-manager", level, "", 0, msg, None, None))
        except (OSError, ValueError) as e:             # a bad syslog server must never stop the checks
            log.error("syslog %s:%s: %s", *key, e)

    def run(self, action):
        cfg = config.load()
        if action == "probe":
            try:
                http_ok, ssh_ok, detail = engine.probe(cfg)
            except Exception as e:                     # noqa: BLE001  never loop on a broken probe
                http_ok, ssh_ok, detail = False, False, f"{e.__class__.__name__}: {e}"
            finally:
                state.done_probe(self.db)
            state.set_links(self.db, http_ok, ssh_ok)
            state.log_event(self.db, "agent", detail)
            self.say(cfg, "agent", "online" if http_ok and ssh_ok else "error", detail)
            return "agent"
        before = state.status(self.db)["state"]
        try:
            if action == "baseline":
                fp = engine.take_baseline(cfg)
                with self.db:
                    self.db.execute("UPDATE status SET evidence_fp = '', evidence_dir = '' WHERE id = 1")
                st, detail = "baseline", f"baseline captured: {fp}"
            else:
                st, detail = engine.check(self.db, cfg, action)
        except engine.ERRORS as e:
            st, detail = "error", str(e)
        except Exception as e:                         # noqa: BLE001  never stop the monitor
            st, detail = "error", f"{e.__class__.__name__}: {e}"
            log.error(traceback.format_exc())
        state.record(self.db, action, st, detail)
        if cfg["pfsense_host"]:
            state.set_links(self.db, *engine.links(cfg))
        if st != before or st in state.ALARM or action in ("baseline", "revert"):
            self.say(cfg, "pfsense", st, detail)
        return st

    def run_job(self, job):
        cfg = config.load()
        entries = [r["entry"] for r in self.db.execute("SELECT entry FROM blocklist ORDER BY entry")]
        try:
            ch = engine.push_blocklist(cfg, entries, job["kind"] == "preview")
            verb = "would change" if job["kind"] == "preview" else "changed"
            out, ok = (f"{verb}: " + "; ".join(ch)) if ch else "the firewall already has this list", True
        except engine.PushedNoBaseline as e:
            out, ok = "changed: " + "; ".join(e.changes) + f"\n{e}", True
            state.want(self.db, "baseline")             # before any timed enforce can undo the push
        except engine.ERRORS as e:
            out, ok = str(e), False
        state.finish_job(self.db, job["id"], ok, out)
        state.log_event(self.db, "blocklist" if ok else "error", f"block list {job['kind']}: {out}")
        self.say(cfg, "blocklist", "push" if ok else "error", f"{job['kind']}: {out}")

    def tick(self):
        job = state.next_job(self.db)
        if job is not None:
            try:
                self.run_job(job)
            except Exception as e:                     # noqa: BLE001
                state.finish_job(self.db, job["id"], False, f"the monitor failed: {e}")
        action = state.due(self.db, config.load())
        if action:
            state.claim(self.db, action)
            self.run(action)

    def forever(self):
        file_logging()
        with self.db:
            self.db.execute("UPDATE jobs SET state = 'failed', output = 'the monitor restarted while this ran' "
                            "WHERE state = 'running'")
        log.info("monitor started")
        while True:
            try:
                self.tick()
            except Exception:                          # noqa: BLE001
                log.error(traceback.format_exc())
            time.sleep(TICK)
