"""The one worker: timed checks, reverts, baselines and block list jobs, one at a time (so they never race)."""
import logging
import logging.handlers
import re
import socket
import threading
import time
import traceback

from . import blocklist, engine, store
from .remote import Remote, RemoteError

log = logging.getLogger("pfsense-guard")
TICK = 5


def connect(fw):
    """A new SSH connection to a firewall row."""
    return Remote(fw["host"], fw["port"], fw["user"], key_file=fw["key_file"] or None,
                  password=store.decrypt(fw["password_enc"]) if fw["password_enc"] else None,
                  known_hosts=store.DATA / "known_hosts").connect()


def syslog_handler(target):
    """host, host:port or [IPv6]:port (UDP, default 514)."""
    m = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", target)
    if m:
        host, port = m.group(1), m.group(2)
    elif target.count(":") == 1:
        host, port = target.split(":")
    else:
        host, port = target, None
    h = logging.handlers.SysLogHandler(address=(host, int(port or 514)), socktype=socket.SOCK_DGRAM)
    if ":" in host:
        h.socket.close()
        h.socket = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    h.setFormatter(logging.Formatter("pfsense-guard: %(message)s"))
    return h


class Monitor:
    def __init__(self, db, connect_fn=connect):
        self.db, self.connect = db, connect_fn
        self.stop = threading.Event()
        self._syslog, self._syslog_target = None, None

    def say(self, name, state, detail):
        first = detail.splitlines()[0] if detail else ""
        level = logging.WARNING if state in store.ALARM else logging.INFO
        log.log(level, "%s %s %s", name, state, first)
        target = store.setting(self.db, "syslog")
        try:
            if target != self._syslog_target:
                self._syslog_target, self._syslog = target, None
                self._syslog = syslog_handler(target) if target else None
            if self._syslog is not None:
                self._syslog.handle(logging.LogRecord("pfsense-guard", level, "", 0, f"{name} {state} {first}"[:900],
                                                      None, None))
        except (OSError, ValueError) as e:          # a bad syslog server must never stop the checks
            log.error("syslog %s: %s", target, e)

    def run_one(self, name, action):
        fw = store.firewall(self.db, name)
        if fw is None:
            return None
        try:
            r = self.connect(fw)
            try:
                if action == "baseline":
                    fp = engine.take_baseline(fw, r)
                    with self.db:
                        self.db.execute("UPDATE firewalls SET evidence_fp = '', evidence_dir = '' WHERE id = ?", (fw["id"],))
                    state, detail = "baseline", f"baseline taken: {fp}"
                else:
                    state, detail = engine.check(self.db, fw, r, action, self.connect)
            finally:
                r.close()
        except (RemoteError, engine.GuardError, OSError) as e:
            state, detail = "error", str(e)
        except Exception as e:                     # noqa: BLE001  never stop the worker
            state, detail = "error", f"{e.__class__.__name__}: {e}"
            log.error(traceback.format_exc())
        if store.record(self.db, name, action, state, detail) or state in store.ALARM:
            self.say(name, state, detail)
        return state

    def never(self, me):
        """Never blocked: the never-block list, every firewall's address (host names resolved: a name that does not
        resolve stops the push) and the guard's own address as the firewall sees it."""
        out = [x.split("#")[0].strip() for x in store.setting(self.db, "never_block").splitlines() if x.split("#")[0].strip()]
        for r in self.db.execute("SELECT host FROM firewalls"):
            try:
                out += sorted({i[4][0] for i in socket.getaddrinfo(r["host"], None)})
            except OSError:
                raise engine.GuardError(f"refused, nothing changed: firewall address {r['host']} does not resolve, so "
                                        "it cannot be kept off the list") from None
        return out + ([me] if me else [])

    def run_job(self, job):
        entries = [r["entry"] for r in self.db.execute("SELECT entry FROM blocklist ORDER BY entry")]
        names = ([job["firewall"]] if job["firewall"] else
                 [r["name"] for r in self.db.execute("SELECT name FROM firewalls WHERE blocklist = 1 ORDER BY name")])
        out, ok = [], True
        for name in names:
            fw = store.firewall(self.db, name)
            if fw is None:
                out.append(f"{name}: no such firewall")
                ok = False
                continue
            try:
                r = self.connect(fw)
                try:
                    me = r.check('echo "${SSH_CLIENT%% *}"').strip()
                    bad = blocklist.never_hits(entries, self.never(me))
                    if bad:
                        raise engine.GuardError("refused, nothing changed: " + "; ".join(bad[:5]))
                    ch = engine.push_blocklist(self.db, fw, r, self.connect, entries, job["kind"] == "preview",
                                               job["asked_by"])
                finally:
                    r.close()
                verb = "would change" if job["kind"] == "preview" else "changed"
                out.append(f"{name}: {verb}: " + "; ".join(ch) if ch else f"{name}: already has this list")
            except (RemoteError, engine.GuardError, OSError) as e:
                out.append(f"{name}: {e}")
                ok = False
        store.finish_job(self.db, job["id"], ok, "\n".join(out) or "no firewall has the block list on")
        self.say("blocklist", "push" if ok else "error", f"{job['kind']} by {job['asked_by']}: " + " | ".join(out))

    def tick(self):
        job = store.next_job(self.db)
        if job is not None:
            try:
                self.run_job(job)
            except Exception as e:                 # noqa: BLE001
                store.finish_job(self.db, job["id"], False, f"the worker failed: {e}")
        for name, action in store.due(self.db):
            if self.stop.is_set():
                return
            self.run_one(name, action)

    def loop(self):
        with self.db:
            self.db.execute("UPDATE jobs SET state = 'failed', output = 'the guard restarted while this ran' "
                            "WHERE state = 'running'")
        while not self.stop.is_set():
            try:
                self.tick()
            except Exception:                      # noqa: BLE001
                log.error(traceback.format_exc())
            self.stop.wait(TICK)

    def start(self):
        t = threading.Thread(target=self.loop, name="guard-monitor", daemon=True)
        t.start()
        return t
