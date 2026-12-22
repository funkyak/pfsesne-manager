"""Monitoring engine: change detection against the baseline, auto-enforcement, hardening checks and the block list.

Enforcement over SSH (recommended) goes the safe way:
  1. back up the running config (data dir: backups/)
  2. arm a dead-man on the firewall: unless the manager proves it can still log in, the old config comes back after
     deadman_minutes (and if that restore fails, the firewall reboots into it)
  3. restore the baseline (pfSense's own config_restore, so it also shows in Config History)
  4. prove a NEW SSH login as root and the web GUI, then cancel the dead-man
Over the Web API (when SSH is not available) the baseline is restored through Diagnostics > Backup & Restore, and
pfSense reboots. There is no dead-man on that path.
"""
import base64
import difflib
import hashlib
import ipaddress
import secrets
import json
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .. import config
from ..pfsense.ssh_client import RemoteError, Remote, port_open
from ..pfsense.web_scraper import PfsenseWeb, WebError
from . import blocklist, state

SCRIPTS = Path(__file__).resolve().parent.parent / "pfsense" / "scripts"
STATE_DIR = "/var/db/dcm-apt-manager"                    # on the firewall
CONFIG = "/cf/conf/config.xml"
FINGERPRINT = "sed -e '/<revision>/,/<\\/revision>/d' /cf/conf/config.xml | sha256 -q"
SECRET_TAG = re.compile(r"<([A-Za-z0-9_-]*(pass|password|passphrase|passwordenc|pw|secret|key|psk|hash|prv|tls|token|"
                        r"community)[0-9]*)>.*")
KEY_MATERIAL = re.compile(r"^\s*[A-Za-z0-9+/=]{40,}\s*$")
FILTER = re.compile(r"<filter>.*?</filter>", re.S)
DIFF_LINES = 60


class ManagerError(Exception):
    pass


class PushedNoBaseline(Exception):
    """The push worked but the new baseline could not be taken (the monitor asks for one at once)."""
    def __init__(self, changes, err):
        super().__init__(f"pushed, but the new baseline could not be taken ({err}): a new baseline is asked for")
        self.changes = changes


ERRORS = (ManagerError, RemoteError, WebError, OSError)


def stamp():
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


def fresh(parent, prefix):
    """A new folder parent/prefix-<time>, -2, -3... when two are made in the same second."""
    base, n = f"{prefix}-{stamp()}", 1
    while True:
        d = parent / (base if n == 1 else f"{base}-{n}")
        try:
            d.mkdir(mode=0o700)
            return d
        except FileExistsError:
            n += 1


def folder(name):
    d = config.data_dir() / name
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


# --- the two ways in ---------------------------------------------------------------------------------------------

def ssh(cfg):
    user, password, key = config.ssh_login(cfg)
    return Remote(cfg["pfsense_host"], cfg["ssh_port"], user, key_file=key, password=password,
                  known_hosts=config.data_dir() / "known_hosts").connect()


def web(cfg):
    return PfsenseWeb(cfg["pfsense_host"], cfg["pfsense_username"], cfg["pfsense_password"], cfg["pfsense_web_port"],
                      cfg["pfsense_verify_tls"]).login()


def use_ssh(cfg):
    return cfg["enforcement_method"] != "webapi"


# --- config comparison ---------------------------------------------------------------------------------------------

def normalise(xml):
    """config.xml without its <revision> block (who saved last, and when), as sed -e '/<revision>/,/<\\/revision>/d'
    leaves it. The fingerprint is the SHA-256 of this: the same on the firewall (sha256 -q) and here."""
    out, inside = [], False
    for line in xml.split("\n"):
        if inside:
            if "</revision>" in line:
                inside = False
            continue
        if "<revision>" in line:
            inside = True
            continue
        out.append(line)
    return "\n".join(out)


def fingerprint(xml):
    return hashlib.sha256(normalise(xml).encode()).hexdigest()


def rules(xml):
    m = FILTER.search(normalise(xml))
    return m.group(0) if m else ""


def masked_diff(old, new, limit=DIFF_LINES):
    """+/- lines between two configs, secrets hidden."""
    out = []
    for line in difflib.unified_diff(normalise(old).split("\n"), normalise(new).split("\n"), lineterm="", n=0):
        if line.startswith(("---", "+++", "@@")):
            continue
        sign, body = line[0], line[1:]
        body = SECRET_TAG.sub(lambda m: f"<{m.group(1)}>(hidden)", body)
        if KEY_MATERIAL.match(body):
            body = "(hidden: key material)"
        out.append(sign + body.strip())
        if len(out) >= limit:
            out.append("... (more)")
            break
    return out


# --- hardening (SSH only) ------------------------------------------------------------------------------------------

def watch(r):
    """Sessions [(ssh|gui, address)], the system list (users, authorized_keys, PHP and rc file hashes), and the
    manager's own address as the firewall sees it."""
    out = r.check("sh -s", stdin=(SCRIPTS / "watch.sh").read_bytes(), timeout=180)
    sessions = [tuple(x.split("|")[1:3]) for x in out.splitlines() if x.startswith("SESSION|") and x.count("|") == 2]
    system = [x for x in out.splitlines() if x and not x.startswith("SESSION|")]
    me = r.check('echo "${SSH_CLIENT%% *}"').strip()
    return sessions, system, me


def strangers(sessions, allowed, me):
    nets = []
    for a in list(allowed) + [me]:
        try:
            nets.append(ipaddress.ip_network(a.strip(), strict=False))
        except ValueError:
            pass
    out = []
    for kind, addr in sessions:
        try:
            ip = ipaddress.ip_address(addr.strip("[]"))
        except ValueError:
            out.append(f"{kind} {addr}")
            continue
        if ip.is_loopback or any(ip.version == n.version and ip in n for n in nets):
            continue
        out.append(f"{kind} {addr}")
    return out


# --- reconnect agent ------------------------------------------------------------------------------------------------

def links(cfg):
    """(http_ok, ssh_ok): do the GUI and SSH ports answer."""
    return (port_open(cfg["pfsense_host"], int(cfg["pfsense_web_port"])),
            port_open(cfg["pfsense_host"], int(cfg["ssh_port"])))


def probe(cfg):
    """Log in both ways now. Returns (http_ok, ssh_ok, detail)."""
    out = []
    try:
        r = ssh(cfg)
        try:
            uid = r.check("id -u").strip()
        finally:
            r.close()
        ssh_ok = True
        out.append(f"SSH: logged in as {config.ssh_login(cfg)[0]}" + ("" if uid == "0" else
                                                                       f" (uid {uid}, not root: enforcement needs root)"))
    except ERRORS as e:
        ssh_ok = False
        out.append(f"SSH: {e}")
    if cfg["pfsense_password"]:
        try:
            web(cfg)
            http_ok = True
            out.append(f"Web GUI: logged in as {cfg['pfsense_username']}")
        except ERRORS as e:
            http_ok = False
            out.append(f"Web GUI: {e}")
    else:
        http_ok = links(cfg)[0]
        out.append("Web GUI: " + ("answers" if http_ok else "does not answer") + " (no web password set, not logged in)")
    return http_ok, ssh_ok, "\n".join(out)


# --- baseline ------------------------------------------------------------------------------------------------------

def take_baseline(cfg):
    """The running config (and, over SSH, the system list) become the known-good baseline. The old one is kept."""
    if use_ssh(cfg):
        r = ssh(cfg)
        try:
            xml = r.read(CONFIG).decode()
            remote_fp = r.check(FINGERPRINT).strip()
            if fingerprint(xml) != remote_fp:
                raise ManagerError("the config changed while it was read: try again")
            _, system, _ = watch(r)
        finally:
            r.close()
    else:
        xml, system = web(cfg).download_config(), None
    if "</pfsense>" not in xml:
        raise ManagerError("config.xml is not a whole pfSense config")
    d = config.data_dir()
    b = d / "baseline"
    if b.exists():
        old = fresh(folder("baselines"), "replaced")
        old.rmdir()
        b.rename(old)
    b.mkdir(mode=0o700)
    files = {"config.xml": xml, "fingerprint": fingerprint(xml) + "\n", "taken": stamp() + "\n",
             "id": str(uuid.uuid4()) + "\n", "method": ("ssh" if system is not None else "webapi") + "\n"}
    if system is not None:
        files["system.txt"] = "\n".join(system) + "\n"
    for name, text in files.items():
        (b / name).write_text(text)
        (b / name).chmod(0o600)
    return fingerprint(xml)


def baseline():
    b = config.data_dir() / "baseline"
    if not (b / "fingerprint").exists():
        return None
    return {"fp": (b / "fingerprint").read_text().strip(), "xml": (b / "config.xml").read_text(),
            "taken": (b / "taken").read_text().strip() if (b / "taken").exists() else "",
            "id": (b / "id").read_text().strip() if (b / "id").exists() else "",
            "method": (b / "method").read_text().strip() if (b / "method").exists() else "",
            "system": (b / "system.txt").read_text().splitlines() if (b / "system.txt").exists() else None}


# --- check and enforce ---------------------------------------------------------------------------------------------

def check(db, cfg, action="check"):
    """Compare the firewall with the baseline. action 'enforce' also puts a changed config back (enforcement on),
    or a change to the firewall rules (rule lock on). Returns (state, detail)."""
    base = baseline()
    if base is None:
        return "no-baseline", "no baseline yet: capture one on the Baseline page"
    found, diff = [], []
    if use_ssh(cfg):
        r = ssh(cfg)
        try:
            sessions, system, me = watch(r)
            if cfg["watch_sessions"]:
                s = strangers(sessions, [x for x in cfg["allowed_session_ips"].splitlines() if x.strip()], me)
                found.append(("session", "logged in from elsewhere: " + ", ".join(s)) if s else
                             ("same", "sessions: only this manager"))
            kinds = tuple(k for k, on in (("USER|", cfg["watch_users"]), ("KEY|", cfg["watch_users"]),
                                          ("FILE|", cfg["watch_files"])) if on)
            system = [x for x in system if x.startswith(kinds)] if kinds else []
            if kinds and base["system"] is None:
                found.append(("system-changed", "the baseline has no user and file list (taken over the Web API): "
                                                "capture a new baseline over SSH"))
            elif kinds:
                wanted = [x for x in base["system"] if x.startswith(kinds)]
                gone = sorted(set(wanted) - set(system))
                new = sorted(set(system) - set(wanted))
                if gone or new:
                    found.append(("system-changed", f"{len(gone) + len(new)} line(s) of users, SSH keys and PHP/system "
                                                    "files differ from the baseline"))
                    diff += ["system - " + x for x in gone][:DIFF_LINES] + ["system + " + x for x in new][:DIFF_LINES]
                else:
                    found.append(("same", "users, SSH keys and PHP files (as switched on) as in the baseline"))
            now_fp = r.check(FINGERPRINT).strip()
            xml = None if now_fp == base["fp"] else _evidence(db, now_fp, lambda: r.read(CONFIG).decode())
        finally:
            r.close()
    else:
        found.append(("same", "sessions, users and PHP files: checked over SSH only"))
        text = web(cfg).download_config()
        now_fp = fingerprint(text)
        xml = None if now_fp == base["fp"] else _evidence(db, now_fp, lambda: text)
    if xml is None:
        found.append(("same", "config as in the baseline"))
    else:
        ev = state.status(db)["evidence_dir"]
        rules_changed = rules(xml) != rules(base["xml"])
        found.append(("changed", f"config differs from the baseline{' (firewall rules too)' if rules_changed else ''}: "
                                 f"evidence {ev}"))
        diff = masked_diff(base["xml"], xml) + diff
        if action == "revert" or (action == "enforce" and (cfg["enforcement_enabled"] or
                                                          (cfg["rule_lock"] and rules_changed))):
            found.append(revert(db, cfg, base, forced=action == "revert"))
    st = state.worst([s for s, _ in found])
    return st, "\n".join(f"{s}: {d}" for s, d in found) + ("\n" + "\n".join(diff) if diff else "")


def _evidence(db, fp, fetch):
    """The changed config, kept once per different config in evidence/changed-<time>/config.xml."""
    s = state.status(db)
    d = folder("evidence")
    if s["evidence_fp"] == fp and (d / s["evidence_dir"] / "config.xml").exists():
        return (d / s["evidence_dir"] / "config.xml").read_text()
    xml = fetch()
    ev = fresh(d, "changed")
    (ev / "config.xml").write_text(xml)
    (ev / "config.xml").chmod(0o600)
    with db:
        db.execute("UPDATE status SET evidence_fp = ?, evidence_dir = ? WHERE id = 1", (fp, ev.name))
    return xml


def revert(db, cfg, base, forced=False):
    """Put the baseline back. The hourly limit stops automatic reverts fighting someone; a person's Revert to
    Baseline (forced) is not limited, but still counted."""
    at = time.time()
    most = int(cfg["max_reverts_per_hour"])
    if not forced and state.reverts_last_hour(db, at) >= most:
        return ("fighting", f"tried to put it back {most} times in the last hour and it changed again: not reverting "
                            "until a person looks (capture a new baseline, or wait)")
    with db:
        rid = db.execute("INSERT INTO reverts (at) VALUES (?)", (at,)).lastrowid
    try:
        if use_ssh(cfg):
            r = ssh(cfg)
            try:
                safe_change(cfg, r, lambda rr: _restore(rr, base["xml"]), reload_all=True)
            finally:
                r.close()
            r2 = ssh(cfg)
            try:
                after = r2.check(FINGERPRINT).strip()
            finally:
                r2.close()
            if after != base["fp"]:
                return ("revert-failed", "the config is still not the baseline after the restore")
            note = "back on the baseline"
        else:
            web(cfg).restore_config(base["xml"])
            note = "baseline restored over the Web API: pfSense is rebooting; the next check proves it"
    except ERRORS as e:
        return ("revert-failed", f"the baseline could not be put back: {e}")
    with db:
        db.execute("UPDATE reverts SET ok = 1 WHERE id = ?", (rid,))
        db.execute("UPDATE status SET evidence_fp = '', evidence_dir = '' WHERE id = 1")
    return ("reverted", note)


def _restore(r, xml):
    r.write(f"{STATE_DIR}/target.xml", xml)
    rc, out, err = r.run(f"/usr/local/bin/php {STATE_DIR}/restore.php {STATE_DIR}/target.xml; "
                         f"rm -f {STATE_DIR}/target.xml", timeout=300)
    if "RESTORED" not in out.splitlines():
        raise ManagerError(("WROTE|" if "WROTE" in out.splitlines() else "") + f"restore failed: {(out + err).strip()[-400:]}")
    return out


def safe_change(cfg, r, apply, reload_all=False):
    """Backup, dead-man, apply(r), (reload), prove a new login and the GUI, cancel the dead-man."""
    backups = folder("backups")
    b = backups / f"{stamp()}.xml"
    b.write_bytes(r.read(CONFIG))
    b.chmod(0o600)
    minutes = max(2, int(cfg["deadman_minutes"]))
    r.check(f"mkdir -p {STATE_DIR} && chmod 700 {STATE_DIR}")
    rc, out, _ = r.run(f"if [ -f {STATE_DIR}/deadman.pid ] && kill -0 $(cat {STATE_DIR}/deadman.pid) 2>/dev/null; "
                       f"then echo LIVE; else rm -f {STATE_DIR}/deadman.armed {STATE_DIR}/deadman.pid "
                       f"{STATE_DIR}/deadman.snap; echo IDLE; fi")
    if "LIVE" in out.split():
        raise ManagerError("a dead-man is running on the firewall (a change in progress, or a rollback of one that "
                           "could not be proved): wait for it, then check again")
    for name in ("restore.php", "ensure-sshd.sh", "rollback.sh"):
        r.write(f"{STATE_DIR}/{name}", (SCRIPTS / name).read_bytes(), mode="700")
    r.write("/usr/local/etc/rc.d/dcm-deadman.sh", (SCRIPTS / "boot.sh").read_bytes(), mode="755")
    snap = f"{STATE_DIR}/pre-{stamp()}-{secrets.token_hex(3)}.xml"
    r.run(f"ls -t {STATE_DIR}/pre-*.xml 2>/dev/null | tail -n +6 | xargs rm -f")
    r.check(f"cp {CONFIG} {snap} && grep -q '</pfsense>' {snap} && rm -f {STATE_DIR}/deadman.fired "
            f"{STATE_DIR}/deadman.cancelled {STATE_DIR}/reloaded.* && echo {snap} > {STATE_DIR}/deadman.snap && "
            f"touch {STATE_DIR}/deadman.armed && /usr/sbin/daemon -f -P "
            f"{STATE_DIR}/deadman.pid /bin/sh {STATE_DIR}/rollback.sh {snap} {minutes * 60} && "
            f"logger -t dcm-apt-manager 'dead-man armed: {minutes} min'")
    deadline = time.time() + minutes * 60 - 20
    try:
        out = apply(r)
    except ManagerError as e:
        if not str(e).startswith("WROTE|"):
            _cancel(r)
            raise ManagerError(f"{e} (nothing was written; the dead-man is cancelled)") from None
        raise ManagerError(f"{str(e)[6:]} (the dead-man puts the old config back within {minutes} minutes)") from None
    except RemoteError as e:
        raise ManagerError(f"{e} (the dead-man puts the old config back within {minutes} minutes if it changed)") from None
    marker = None
    if reload_all:
        # the proof counts only once the reload (and the sshd check after it) has finished: marker file
        marker = f"{STATE_DIR}/reloaded.{secrets.token_hex(6)}"
        r.check(f"/usr/sbin/daemon -f /bin/sh -c 'sleep 2; /etc/rc.reload_all; sleep 10; "
                f"/bin/sh {STATE_DIR}/ensure-sshd.sh; touch {marker}'")
    time.sleep(5)
    r.close()
    proof = _prove(cfg, deadline - time.time(), marker)
    try:
        _cancel(proof)
    finally:
        proof.close()
    return out


def _prove(cfg, timeout, marker=None):
    end, last = time.time() + timeout, None
    while time.time() < end:
        r = None
        try:
            r = ssh(cfg)
            if marker and r.run(f"test -f {marker}")[0] != 0:
                raise ManagerError("the reload has not finished yet")
            if r.check("id -u").strip() != "0":
                raise ManagerError(f"logged in as {config.ssh_login(cfg)[0]} but not as root (uid 0)")
            port = r.check('/usr/local/bin/php -r \'require_once("config.inc"); $w = config_get_path("system/webgui", '
                           'array()); echo !empty($w["port"]) ? $w["port"] : ((($w["protocol"] ?? "https") == "https")'
                           ' ? 443 : 80);\'').strip()
            if port.isdigit() and port_open(cfg["pfsense_host"], int(port)):
                return r
            last = f"the GUI (port {port[:20]}) does not answer"
        except (RemoteError, ManagerError) as e:
            last = str(e)
        if r is not None:
            r.close()
        time.sleep(5)
    raise ManagerError(f"could not prove access after the change ({last}): the dead-man puts the old config back")


def _cancel(r):
    """Claim deadman.armed with one rename (the dead-man claims it the same way, so only one of them wins)."""
    rc, out, _ = r.run(f"if mv {STATE_DIR}/deadman.armed {STATE_DIR}/deadman.cancelled 2>/dev/null; then "
                       f"[ -f {STATE_DIR}/deadman.pid ] && kill $(cat {STATE_DIR}/deadman.pid) 2>/dev/null; "
                       f"rm -f {STATE_DIR}/deadman.pid; logger -t dcm-apt-manager 'dead-man cancelled'; echo CANCELLED; fi")
    if "CANCELLED" not in out.split():
        raise ManagerError("the dead-man fired before access was proved: the change is being undone")
    r.run(f"rm -f {STATE_DIR}/reloaded.* {STATE_DIR}/deadman.snap")


# --- block list (IPv4 and IPv6) -----------------------------------------------------------------------------------

def blocklist_script(cfg, entries, desc):
    v4, v6 = blocklist.split(entries)
    args = {"alias": cfg["blocklist_alias"] or "DCM_BLOCK", "v4": v4, "v6": v6}
    php = (SCRIPTS / "blocklist.php").read_text()
    return (php.replace("@@ARGS@@", base64.b64encode(json.dumps(args).encode()).decode())
               .replace("@@DESC@@", base64.b64encode(desc.encode()).decode()))


def push_blocklist(cfg, entries, preview):
    """Preview, or push the block list (SSH only). A push refuses a firewall that is off its baseline, goes the safe
    way, and becomes the new baseline so enforcement never undoes it."""
    if not use_ssh(cfg):
        raise ManagerError("the block list is pushed over SSH only: set the enforcement method to SSH")
    r = ssh(cfg)
    try:
        me = r.check('echo "${SSH_CLIENT%% *}"').strip()
        never = [x.split("#")[0].strip() for x in cfg["never_block"].splitlines() if x.split("#")[0].strip()]
        try:
            import socket
            never += sorted({i[4][0] for i in socket.getaddrinfo(cfg["pfsense_host"], None)})
        except OSError:
            raise ManagerError(f"{cfg['pfsense_host']} does not resolve, so it cannot be kept off the list") from None
        bad = blocklist.never_hits(entries, never + [me])
        if bad:
            raise ManagerError("refused, nothing changed: " + "; ".join(bad[:5]))
        script = f"{STATE_DIR}/change.php"
        r.check(f"mkdir -p {STATE_DIR} && chmod 700 {STATE_DIR}")
        r.write(script, blocklist_script(cfg, entries, "DCM Pfsense APT Manager: block list"))
        rc, out, err = r.run(f"/usr/local/bin/php -f {script} check")
        if rc == 2:
            raise ManagerError("refused: " + "; ".join(x[7:] for x in out.splitlines() if x.startswith("REFUSE|")))
        if rc != 0:
            raise ManagerError(f"the preview failed: {(out + err).strip()[-400:]}")
        changes = [x[7:] for x in out.splitlines() if x.startswith("CHANGE|")]
        if preview or not changes:
            r.run(f"rm -f {script}")
            return changes
        base = baseline()
        if base is not None and r.check(FINGERPRINT).strip() != base["fp"]:
            raise ManagerError("refused: the firewall is not on its baseline (someone changed it). Look at the change, "
                               "put it back or capture a new baseline, then push")

        def apply(rr):
            rc2, out2, err2 = rr.run(f"/usr/local/bin/php -f {script} apply", timeout=300)
            rr.run(f"rm -f {script}")
            if "APPLIED" not in out2.splitlines():
                raise ManagerError(("WROTE|" if "WROTE" in out2.splitlines() else "") +
                                   f"the push failed: {(out2 + err2).strip()[-400:]}")
            return out2

        safe_change(cfg, r, apply)
    finally:
        r.close()
    if base is not None:
        try:
            take_baseline(cfg)
        except ERRORS as e:
            raise PushedNoBaseline(changes, e) from None
    return changes
