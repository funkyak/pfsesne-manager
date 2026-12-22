"""What the guard does to one firewall: take a baseline, check against it, put it back, push the block list.

Every change the guard makes (a revert, a block list push) goes the same safe way:
  1. back up the running config (in the data folder)
  2. arm a dead-man on the firewall: unless the guard proves it can still log in, the old config comes back after
     deadman_minutes (and if that restore fails, the firewall reboots into it)
  3. make the change
  4. prove a NEW SSH login works as root and the GUI answers, then cancel the dead-man
"""
import base64
import difflib
import hashlib
import ipaddress
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from . import blocklist, store
from .remote import RemoteError, port_open

SCRIPTS = Path(__file__).parent / "scripts"
STATE_DIR = "/var/db/pfsense-guard"                       # on the firewall
CONFIG = "/cf/conf/config.xml"
FINGERPRINT = "sed -e '/<revision>/,/<\\/revision>/d' /cf/conf/config.xml | sha256 -q"
SECRET_TAG = re.compile(r"<([A-Za-z0-9_-]*(pass|password|passphrase|passwordenc|pw|secret|key|psk|hash|prv|tls|token|"
                        r"community)[0-9]*)>.*")
KEY_MATERIAL = re.compile(r"^\s*[A-Za-z0-9+/=]{40,}\s*$")
DIFF_LINES = 60


class GuardError(Exception):
    pass


def stamp():
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


def fw_dir(fw):
    """The firewall's folder, by its id: a new firewall with an old one's name never gets that one's baseline."""
    d = store.DATA / "firewalls" / str(int(fw["id"]))
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def normalise(xml):
    """config.xml without its <revision> block (who saved last, and when): what sed -e '/<revision>/,/<\\/revision>/d'
    leaves. The fingerprint is the SHA-256 of this, the same on the firewall (sha256 -q) and here."""
    out, inside = [], False
    for line in xml.split("\n"):
        if inside:
            if "</revision>" in line:
                inside = False
            continue
        if "<revision>" in line:
            inside = True              # sed checks the end of a range from the NEXT line on
            continue
        out.append(line)
    return "\n".join(out)


def fingerprint(xml):
    return hashlib.sha256(normalise(xml).encode()).hexdigest()


def masked_diff(old, new, limit=DIFF_LINES):
    """+/- lines between two configs, secrets hidden (anything in a tag named like a password, key or hash, and
    lines that are only key material)."""
    out = []
    for line in difflib.unified_diff(normalise(old).splitlines(), normalise(new).splitlines(), lineterm="", n=0):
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


def watch(r):
    """watch.sh on the firewall: (sessions [(kind, address)], system lines, the guard's address as the firewall
    sees it)."""
    out = r.check("sh -s", stdin=(SCRIPTS / "watch.sh").read_bytes(), timeout=180)
    sessions = [tuple(x.split("|")[1:3]) for x in out.splitlines() if x.startswith("SESSION|") and x.count("|") == 2]
    system = [x for x in out.splitlines() if x and not x.startswith("SESSION|")]
    me = r.check('echo "${SSH_CLIENT%% *}"').strip()
    return sessions, system, me


def strangers(sessions, allowed, me):
    """Sessions from anywhere but the guard itself and the allowed addresses or networks."""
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


def take_baseline(fw, r):
    """The running config (and the system list) become the known-good baseline. The old one is kept beside it."""
    d = fw_dir(fw)
    xml = r.read(CONFIG).decode()
    if "</pfsense>" not in xml:
        raise GuardError("config.xml is not a whole pfSense config")
    remote_fp = r.check(FINGERPRINT).strip()
    if fingerprint(xml) != remote_fp:
        raise GuardError("the config changed while it was read: try again")
    _, system, _ = watch(r)
    b = d / "baseline"
    if b.exists():
        b.rename(d / f"baseline-replaced-{stamp()}")
    b.mkdir(mode=0o700)
    for name, text in (("config.xml", xml), ("system.txt", "\n".join(system) + "\n"), ("fingerprint", remote_fp + "\n")):
        p = b / name
        p.write_text(text)
        p.chmod(0o600)
    return remote_fp


def baseline_of(fw):
    b = store.DATA / "firewalls" / str(int(fw["id"])) / "baseline"
    if not (b / "fingerprint").exists():
        return None
    return {"fp": (b / "fingerprint").read_text().strip(), "xml": (b / "config.xml").read_text(),
            "system": (b / "system.txt").read_text().splitlines() if (b / "system.txt").exists() else None}


def check(db, fw, r, action="check", connect=None):
    """Compare the firewall with its baseline. action 'enforce' also puts a changed config back.
    Returns (state, detail)."""
    base = baseline_of(fw)
    if base is None:
        return "no-baseline", "no baseline yet: press Take baseline"
    found, diff = [], []
    sessions, system, me = watch(r)
    allowed = [x for x in fw["sessions_ok"].splitlines() if x.strip()]
    s = strangers(sessions, allowed, me)
    found.append(("session", "connected from elsewhere: " + ", ".join(s)) if s else ("same", "sessions: only the guard"))
    if base["system"] is None:
        found.append(("system-changed", "this baseline has no system list: take a new baseline"))
    else:
        gone = sorted(set(base["system"]) - set(system))
        new = sorted(set(system) - set(base["system"]))
        if gone or new:
            found.append(("system-changed", f"{len(gone) + len(new)} line(s) of users, keys and system files differ"))
            diff += ["system - " + x for x in gone][:DIFF_LINES] + ["system + " + x for x in new][:DIFF_LINES]
        else:
            found.append(("same", "users, keys and system files as in the baseline"))
    now_fp = r.check(FINGERPRINT).strip()
    if now_fp == base["fp"]:
        found.append(("same", "config as in the baseline"))
    else:
        d = fw_dir(fw)
        if fw["evidence_fp"] == now_fp and (d / fw["evidence_dir"] / "config.xml").exists():
            ev = d / fw["evidence_dir"]
            xml = (ev / "config.xml").read_text()
        else:
            ev = d / f"changed-{stamp()}"
            ev.mkdir(mode=0o700)
            xml = r.read(CONFIG).decode()
            (ev / "config.xml").write_text(xml)
            (ev / "config.xml").chmod(0o600)
            with db:
                db.execute("UPDATE firewalls SET evidence_fp = ?, evidence_dir = ? WHERE id = ?",
                           (now_fp, ev.name, fw["id"]))
        found.append(("changed", f"config differs from the baseline: evidence {ev.name}"))
        diff = masked_diff(base["xml"], xml) + diff
        if action == "enforce":
            found.append(revert(db, fw, r, base, connect))
    state = store.worst([st for st, _ in found])
    detail = "\n".join(f"{st}: {d}" for st, d in found)
    return state, detail + ("\n" + "\n".join(diff) if diff else "")


def revert(db, fw, r, base, connect):
    """Put the baseline back. Tried at most max_reverts_per_hour times an hour (an attempt that fails counts too)."""
    at = time.time()
    most = int(store.setting(db, "max_reverts_per_hour") or 3)
    if store.reverts_last_hour(db, fw["name"], at) >= most:
        return ("fighting", f"tried to put it back {most} times in the last hour and it changed again: not reverting "
                            "until a person looks (take a new baseline, or wait)")
    with db:
        rid = db.execute("INSERT INTO reverts (at, firewall) VALUES (?, ?)", (at, fw["name"])).lastrowid
    try:
        safe_change(db, fw, r, connect, lambda rr: _restore(rr, base["xml"]), reload_all=True)
        rr = connect(fw)
        try:
            after = rr.check(FINGERPRINT).strip()
        finally:
            rr.close()
    except (GuardError, RemoteError) as e:
        return ("revert-failed", f"the baseline could not be put back: {e}")
    if after != base["fp"]:
        return ("revert-failed", "the config is still not the baseline after the restore")
    with db:
        db.execute("UPDATE reverts SET ok = 1 WHERE id = ?", (rid,))
        db.execute("UPDATE firewalls SET evidence_fp = '', evidence_dir = '' WHERE id = ?", (fw["id"],))
    return ("reverted", "back on the baseline")


def _restore(r, xml):
    r.write(f"{STATE_DIR}/target.xml", xml)
    rc, out, err = r.run(f"/usr/local/bin/php {STATE_DIR}/restore.php {STATE_DIR}/target.xml; "
                         f"rm -f {STATE_DIR}/target.xml", timeout=300)
    if "RESTORED" not in out.splitlines():
        raise GuardError(("WROTE|" if "WROTE" in out.splitlines() else "") + f"restore failed: {(out + err).strip()[-400:]}")
    return out


def safe_change(db, fw, r, connect, apply, reload_all=False):
    """Backup, dead-man, apply(r), (reload), prove a new login and the GUI, cancel the dead-man."""
    d = fw_dir(fw)
    (d / "backups").mkdir(exist_ok=True, mode=0o700)
    backup = d / "backups" / f"{stamp()}.xml"
    backup.write_bytes(r.read(CONFIG))
    backup.chmod(0o600)
    minutes = max(2, int(store.setting(db, "deadman_minutes") or 5))
    r.check(f"mkdir -p {STATE_DIR} && chmod 700 {STATE_DIR}")
    rc, out, _ = r.run(f"if [ -f {STATE_DIR}/deadman.armed ]; then if [ -f {STATE_DIR}/deadman.pid ] && "
                       f"kill -0 $(cat {STATE_DIR}/deadman.pid) 2>/dev/null; then echo LIVE; else "
                       f"rm -f {STATE_DIR}/deadman.armed {STATE_DIR}/deadman.pid; echo STALE; fi; fi")
    if "LIVE" in out.split():
        raise GuardError("a dead-man is already running on this firewall (a change in progress, or one that failed "
                         f"less than {minutes} minutes ago): wait for it")
    for name in ("restore.php", "ensure-sshd.sh", "rollback.sh"):
        r.write(f"{STATE_DIR}/{name}", (SCRIPTS / name).read_bytes(), mode="700")
    snap = f"{STATE_DIR}/pre-{stamp()}.xml"
    r.check(f"cp -p {CONFIG} {snap} && grep -q '</pfsense>' {snap} && rm -f {STATE_DIR}/deadman.fired "
            f"{STATE_DIR}/deadman.cancelled && touch {STATE_DIR}/deadman.armed && /usr/sbin/daemon -f -P "
            f"{STATE_DIR}/deadman.pid /bin/sh {STATE_DIR}/rollback.sh {snap} {minutes * 60} && "
            f"logger -t pfsense-guard 'dead-man armed: {minutes} min'")
    r.run(f"ls -t {STATE_DIR}/pre-*.xml | tail -n +6 | xargs rm -f")
    deadline = time.time() + minutes * 60 - 20                # the proof must be done before the dead-man fires
    try:
        out = apply(r)
    except GuardError as e:
        if not str(e).startswith("WROTE|"):                  # the change said nothing was written
            _cancel(r)
            raise GuardError(f"{e} (nothing was written; the dead-man is cancelled)") from None
        raise GuardError(f"{str(e)[6:]} (the dead-man puts the old config back within {minutes} minutes)") from None
    except RemoteError as e:                                 # unknown: it may have been written. Leave the dead-man.
        raise GuardError(f"{e} (the dead-man puts the old config back within {minutes} minutes if it changed)") from None
    if reload_all:
        r.check(f"/usr/sbin/daemon -f /bin/sh -c 'sleep 2; /etc/rc.reload_all; sleep 10; /bin/sh {STATE_DIR}/ensure-sshd.sh'")
        time.sleep(25)
    else:
        time.sleep(5)
    r.close()
    proof = _prove(fw, connect, min(240 if reload_all else 60, deadline - time.time()))
    try:
        _cancel(proof)
    finally:
        proof.close()
    return out


def _prove(fw, connect, timeout):
    """A NEW login as root, and the GUI port answering, within timeout seconds."""
    end, last = time.time() + timeout, None
    while time.time() < end:
        r = None
        try:
            r = connect(fw)
            if r.check("id -u").strip() != "0":
                raise GuardError(f"logged in as {fw['user']} but not as root (uid 0)")
            port = r.check('/usr/local/bin/php -r \'require_once("config.inc"); $w = config_get_path("system/webgui", '
                           'array()); echo !empty($w["port"]) ? $w["port"] : ((($w["protocol"] ?? "https") == "https")'
                           ' ? 443 : 80);\'').strip()
            if port.isdigit() and port_open(fw["host"], int(port)):
                return r
            last = f"the GUI (port {port[:20]}) does not answer"
        except (RemoteError, GuardError) as e:
            last = str(e)
        if r is not None:
            r.close()
        time.sleep(5)
    raise GuardError(f"could not prove access after the change ({last}): the dead-man puts the old config back")


def _cancel(r):
    """Claim deadman.armed (one rename: the dead-man claims it the same way, so only one of the two wins), then stop
    the timer. If the dead-man got there first it is rolling back: the change is undone."""
    rc, out, _ = r.run(f"if mv {STATE_DIR}/deadman.armed {STATE_DIR}/deadman.cancelled 2>/dev/null; then "
                       f"[ -f {STATE_DIR}/deadman.pid ] && kill $(cat {STATE_DIR}/deadman.pid) 2>/dev/null; "
                       f"rm -f {STATE_DIR}/deadman.pid; logger -t pfsense-guard 'dead-man cancelled'; echo CANCELLED; fi")
    if "CANCELLED" not in out.split():
        raise GuardError("the dead-man fired before access was proved: the change is being undone")


def blocklist_script(db, entries, desc):
    v4, v6 = blocklist.split(entries)
    args = {"alias": store.setting(db, "alias") or "GUARD_BLOCK", "v4": v4, "v6": v6}
    php = (SCRIPTS / "blocklist.php").read_text()
    return (php.replace("@@ARGS@@", base64.b64encode(json.dumps(args).encode()).decode())
               .replace("@@DESC@@", base64.b64encode(desc.encode()).decode()))


def push_blocklist(db, fw, r, connect, entries, preview, who="guard", force=False):
    """Preview (what would change) or push the block list to one firewall. A push refuses a firewall that is off its
    baseline (someone else's change would become part of the new baseline) unless force, and takes the new config as
    the baseline afterwards so the guard never reverts its own push."""
    script = f"{STATE_DIR}/change.php"
    r.check(f"mkdir -p {STATE_DIR} && chmod 700 {STATE_DIR}")
    r.write(script, blocklist_script(db, entries, f"pfSense Guard: block list by {who}"))
    rc, out, err = r.run(f"/usr/local/bin/php -f {script} check")
    if rc == 2:
        raise GuardError("refused: " + "; ".join(x[7:] for x in out.splitlines() if x.startswith("REFUSE|")))
    if rc != 0:
        raise GuardError(f"the preview failed: {(out + err).strip()[-400:]}")
    changes = [x[7:] for x in out.splitlines() if x.startswith("CHANGE|")]
    if preview or not changes:
        r.run(f"rm -f {script}")
        return changes
    base = baseline_of(fw)
    if base is not None and not force and r.check(FINGERPRINT).strip() != base["fp"]:
        raise GuardError("refused: the firewall is not on its baseline (someone changed it). Look at the change, put "
                         "it back or take a new baseline, then push")

    def apply(rr):
        rc2, out2, err2 = rr.run(f"/usr/local/bin/php -f {script} apply", timeout=300)
        rr.run(f"rm -f {script}")
        if "APPLIED" not in out2.splitlines():
            raise GuardError(("WROTE|" if "WROTE" in out2.splitlines() else "") + f"the push failed: {(out2 + err2).strip()[-400:]}")
        return out2

    safe_change(db, fw, r, connect, apply)
    if base is not None:
        rr = connect(fw)
        try:
            take_baseline(fw, rr)
        finally:
            rr.close()
    return changes
