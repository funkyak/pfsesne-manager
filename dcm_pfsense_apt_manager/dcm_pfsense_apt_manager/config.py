"""Configuration: the Settings page's values in <data dir>/config.json (mode 0600). Passwords are encrypted at rest
with a key kept beside it (.key, mode 0600)."""
import base64
import hashlib
import json
import os
import secrets
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from werkzeug.security import check_password_hash, generate_password_hash

DATA_DIR = Path(os.getenv("DCM_DATA_DIR", str(Path.home() / ".dcm-apt-manager")))
SECRET_FIELDS = ("pfsense_password", "ssh_password")

DEFAULTS = {
    # the firewall
    "pfsense_host": "",
    "pfsense_username": "admin",          # web GUI login (also SSH, unless SSH has its own)
    "pfsense_password": "",
    "pfsense_web_port": 443,
    "pfsense_verify_tls": False,          # pfSense ships a self-signed certificate
    "ssh_username": "",                   # empty: the web username
    "ssh_password": "",                   # empty: the web password (unless a key is set)
    "ssh_key_path": "",                   # a private key file inside the container
    "ssh_port": 22,
    # monitoring (Start / Stop Monitoring on the dashboard): timed scans every check_interval seconds
    "monitoring_enabled": False,
    # enforcement
    "enforcement_enabled": False,
    "enforcement_method": "ssh",          # ssh (recommended) or webapi
    "check_interval": 60,
    "rule_lock": False,                   # put firewall rules back even when enforcement is off
    "max_reverts_per_hour": 3,
    "deadman_minutes": 5,
    # hardening (the Hardening page)
    "watch_sessions": True,               # session monitoring: SSH and GUI logins from unknown addresses
    "allowed_session_ips": "",            # addresses or networks allowed to be logged in (one per line)
    "watch_users": True,                  # system user auditing: accounts and authorized_keys
    "watch_files": True,                  # PHP integrity: the GUI's PHP, include files, package pages, rc scripts
    # alerts and logs
    "alert_sound": True,
    "syslog_enabled": False,
    "syslog_host": "",
    "syslog_port": 514,
    "syslog_level": "WARNING",            # INFO, WARNING or ERROR
    # block list
    "blocklist_alias": "DCM_BLOCK",
    "never_block": "",
    # the web interface's own login (default admin / admin: change it)
    "web_username": "admin",
    "web_password_hash": "",
}


def data_dir():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    try:
        DATA_DIR.chmod(0o700)
    except OSError:
        pass
    return DATA_DIR


def _secret(name):
    p = data_dir() / name
    if not p.exists():
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(32))
    return p.read_text().strip()


def _fernet():
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(_secret(".key").encode()).digest()))


def load():
    """The settings, secrets decrypted."""
    p = data_dir() / "config.json"
    cfg = dict(DEFAULTS)
    if p.exists():
        cfg.update(json.loads(p.read_text()))
    for k in SECRET_FIELDS:
        if cfg.get(k):
            try:
                cfg[k] = _fernet().decrypt(cfg[k].encode()).decode()
            except InvalidToken:
                cfg[k] = ""
    if not cfg["web_password_hash"]:
        cfg["web_password_hash"] = generate_password_hash("admin")
    return cfg


def save(cfg):
    out = {k: cfg.get(k, v) for k, v in DEFAULTS.items()}
    for k in SECRET_FIELDS:
        out[k] = _fernet().encrypt(out[k].encode()).decode() if out[k] else ""
    p = data_dir() / "config.json"
    tmp = p.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(out, f, indent=2)
    tmp.replace(p)


def check_web_login(cfg, username, password):
    return username == cfg["web_username"] and check_password_hash(cfg["web_password_hash"], password or "")


def set_web_password(cfg, password):
    cfg["web_password_hash"] = generate_password_hash(password)


def ssh_login(cfg):
    """(user, password, key) for SSH: its own, else the web GUI's (as the README says)."""
    key = cfg["ssh_key_path"] or None
    user = cfg["ssh_username"] or cfg["pfsense_username"]
    password = cfg["ssh_password"] or (None if key else cfg["pfsense_password"]) or None
    return user, password, key
