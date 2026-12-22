import base64
import json
import re
import subprocess

import pytest

XML = """<?xml version="1.0"?>
<pfsense>
\t<revision>
\t\t<time>1700000000</time>
\t\t<description><![CDATA[admin@10.0.0.1: saved]]></description>
\t</revision>
\t<system><hostname>pf01</hostname>
\t\t<user><name>admin</name><bcrypt-hash>$2y$10$abcdefghijklmnopqrstuv</bcrypt-hash></user>
\t</system>
\t<filter><rule><type>pass</type></rule></filter>
\t<aliases></aliases>
</pfsense>
"""


@pytest.fixture()
def mods(tmp_path, monkeypatch):
    from dcm_pfsense_apt_manager import config
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    from dcm_pfsense_apt_manager.core import blocklist, engine, monitor, state
    return config, engine, state, blocklist, monitor


class FakeFW:
    def __init__(self, xml=XML):
        self.xml, self.sessions, self.system, self.me = xml, ["ssh|192.0.2.1"], ["USER|admin|0|/etc/rc.initial"], "192.0.2.1"
        self.reads = 0

    def run(self, cmd, stdin=None, timeout=300):
        from dcm_pfsense_apt_manager.core import engine
        if cmd == "sh -s":
            return 0, "\n".join(["SESSION|" + s for s in self.sessions] + self.system) + "\n", ""
        if "SSH_CLIENT" in cmd:
            return 0, self.me + "\n", ""
        if cmd == engine.FINGERPRINT:
            return 0, engine.fingerprint(self.xml) + "\n", ""
        raise AssertionError(cmd)

    def check(self, cmd, stdin=None, timeout=300):
        return self.run(cmd, stdin, timeout)[1]

    def read(self, path):
        self.reads += 1
        return self.xml.encode()

    def close(self):
        pass


def setup_fw(mods, monkeypatch, **cfg_over):
    config, engine, state, _, _ = mods
    cfg = config.load()
    cfg.update({"pfsense_host": "192.0.2.10", "ssh_key_path": "/k"}, **cfg_over)
    config.save(cfg)
    fw = FakeFW()
    monkeypatch.setattr(engine, "ssh", lambda cfg: fw)
    return config.load(), fw


def test_fingerprint_is_what_sed_and_sha256_give(mods, tmp_path):
    engine = mods[1]
    for xml in (XML, XML.replace("<aliases></aliases>", "<aliases>a\x0cb\u2028c\rd</aliases>")):
        p = tmp_path / "c.xml"
        p.write_bytes(xml.encode())
        out = subprocess.run(f"sed -e '/<revision>/,/<\\/revision>/d' {p} | sha256sum", shell=True,
                             capture_output=True, text=True, check=True).stdout.split()[0]
        assert engine.fingerprint(xml) == out
    assert engine.fingerprint(XML) == engine.fingerprint(XML.replace("1700000000", "1800000000"))


def test_diff_hides_secrets(mods):
    engine = mods[1]
    new = XML.replace("abcdefghijklmnopqrstuv", "zzzzzzzzzzzzzzzzzzzzzz").replace(
        "<aliases></aliases>", "<aliases><alias><name>evil</name></alias></aliases>\n<password><![CDATA[s3cret]]></password>"
        "\n\t\tTUlJQ0lqQU5CZ2txaGtpRzl3MEJBUUVGQUFPQ0FnOEFNSUlDQ2dLQ0FnRUF0")
    d = "\n".join(engine.masked_diff(XML, new))
    assert "evil" in d and "s3cret" not in d and "zzzz" not in d and "TUlJQ0lq" not in d


def test_blocklist_ipv4_and_ipv6(mods):
    blocklist = mods[3]
    entries, errors = blocklist.parse("203.0.113.7\n198.51.100.0/24\n2001:db8::bad\n2001:DB8:dead::/48\n10.0.0.0/7\n"
                                      "2000::/16\n::1\nnope\n")
    assert entries == ["203.0.113.7", "198.51.100.0/24", "2001:db8::bad", "2001:db8:dead::/48"] and len(errors) == 4
    assert blocklist.never_hits(entries, ["2001:db8:dead::5"]) == ["2001:db8:dead::/48 covers 2001:db8:dead::5/128 (never blocked)"]


def test_config_secrets_encrypted_and_ssh_falls_back(mods):
    config = mods[0]
    cfg = config.load()
    assert config.check_web_login(cfg, "admin", "admin")              # the README's default
    cfg.update(pfsense_password="gui-pw", pfsense_username="admin")
    config.save(cfg)
    raw = (config.DATA_DIR / "config.json").read_text()
    assert "gui-pw" not in raw and oct((config.DATA_DIR / "config.json").stat().st_mode)[-3:] == "600"
    assert config.ssh_login(config.load()) == ("admin", "gui-pw", None)    # SSH falls back to the web login
    cfg = config.load()
    cfg["ssh_key_path"] = "/keys/pf"
    assert config.ssh_login(cfg) == ("admin", None, "/keys/pf")


def test_check_change_sessions_system(mods, monkeypatch):
    config, engine, state, _, _ = mods
    cfg, fw = setup_fw(mods, monkeypatch, allowed_session_ips="10.9.0.0/16")
    db = state.connect()
    assert engine.check(db, cfg)[0] == "no-baseline"
    engine.take_baseline(cfg)
    assert engine.check(db, cfg)[0] == "same"
    fw.sessions += ["gui|10.9.1.1", "ssh|2001:db8::66"]
    fw.system += ["USER|evil|0|/bin/sh"]
    st, detail = engine.check(db, cfg)
    assert st == "session" and "2001:db8::66" in detail and "10.9.1.1" not in detail and "USER|evil" in detail
    fw.xml = XML.replace("<aliases></aliases>", "<aliases><alias><name>evil</name></alias></aliases>")
    st, detail = engine.check(db, cfg)
    assert st == "changed" and "<name>evil</name>" in detail
    reads = fw.reads
    assert engine.check(db, cfg)[0] == "changed" and fw.reads == reads      # the same evidence is not fetched again


def test_rule_lock_and_fighting(mods, monkeypatch):
    config, engine, state, _, _ = mods
    cfg, fw = setup_fw(mods, monkeypatch, rule_lock=True, max_reverts_per_hour=1)
    db = state.connect()
    engine.take_baseline(cfg)
    calls = []
    monkeypatch.setattr(engine, "safe_change", lambda *a, **k: calls.append(1))
    fw.xml = XML.replace("<aliases></aliases>", "<aliases><alias><name>x</name></alias></aliases>")
    assert engine.check(db, cfg, "enforce")[0] == "changed" and not calls          # not a rule: lock does nothing
    fw.xml = XML.replace("<type>pass</type>", "<type>block</type>")
    st, detail = engine.check(db, cfg, "enforce")
    assert calls and st in ("reverted", "revert-failed")
    st, detail = engine.check(db, cfg, "enforce")
    assert st == "fighting"


def test_failed_revert_not_retried_on_the_timer(mods, monkeypatch):
    config, engine, state, _, _ = mods
    cfg, fw = setup_fw(mods, monkeypatch, enforcement_enabled=True)
    db = state.connect()
    assert state.due(db, cfg) is None                         # monitoring stopped: no timed scans
    cfg["monitoring_enabled"] = True
    assert state.due(db, cfg) == "enforce"
    state.record(db, "enforce", "revert-failed", "x")
    with db:
        db.execute("UPDATE status SET last_run = '2000-01-01 00:00:00'")
    assert state.due(db, cfg) == "check"                     # still watched, not reverted again on the timer
    state.record(db, "check", "changed", "config differs from the baseline")
    with db:
        db.execute("UPDATE status SET last_run = '2000-01-01 00:00:00'")
    assert state.due(db, cfg) == "check"                     # a later check does not lift the block
    assert state.status(db)["failures"] == 1                 # nor reset the failure count
    state.record(db, "revert", "reverted", "back")           # a person reverted: timed enforcement again
    with db:
        db.execute("UPDATE status SET last_run = '2000-01-01 00:00:00'")
    assert state.due(db, cfg) == "enforce" and state.status(db)["failures"] == 0
    state.want(db, "check")
    assert state.due(db, cfg) == "enforce"


def test_dead_man_claim(mods, tmp_path):
    engine = mods[1]

    class R:
        def run(self, cmd, stdin=None, timeout=300):
            return 0, "", ""
    with pytest.raises(engine.ManagerError, match="dead-man fired"):
        engine._cancel(R())
    d = tmp_path / "s"
    d.mkdir()
    (d / "rollback.sh").write_text((engine.SCRIPTS / "rollback.sh").read_text().replace("logger", "echo"))
    (d / "deadman.armed").touch()
    r = subprocess.run(["sh", str(d / "rollback.sh"), str(d / "missing.xml"), "0"], capture_output=True, text=True)
    assert r.returncode == 1 and "NOT rolling back" in r.stdout


def test_blocklist_script_carries_ipv6(mods):
    config, engine = mods[0], mods[1]
    php = engine.blocklist_script(config.load(), ["203.0.113.7", "2001:db8::bad"], "t")
    args = json.loads(base64.b64decode(re.search(r"base64_decode\('([^']+)'\), true\)", php).group(1)))
    assert args == {"alias": "DCM_BLOCK", "v4": ["203.0.113.7"], "v6": ["2001:db8::bad"]}
    assert "'ipprotocol' => 'inet46'" in php


def test_syslog_levels(mods):
    import socket
    config, _, state, _, monitor = mods
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(3)
    cfg = config.load()
    cfg.update(syslog_enabled=True, syslog_host="127.0.0.1", syslog_port=s.getsockname()[1], syslog_level="WARNING")
    m = monitor.Monitor(state.connect())
    m.say(cfg, "pfsense", "same", "fine")                       # INFO: below the level, not sent
    m.say(cfg, "pfsense", "changed", "config differs")
    assert "dcm-apt-manager: pfsense changed config differs" in s.recv(2000).decode()
    cfg["syslog_host"] = "no-such-host.invalid"
    monitor.Monitor(state.connect()).say(cfg, "pfsense", "changed", "x")    # logs the error, does not raise


def test_web_basic_auth_csrf_and_pages(mods):
    from dcm_pfsense_apt_manager.web.app import app
    app.config["TESTING"] = True
    c = app.test_client()
    good = {"Authorization": "Basic " + base64.b64encode(b"admin:admin").decode()}
    bad = {"Authorization": "Basic " + base64.b64encode(b"admin:nope").decode()}
    assert c.get("/").status_code == 401 and c.get("/", headers=bad).status_code == 401
    page = c.get("/", headers=good).get_data(as_text=True)
    assert "still the default (admin / admin)" in page and "Monitoring Status" in page and "STOPPED" in page
    for path in ("/baselines", "/logs", "/logs?level=alerts", "/settings", "/hardening", "/api/status"):
        assert c.get(path, headers=good).status_code == 200, path
    token = re.search(r'name="csrf" value="([^"]+)"', c.get("/settings", headers=good).get_data(as_text=True)).group(1)
    assert c.post("/blocklist", data={"entries": "2001:db8::bad"}, headers=good).status_code == 400   # no token
    assert c.post("/blocklist", data={"entries": "203.0.113.7\n2001:db8::bad", "csrf": token}, headers=good).status_code == 302
    assert "2 entries (1 IPv4, 1 IPv6)" in c.get("/hardening", headers=good).get_data(as_text=True)
    r = c.post("/settings", headers=good, data={
        "csrf": token, "pfsense_host": "192.0.2.10", "pfsense_username": "admin", "pfsense_password": "gui",
        "pfsense_web_port": "443", "ssh_port": "22", "check_interval": "60", "max_reverts_per_hour": "3",
        "deadman_minutes": "5", "syslog_port": "514", "blocklist_alias": "DCM_BLOCK", "enforcement_method": "ssh",
        "syslog_level": "WARNING", "current_password": "admin", "new_password": "n3w-pass"})
    assert r.status_code == 302
    assert c.get("/", headers=good).status_code == 401
    new = {"Authorization": "Basic " + base64.b64encode(b"admin:n3w-pass").decode()}
    assert "192.0.2.10" in c.get("/", headers=new).get_data(as_text=True)


def test_revert_button_and_hardening_toggles(mods, monkeypatch):
    config, engine, state, _, monitor = mods
    cfg, fw = setup_fw(mods, monkeypatch)
    db = state.connect()
    engine.take_baseline(cfg)
    calls = []

    def fake_change(*a, **k):
        calls.append(1)
        fw.xml = XML                                               # the restore worked
    monkeypatch.setattr(engine, "safe_change", fake_change)
    monkeypatch.setattr(engine, "links", lambda cfg: (True, False))
    fw.xml = XML.replace("<aliases></aliases>", "<aliases><alias><name>x</name></alias></aliases>")
    m = monitor.Monitor(db)
    assert m.run("check") == "changed" and not calls                  # enforcement off: reported only
    state.want(db, "revert")
    assert state.due(db, config.load()) == "revert"
    m.tick()
    s = state.status(db)
    assert calls and s["state"] == "reverted" and not s["revert_wanted"]
    assert s["http_status"] == "online" and s["ssh_status"] == "offline"
    fw.system += ["FILE|/usr/local/www/index.php|bad"]
    fw.sessions += ["ssh|203.0.113.9"]
    assert engine.check(db, config.load())[0] == "session"
    cfg = config.load()
    cfg.update(watch_sessions=False, watch_files=False)
    config.save(cfg)
    assert engine.check(db, config.load())[0] == "same"              # both switched off
    cfg["watch_files"] = True
    config.save(cfg)
    assert engine.check(db, config.load())[0] == "system-changed"
    assert state.status(db)["failures"] == 0
    with monkeypatch.context() as mp:
        mp.setattr(engine, "check", lambda *a: (_ for _ in ()).throw(engine.ManagerError("down")))
        m.run("check")
        m.run("check")
    assert state.status(db)["failures"] == 2


def test_forced_revert_ignores_hourly_limit_and_click_during_run_is_kept(mods, monkeypatch):
    config, engine, state, _, monitor = mods
    cfg, fw = setup_fw(mods, monkeypatch, max_reverts_per_hour=1, enforcement_enabled=True)
    db = state.connect()
    engine.take_baseline(cfg)
    monkeypatch.setattr(engine, "safe_change", lambda *a, **k: None)
    monkeypatch.setattr(engine, "links", lambda cfg: (True, True))
    fw.xml = XML.replace("<type>pass</type>", "<type>block</type>")
    assert engine.check(db, cfg, "enforce")[0] == "revert-failed"   # fake restore did nothing: counted
    assert engine.check(db, cfg, "enforce")[0] == "fighting"        # the limit stops automatic ones
    assert engine.check(db, cfg, "revert")[0] == "revert-failed"    # a person's revert still runs
    m = monitor.Monitor(db)
    state.want(db, "check")
    orig = m.run

    def run_and_click(action):
        state.want(db, "check")                                      # Scan Now clicked while this runs
        return orig(action)
    m.run = run_and_click
    m.tick()
    assert state.status(db)["check_wanted"] == 1
