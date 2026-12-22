import hashlib
import re
import socket
import subprocess

import pytest

from pfsense_guard import blocklist, engine, monitor, store

XML = """<?xml version="1.0"?>
<pfsense>
\t<revision>
\t\t<time>1700000000</time>
\t\t<description><![CDATA[admin@10.0.0.1: saved]]></description>
\t</revision>
\t<system><hostname>pf01</hostname>
\t\t<user><name>admin</name><bcrypt-hash>$2y$10$abcdefghijklmnopqrstuv</bcrypt-hash></user>
\t</system>
\t<aliases></aliases>
</pfsense>
"""


@pytest.fixture()
def data(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DATA", tmp_path)
    return tmp_path


@pytest.fixture()
def db(data):
    return store.connect(data / "g.db")


class FakeFW:
    """Answers the commands the engine sends, like a pfSense would."""

    def __init__(self, xml=XML, sessions=("ssh|192.0.2.1",), system=("USER|admin|0|/etc/rc.initial",), me="192.0.2.1"):
        self.xml, self.sessions, self.system, self.me = xml, list(sessions), list(system), me
        self.reads = 0
        self.closed = False

    def run(self, cmd, stdin=None, timeout=300):
        if cmd == "sh -s":
            return 0, "\n".join(["SESSION|" + s for s in self.sessions] + self.system) + "\n", ""
        if "SSH_CLIENT" in cmd:
            return 0, self.me + "\n", ""
        if cmd == engine.FINGERPRINT:
            return 0, engine.fingerprint(self.xml) + "\n", ""
        raise AssertionError(f"unexpected command {cmd}")

    def check(self, cmd, stdin=None, timeout=300):
        rc, out, err = self.run(cmd, stdin, timeout)
        assert rc == 0
        return out

    def read(self, path):
        assert path == engine.CONFIG
        self.reads += 1
        return self.xml.encode()

    def close(self):
        self.closed = True


def add_fw(db, name="pf01", mode="alert", sessions_ok=""):
    with db:
        db.execute("INSERT INTO firewalls (name, host, key_file, mode, sessions_ok) VALUES (?, '192.0.2.10', '/k', ?, ?)",
                   (name, mode, sessions_ok))
    return store.firewall(db, name)


def test_fingerprint_is_what_sed_and_sha256_give(tmp_path):
    p = tmp_path / "config.xml"
    p.write_text(XML)
    out = subprocess.run(f"sed -e '/<revision>/,/<\\/revision>/d' {p} | sha256sum", shell=True, capture_output=True,
                         text=True, check=True).stdout.split()[0]
    assert engine.fingerprint(XML) == out
    assert engine.fingerprint(XML.replace("1700000000", "1800000000")) == out           # a save alone is no change
    assert engine.fingerprint(XML.replace("pf01</hostname>", "pf02</hostname>")) != out


def test_diff_hides_secrets():
    new = XML.replace("abcdefghijklmnopqrstuv", "zzzzzzzzzzzzzzzzzzzzzz").replace(
        "<aliases></aliases>", "<aliases><alias><name>evil</name></alias></aliases>\n<password><![CDATA[s3cret]]></password>"
        "\n\t\tTUlJQ0lqQU5CZ2txaGtpRzl3MEJBUUVGQUFPQ0FnOEFNSUlDQ2dLQ0FnRUF0\n<ipsecpsk>psk1</ipsecpsk>")
    d = "\n".join(engine.masked_diff(XML, new))
    assert "evil" in d and "s3cret" not in d and "zzzz" not in d and "psk1" not in d and "TUlJQ0lq" not in d
    assert "<bcrypt-hash>(hidden)" in d and "(hidden: key material)" in d


def test_blocklist_ipv4_and_ipv6():
    entries, errors = blocklist.parse("203.0.113.7\n198.51.100.0/24 # scanners\n2001:db8::bad\n2001:DB8:dead::/48\n"
                                      "fe80::250:56ff:fe3a:1020\n\n# a comment\n10.0.0.0/7\n2000::/16\n::1\nnot-an-ip\n"
                                      "203.0.113.1 203.0.113.2\n")
    assert entries == ["203.0.113.7", "198.51.100.0/24", "2001:db8::bad", "2001:db8:dead::/48", "fe80::250:56ff:fe3a:1020"]
    assert len(errors) == 5 and "wider than /8" in errors[0] and "wider than /32" in errors[1]
    assert blocklist.split(entries) == (["203.0.113.7", "198.51.100.0/24"],
                                        ["2001:db8::bad", "2001:db8:dead::/48", "fe80::250:56ff:fe3a:1020"])
    hits = blocklist.never_hits(entries, ["2001:db8:dead::5", "198.51.100.9", "192.0.2.1", "fe80::1%em0"])
    assert hits == ["198.51.100.0/24 covers 198.51.100.9/32 (never blocked)",
                    "2001:db8:dead::/48 covers 2001:db8:dead::5/128 (never blocked)"]


def test_sessions_from_elsewhere():
    s = [("ssh", "192.0.2.1"), ("gui", "10.1.2.3"), ("ssh", "fe80::1%em0"), ("gui", "2001:db8::7"), ("ssh", "127.0.0.1")]
    assert engine.strangers(s, ["10.1.0.0/16"], "192.0.2.1") == ["ssh fe80::1%em0", "gui 2001:db8::7"]
    assert engine.strangers(s, ["10.1.0.0/16", "fe80::/10", "2001:db8::/32"], "192.0.2.1") == []


def test_baseline_then_check(db, data):
    fw = add_fw(db)
    f = FakeFW()
    assert engine.check(db, fw, f)[0] == "no-baseline"
    engine.take_baseline(fw, f)
    b = data / "firewalls" / str(fw["id"]) / "baseline"
    assert oct((b / "config.xml").stat().st_mode)[-3:] == "600" and oct(b.stat().st_mode)[-3:] == "700"
    state, detail = engine.check(db, fw, f)
    assert state == "same", detail
    f.xml = XML.replace("<aliases></aliases>", "<aliases><alias><name>evil</name></alias></aliases>")
    state, detail = engine.check(db, fw, f)
    assert state == "changed" and "+<aliases><alias><name>evil</name>" in detail
    reads = f.reads
    fw = store.firewall(db, "pf01")
    assert engine.check(db, fw, f)[0] == "changed" and f.reads == reads          # the same evidence is not fetched again
    assert len(list((data / "firewalls" / str(fw["id"])).glob("changed-*"))) == 1


def test_sessions_and_system_changes(db):
    fw = add_fw(db, sessions_ok="10.9.0.0/16")
    f = FakeFW()
    engine.take_baseline(fw, f)
    f.sessions += ["gui|10.9.1.1", "ssh|2001:db8::66"]
    f.system += ["USER|enftest|0|/bin/sh", "FILE|/usr/local/www/index.php|abc"]
    state, detail = engine.check(db, fw, f)
    assert state == "session" and "ssh 2001:db8::66" in detail and "10.9.1.1" not in detail
    assert "system + USER|enftest|0|/bin/sh" in detail
    f.xml = XML.replace("pf01</hostname>", "pf9</hostname>")
    assert engine.check(db, store.firewall(db, "pf01"), f)[0] == "changed"      # a config change outranks them


def test_revert_stops_when_fighting(db, monkeypatch):
    fw = add_fw(db, mode="revert")
    f = FakeFW()
    engine.take_baseline(fw, f)
    f.xml = XML.replace("pf01</hostname>", "pf9</hostname>")
    store.set_setting(db, "max_reverts_per_hour", "2")
    import time
    with db:
        for _ in range(2):
            db.execute("INSERT INTO reverts (at, firewall) VALUES (?, 'pf01')", (time.time(),))
    monkeypatch.setattr(engine, "safe_change", lambda *a, **k: pytest.fail("must not revert"))
    state, detail = engine.check(db, fw, f, "enforce", connect=lambda fw: f)
    assert state == "fighting" and "tried to put it back 2 times" in detail


def test_failed_revert_is_reported_and_counted(db, monkeypatch):
    fw = add_fw(db, mode="revert")
    f = FakeFW()
    engine.take_baseline(fw, f)
    f.xml = XML.replace("pf01</hostname>", "pf9</hostname>")

    def boom(*a, **k):
        raise engine.GuardError("could not prove access")
    monkeypatch.setattr(engine, "safe_change", boom)
    state, detail = engine.check(db, fw, f, "enforce", connect=lambda fw: f)
    assert state == "revert-failed" and "could not prove access" in detail
    assert db.execute("SELECT COUNT(*) FROM reverts").fetchone()[0] == 1          # the attempt counts


def test_due_and_events(db):
    add_fw(db, mode="revert")
    assert store.due(db) == [("pf01", "enforce")]
    store.record(db, "pf01", "enforce", "revert-failed", "x")
    with db:
        db.execute("UPDATE firewalls SET last_run = '2000-01-01 00:00:00'")
    assert store.due(db) == []                                                    # not retried on the timer
    with db:
        db.execute("UPDATE firewalls SET check_wanted = 1")
    assert store.due(db) == [("pf01", "enforce")]
    assert store.record(db, "pf01", "check", "changed", "same") is True
    assert store.record(db, "pf01", "check", "changed", "same") is False         # no new event for the same thing
    assert store.worst(["same", "session", "reverted", "weird"]) == "error"


def test_blocklist_script_carries_ipv6(db):
    php = engine.blocklist_script(db, ["203.0.113.7", "2001:db8::bad"], "test")
    import base64
    import json
    args = json.loads(base64.b64decode(re.search(r"base64_decode\('([^']+)'\), true\)", php).group(1)))
    assert args == {"alias": "GUARD_BLOCK", "v4": ["203.0.113.7"], "v6": ["2001:db8::bad"]}
    assert "'ipprotocol' => 'inet46'" in php and "@@" not in php


def test_syslog(db):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(5)
    store.set_setting(db, "syslog", f"127.0.0.1:{s.getsockname()[1]}")
    monitor.Monitor(db).say("pf01", "session", "connected from elsewhere: ssh 2001:db8::66\nmore")
    got = s.recv(2000).decode()
    assert got.startswith("<12>") and "pfsense-guard: pf01 session connected from elsewhere: ssh 2001:db8::66" in got
    for target, want in (("[::1]:5514", ("::1", 5514)), ("::1", ("::1", 514)), ("localhost:5514", ("localhost", 5514))):
        h = monitor.syslog_handler(target)
        assert h.address == want
        h.close()


# --- the web pages ---------------------------------------------------------------------------------------------

@pytest.fixture()
def web(data, monkeypatch):
    monkeypatch.delenv("GUARD_ADMIN_PASSWORD", raising=False)
    from pfsense_guard.web import create_app
    app = create_app(data / "g.db")
    app.config["TESTING"] = True
    return app


def csrf(c, path="/login"):
    page = c.get(path).get_data(as_text=True)
    return re.search(r'name="csrf" value="([^"]+)"', page).group(1)


def signed_in(web, data):
    c = web.test_client()
    pw = (data / "admin-password.txt").read_text().strip()
    r = c.post("/login", data={"name": "admin", "password": pw, "csrf": csrf(c)})
    assert r.status_code == 302
    return c


def test_first_admin_has_no_default_password(web, data):
    assert oct((data / "admin-password.txt").stat().st_mode)[-3:] == "600"
    c = web.test_client()
    assert c.post("/login", data={"name": "admin", "password": "admin", "csrf": csrf(c)}).status_code == 200
    assert c.get("/").status_code == 302 and c.get("/healthz").status_code == 200


def test_forms_need_the_csrf_token(web, data):
    c = signed_in(web, data)
    assert c.post("/blocklist", data={"entries": "203.0.113.7"}).status_code == 400
    assert c.post("/blocklist", data={"entries": "203.0.113.7\n2001:db8::bad\n0.0.0.0/0", "csrf": csrf(c, "/")}
                  ).status_code == 302
    page = c.get("/blocklist").get_data(as_text=True)
    assert "2 entries (1 IPv4, 1 IPv6)" in page and "wider than /8" in page


def test_firewall_form_and_alarm(web, data):
    c = signed_in(web, data)
    t = csrf(c, "/")
    r = c.post("/firewalls/new", data={"name": "pf01", "host": "2001:db8::1", "port": "22", "user": "admin",
                                       "key_file": "", "password": "pw", "mode": "revert", "every_sec": "10",
                                       "sessions_ok": "nope", "csrf": t})
    page = r.get_data(as_text=True)
    assert r.status_code == 400 and "30 seconds or more" in page and "nope is not an address" in page
    r = c.post("/firewalls/new", data={"name": "pf01", "host": "2001:db8::1", "port": "22", "user": "admin",
                                       "key_file": "", "password": "pw", "mode": "revert", "every_sec": "60",
                                       "sessions_ok": "10.0.0.0/8\n2001:db8::/32", "csrf": t})
    assert r.status_code == 302
    d = store.connect(data / "g.db")
    assert store.decrypt(store.firewall(d, "pf01")["password_enc"]) == "pw"
    store.record(d, "pf01", "check", "changed", "changed: <script>x</script>")
    page = c.get("/").get_data(as_text=True)
    assert "data-alarm" in page and "pf01: changed" in page
    assert "<script>x" not in c.get("/firewalls/pf01").get_data(as_text=True)
    assert "Tick the box" in c.get(c.post("/blocklist/push", data={"firewall": "pf01", "csrf": t}).headers["Location"]
                                   ).get_data(as_text=True)
    assert c.post("/blocklist/push", data={"firewall": "pf01", "confirm": "yes", "csrf": t}).status_code == 302
    assert d.execute("SELECT kind, firewall, state FROM jobs").fetchone()[:] == ("push", "pf01", "waiting")


def test_fingerprint_splits_lines_like_sed(tmp_path):
    xml = XML.replace("<aliases></aliases>", "<aliases>a\x0cb\u2028c\rd</aliases>")
    p = tmp_path / "c.xml"
    p.write_bytes(xml.encode())
    out = subprocess.run(f"sed -e '/<revision>/,/<\\/revision>/d' {p} | sha256sum", shell=True, capture_output=True,
                         text=True, check=True).stdout.split()[0]
    assert engine.fingerprint(xml) == out


def test_cancel_loses_to_a_dead_man_that_fired():
    class R:
        def run(self, cmd, stdin=None, timeout=300):
            return 0, "", ""                        # the mv found nothing: the dead-man claimed it first
    with pytest.raises(engine.GuardError, match="dead-man fired"):
        engine._cancel(R())


def test_rollback_never_reboots_without_a_snapshot(tmp_path):
    d = tmp_path / "state"
    d.mkdir()
    (d / "rollback.sh").write_text((engine.SCRIPTS / "rollback.sh").read_text().replace("logger", "echo"))
    (d / "deadman.armed").touch()
    r = subprocess.run(["sh", str(d / "rollback.sh"), str(d / "missing.xml"), "0"], capture_output=True, text=True)
    assert r.returncode == 1 and "NOT rolling back" in r.stdout and (d / "deadman.fired").exists()
    r = subprocess.run(["sh", str(d / "rollback.sh"), str(d / "missing.xml"), "0"], capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout == ""      # already claimed: does nothing


def test_sign_in_safety(web, data):
    c = web.test_client()
    pw = (data / "admin-password.txt").read_text().strip()
    for bad in ("/\\evil.com", "//evil.com", "https://evil.com"):
        r = c.post("/login?next=" + bad, data={"name": "admin", "password": pw, "csrf": csrf(c)})
        assert r.headers["Location"] == "/", bad
    copy = web.test_client()
    with c.session_transaction() as s:
        saved = dict(s)
    with copy.session_transaction() as s:
        s.update(saved)
    assert copy.get("/").status_code == 200
    c.post("/logout", data={"csrf": csrf(c, "/")})
    assert copy.get("/").status_code == 302          # a copied cookie dies with sign-out
    x = web.test_client()
    t = csrf(x)
    for _ in range(5):
        x.post("/login", data={"name": "admin", "password": "wrong", "csrf": t}, environ_base={"REMOTE_ADDR": "10.0.0.9"})
    r = x.post("/login", data={"name": "admin", "password": pw, "csrf": t}, environ_base={"REMOTE_ADDR": "10.0.0.9"})
    assert r.status_code == 429


def test_a_bad_syslog_server_does_not_stop_checks(db):
    store.set_setting(db, "syslog", "no-such-host.invalid:514")
    monitor.Monitor(db).say("pf01", "changed", "x")    # logs the error, does not raise
