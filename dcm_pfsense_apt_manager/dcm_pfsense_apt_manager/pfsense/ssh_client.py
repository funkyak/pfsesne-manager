"""PFSense integration layer: the SSH client (paramiko). The firewall's host key is pinned the first time and checked every time after."""
import base64
import socket
from pathlib import Path

import paramiko


class RemoteError(Exception):
    pass


class _Pin(paramiko.MissingHostKeyPolicy):
    """First connection: remember the key. After that, a different key is refused (someone in the middle, or a rebuilt
    firewall: delete its line in known_hosts to accept the new key)."""

    def __init__(self, path):
        self.path = Path(path)

    def missing_host_key(self, client, hostname, key):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a") as f:
            f.write(f"{hostname} {key.get_name()} {key.get_base64()}\n")
        self.path.chmod(0o600)
        client.get_host_keys().add(hostname, key.get_name(), key)


class Remote:
    """One SSH connection. run() for commands, read() and write() for files (through cat: no SFTP needed)."""

    def __init__(self, host, port=22, user="admin", key_file=None, password=None, known_hosts=None, timeout=20):
        self.host, self.port, self.user = host, int(port), user
        self.key_file, self.password, self.timeout = key_file, password, timeout
        self.known_hosts = Path(known_hosts) if known_hosts else None
        self.client = None

    def connect(self):
        c = paramiko.SSHClient()
        if self.known_hosts:
            if self.known_hosts.exists():
                c.load_host_keys(str(self.known_hosts))
            c.set_missing_host_key_policy(_Pin(self.known_hosts))
        else:
            c.set_missing_host_key_policy(paramiko.RejectPolicy())
        name = self.host if self.port == 22 else f"[{self.host}]:{self.port}"
        try:
            c.connect(self.host, port=self.port, username=self.user, key_filename=self.key_file or None,
                      password=self.password or None, timeout=self.timeout, banner_timeout=self.timeout,
                      auth_timeout=self.timeout, look_for_keys=False, allow_agent=False)
        except paramiko.BadHostKeyException:
            raise RemoteError(f"{name}: its SSH host key is not the one pinned in {self.known_hosts}. If the firewall "
                              "was rebuilt, remove its line there; otherwise someone may be in the middle") from None
        except (paramiko.SSHException, OSError, socket.timeout) as e:
            raise RemoteError(f"{name}: cannot log in: {e}") from None
        self.client = c
        return self

    def close(self):
        if self.client is not None:
            self.client.close()
            self.client = None

    def __enter__(self):
        return self.connect()

    def __exit__(self, *exc):
        self.close()

    def run(self, cmd, stdin=None, timeout=300):
        """(rc, stdout, stderr). The command runs under /bin/sh on the firewall."""
        if self.client is None:
            self.connect()
        try:
            chan = self.client.get_transport().open_session(timeout=self.timeout)
            chan.settimeout(timeout)
            chan.set_combine_stderr(True)          # one stream: a large stderr can never stall stdout
            chan.exec_command("/bin/sh -c " + _sh_quote(cmd))
            if stdin is not None:
                chan.sendall(stdin if isinstance(stdin, bytes) else stdin.encode())
            chan.shutdown_write()
            out = chan.makefile("rb").read()       # to its end (EOF)
            err = b""
            rc = chan.recv_exit_status()
            chan.close()
        except (paramiko.SSHException, OSError, socket.timeout) as e:
            raise RemoteError(f"{self.host}: {e.__class__.__name__}: {e}") from None
        return rc, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")

    def check(self, cmd, stdin=None, timeout=300):
        rc, out, err = self.run(cmd, stdin, timeout)
        if rc != 0:
            raise RemoteError(f"{self.host}: `{cmd[:80]}` failed (rc {rc}): {(err or out).strip()[:400]}")
        return out

    def read(self, path):
        rc, out, err = self.run(f"base64 < {_sh_quote(path)}")      # binary-safe through a text channel
        if rc != 0:
            raise RemoteError(f"{self.host}: cannot read {path}: {err.strip()}")
        return base64.b64decode(out)

    def write(self, path, data, mode="600"):
        data = data if isinstance(data, bytes) else data.encode()
        self.check(f"umask 077; cat > {_sh_quote(path)}.part && chmod {mode} {_sh_quote(path)}.part && "
                   f"mv {_sh_quote(path)}.part {_sh_quote(path)}", stdin=data)


def _sh_quote(s):
    return "'" + str(s).replace("'", "'\"'\"'") + "'"


def port_open(host, port, timeout=5):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False
