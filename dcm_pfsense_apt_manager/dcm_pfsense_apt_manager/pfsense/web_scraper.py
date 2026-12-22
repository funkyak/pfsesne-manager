"""PFSense integration layer: the web interface (the Web API method, for when SSH is not available).
It does what a person does in Diagnostics > Backup & Restore: download the config, and restore a whole config.
A whole-config restore through the GUI makes pfSense reboot, and there is no dead-man: SSH is the safer method."""
import re

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
CSRF = re.compile(r"""(?:csrfMagicToken\s*=\s*"|name=['"]__csrf_magic['"]\s+value=")([^"]+)""")


class WebError(Exception):
    pass


class PfsenseWeb:
    def __init__(self, host, username, password, port=443, verify=False, timeout=30):
        h = f"[{host}]" if ":" in host else host
        self.base = f"https://{h}" + ("" if int(port) == 443 else f":{int(port)}")
        self.username, self.password, self.timeout = username, password, timeout
        self.s = requests.Session()
        self.s.verify = verify

    def _csrf(self, path):
        r = self.s.get(self.base + path, timeout=self.timeout)
        m = CSRF.search(r.text)
        if not m:
            raise WebError(f"{path}: no CSRF token on the page (HTTP {r.status_code})")
        return m.group(1), r

    def login(self):
        token, _ = self._csrf("/")
        r = self.s.post(self.base + "/", timeout=self.timeout, data={
            "__csrf_magic": token, "usernamefld": self.username, "passwordfld": self.password, "login": "Sign In"})
        if "passwordfld" in r.text and "logout" not in r.text.lower():
            raise WebError("the web GUI refused the username or password")
        return self

    def download_config(self):
        token, _ = self._csrf("/diag_backup.php")
        r = self.s.post(self.base + "/diag_backup.php", timeout=self.timeout, data={
            "__csrf_magic": token, "backuparea": "", "donotbackuprrd": "yes", "encrypt_password": "",
            "encrypt_password_confirm": "", "download": "Download configuration as XML"})
        if "</pfsense>" not in r.text:
            raise WebError(f"the download was not a pfSense config (HTTP {r.status_code})")
        return r.text

    def restore_config(self, xml):
        """Restore a whole config. pfSense reboots afterwards."""
        token, _ = self._csrf("/diag_backup.php")
        r = self.s.post(self.base + "/diag_backup.php", timeout=self.timeout,
                        data={"__csrf_magic": token, "restorearea": "", "decrypt_password": "",
                              "restore": "Restore Configuration"},
                        files={"conffile": ("config.xml", xml.encode(), "text/xml")})
        # pfSense's own words after a whole-config restore (diag_backup.php); "reboot" alone is in every page's menu
        if "The firewall configuration has been changed." not in r.text:
            raise WebError(f"pfSense did not confirm the restore (HTTP {r.status_code}, {r.url.rsplit('/', 1)[-1]})")
        return True
