# pfSense Guard

Keeps pfSense firewalls on a known-good config, watches who logs in, and pushes an IPv4 and IPv6 block list, from
one small web dashboard in a container. Built for blue teams defending firewalls against someone who already has a
foothold and changes rules, accounts or the GUI's code.

## What it does

- **Baseline and enforcement.** Take a baseline: the firewall's whole `config.xml`, plus a list of its system
  accounts, SSH `authorized_keys` files and the hash of every GUI PHP file, include file, package page and rc
  script. Every so many seconds (30 or more) the guard compares the firewall with its baseline.
  - **alert** reports a change.
  - **revert** also puts a changed config back at once.
  - Each changed config is kept as evidence and shown as a diff, with passwords, hashes and keys hidden.
- **Safe reverts.** A revert never risks locking you out:
  1. The running config is backed up first.
  2. A dead-man is armed on the firewall: unless the guard proves within 5 minutes that a new SSH login as root
     works and the GUI answers, the firewall puts the old config back by itself (and reboots into it if that fails).
  3. A firewall put back 3 times in an hour is left alone and reported as **fighting**: someone keeps changing it,
     and a person should look.
  4. A revert that fails is not retried on the timer.
- **Sessions.** Every check lists who is connected to SSH and the GUI. A session from anywhere but the guard and
  the addresses you allow is an alarm.
- **Users, keys and PHP integrity.** A new account (a second uid 0, say), a changed `authorized_keys` or an edited
  PHP file is an alarm (**system-changed**). These are reported, never put back: look, then take a new baseline.
  Take one after a pfSense or package update too.
- **Block list.** IPv4 and IPv6 addresses and networks. Each firewall gets one alias and two floating rules at the
  top (every interface, IPv4 and IPv6, both directions, logged).
  - Preview first, then push.
  - A push goes the same safe way as a revert, and becomes the new baseline, so the guard never undoes its own push.
  - A push refuses a firewall that is off its baseline: someone else's change would become part of the new
    baseline.
  - Nothing wider than a /8 (IPv6 /32) is accepted. A firewall's own address, the guard's address and your
    never-block list are never blocked.
- **Alerts.**
  - A red banner on every page, and a tone in the browser (after a click on the page, as browsers require).
  - Every event goes to a syslog server or SIEM if you set one (UDP, IPv4 or IPv6).

## Start it

```bash
git clone https://github.com/funkyak/pfsesne-manager
cd pfsesne-manager
mkdir -p keys && cp ~/.ssh/pfsense_key keys/pf01 && chmod 644 keys/pf01     # read by the container's user
docker compose up -d --build
docker compose exec guard cat /data/admin-password.txt                     # the first password (user admin)
```

Open http://127.0.0.1:8090 (`GUARD_PORT` changes it). There is no default password. To choose the first password instead, set
`GUARD_ADMIN_PASSWORD` before the first start. The port is bound to 127.0.0.1: to reach it from elsewhere, put a TLS
proxy in front and set `GUARD_COOKIE_SECURE=1`.

### Using it

1. **Add a firewall.**
   - **Address**: IPv4, IPv6 or a host name.
   - **User**: one that is root on the firewall (`admin`, or a user with uid 0).
   - **Key file**: `/keys/<file>` (recommended), or a password, which is stored encrypted.
   - The firewall's SSH host key is pinned at the first login and checked every time after (`/data/known_hosts`).
2. **Take baseline**, when the firewall is as it should be.
3. Set the mode to **alert** or **revert**.
4. **Block list**: add entries, then **Preview** and **Push**.

From the command line, inside the container:

```bash
docker compose exec guard python -m pfsense_guard baseline pf01
docker compose exec guard python -m pfsense_guard check pf01     # or enforce
```

## What it needs on the firewall

SSH on, and a login as root. Nothing is installed on the firewall. The guard keeps its dead-man and restore scripts
in `/var/db/pfsense-guard` while it changes something. A restore works the way **Diagnostics > Backup & Restore >
Config History** does, so every change also shows in pfSense's own config history.

## Data

Everything is in the `guard-data` volume, mode 0700:

- the database
- each firewall's baseline, evidence (`firewalls/<name>/changed-<time>/`) and backups (`firewalls/<name>/backups/`)
- the pinned host keys
- the keys that sign sessions and encrypt stored passwords

Configs hold password hashes and keys: treat the volume like a backup of the firewalls.

## Tested

On a pfSense 2.7 lab firewall:

| Test | Result |
|---|---|
| Hand-added alias | found, put back and proved in 28 s |
| IPv4 + IPv6 block list push | 8 s; the firewall then dropped IPv6 TCP from the listed address (its IPv6 rule counted the packets) |
| Empty list push | alias and rules removed; the config was back to the baseline exactly |
| Container | baseline and check from inside it |

Unit tests: `pip install -r requirements-dev.txt && pytest` (CI: `.gitea/workflows/ci.yml`, on Gitea; there is no
GitHub Actions workflow).

pfSense passes neighbour discovery and other ICMPv6 before any rule, so a ping between link-local addresses still
answers. Test IPv6 blocking with TCP.
