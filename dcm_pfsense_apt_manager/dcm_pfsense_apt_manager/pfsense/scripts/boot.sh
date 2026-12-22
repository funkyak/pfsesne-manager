#!/bin/sh
# DCM dead-man at boot (installed as /usr/local/etc/rc.d/dcm-deadman.sh; pfSense runs it with "start" when it
# starts packages: at boot, after the upgrade check, and again on a WAN address change or a reload).
# If the firewall rebooted while a dead-man was armed, the change was never proved: start the dead-man again,
# with 2 minutes for the manager to prove access, else the snapshot comes back. Never a second one.
d=/var/db/dcm-apt-manager
[ "$1" = "start" ] || exit 0
[ -f "$d/deadman.armed" ] && [ -f "$d/deadman.snap" ] || exit 0
pgrep -f "$d/rollback.sh" >/dev/null && exit 0
logger -t dcm-apt-manager "dead-man: rebooted while armed, starting it again (120 s)"
/usr/sbin/daemon -f -P "$d/deadman.pid" /bin/sh "$d/rollback.sh" "$(cat "$d/deadman.snap")" 120
