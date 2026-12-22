#!/bin/sh
# DCM dead-man at boot (installed as /usr/local/etc/rc.d/dcm-deadman.sh; pfSense runs it with "start" when it
# starts packages: at boot, after the upgrade check, and again on a WAN address change or a reload).
# If the firewall rebooted while a dead-man was armed, the change was never proved: start the dead-man again,
# with 2 minutes for the manager to prove access, else the snapshot comes back. Never a second one.
d=/var/db/dcm-apt-manager
[ "$1" = "start" ] || exit 0
# One hook at a time (boot and a WAN address change can start it together).
if [ -z "$KS_DEADMAN_LOCKED" ]; then KS_DEADMAN_LOCKED=1 exec /usr/bin/lockf -s -t 0 /var/run/dcm-deadman.lock /bin/sh "$0" "$@"; fi
[ -f "$d/deadman.armed" ] && [ -f "$d/deadman.snap" ] || exit 0
pgrep -f "$d/rollback.sh" >/dev/null && exit 0
# Only after a real reboot inside the window: deadman.armed older than this boot. Left behind with no reboot (its
# process killed), it is stale: remove it rather than roll back changes made since.
boot=$(sysctl -n kern.boottime | sed -e 's/^{ sec = \([0-9]*\),.*/\1/')       # "{ sec = N, usec = M } date"
if [ "$(stat -f %m "$d/deadman.armed")" -ge "$boot" ]; then
  logger -t dcm-apt-manager "dead-man: deadman.armed left without a running dead-man (not a reboot): removed, nothing rolled back"
  rm -f "$d/deadman.armed" "$d/deadman.snap" "$d/deadman.pid"
  exit 0
fi
logger -t dcm-apt-manager "dead-man: rebooted while armed, starting it again (120 s)"
/usr/sbin/daemon -f -P "$d/deadman.pid" /bin/sh "$d/rollback.sh" "$(cat "$d/deadman.snap")" 120
