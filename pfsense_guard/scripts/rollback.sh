#!/bin/sh
# pfSense Guard dead-man: rollback.sh SNAPSHOT SECONDS. Unless the guard has claimed deadman.armed by then (it proved
# it can still log in), put SNAPSHOT back. The claim is one rename, so the guard and this script never both win.
# If the restore fails, copy SNAPSHOT over config.xml and reboot into it (only if SNAPSHOT is a whole config).
d=$(dirname "$0")
sleep "$2"
mv "$d/deadman.armed" "$d/deadman.fired" 2>/dev/null || exit 0
if ! grep -q '</pfsense>' "$1" 2>/dev/null; then
  logger -t pfsense-guard "dead-man: snapshot $1 missing or not a whole config: NOT rolling back"
  exit 1
fi
logger -t pfsense-guard "dead-man: no proof of access, loading $1"
if /usr/local/bin/php "$d/restore.php" "$1" | grep -qx RESTORED; then
  /etc/rc.reload_all
  sleep 10
  /bin/sh "$d/ensure-sshd.sh"
  logger -t pfsense-guard "dead-man: change rolled back"
else
  logger -t pfsense-guard "dead-man: restore failed, copying $1 over config.xml and rebooting"
  cp -p "$1" /cf/conf/config.xml
  rm -f /tmp/config.cache
  /sbin/reboot
fi
