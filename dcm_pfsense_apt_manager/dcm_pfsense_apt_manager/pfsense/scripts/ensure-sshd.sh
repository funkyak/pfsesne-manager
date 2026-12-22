#!/bin/sh
# ensure-sshd.sh [restart]: make sure sshd runs when the config has SSH on.
# pfSense's own restart (/etc/sshd) sends the old sshd SIGTERM and starts the new one at once. If the old one is
# slow to let go of the port, the new one fails to bind, the old one then exits, and SSH stays down (seen in the
# lab after a key-only change). So: restart the pfSense way, wait for the old listener to go, and start sshd
# again if nothing is listening.
php=/usr/local/bin/php
[ "$($php -r 'require_once("config.inc"); echo config_path_enabled("system/ssh", "enable") ? 1 : 0;')" = 1 ] || exit 0
listener() { pgrep -f '^sshd: /usr/sbin/sshd .*listener'; }
if [ "$1" = restart ]; then
  old=$(listener)
  $php -f /etc/sshd >/dev/null 2>&1
  # There can be more than one old listener: wait (up to 15 seconds in all) until none of them is left.
  i=0
  while [ $i -lt 15 ]; do
    alive=
    for p in $old; do kill -0 "$p" 2>/dev/null && alive=1; done
    [ -n "$alive" ] || break
    sleep 1
    i=$((i + 1))
  done
fi
sleep 1
if [ -z "$(listener)" ]; then
  logger -t dcm-apt-manager "sshd was not running: starting it"
  /usr/sbin/sshd
fi
