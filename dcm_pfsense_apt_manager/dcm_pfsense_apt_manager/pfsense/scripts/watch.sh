#!/bin/sh
# What DCM Pfsense APT Manager watches besides config.xml, one line each, sorted:
#   SESSION|ssh or gui|<remote address>   every connection to the SSH port or the GUI's ports now
#   USER|<name>|<uid>|<shell>             every account in /etc/master.passwd
#   KEY|<file>|<sha256>                   every authorized_keys file
#   FILE|<file>|<sha256>                  the GUI's PHP, pfSense's include files, package pages and rc scripts
# sockstat cuts the command to 10 characters (sshd-session shows as sshd-sessi): match the start.
ssh_ports=$(awk 'tolower($1) == "port" { print $2 }' /etc/ssh/sshd_config 2>/dev/null); [ -n "$ssh_ports" ] || ssh_ports=22
gui_ports=$(grep -hoE 'listen[^;]*' /var/etc/nginx-webConfigurator.conf 2>/dev/null | grep -oE '[0-9]+( |$|ssl)' | grep -oE '[0-9]+' | sort -u)
sockstat -4 -6 -c -P tcp 2>/dev/null | awk -v ports=" $(echo $ssh_ports $gui_ports) " 'NR > 1 && ($2 ~ /^sshd/ || $2 == "nginx") {
    l = $6; sub(/^.*:/, "", l); if (index(ports, " " l " ") == 0) next
    f = $7; sub(/:[0-9]+$/, "", f); print "SESSION|" ($2 ~ /^sshd/ ? "ssh" : "gui") "|" f }' | sort -u
awk -F: '!/^#/ && NF >= 10 { print "USER|" $1 "|" $3 "|" $10 }' /etc/master.passwd | sort
for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys /etc/ssh/authorized_keys*; do
    [ -f "$f" ] && echo "KEY|$f|$(sha256 -q "$f")"
done | sort
find /usr/local/www /etc/inc /usr/local/pkg /etc/rc /etc/rc.* -type f \( -name '*.php' -o -name '*.inc' -o -name 'rc*' \
    -o -name '*.sh' -o -name '*.xml' \) -print0 2>/dev/null | xargs -0 sha256 -r | awk '{ print "FILE|" $2 "|" $1 }' | sort
