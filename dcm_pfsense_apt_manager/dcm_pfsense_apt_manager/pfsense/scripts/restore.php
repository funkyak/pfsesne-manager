<?php
/*
 * php restore.php FILE
 * Make FILE (a pfSense config.xml) the running config the way Diagnostics > Backup & Restore > Config History
 * does (config_restore: the current config goes into the history first, and the history gets a
 * "Reverted to FILE" entry), then rebuild the local accounts from it (users, groups, SSH keys).
 * The caller then runs /etc/rc.reload_all, which reloads interfaces, sshd, the GUI and the filter.
 */
require_once("config.inc");
require_once("auth.inc");
require_once("functions.inc");

$f = $argv[1] ?? '';
$x = @file_get_contents($f);
if ($x === false || strpos($x, '<pfsense>') === false || strpos($x, '</pfsense>') === false) {
	echo "not a pfSense config: $f\n";
	exit(1);
}
if (config_restore($f) != 0) {
	echo "config_restore failed: $f\n";
	exit(1);
}
echo "\nWROTE\n";
local_reset_accounts();
echo "\nRESTORED\n";
