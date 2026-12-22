<?php
/*
 * DCM change wrapper. php FILE check   prints CHANGE| lines and writes nothing
 *                           php FILE apply   the same, then write_config() and the after-steps
 * The fragment below edits the config in memory (config_get_path / config_set_path), calls ks_change() for
 * every change it makes, and ks_after() for what must run once the config is written (accounts, sshd, filter).
 */
require_once("config.inc");
require_once("auth.inc");
require_once("functions.inc");
require_once("filter.inc");
require_once("system.inc");
require_once("util.inc");

$ks_mode = $argv[1] ?? 'check';
$ks_changes = array();
$ks_after = array();
function ks_change($m) { global $ks_changes; $ks_changes[] = $m; }
function ks_after($key, $fn) { global $ks_after; $ks_after[$key] = $fn; }
function ks_refuse($m) { echo "\nREFUSE|$m\n"; exit(2); }
$ks_args = json_decode(base64_decode('@@ARGS@@'), true);

// DCM block list: alias $name with every entry, and two floating rules at the very top (quick, every
// interface, both directions, logged): block from the alias, block to the alias. An empty list removes all three.
$a = $ks_args;
$name = $a['alias'];
$addrs = array_merge($a['v4'], $a['v6']);
$d_from = 'dcm-apt-manager: block list (from)';
$d_to = 'dcm-apt-manager: block list (to)';
$mine = function ($r) use ($d_from, $d_to) { return in_array($r['descr'] ?? '', array($d_from, $d_to)); };
$aliases = config_get_path('aliases/alias', array());
$rules = config_get_path('filter/rule', array());
foreach ($aliases as $x) {
	if (($x['name'] ?? '') == $name && ($x['descr'] ?? '') != 'dcm-apt-manager: block list') {
		ks_refuse("an alias named $name already exists and was not made by DCM Pfsense APT Manager: choose another alias name in Settings");
	}
}
$changed = false;

if (!$addrs) {
	$n = count($aliases);
	$aliases = array_values(array_filter($aliases, function ($x) use ($name) { return ($x['name'] ?? '') != $name; }));
	$had = count(array_filter($rules, $mine));
	if ($had) {
		config_set_path('filter/rule', array_values(array_filter($rules, function ($r) use ($mine) { return !$mine($r); })));
		ks_change("removed the $had block list rules");
		$changed = true;
	}
	if (count($aliases) != $n) {
		config_set_path('aliases/alias', $aliases);
		ks_change("removed alias $name");
		$changed = true;
	}
} else {
	$new = array('name' => $name, 'type' => 'network', 'address' => implode(' ', $addrs), 'descr' => 'dcm-apt-manager: block list',
		'detail' => implode('||', array_fill(0, count($addrs), 'dcm-apt-manager')));
	$found = false;
	foreach ($aliases as $i => $old) {
		if (($old['name'] ?? '') != $name) continue;
		$found = true;
		$before = preg_split('/\s+/', trim($old['address'] ?? ''), -1, PREG_SPLIT_NO_EMPTY);
		if ($before != $addrs || ($old['type'] ?? '') != 'network') {
			$add = array_diff($addrs, $before);
			$del = array_diff($before, $addrs);
			$aliases[$i] = $new;
			ks_change("alias $name: " . count($addrs) . ' entries' . ($add ? ' (+ ' . implode(' ', $add) . ')' : '') . ($del ? ' (- ' . implode(' ', $del) . ')' : ''));
			$changed = true;
		}
	}
	if (!$found) {
		$aliases[] = $new;
		ks_change("alias $name: " . count($addrs) . ' entries: ' . implode(' ', $addrs));
		$changed = true;
	}
	config_set_path('aliases/alias', $aliases);

	// every assigned interface
	$ifs = implode(',', array_keys(config_get_path('interfaces', array())));
	$base = array('type' => 'block', 'floating' => 'yes', 'quick' => 'yes', 'direction' => 'any', 'interface' => $ifs,
		'ipprotocol' => 'inet46', 'log' => '', 'created' => array('time' => strval(time()), 'username' => 'dcm-apt-manager'));
	$want = array(
		array_merge($base, array('descr' => $d_from, 'source' => array('address' => $name), 'destination' => array('any' => ''),
			'tracker' => strval(time() * 100))),
		array_merge($base, array('descr' => $d_to, 'source' => array('any' => ''), 'destination' => array('address' => $name),
			'tracker' => strval(time() * 100 + 1))),
	);
	// ours must be the first two floating rules, in this order, enabled and on every interface
	$floating = array_values(array_filter($rules, function ($r) { return ($r['floating'] ?? '') == 'yes'; }));
	$ok = count($floating) >= 2;
	for ($i = 0; $ok && $i < 2; $i++) {
		$r = $floating[$i];
		$ok = ($r['descr'] ?? '') == $want[$i]['descr'] && !isset($r['disabled']) && ($r['interface'] ?? '') == $ifs
			&& ($r['type'] ?? '') == 'block' && ($r['quick'] ?? '') == 'yes' && ($r['direction'] ?? '') == 'any'
			&& ($r['source'] ?? null) == $want[$i]['source'] && ($r['destination'] ?? null) == $want[$i]['destination'];
	}
	if (!$ok) {
		$rest = array_values(array_filter($rules, function ($r) use ($mine) { return !$mine($r); }));
		config_set_path('filter/rule', array_merge($want, $rest));
		ks_change("floating rules at the top, every interface ($ifs), logged: block from $name, block to $name");
		$changed = true;
	}
}
if ($changed) {
	ks_after('filter', function () { mwexec('/etc/rc.filter_configure_sync'); });
}

foreach ($ks_changes as $c) {
	echo "\nCHANGE|$c\n";
}
if ($ks_mode != 'apply' || !$ks_changes) {
	exit(0);
}
write_config(base64_decode('@@DESC@@'));
echo "\nWROTE\n";
foreach ($ks_after as $k => $fn) {
	$fn();
	echo "\nAFTER|$k\n";
}
echo "\nAPPLIED\n";
