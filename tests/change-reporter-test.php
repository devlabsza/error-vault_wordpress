<?php
/**
 * Standalone harness for ErrorVault_Change_Reporter: what it queues for each
 * hook, and how flush() handles success, refusal and failure.
 * Run: php tests/change-reporter-test.php
 */
define('ABSPATH', sys_get_temp_dir() . '/');
define('HOUR_IN_SECONDS', 3600);
define('DAY_IN_SECONDS', 86400);
define('ERRORVAULT_VERSION', 'test');

$GLOBALS['options'] = array('errorvault_settings' => array('api_token' => 'token'));
$GLOBALS['plugins'] = array();
$GLOBALS['scheduled'] = array();
$GLOBALS['posts'] = array();
$GLOBALS['next_response'] = array('code' => 201);
$wp_version = '6.6';

function get_option($name, $default = false) { return array_key_exists($name, $GLOBALS['options']) ? $GLOBALS['options'][$name] : $default; }
function update_option($name, $value, $autoload = null) { $GLOBALS['options'][$name] = $value; return true; }
function delete_option($name) { unset($GLOBALS['options'][$name]); return true; }
function add_action() {}
function get_plugins() { return $GLOBALS['plugins']; }
function wp_clean_plugins_cache($x = true) {}
function wp_get_themes() { return array(); }
function wp_next_scheduled($hook) { return in_array($hook, $GLOBALS['scheduled'], true) ? time() : false; }
function wp_schedule_single_event($time, $hook) { $GLOBALS['scheduled'][] = $hook; return true; }
function wp_clear_scheduled_hook($hook) { $GLOBALS['scheduled'] = array(); }
function wp_json_encode($v) { return json_encode($v); }
function sanitize_title($t) { return strtolower(preg_replace('/\W+/', '-', $t)); }
function is_wp_error($r) { return is_array($r) && !empty($r['wp_error']); }
function wp_remote_retrieve_response_code($r) { return $r['code']; }
function wp_remote_post($url, $args) {
    $GLOBALS['posts'][] = array('url' => $url, 'body' => json_decode($args['body'], true));
    if (!empty($GLOBALS['during_post'])) { ($GLOBALS['during_post'])(); }
    return $GLOBALS['next_response'];
}

class ErrorVault_Security_Scanner {
    public static function api_base() { return 'https://portal.test/api/v1'; }
    public static function headers() { return array('X-API-Token' => 'token'); }
}

require __DIR__ . '/../includes/class-errorvault-change-reporter.php';

$passed = 0; $failed = 0;
function check($label, $ok) { global $passed, $failed; if ($ok) { $passed++; } else { $failed++; echo "FAIL: $label\n"; } }
function queue() { return get_option(ErrorVault_Change_Reporter::QUEUE_OPTION, array()); }
function reset_queue() { delete_option(ErrorVault_Change_Reporter::QUEUE_OPTION); $GLOBALS['scheduled'] = array(); $GLOBALS['posts'] = array(); }

// Baseline: WooCommerce 8.1 and a single-file plugin.
$GLOBALS['plugins'] = array(
    'woocommerce/woocommerce.php' => array('Name' => 'WooCommerce', 'Version' => '8.1'),
    'hello.php' => array('Name' => 'Hello Dolly', 'Version' => '1.7'),
);
ErrorVault_Change_Reporter::init();
check('versions remembered on first run', get_option(ErrorVault_Change_Reporter::KNOWN_OPTION)['plugins']['woocommerce']['version'] === '8.1');
check('single-file slug matches the scan', ErrorVault_Change_Reporter::plugin_slug('hello.php') === 'hello');

// Update WooCommerce, install Yoast.
$GLOBALS['plugins']['woocommerce/woocommerce.php']['Version'] = '8.2';
ErrorVault_Change_Reporter::after_upgrade(null, array('type' => 'plugin', 'action' => 'update', 'plugins' => array('woocommerce/woocommerce.php')));
$GLOBALS['plugins']['wordpress-seo/wp-seo.php'] = array('Name' => 'Yoast SEO', 'Version' => '22.0');
ErrorVault_Change_Reporter::after_upgrade(null, array('type' => 'plugin', 'action' => 'install', 'plugin' => 'wordpress-seo/wp-seo.php'));
$q = queue();
check('update queued with versions', $q[0]['kind'] === 'plugin_updated' && $q[0]['subject'] === 'woocommerce' && $q[0]['from_version'] === '8.1' && $q[0]['to_version'] === '8.2');
check('install queued', $q[1]['kind'] === 'plugin_installed' && $q[1]['subject'] === 'wordpress-seo' && !isset($q[1]['from_version']));
check('flush scheduled, not sent in the request', in_array(ErrorVault_Change_Reporter::FLUSH_HOOK, $GLOBALS['scheduled'], true) && empty($GLOBALS['posts']));

// Successful send clears the queue.
ErrorVault_Change_Reporter::flush();
check('sent to /changes', $GLOBALS['posts'][0]['url'] === 'https://portal.test/api/v1/changes' && count($GLOBALS['posts'][0]['body']['changes']) === 2);
check('queue cleared after success', queue() === array());

// Failure keeps the queue and retries within the hour.
reset_queue();
ErrorVault_Change_Reporter::plugin_deactivated('hello.php');
$GLOBALS['scheduled'] = array();
$GLOBALS['next_response'] = array('code' => 503);
ErrorVault_Change_Reporter::flush();
check('kept after a failed send', count(queue()) === 1 && queue()[0]['kind'] === 'plugin_deactivated');
check('retry scheduled', in_array(ErrorVault_Change_Reporter::FLUSH_HOOK, $GLOBALS['scheduled'], true));

// A 422 drops the batch (sending it again won't help).
$GLOBALS['next_response'] = array('code' => 422);
ErrorVault_Change_Reporter::flush();
check('dropped after a 422', queue() === array());

// Old entries are dropped; the queue is capped.
reset_queue();
update_option(ErrorVault_Change_Reporter::QUEUE_OPTION, array(array('kind' => 'plugin_updated', 'subject' => 'x', 'occurred_at' => gmdate('c', time() - 3 * DAY_IN_SECONDS))));
$GLOBALS['next_response'] = array('code' => 201);
ErrorVault_Change_Reporter::flush();
check('stale changes not sent', empty($GLOBALS['posts']) && queue() === array());
reset_queue();
for ($i = 0; $i < 60; $i++) { ErrorVault_Change_Reporter::queue('plugin_activated', 'p' . $i, 'P', null, '1'); }
check('queue capped at 50, newest kept', count(queue()) === 50 && queue()[49]['subject'] === 'p59');

// Core update and plugin deletion.
reset_queue();
ErrorVault_Change_Reporter::core_updated('6.7');
check('core update from the remembered version', queue()[0]['kind'] === 'core_updated' && queue()[0]['from_version'] === '6.6' && queue()[0]['to_version'] === '6.7');
unset($GLOBALS['plugins']['hello.php']);
ErrorVault_Change_Reporter::plugin_deleted('hello.php', true);
check('removal names the plugin', queue()[1]['kind'] === 'plugin_removed' && queue()[1]['name'] === 'Hello Dolly' && queue()[1]['from_version'] === '1.7');

// A change queued while a send is out isn't lost.
reset_queue();
ErrorVault_Change_Reporter::queue('plugin_activated', 'a', 'A', null, '1');
$GLOBALS['during_post'] = function () { ErrorVault_Change_Reporter::queue('plugin_activated', 'b', 'B', null, '1'); };
$GLOBALS['next_response'] = array('code' => 201);
ErrorVault_Change_Reporter::flush();
$GLOBALS['during_post'] = null;
check('a change queued during the send stays queued', count(queue()) === 1 && queue()[0]['subject'] === 'b');

// A failed send while another change is queued keeps both.
reset_queue();
ErrorVault_Change_Reporter::queue('plugin_activated', 'c', 'C', null, '1');
$GLOBALS['during_post'] = function () { ErrorVault_Change_Reporter::queue('plugin_activated', 'd', 'D', null, '1'); };
$GLOBALS['next_response'] = array('code' => 503);
ErrorVault_Change_Reporter::flush();
$GLOBALS['during_post'] = null;
check('failed send keeps the batch and the new change', array_column(queue(), 'subject') === array('c', 'd'));

// A full queue that gains a change during a successful send keeps the new one.
reset_queue();
for ($i = 0; $i < 50; $i++) { ErrorVault_Change_Reporter::queue('plugin_activated', 'f' . $i, 'F', null, '1'); }
$GLOBALS['during_post'] = function () { ErrorVault_Change_Reporter::queue('plugin_activated', 'late', 'L', null, '1'); };
$GLOBALS['next_response'] = array('code' => 201);
ErrorVault_Change_Reporter::flush();
$GLOBALS['during_post'] = null;
check('at capacity, the change queued during the send survives', array_column(queue(), 'subject') === array('late'));

// The id never goes to the portal.
reset_queue();
ErrorVault_Change_Reporter::queue('plugin_activated', 'e', 'E', null, '1');
ErrorVault_Change_Reporter::flush();
check('ids are not sent', !isset($GLOBALS['posts'][0]['body']['changes'][0]['id']));

// Without a token, a retry is scheduled; once a token exists, init() schedules a send.
reset_queue();
ErrorVault_Change_Reporter::queue('plugin_activated', 'g', 'G', null, '1');
$GLOBALS['options']['errorvault_settings'] = array();
$GLOBALS['scheduled'] = array();
ErrorVault_Change_Reporter::flush();
check('no token: kept and retried later', count(queue()) === 1 && in_array(ErrorVault_Change_Reporter::FLUSH_HOOK, $GLOBALS['scheduled'], true) && empty($GLOBALS['posts']));
$GLOBALS['options']['errorvault_settings'] = array('api_token' => 'token');
$GLOBALS['scheduled'] = array();
ErrorVault_Change_Reporter::init();
check('token saved: init schedules a send', in_array(ErrorVault_Change_Reporter::FLUSH_HOOK, $GLOBALS['scheduled'], true));

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed ? 1 : 0);
