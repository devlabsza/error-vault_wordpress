<?php
/** Standalone tests for request tracking, visitor IPs and the health report. */
define('ABSPATH', __DIR__ . '/');
define('DAY_IN_SECONDS', 86400);

$GLOBALS['ev_options'] = array();
$GLOBALS['ev_transients'] = array();
$GLOBALS['ev_filters'] = array();
$GLOBALS['ev_sent'] = array();
$GLOBALS['ev_is_admin'] = false;

function get_option($name, $default = false) { return array_key_exists($name, $GLOBALS['ev_options']) ? $GLOBALS['ev_options'][$name] : $default; }
function update_option($name, $value, $autoload = null) { $GLOBALS['ev_options'][$name] = $value; return true; }
function delete_option($name) { unset($GLOBALS['ev_options'][$name]); return true; }
function get_transient($name) { return isset($GLOBALS['ev_transients'][$name]) ? $GLOBALS['ev_transients'][$name] : false; }
function set_transient($name, $value, $ttl = 0) { $GLOBALS['ev_transients'][$name] = $value; return true; }
function apply_filters($name, $value) { return isset($GLOBALS['ev_filters'][$name]) ? call_user_func($GLOBALS['ev_filters'][$name], $value) : $value; }
function add_action($name, $callback, $priority = 10) { $GLOBALS['ev_actions'][$name][] = $callback; }
function wp_next_scheduled($hook) { return time() + 60; }
function wp_unschedule_event($t, $h) {}
function wp_schedule_event($t, $r, $h) {}
function wp_doing_ajax() { return false; }
function is_admin() { return $GLOBALS['ev_is_admin']; }
function current_time($type) { return gmdate('Y-m-d H:i:s'); }
function get_bloginfo($what) { return 'version' === $what ? '7.1.5' : 'Test'; }

class ErrorVault_API {
    public function send_health_alert($alert) { $GLOBALS['ev_sent'][] = $alert; return true; }
    public function send_health_report($data, $blocking = false) { $GLOBALS['ev_report'] = $data; return true; }
}

require __DIR__ . '/../includes/class-errorvault-traffic.php';
require __DIR__ . '/../includes/class-errorvault-health-monitor.php';

$checks = 0;
function check($condition, $message) {
    global $checks;
    $checks++;
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

// Keep the whole test inside one minute.
if (time() % 60 > 55) {
    sleep(61 - time() % 60);
}

$dir = sys_get_temp_dir() . '/ev-traffic-' . bin2hex(random_bytes(4));
mkdir($dir);
ErrorVault_Traffic::set_dir($dir);

function visit($uri, $ip, $ua = 'Mozilla/5.0', $extra = array()) {
    $_SERVER = array_merge(array(
        'REMOTE_ADDR' => $ip,
        'REQUEST_URI' => $uri,
        'REQUEST_METHOD' => 'GET',
        'HTTP_USER_AGENT' => $ua,
        'REQUEST_TIME_FLOAT' => microtime(true),
    ), $extra);
    ErrorVault_Traffic::start_request();
    ErrorVault_Traffic::finish_request();
}

try {
    /* ---------------- Visitor IP ---------------- */
    $ip = function ($server) { return ErrorVault_Traffic::client_ip($server); };

    check('203.0.113.9' === $ip(array('REMOTE_ADDR' => '203.0.113.9', 'HTTP_CF_CONNECTING_IP' => '1.2.3.4')), 'A forged CF-Connecting-IP from outside Cloudflare is ignored');
    check('1.2.3.4' === $ip(array('REMOTE_ADDR' => '172.70.1.1', 'HTTP_CF_CONNECTING_IP' => '1.2.3.4')), 'CF-Connecting-IP is used when the connection is from Cloudflare (172.64.0.0/13)');
    check('2001:db8::1' === $ip(array('REMOTE_ADDR' => '2a06:98c7::5', 'HTTP_CF_CONNECTING_IP' => '2001:db8::1')), 'Cloudflare IPv6 /29 range is recognised');
    check('203.0.113.9' === $ip(array('REMOTE_ADDR' => '203.0.113.9', 'HTTP_X_FORWARDED_FOR' => '9.9.9.9')), 'A forged X-Forwarded-For from a public address is ignored');
    check('8.8.8.8' === $ip(array('REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '6.6.6.6, 8.8.8.8')), 'Behind a local proxy, the hop it added (rightmost) wins over a forged leftmost entry');
    check('8.8.8.8' === $ip(array('REMOTE_ADDR' => '10.0.0.2', 'HTTP_X_FORWARDED_FOR' => '8.8.8.8, 10.0.0.7')), 'Private proxy hops are skipped');
    check('8.8.4.4' === $ip(array('REMOTE_ADDR' => '192.168.1.5', 'HTTP_X_REAL_IP' => '8.8.4.4')), 'X-Real-IP from a private proxy is used');
    check('' === $ip(array('REMOTE_ADDR' => 'nonsense')), 'No IP when REMOTE_ADDR is not an IP');
    check('203.0.113.9' === $ip(array('REMOTE_ADDR' => '203.0.113.9', 'HTTP_X_FORWARDED_FOR' => 'junk')), 'Junk forwarding headers fall back to REMOTE_ADDR');

    $GLOBALS['ev_filters']['errorvault_trusted_proxies'] = function () { return array('198.51.100.0/24'); };
    check('5.5.5.5' === $ip(array('REMOTE_ADDR' => '198.51.100.20', 'HTTP_X_FORWARDED_FOR' => '5.5.5.5')), 'A proxy added by filter is trusted');
    check('198.51.101.20' === $ip(array('REMOTE_ADDR' => '198.51.101.20', 'HTTP_X_FORWARDED_FOR' => '5.5.5.5')), 'Only the filtered range is trusted');
    unset($GLOBALS['ev_filters']['errorvault_trusted_proxies']);

    check(ErrorVault_Traffic::ip_in_ranges('104.23.255.255', array('104.16.0.0/13')), 'Last address of a /13 matches');
    check(!ErrorVault_Traffic::ip_in_ranges('104.24.0.0', array('104.16.0.0/13')), 'First address after a /13 does not match');
    check(!ErrorVault_Traffic::ip_in_ranges('::ffff:104.16.0.1', array('104.16.0.0/13')), 'IPv6 never matches an IPv4 range');
    check(ErrorVault_Traffic::ip_in_ranges('203.0.113.5', array('203.0.113.5')), 'A bare IP in the list matches itself');
    foreach (array('203.0.113.0/', '203.0.113.0/abc', '203.0.113.0/0', '203.0.113.0/-8', '203.0.113.0/33', '203.0.113.0/ 8x') as $bad) {
        check(!ErrorVault_Traffic::ip_in_ranges('8.8.8.8', array($bad)), "A malformed range ({$bad}) trusts nothing");
    }
    check(!ErrorVault_Traffic::ip_in_ranges('2001:db8::1', array('2001:db8::/129')), 'An IPv6 prefix over 128 is skipped');
    check(ErrorVault_Traffic::ip_in_ranges('203.0.113.77', array('203.0.113.0/abc', '203.0.113.0/24')), 'A valid range after a malformed one still matches');
    check(ErrorVault_Traffic::ip_in_ranges('203.0.113.77', array('203.0.113.0/ 24')), 'Spaces around the prefix are allowed');

    check('41.203.xxx.xxx' === ErrorVault_Traffic::mask_ip('41.203.18.14'), 'IPv4 is masked to two parts');
    check('2001:0db8:0000:0000:xxxx:xxxx' === ErrorVault_Traffic::mask_ip('2001:db8::1'), 'Compressed IPv6 is masked to four groups');

    $d = ErrorVault_Traffic::client_ip_details(array('REMOTE_ADDR' => '203.0.113.9', 'HTTP_X_FORWARDED_FOR' => '9.9.9.9'));
    check('remote_addr' === $d['source'] && true === $d['ignored_forwarding'], 'Untrusted forwarding headers are reported as ignored');
    $d = ErrorVault_Traffic::client_ip_details(array('REMOTE_ADDR' => '203.0.113.9'));
    check('remote_addr' === $d['source'] && false === $d['ignored_forwarding'], 'A direct visit has nothing ignored');
    $d = ErrorVault_Traffic::client_ip_details(array('REMOTE_ADDR' => '172.70.1.1', 'HTTP_CF_CONNECTING_IP' => '1.2.3.4'));
    check('cloudflare' === $d['source'], 'Cloudflare source is reported');
    // Cloudflare -> local nginx -> PHP: REMOTE_ADDR is local, our proxy's hop is Cloudflare.
    $d = ErrorVault_Traffic::client_ip_details(array('REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '1.2.3.4, 172.70.1.1', 'HTTP_CF_CONNECTING_IP' => '1.2.3.4'));
    check('1.2.3.4' === $d['ip'] && 'cloudflare' === $d['source'], 'Cloudflare behind a local proxy gives the visitor, not the edge');
    $d = ErrorVault_Traffic::client_ip_details(array('REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '5.6.7.8, 172.70.1.1'));
    check('5.6.7.8' === $d['ip'], 'Without CF-Connecting-IP the walk continues past the Cloudflare hop');
    // A visitor bypassing Cloudflare can't claim to be it: our proxy's hop is their own IP.
    $d = ErrorVault_Traffic::client_ip_details(array('REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '172.70.1.1, 9.9.9.9', 'HTTP_CF_CONNECTING_IP' => '1.1.1.1'));
    check('9.9.9.9' === $d['ip'] && 'proxy' === $d['source'], 'A forged Cloudflare hop and CF-Connecting-IP behind a real visitor IP are ignored');
    $d = ErrorVault_Traffic::client_ip_details(array('REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '8.8.8.8'));
    check('proxy' === $d['source'], 'Trusted proxy source is reported');

    /* ---------------- Paths and lines ---------------- */
    check('/?page&s' === ErrorVault_Traffic::path_of('/?s=secret+search&page=2'), 'Query values are dropped and keys sorted');
    check('/shop' === ErrorVault_Traffic::path_of('/shop'), 'Plain paths are unchanged');
    check('/?s' === ErrorVault_Traffic::path_of('?s=x'), 'An empty path becomes /');
    check('/?' === ErrorVault_Traffic::path_of('/?=secret_value') || '/' === ErrorVault_Traffic::path_of('/?=secret_value'), 'An empty key never records the value');
    check(false === strpos(ErrorVault_Traffic::path_of('/a?=secret_value&b=1'), 'secret'), 'An empty key among others never records the value');
    $line = ErrorVault_Traffic::detail_line(array('time' => 1, 'kind' => 'front', 'ip' => '1.1.1.1', 'method' => 'get', 'status' => 200, 'wall_ms' => 5, 'cpu_ms' => 3, 'path' => "/a\tb", 'ua' => "evil\nUA\tx"));
    check(10 === count(explode("\t", rtrim($line, "\n"))) && 1 === substr_count($line, "\n"), 'Tabs and newlines in fields cannot break the line format');

    /* ---------------- Counting and summaries ---------------- */
    $minute = ErrorVault_Traffic::minute();
    for ($i = 0; $i < 7; $i++) {
        visit('/?s=x' . $i, '203.0.113.9', 'python-requests/2.31');
    }
    visit('/about', '198.51.100.1');
    visit('/about', '198.51.100.2', '');
    $GLOBALS['ev_is_admin'] = true;
    visit('/wp-admin/index.php', '198.51.100.3');
    $GLOBALS['ev_is_admin'] = false;

    check(9 === ErrorVault_Traffic::count($minute), 'wp-admin visits are not counted towards the rate');
    $s = ErrorVault_Traffic::summarize(array($minute));
    check(9 === $s['requests'], 'Summary request total comes from the counter');
    check(10 === $s['detailed_requests'], 'wp-admin visits still get a detail line');
    check(4 === $s['unique_ips'], 'Unique IPs counted from detail lines');
    check('203.0.xxx.xxx' === $s['top_ips'][0]['ip'] && 7 === $s['top_ips'][0]['requests'], 'Top IP is the busiest, masked');
    check('/?s' === $s['top_paths'][0]['path'] && 7 === $s['top_paths'][0]['requests'], 'Search requests group under /?s');
    check(true === $s['top_user_agents'][0]['bot'], 'python-requests is flagged as a tool');
    $none = array_values(array_filter($s['top_user_agents'], function ($u) { return '(none)' === $u['user_agent']; }));
    check(1 === count($none) && true === $none[0]['bot'], 'An empty user agent is shown as (none) and flagged');
    check(1 === $s['kinds']['admin'] && 9 === $s['kinds']['front'], 'Visit kinds are counted');
    check(isset($s['php']['cpu_seconds_per_minute']), 'PHP time is summarised');
    check(10 === $s['ip_sources']['remote_addr'] && 0 === $s['ignored_forwarding_headers'], 'IP sources are counted');

    // A site behind an unknown proxy: forwarding headers ignored on every visit.
    $proxy_minute = $minute - 6;
    $lines = '';
    foreach (array('r!', 'r!', 'r!', 'c') as $src) {
        $lines .= ErrorVault_Traffic::detail_line(array('time' => 1, 'kind' => 'front', 'ip' => '203.0.113.50', 'method' => 'GET', 'status' => 200, 'wall_ms' => 10, 'cpu_ms' => 5, 'path' => '/', 'ua' => 'x', 'ip_source' => $src));
    }
    file_put_contents($dir . '/d-' . $proxy_minute, $lines);
    $p = ErrorVault_Traffic::summarize(array($proxy_minute));
    check(3 === $p['ignored_forwarding_headers'] && 1 === $p['ip_sources']['cloudflare'] && 3 === $p['ip_sources']['remote_addr'], 'Ignored forwarding headers are counted');
    @unlink($dir . '/d-' . $proxy_minute);

    // Lines stop past the cap; the count goes on.
    file_put_contents($dir . '/c-' . ($minute - 3), str_repeat('.', ErrorVault_Traffic::MAX_DETAIL_LINES + 5));
    $capped = ErrorVault_Traffic::summarize(array($minute - 3));
    check($capped['sampled'] && ErrorVault_Traffic::MAX_DETAIL_LINES + 5 === $capped['requests'], 'A busy minute is marked sampled');

    $last = ErrorVault_Traffic::last_minutes(5);
    check(5 === count($last) && $last[4] === $minute - 1 && $last[0] === $minute - 5, 'Last complete minutes, oldest first');

    // Clean-up removes old minute files only.
    touch($dir . '/c-' . ($minute - 40));
    touch($dir . '/d-' . ($minute - 40));
    ErrorVault_Traffic::cleanup($minute);
    check(!file_exists($dir . '/c-' . ($minute - 40)) && !file_exists($dir . '/d-' . ($minute - 40)), 'Old minute files are removed');
    check(file_exists($dir . '/c-' . $minute), 'Current minute file is kept');

    // State files.
    check(array() === ErrorVault_Traffic::read_state('alerts'), 'Missing state reads as empty');
    ErrorVault_Traffic::write_state('alerts', array('cpu_overload' => 123));
    check(array('cpu_overload' => 123) === ErrorVault_Traffic::read_state('alerts'), 'State round-trips');
    check(array() === glob($dir . '/*.tmp'), 'State is written via a temp file that is renamed into place');
    @unlink($dir . '/state-alerts.json');

    /* ---------------- Health monitor ---------------- */
    $GLOBALS['ev_options']['errorvault_settings'] = array(
        'health_monitoring_enabled' => true,
        'api_token' => 'x',
        'cpu_load_threshold' => 0.0,      // force the CPU condition
        'memory_threshold' => 1000,       // never
        'request_rate_threshold' => 5,
    );
    $GLOBALS['ev_options']['errorvault_cpu_cores'] = array('cores' => 2, 'at' => time());
    $monitor = new ErrorVault_Health_Monitor();

    $monitor->run_health_checks();
    $types = array_column($GLOBALS['ev_sent'], 'type');
    check(in_array('cpu_overload', $types, true) && in_array('high_request_rate', $types, true), 'CPU and request-rate alerts are sent');
    $cpu = $GLOBALS['ev_sent'][array_search('cpu_overload', $types, true)];
    check('server' === $cpu['data']['scope'] && false !== strpos($cpu['message'], 'whole server'), 'The CPU alert says it measures the whole server');
    check(array_key_exists('site_share_percent', $cpu['data']), 'The CPU alert carries the site share');
    $rate = $GLOBALS['ev_sent'][array_search('high_request_rate', $types, true)];
    check(9 === $rate['data']['requests_per_minute'] && '203.0.xxx.xxx' === $rate['data']['top_ips'][0]['ip'], 'Rate alert has the count and top IPs');
    check(!empty($rate['data']['top_user_agents']), 'Rate alert has user agents');
    check(100 === $rate['data']['detail_coverage_percent'] && false === $rate['data']['potential_ddos'], 'Full coverage, below the DDoS level');

    // Many visits still running (counted, no detail line yet): a thin sample
    // must not be reported as a DDoS from a handful of IPs.
    file_put_contents($dir . '/c-' . $minute, str_repeat('.', 40), FILE_APPEND);
    @unlink($dir . '/state-alerts.json');
    $GLOBALS['ev_sent'] = array();
    $monitor->run_health_checks();
    $types = array_column($GLOBALS['ev_sent'], 'type');
    $thin = $GLOBALS['ev_sent'][array_search('high_request_rate', $types, true)];
    check(49 === $thin['data']['requests_per_minute'] && $thin['data']['detail_coverage_percent'] < 30, 'Coverage reflects visits without details yet');
    check(false === $thin['data']['potential_ddos'], 'No DDoS verdict from a thin sample');
    check('critical' === $thin['severity'], 'Severity still follows the count');

    $GLOBALS['ev_sent'] = array();
    $monitor->run_health_checks();
    check(array() === $GLOBALS['ev_sent'], 'Cooldown stops a repeat alert');
    check(is_file($dir . '/state-alerts.json') && array() === $GLOBALS['ev_transients'], 'Cooldowns live in the traffic folder, not transients');

    $status = $monitor->get_current_health_status();
    check('files' === $status['traffic']['tracking'], 'Report says how traffic is tracked');
    foreach (array('requests_per_minute', 'unique_ips', 'peak_per_minute', 'top_ips', 'top_user_agents', 'top_paths', 'status_codes', 'php') as $key) {
        check(array_key_exists($key, $status['traffic']), "Report traffic has $key");
    }
    check('server' === $status['cpu']['scope'] && array_key_exists('site_cpu_seconds_per_minute', $status['cpu']), 'Report CPU is labelled and has site CPU');
    check(in_array($status['status'], array('healthy', 'warning', 'critical'), true), 'Report status stays valid for the portal');
    check(strlen(json_encode($status)) < 20000, 'Report stays small');

    // Cached core count is used (no detection) while fresh.
    check(2 === $status['cpu']['cores'], 'Core count comes from the cached option');
    check(true === $status['cpu']['cores_known'] && is_float($status['cpu']['load_percent']), 'Known cores give a load percentage');

    // Core count unknown (shared host hiding /proc, no shell_exec): no CPU
    // alert at all, whatever the load, and the report says so instead of
    // dividing by a guessed single core.
    $GLOBALS['ev_options']['errorvault_cpu_cores'] = array('cores' => 0, 'at' => time());
    @unlink($dir . '/state-alerts.json');
    $GLOBALS['ev_sent'] = array();
    $unknown = new ErrorVault_Health_Monitor(); // threshold 0.0 still forces any known-core load over the line
    $unknown->run_health_checks();
    check(!in_array('cpu_overload', array_column($GLOBALS['ev_sent'], 'type'), true), 'No CPU alert when the core count is unknown');
    check(in_array('high_request_rate', array_column($GLOBALS['ev_sent'], 'type'), true), 'Other alerts still go out when cores are unknown');
    $status = $unknown->get_current_health_status();
    check(null === $status['cpu']['cores'] && false === $status['cpu']['cores_known'] && null === $status['cpu']['load_percent'], 'Report gives no cores or load percentage when unknown');
    check(array('cores' => 0) === array_intersect_key($GLOBALS['ev_options']['errorvault_cpu_cores'], array('cores' => 1)), 'A cached unknown is reused, not re-detected on every visit');

    // Overall status leaves load out when cores are unknown.
    $overall = new ReflectionMethod('ErrorVault_Health_Monitor', 'calculate_overall_status');
    $overall->setAccessible(true);
    check('healthy' === $overall->invoke($unknown, array(50.0, 50.0, 50.0), 1, 100, 0), 'Unknown cores: a high server load alone is not a warning');
    check('critical' === $overall->invoke($monitor, array(50.0, 50.0, 50.0), 1, 100, 0), 'Known cores: the same load is still critical');

    // CPU lists from /sys/devices/system/cpu/online.
    $list = new ReflectionMethod('ErrorVault_Health_Monitor', 'count_cpu_list');
    $list->setAccessible(true);
    check(32 === $list->invoke($monitor, '0-31') && 6 === $list->invoke($monitor, '0,2-5,8') && 1 === $list->invoke($monitor, '0') && 0 === $list->invoke($monitor, ''), 'CPU lists are counted');

    // A stale cache is detected again; detection never invents a single core.
    $GLOBALS['ev_options']['errorvault_cpu_cores'] = array('cores' => 0, 'at' => time() - 2 * DAY_IN_SECONDS);
    $fresh = new ErrorVault_Health_Monitor();
    $status = $fresh->get_current_health_status();
    check($GLOBALS['ev_options']['errorvault_cpu_cores']['at'] > time() - 60, 'A day-old core count is detected again');
    $detected = $GLOBALS['ev_options']['errorvault_cpu_cores']['cores'];
    check(is_int($detected) && $detected >= 0, 'Detection returns a count or 0');
    $GLOBALS['ev_options']['errorvault_cpu_cores'] = array('cores' => 2, 'at' => time());

    // The alert lock: a second holder is turned away instead of racing.
    $inner = 'not run';
    $outer = ErrorVault_Traffic::with_lock('alerts', function () use (&$inner) {
        $inner = ErrorVault_Traffic::with_lock('alerts', function () { return 'ran'; });
        return 'outer';
    });
    check('outer' === $outer && null === $inner, 'A held alert lock turns a second request away');
    check('again' === ErrorVault_Traffic::with_lock('alerts', function () { return 'again'; }), 'The lock is released afterwards');

    // A recent failure to create the folder is not retried on every visit.
    ErrorVault_Traffic::set_dir(null);
    $GLOBALS['ev_options']['errorvault_traffic_dir'] = 'unavailable:' . time();
    check(!ErrorVault_Traffic::available(), 'A recent folder failure is remembered');
    ErrorVault_Traffic::set_dir(null);
    $GLOBALS['ev_options']['errorvault_traffic_dir'] = 'unavailable:' . (time() - 7200);
    ErrorVault_Traffic::available(); // retries; no helper class here, so it can't create one
    ErrorVault_Traffic::set_dir(null);
    $GLOBALS['ev_options']['errorvault_traffic_dir'] = $dir;
    check(ErrorVault_Traffic::available(), 'A saved folder path is used');

    // Without a usable folder nothing breaks.
    ErrorVault_Traffic::set_dir(false);
    check(0 === ErrorVault_Traffic::count($minute), 'No folder: count is 0');
    visit('/x', '1.1.1.1');
    $GLOBALS['ev_sent'] = array();
    $GLOBALS['ev_options']['errorvault_settings']['request_rate_threshold'] = 1000;
    $monitor2 = new ErrorVault_Health_Monitor();
    $monitor2->run_health_checks();
    check(isset($GLOBALS['ev_transients']['errorvault_last_health_alert']), 'No folder: cooldowns fall back to a transient');
    $status = $monitor2->get_current_health_status();
    check('unavailable' === $status['traffic']['tracking'] && 0 === $status['traffic']['requests'], 'No folder: report says tracking is unavailable');
    check(null === $status['cpu']['site_cpu_seconds_per_minute'] && null === $status['cpu']['site_share_percent'], 'No folder: this site\'s CPU share is unknown, not 0');
} catch (Throwable $e) {
    fwrite(STDERR, 'FAIL: ' . $e->getMessage() . "\n" . $e->getTraceAsString() . "\n");
    exit(1);
} finally {
    array_map('unlink', glob($dir . '/*') ?: array());
    @rmdir($dir);
}

echo "traffic-test: $checks checks passed\n";
