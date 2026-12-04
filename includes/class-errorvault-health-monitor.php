<?php
/**
 * Health Monitor class for Error-Vault
 * Monitors server health and detects potential issues like DDoS, CPU overload, memory pressure
 *
 * Visits are counted by ErrorVault_Traffic (files, not the database). The CPU
 * figure is the server's load average, which on shared hosting includes every
 * other site on the machine, so reports and alerts also give this site's own
 * PHP CPU time and its estimated share of that load.
 */

if (!defined('ABSPATH')) {
    exit;
}

class ErrorVault_Health_Monitor {

    /**
     * Settings
     */
    private $settings;

    /**
     * API instance
     */
    private $api;

    /** Core count for this request; 0 = couldn't be read. */
    private $cpu_cores = null;

    /** Fallback cooldown store when the traffic folder isn't available. */
    const LAST_ALERT_KEY = 'errorvault_last_health_alert';

    /** Autoloaded option caching the core count for a day. */
    const CPU_CORES_OPTION = 'errorvault_cpu_cores';

    /** Minutes covered by the 5-minute report's traffic summary. */
    const REPORT_MINUTES = 5;

    /**
     * Constructor
     */
    public function __construct() {
        $this->settings = get_option('errorvault_settings', array());
        $this->api = new ErrorVault_API();

        // Register cron action handler (even if disabled, so scheduled events can be processed)
        add_action('errorvault_health_check_cron', array($this, 'send_periodic_health_report'));

        // AJAX handlers (always register)
        add_action('wp_ajax_errorvault_test_health', array($this, 'ajax_test_health_report'));
        add_action('wp_ajax_errorvault_test_connection', array($this, 'ajax_test_connection'));

        // Only run monitoring if health monitoring is enabled
        if (!$this->is_enabled()) {
            // Clear scheduled cron if disabled
            $timestamp = wp_next_scheduled('errorvault_health_check_cron');
            if ($timestamp) {
                wp_unschedule_event($timestamp, 'errorvault_health_check_cron');
            }
            return;
        }

        // Track every request
        add_action('init', array($this, 'track_request'), 1);

        // Run health checks
        add_action('init', array($this, 'run_health_checks'), 5);

        // Schedule periodic health report (every 5 minutes)
        if (!wp_next_scheduled('errorvault_health_check_cron')) {
            wp_schedule_event(time(), 'five_minutes', 'errorvault_health_check_cron');
        }
    }

    /**
     * Check if health monitoring is enabled
     */
    public function is_enabled() {
        return !empty($this->settings['health_monitoring_enabled'])
            && !empty($this->settings['api_token']);
    }


    /**
     * Track incoming request
     */
    public function track_request() {
        ErrorVault_Traffic::start_request();

        // Track request start time for response time calculation
        if (!defined('ERRORVAULT_REQUEST_START')) {
            define('ERRORVAULT_REQUEST_START', microtime(true));
        }
    }

    /**
     * Run health checks on each request.
     *
     * The checks themselves are cheap (load average, memory, two file sizes).
     * The cooldown is read only when a threshold is crossed, and the details
     * (top IPs, paths, this site's CPU share) are worked out only for an alert
     * that is actually about to be sent.
     */
    public function run_health_checks() {
        $due = array();

        $cpu = $this->cpu_condition();
        if ($cpu) {
            $due['cpu_overload'] = $cpu;
        }

        $memory_alert = $this->check_memory_usage();
        if ($memory_alert) {
            $due['memory_pressure'] = $memory_alert;
        }

        $rate = $this->rate_condition();
        if ($rate) {
            $due[$rate['type']] = $rate;
        }

        if (empty($due)) {
            return;
        }

        // Check and claim the cooldowns under a lock, so simultaneous visits
        // during a flood can't both pass, or overwrite each other's claims.
        // A visit that finds the lock taken leaves alerting to the one holding it.
        $cooldown = isset($this->settings['alert_cooldown']) ? (int) $this->settings['alert_cooldown'] : 300;
        $due = ErrorVault_Traffic::with_lock('alerts', function () use ($due, $cooldown) {
            $last = $this->read_cooldowns();
            $now = time();

            foreach (array_keys($due) as $type) {
                if (isset($last[$type]) && ($now - $last[$type]) < $cooldown) {
                    unset($due[$type]);
                } else {
                    $last[$type] = $now;
                }
            }

            // Claim the cooldown before the slower work of building the alerts.
            if (!empty($due)) {
                $this->write_cooldowns($last);
            }

            return $due;
        });

        if (empty($due)) {
            return;
        }

        foreach ($due as $type => $condition) {
            $alert = $this->build_alert($type, $condition);
            if ($alert) {
                $this->api->send_health_alert($alert);
            }
        }
    }

    /**
     * Is the server's load over the threshold? Returns the raw figures or null.
     */
    private function cpu_condition() {
        if (!function_exists('sys_getloadavg')) {
            return null;
        }

        $load = sys_getloadavg();
        if ($load === false) {
            return null;
        }

        $cpu_cores = $this->get_cpu_cores();
        if ($cpu_cores < 1) {
            // Core count unknown (shared hosts often hide /proc and turn off
            // shell_exec). The server's load can't be compared with its
            // capacity, so there's nothing to alert on. Dividing by a guessed
            // single core made every busy shared server look overloaded.
            return null;
        }

        $threshold = isset($this->settings['cpu_load_threshold'])
            ? (float) $this->settings['cpu_load_threshold']
            : 2.0; // Default: alert when load > 2x cores

        $load_ratio = $load[0] / $cpu_cores;

        if ($load_ratio < $threshold) {
            return null;
        }

        return array(
            'load' => $load,
            'cores' => $cpu_cores,
            'ratio' => $load_ratio,
            'threshold' => $threshold,
        );
    }

    /**
     * Is the request rate over the threshold, or a sudden spike? Uses only the
     * visit counts of this minute and the last.
     */
    private function rate_condition() {
        $current_count = ErrorVault_Traffic::count(ErrorVault_Traffic::minute());
        $prev_count = ErrorVault_Traffic::count(ErrorVault_Traffic::minute(-1));

        $rate_threshold = isset($this->settings['request_rate_threshold'])
            ? (int) $this->settings['request_rate_threshold']
            : 100; // Default: 100 requests per minute

        $spike_threshold = isset($this->settings['request_spike_threshold'])
            ? (float) $this->settings['request_spike_threshold']
            : 3.0; // Default: 3x normal rate

        if ($current_count >= $rate_threshold) {
            return array('type' => 'high_request_rate', 'current' => $current_count, 'previous' => $prev_count, 'threshold' => $rate_threshold);
        }

        if ($prev_count > 10 && $current_count >= ($prev_count * $spike_threshold)) {
            return array('type' => 'traffic_spike', 'current' => $current_count, 'previous' => $prev_count, 'threshold' => $rate_threshold);
        }

        return null;
    }

    /**
     * Turn a crossed threshold into the alert sent to Error-Vault.
     */
    private function build_alert($type, array $c) {
        if ('memory_pressure' === $type) {
            return $c;
        }

        if ('cpu_overload' === $type) {
            $load = $c['load'];
            $site = ErrorVault_Traffic::summarize(ErrorVault_Traffic::last_minutes(self::REPORT_MINUTES), 5);
            // Without traffic tracking, this site's PHP time isn't measured.
            $site_cpu = ErrorVault_Traffic::available() ? $site['php']['cpu_seconds_per_minute'] : null;
            $share = null === $site_cpu ? null : $this->site_share_percent($site_cpu, $load[1]);

            return array(
                'type' => 'cpu_overload',
                'severity' => $c['ratio'] >= ($c['threshold'] * 1.5) ? 'critical' : 'warning',
                'message' => sprintf(
                    'Server load average is %.2f on %d CPU core%s (%.0f%% of capacity). This is the whole server; on shared hosting it includes other sites.%s',
                    $load[0],
                    $c['cores'],
                    1 === $c['cores'] ? '' : 's',
                    $c['ratio'] * 100,
                    null === $site_cpu ? '' : sprintf(
                        ' This site used %s CPU-seconds a minute over the last %d minutes%s.',
                        $this->format_number($site_cpu),
                        self::REPORT_MINUTES,
                        null === $share ? '' : sprintf(', about %s%% of that load', $this->format_number($share))
                    )
                ),
                'data' => array(
                    'scope' => 'server',
                    'load_1min' => $load[0],
                    'load_5min' => $load[1],
                    'load_15min' => $load[2],
                    'cpu_cores' => $c['cores'],
                    'load_ratio' => round($c['ratio'], 2),
                    'threshold' => $c['threshold'],
                    'site_cpu_seconds_per_minute' => $site_cpu,
                    'site_share_percent' => $share,
                    'requests_per_minute' => $site['requests_per_minute'],
                    'top_ips' => $site['top_ips'],
                    'top_paths' => $site['top_paths'],
                ),
            );
        }

        // high_request_rate / traffic_spike. Detail lines are written when a
        // visit finishes, so this minute alone misses visits still running;
        // the previous minute is included, and the share of visits with
        // details is reported so a thin sample isn't taken as a few IPs.
        $now = ErrorVault_Traffic::summarize(array(ErrorVault_Traffic::minute(-1), ErrorVault_Traffic::minute()), 10);
        $unique_ips = $now['unique_ips'];
        $coverage = $now['requests'] > 0 ? min(1, $now['detailed_requests'] / $now['requests']) : 0;
        $top_urls = array();
        foreach ($now['top_paths'] as $p) {
            $top_urls[] = array('url' => $p['path'], 'requests' => $p['requests']);
        }

        if ('high_request_rate' === $type) {
            return array(
                'type' => 'high_request_rate',
                'severity' => $c['current'] >= ($c['threshold'] * 2) ? 'critical' : 'warning',
                'message' => sprintf(
                    'High request rate detected: %d requests/min (%d unique IPs over the last 2 minutes)',
                    $c['current'],
                    $unique_ips
                ),
                'data' => array(
                    'requests_per_minute' => $c['current'],
                    'unique_ips' => $unique_ips,
                    'top_ips' => array_slice($now['top_ips'], 0, 5),
                    'top_urls' => $top_urls,
                    'top_user_agents' => array_slice($now['top_user_agents'], 0, 5),
                    'threshold' => $c['threshold'],
                    'potential_ddos' => $coverage >= 0.8 && $unique_ips < 10 && $c['current'] > $c['threshold'] * 2,
                    'detail_coverage_percent' => (int) round($coverage * 100),
                    'ignored_forwarding_headers' => $now['ignored_forwarding_headers'],
                ),
            );
        }

        return array(
            'type' => 'traffic_spike',
            'severity' => 'warning',
            'message' => sprintf(
                'Traffic spike detected: %d requests (%.1fx increase)',
                $c['current'],
                $c['current'] / $c['previous']
            ),
            'data' => array(
                'current_rate' => $c['current'],
                'previous_rate' => $c['previous'],
                'increase_factor' => round($c['current'] / $c['previous'], 1),
                'unique_ips' => $unique_ips,
                'top_ips' => array_slice($now['top_ips'], 0, 5),
                'top_urls' => $top_urls,
                'top_user_agents' => array_slice($now['top_user_agents'], 0, 5),
                'detail_coverage_percent' => (int) round($coverage * 100),
            ),
        );
    }

    /**
     * This site's share of the server's load, as a percentage. A load average
     * of L means roughly L processes wanting a CPU, i.e. about L*60
     * CPU-seconds of demand a minute. Rough (load also counts processes waiting
     * on disk), so it's labelled an estimate wherever it is shown.
     */
    private function site_share_percent($site_cpu_per_minute, $load_5min) {
        if ($load_5min <= 0) {
            return null;
        }
        return round(min(100, ($site_cpu_per_minute / ($load_5min * 60)) * 100), 1);
    }

    private function format_number($n) {
        return $n >= 10 ? (string) round($n) : (string) round($n, 1);
    }

    /** Last alert time per type: from the traffic folder, else a transient. */
    private function read_cooldowns() {
        $state = ErrorVault_Traffic::read_state('alerts');
        if (null === $state) {
            $state = get_transient(self::LAST_ALERT_KEY);
        }
        return is_array($state) ? $state : array();
    }

    private function write_cooldowns(array $last) {
        if (!ErrorVault_Traffic::write_state('alerts', $last)) {
            set_transient(self::LAST_ALERT_KEY, $last, 3600);
        }
    }

    /**
     * Check memory usage
     */
    private function check_memory_usage() {
        $memory_usage = memory_get_usage(true);
        $memory_limit = $this->get_memory_limit_bytes();

        if ($memory_limit <= 0) {
            return null; // Unlimited memory
        }

        $threshold = isset($this->settings['memory_threshold'])
            ? (int) $this->settings['memory_threshold']
            : 80; // Default: 80%

        $usage_percent = ($memory_usage / $memory_limit) * 100;

        if ($usage_percent >= $threshold) {
            return array(
                'type' => 'memory_pressure',
                'severity' => $usage_percent >= 95 ? 'critical' : 'warning',
                'message' => sprintf(
                    'High memory usage: %s of %s (%.1f%%)',
                    $this->format_bytes($memory_usage),
                    $this->format_bytes($memory_limit),
                    $usage_percent
                ),
                'data' => array(
                    'usage' => $memory_usage,
                    'usage_formatted' => $this->format_bytes($memory_usage),
                    'limit' => $memory_limit,
                    'limit_formatted' => $this->format_bytes($memory_limit),
                    'usage_percent' => round($usage_percent, 1),
                    'threshold' => $threshold,
                ),
            );
        }

        return null;
    }

    /**
     * Send periodic health report (even when everything is OK)
     */
    public function send_periodic_health_report() {
        if (!$this->is_enabled()) {
            return;
        }

        ErrorVault_Traffic::cleanup(ErrorVault_Traffic::minute());
        $health_data = $this->get_current_health_status();
        $this->api->send_health_report($health_data);
    }

    /**
     * Get current health status
     */
    public function get_current_health_status() {
        // CPU info
        $load = function_exists('sys_getloadavg') ? sys_getloadavg() : array(0, 0, 0);
        if (!is_array($load)) {
            $load = array(0, 0, 0);
        }
        $cpu_cores = $this->get_cpu_cores();

        // Memory info
        $memory_usage = memory_get_usage(true);
        $memory_peak = memory_get_peak_usage(true);
        $memory_limit = $this->get_memory_limit_bytes();

        // Traffic over the last few complete minutes
        $tracking = ErrorVault_Traffic::available();
        $traffic = ErrorVault_Traffic::summarize(ErrorVault_Traffic::last_minutes(self::REPORT_MINUTES), 10);
        $traffic['tracking'] = $tracking ? 'files' : 'unavailable';
        // Without tracking, PHP time isn't measured: unknown, not zero.
        $site_cpu = $tracking ? $traffic['php']['cpu_seconds_per_minute'] : null;

        // Disk info
        $disk_free = function_exists('disk_free_space') ? @disk_free_space(ABSPATH) : 0;
        $disk_total = function_exists('disk_total_space') ? @disk_total_space(ABSPATH) : 0;

        return array(
            'timestamp' => current_time('mysql'),
            'cpu' => array(
                'scope' => 'server',
                'load_1min' => $load[0] ?? 0,
                'load_5min' => $load[1] ?? 0,
                'load_15min' => $load[2] ?? 0,
                // null when the core count couldn't be read: the load can't
                // be given as a share of capacity then.
                'cores' => $cpu_cores > 0 ? $cpu_cores : null,
                'cores_known' => $cpu_cores > 0,
                'load_percent' => $cpu_cores > 0 ? round(($load[0] / $cpu_cores) * 100, 1) : null,
                'site_cpu_seconds_per_minute' => $site_cpu,
                'site_share_percent' => null === $site_cpu ? null : $this->site_share_percent($site_cpu, $load[1] ?? 0),
            ),
            'memory' => array(
                'usage' => $memory_usage,
                'usage_formatted' => $this->format_bytes($memory_usage),
                'peak' => $memory_peak,
                'peak_formatted' => $this->format_bytes($memory_peak),
                'limit' => $memory_limit,
                'limit_formatted' => $this->format_bytes($memory_limit),
                'usage_percent' => $memory_limit > 0 ? round(($memory_usage / $memory_limit) * 100, 1) : 0,
            ),
            'disk' => array(
                'free' => $disk_free,
                'free_formatted' => $this->format_bytes($disk_free),
                'total' => $disk_total,
                'total_formatted' => $this->format_bytes($disk_total),
                'used_percent' => $disk_total > 0 ? round((($disk_total - $disk_free) / $disk_total) * 100, 1) : 0,
            ),
            'traffic' => $traffic,
            'wordpress' => array(
                'version' => get_bloginfo('version'),
                'php_version' => PHP_VERSION,
                'active_plugins' => count(get_option('active_plugins', array())),
            ),
            'status' => $this->calculate_overall_status($load, $memory_usage, $memory_limit, $traffic['peak_per_minute']),
        );
    }

    /**
     * Calculate overall health status
     */
    private function calculate_overall_status($load, $memory_usage, $memory_limit, $request_count) {
        $cpu_cores = $this->get_cpu_cores();
        // Unknown core count: leave load out rather than guess one core.
        $load_ratio = $cpu_cores > 0 ? $load[0] / $cpu_cores : 0;
        $memory_percent = $memory_limit > 0 ? ($memory_usage / $memory_limit) * 100 : 0;

        $rate_threshold = isset($this->settings['request_rate_threshold'])
            ? (int) $this->settings['request_rate_threshold']
            : 100;

        // Critical conditions
        if ($load_ratio >= 3 || $memory_percent >= 95 || $request_count >= ($rate_threshold * 3)) {
            return 'critical';
        }

        // Warning conditions
        if ($load_ratio >= 2 || $memory_percent >= 80 || $request_count >= $rate_threshold) {
            return 'warning';
        }

        return 'healthy';
    }

    /**
     * Number of CPU cores, cached for a day in an autoloaded option. Reading it
     * on every visit cost a /proc/cpuinfo read, or a shell_exec('nproc') on
     * hosts whose open_basedir hides /proc.
     */
    private function get_cpu_cores() {
        if ($this->cpu_cores !== null) {
            return $this->cpu_cores;
        }
        $this->cpu_cores = $this->read_cpu_cores();
        return $this->cpu_cores;
    }

    private function read_cpu_cores() {
        // 0 means "couldn't be read" and is cached too, so a host that hides
        // the count isn't probed (shell_exec and all) on every visit.
        $cached = get_option(self::CPU_CORES_OPTION);
        if (is_array($cached) && isset($cached['cores'], $cached['at']) && is_numeric($cached['cores']) && $cached['at'] > time() - DAY_IN_SECONDS) {
            return (int) $cached['cores'];
        }

        $cores = $this->detect_cpu_cores();
        update_option(self::CPU_CORES_OPTION, array('cores' => $cores, 'at' => time()), true);
        return $cores;
    }

    /** Number of cores, or 0 when no method could read it. */
    private function detect_cpu_cores() {
        // Try /proc/cpuinfo (Linux)
        if (@is_file('/proc/cpuinfo')) {
            $cpuinfo = @file_get_contents('/proc/cpuinfo');
            if ($cpuinfo !== false) {
                preg_match_all('/^processor/m', $cpuinfo, $matches);
                $count = count($matches[0]);
                if ($count > 0) {
                    return $count;
                }
            }
        }

        // Try /sys (Linux): "0-31" or "0,2-5"
        if (@is_file('/sys/devices/system/cpu/online')) {
            $online = @file_get_contents('/sys/devices/system/cpu/online');
            $count = $online !== false ? $this->count_cpu_list(trim($online)) : 0;
            if ($count > 0) {
                return $count;
            }
        }

        // Try nproc command
        if (function_exists('shell_exec')) {
            $nproc = @shell_exec('nproc 2>/dev/null');
            if ($nproc !== null && is_numeric(trim($nproc)) && (int) trim($nproc) > 0) {
                return (int) trim($nproc);
            }
        }

        // Try sysctl (macOS)
        if (function_exists('shell_exec')) {
            $sysctl = @shell_exec('sysctl -n hw.ncpu 2>/dev/null');
            if ($sysctl !== null && is_numeric(trim($sysctl)) && (int) trim($sysctl) > 0) {
                return (int) trim($sysctl);
            }
        }

        // Windows
        $env = (int) getenv('NUMBER_OF_PROCESSORS');
        if ($env > 0) {
            return $env;
        }

        return 0; // Unknown. Not 1: see cpu_condition().
    }

    /** Counts a Linux CPU list such as "0-3,8,10-11". */
    private function count_cpu_list($list) {
        $count = 0;
        foreach (explode(',', $list) as $part) {
            if (preg_match('/^(\d+)-(\d+)$/', $part, $m)) {
                $count += max(0, (int) $m[2] - (int) $m[1] + 1);
            } elseif (preg_match('/^\d+$/', $part)) {
                $count++;
            }
        }
        return $count;
    }


    /**
     * Get memory limit in bytes
     */
    private function get_memory_limit_bytes() {
        $limit = ini_get('memory_limit');

        if ($limit === '-1') {
            return 0; // Unlimited
        }

        $value = (int) $limit;
        $unit = strtolower(substr($limit, -1));

        switch ($unit) {
            case 'g':
                $value *= 1024;
            case 'm':
                $value *= 1024;
            case 'k':
                $value *= 1024;
        }

        return $value;
    }

    /**
     * Format bytes to human readable
     */
    private function format_bytes($bytes, $precision = 2) {
        $units = array('B', 'KB', 'MB', 'GB', 'TB');

        $bytes = max($bytes, 0);
        $pow = floor(($bytes ? log($bytes) : 0) / log(1024));
        $pow = min($pow, count($units) - 1);

        $bytes /= pow(1024, $pow);

        return round($bytes, $precision) . ' ' . $units[$pow];
    }

    /**
     * AJAX handler for connection test
     */
    public function ajax_test_connection() {
        check_ajax_referer('errorvault_admin', 'nonce');

        if (!current_user_can('manage_options')) {
            wp_send_json_error('Unauthorized');
        }

        // Refresh settings
        $this->settings = get_option('errorvault_settings', array());

        if (empty($this->settings['api_token'])) {
            wp_send_json_error('API token is required.');
        }

        // Test ping
        $ping_result = $this->api->send_ping();

        if ($ping_result) {
            wp_send_json_success(array(
                'message' => 'Connection successful! Your site is communicating with Error-Vault.',
                'timestamp' => current_time('mysql'),
            ));
        } else {
            $failures = $this->api->get_connection_failures();
            $last_failure = !empty($failures) ? end($failures) : null;
            
            wp_send_json_error(array(
                'message' => 'Connection failed. Please check your API endpoint and token.',
                'last_error' => $last_failure ? $last_failure['message'] : 'Unknown error',
            ));
        }
    }

    /**
     * AJAX handler for test health report
     */
    public function ajax_test_health_report() {
        check_ajax_referer('errorvault_admin', 'nonce');

        if (!current_user_can('manage_options')) {
            wp_send_json_error('Unauthorized');
        }

        // Refresh settings
        $this->settings = get_option('errorvault_settings', array());

        // Check if enabled
        if (empty($this->settings['health_monitoring_enabled'])) {
            wp_send_json_error('Health monitoring is not enabled. Please enable it and save settings first.');
        }

        if (empty($this->settings['api_token'])) {
            wp_send_json_error('API token is required.');
        }

        // Get health data
        $health_data = $this->get_current_health_status();

        // Send health report (with blocking=true for testing to get actual response)
        $result = $this->api->send_health_report($health_data, true);

        if ($result) {
            wp_send_json_success(array(
                'message' => 'Health report sent successfully!',
                'data' => $health_data,
            ));
        } else {
            wp_send_json_error('Failed to send health report. Check your API endpoint and token. Make sure the portal has the health tables migrated.');
        }
    }

    /**
     * Get diagnostics information
     */
    public function get_diagnostics() {
        $health_cron = wp_next_scheduled('errorvault_health_check_cron');
        $heartbeat_cron = wp_next_scheduled('errorvault_heartbeat');
        $failures = $this->api->get_connection_failures();
        $consecutive = get_transient('errorvault_consecutive_failures');

        return array(
            'enabled' => $this->is_enabled(),
            'health_cron_scheduled' => $health_cron ? date('Y-m-d H:i:s', $health_cron) : 'Not scheduled',
            'heartbeat_cron_scheduled' => $heartbeat_cron ? date('Y-m-d H:i:s', $heartbeat_cron) : 'Not scheduled',
            'consecutive_failures' => $consecutive ?: 0,
            'total_failures' => count($failures),
            'recent_failures' => array_slice($failures, -5),
        );
    }

    /**
     * Cleanup on deactivation
     */
    public static function deactivate() {
        wp_clear_scheduled_hook('errorvault_health_check_cron');
        ErrorVault_Traffic::purge();
        delete_option(ErrorVault_Traffic::DIR_OPTION);
        delete_option(self::CPU_CORES_OPTION);
    }
}
