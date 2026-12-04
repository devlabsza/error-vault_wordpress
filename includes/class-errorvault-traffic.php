<?php
/**
 * Request tracking for Error-Vault's health monitor.
 *
 * Every visit used to cost about six database writes (three transients, each
 * with a timeout row), and the counts were lost when visits overlapped. Here a
 * visit is two small appends to files in Error-Vault's private folder:
 *
 *   c-<minute>  one byte per counted visit, so the count is the file size
 *   d-<minute>  one tab-separated line per visit, written at shutdown, with the
 *               IP, user agent, path, status and the PHP time the visit used
 *
 * The 5-minute health report and the alerts summarise those files. Files older
 * than KEEP_MINUTES are removed on the first visit of each minute.
 *
 * Also the one place that decides a visitor's IP (see client_ip()).
 */

if (!defined('ABSPATH')) {
    exit;
}

class ErrorVault_Traffic {

    /** Autoloaded option holding the traffic folder's path (no query per visit). */
    const DIR_OPTION = 'errorvault_traffic_dir';

    /** Minute files kept on disk. */
    const KEEP_MINUTES = 15;

    /** Detail lines kept per minute; past this the count goes on but lines stop. */
    const MAX_DETAIL_LINES = 2000;

    /** Cloudflare's published ranges (https://www.cloudflare.com/ips/), checked 2026-12-02. */
    const CLOUDFLARE_RANGES = array(
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
        '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
        '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
        '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
    );

    /** User agents that identify themselves as tools or crawlers. */
    const BOT_PATTERN = '/bot|crawl|spider|slurp|curl|wget|python|go-http|java\/|headless|scrapy|httpclient|okhttp|libwww|axios|node-fetch|ahrefs|semrush|mj12|petal|bytespider|gptbot|ccbot|facebookexternalhit|bingpreview|dataforseo|barkrowler|zgrab|masscan|nuclei/i';

    /** @var string|null|false Folder in use; false once it proved unusable this request. */
    private static $dir = null;

    /** @var array|null getrusage() when the plugin loaded. */
    private static $start_usage = null;

    /** @var string Kind of visit: front, admin, ajax, cron or rest. */
    private static $kind = 'front';

    /* ------------------------------------------------------------------
     * Visitor IP
     * ------------------------------------------------------------------ */

    /**
     * The visitor's IP. REMOTE_ADDR is the only value nobody outside can forge,
     * so forwarding headers count only when the connection really comes from
     * something that sets them:
     *  - CF-Connecting-IP, when REMOTE_ADDR is one of Cloudflare's ranges, or
     *    our own proxy says the connection came from one;
     *  - X-Forwarded-For / X-Real-IP, when REMOTE_ADDR is a trusted proxy:
     *    loopback, a private network address, or a range added with the
     *    errorvault_trusted_proxies filter or ERRORVAULT_TRUSTED_PROXIES
     *    (comma-separated) in wp-config.php.
     *
     * @return string The IP, or '' when even REMOTE_ADDR isn't an IP.
     */
    public static function client_ip($server = null) {
        $found = self::client_ip_details($server);
        return $found['ip'];
    }

    /**
     * client_ip() plus where the IP came from: 'remote_addr', 'cloudflare' or
     * 'proxy'. 'ignored_forwarding' is true when the request carried forwarding
     * headers that weren't trusted. Many such requests mean the site is behind a
     * proxy Error-Vault doesn't know about (Sucuri, CloudFront, a host's load
     * balancer), so every visitor shows as the proxy's IP until it is added
     * as a trusted proxy.
     *
     * @return array{ip: string, source: string, ignored_forwarding: bool}
     */
    public static function client_ip_details($server = null) {
        $server = is_array($server) ? $server : $_SERVER;
        $remote = isset($server['REMOTE_ADDR']) ? trim((string) $server['REMOTE_ADDR']) : '';
        $forwarded = !empty($server['HTTP_CF_CONNECTING_IP']) || !empty($server['HTTP_X_FORWARDED_FOR']) || !empty($server['HTTP_X_REAL_IP']);
        $result = function ($ip, $source, $ignored = false) {
            return array('ip' => $ip, 'source' => $source, 'ignored_forwarding' => $ignored);
        };

        if (!filter_var($remote, FILTER_VALIDATE_IP)) {
            return $result('', 'none');
        }

        if (!empty($server['HTTP_CF_CONNECTING_IP']) && self::ip_in_ranges($remote, self::CLOUDFLARE_RANGES)) {
            $cf = trim((string) $server['HTTP_CF_CONNECTING_IP']);
            if (filter_var($cf, FILTER_VALIDATE_IP)) {
                return $result($cf, 'cloudflare');
            }
        }

        $trusted = self::trusted_proxies();
        if (!self::is_trusted_proxy($remote, $trusted)) {
            return $result($remote, 'remote_addr', $forwarded);
        }

        // Walk X-Forwarded-For from the right (the hop nearest us) past our own
        // proxies; the first address that isn't one is the visitor.
        if (!empty($server['HTTP_X_FORWARDED_FOR'])) {
            $hops = array_reverse(array_map('trim', explode(',', (string) $server['HTTP_X_FORWARDED_FOR'])));
            foreach ($hops as $hop) {
                if (!filter_var($hop, FILTER_VALIDATE_IP)) {
                    break;
                }
                // Cloudflare in front of our own proxy (Cloudflare -> nginx,
                // Varnish or Docker -> PHP): our proxy recorded a Cloudflare
                // address, so Cloudflare's CF-Connecting-IP names the visitor.
                if (self::ip_in_ranges($hop, self::CLOUDFLARE_RANGES)) {
                    $cf = isset($server['HTTP_CF_CONNECTING_IP']) ? trim((string) $server['HTTP_CF_CONNECTING_IP']) : '';
                    if (filter_var($cf, FILTER_VALIDATE_IP)) {
                        return $result($cf, 'cloudflare');
                    }
                    continue;
                }
                if (!self::is_trusted_proxy($hop, $trusted)) {
                    return $result($hop, 'proxy');
                }
            }
        }

        if (!empty($server['HTTP_X_REAL_IP'])) {
            $real = trim((string) $server['HTTP_X_REAL_IP']);
            if (filter_var($real, FILTER_VALIDATE_IP)) {
                return $result($real, 'proxy');
            }
        }

        return $result($remote, 'remote_addr');
    }

    /** Extra proxy ranges from wp-config.php or the filter. */
    private static function trusted_proxies() {
        $ranges = array();
        if (defined('ERRORVAULT_TRUSTED_PROXIES') && is_string(ERRORVAULT_TRUSTED_PROXIES)) {
            $ranges = array_filter(array_map('trim', explode(',', ERRORVAULT_TRUSTED_PROXIES)));
        }
        if (function_exists('apply_filters')) {
            $ranges = (array) apply_filters('errorvault_trusted_proxies', $ranges);
        }
        return $ranges;
    }

    private static function is_trusted_proxy($ip, array $ranges) {
        // Loopback and private addresses can only connect from our own network.
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return true;
        }
        return self::ip_in_ranges($ip, $ranges);
    }

    /** Is $ip inside any of the CIDR ranges (or equal to a bare IP in the list)? */
    public static function ip_in_ranges($ip, array $ranges) {
        $packed = @inet_pton($ip);
        if (false === $packed) {
            return false;
        }
        foreach ($ranges as $range) {
            $parts = explode('/', (string) $range, 2);
            $net = @inet_pton(trim($parts[0]));
            if (false === $net || strlen($net) !== strlen($packed)) {
                continue;
            }
            $max = strlen($net) * 8;
            if (isset($parts[1])) {
                // A typo here ('203.0.113.0/', '/abc', '/0') must not trust
                // every address, so a prefix that isn't 1..32 (or 1..128) is skipped.
                $prefix = trim($parts[1]);
                if (!ctype_digit($prefix) || (int) $prefix < 1 || (int) $prefix > $max) {
                    continue;
                }
                $bits = (int) $prefix;
            } else {
                $bits = $max;
            }
            $bytes = intdiv($bits, 8);
            if (substr($packed, 0, $bytes) !== substr($net, 0, $bytes)) {
                continue;
            }
            $rest = $bits % 8;
            if (0 === $rest) {
                return true;
            }
            $mask = chr((0xff << (8 - $rest)) & 0xff);
            if ((substr($packed, $bytes, 1) & $mask) === (substr($net, $bytes, 1) & $mask)) {
                return true;
            }
        }
        return false;
    }

    /** First two parts of an IPv4 address, first four groups of IPv6. */
    public static function mask_ip($ip) {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $parts = explode('.', $ip);
            return $parts[0] . '.' . $parts[1] . '.xxx.xxx';
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $groups = str_split(bin2hex(inet_pton($ip)), 4);
            return implode(':', array_slice($groups, 0, 4)) . ':xxxx:xxxx';
        }
        return 'unknown';
    }

    /* ------------------------------------------------------------------
     * Recording
     * ------------------------------------------------------------------ */

    /** Note the process's CPU use when the plugin loads; the shutdown line subtracts it. */
    public static function boot() {
        if (null === self::$start_usage && function_exists('getrusage')) {
            self::$start_usage = @getrusage();
        }
    }

    /**
     * Count this visit (front-end, AJAX, REST and cron; not wp-admin pages) and
     * arrange for its detail line at shutdown. wp-admin visits get a detail
     * line too, so their PHP time shows, but don't count towards the rate.
     */
    public static function start_request() {
        if (defined('WP_CLI') && WP_CLI) {
            return;
        }
        self::$kind = self::request_kind();

        if ('admin' !== self::$kind) {
            $minute = self::minute();
            $file = self::path('c-' . $minute);
            if (null === $file) {
                return;
            }
            if (false === @file_put_contents($file, '.', FILE_APPEND | LOCK_EX)) {
                self::forget_dir();
                return;
            }
            clearstatcache(true, $file);
            if (1 === (int) @filesize($file)) {
                // First visit of this minute: tidy up old minute files.
                self::cleanup($minute);
            }
        }

        if (function_exists('add_action')) {
            add_action('shutdown', array(__CLASS__, 'finish_request'), PHP_INT_MAX);
        }
    }

    /** Append this visit's detail line. */
    public static function finish_request() {
        $minute = self::minute();
        if (self::count($minute) > self::MAX_DETAIL_LINES) {
            return;
        }
        $file = self::path('d-' . $minute);
        if (null === $file) {
            return;
        }

        $wall_ms = isset($_SERVER['REQUEST_TIME_FLOAT'])
            ? (int) round((microtime(true) - (float) $_SERVER['REQUEST_TIME_FLOAT']) * 1000)
            : 0;
        $status = function_exists('http_response_code') ? (int) http_response_code() : 0;
        $who = self::client_ip_details();

        $line = self::detail_line(array(
            'time' => time(),
            'kind' => self::$kind,
            'ip' => $who['ip'],
            'method' => isset($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : '',
            'status' => $status,
            'wall_ms' => max(0, $wall_ms),
            'cpu_ms' => self::cpu_ms_since_boot(),
            'path' => self::path_of(isset($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '/'),
            'ua' => isset($_SERVER['HTTP_USER_AGENT']) ? $_SERVER['HTTP_USER_AGENT'] : '',
            'ip_source' => substr($who['source'], 0, 1) . ($who['ignored_forwarding'] ? '!' : ''),
        ));
        @file_put_contents($file, $line, FILE_APPEND | LOCK_EX);
    }

    /** One tab-separated line; tabs, newlines and other control characters removed. */
    public static function detail_line(array $f) {
        $clean = function ($value, $max) {
            $value = preg_replace('/[\x00-\x1f\x7f]+/', ' ', (string) $value);
            return substr($value, 0, $max);
        };
        return implode("\t", array(
            (int) $f['time'],
            $clean($f['kind'], 8),
            $clean($f['ip'], 45),
            $clean(strtoupper($f['method']), 10),
            (int) $f['status'],
            (int) $f['wall_ms'],
            (int) $f['cpu_ms'],
            $clean($f['path'], 200),
            $clean($f['ua'], 200),
            $clean(isset($f['ip_source']) ? $f['ip_source'] : '', 2),
        )) . "\n";
    }

    /**
     * The path without query values: "/?s=shoes&page=2" becomes "/?page&s", so
     * search floods and cache-busting parameters still group together.
     */
    public static function path_of($uri) {
        $uri = (string) $uri;
        $q = strpos($uri, '?');
        if (false === $q) {
            return '' === $uri ? '/' : $uri;
        }
        $path = substr($uri, 0, $q);
        $keys = array();
        foreach (explode('&', substr($uri, $q + 1)) as $pair) {
            // Not strtok(): it skips a leading '=', so '?=secret' would record the value.
            $parts = explode('=', $pair, 2);
            $key = urldecode($parts[0]);
            if ('' !== $key) {
                $keys[$key] = true;
            }
        }
        $keys = array_keys($keys);
        sort($keys);
        $keys = array_slice($keys, 0, 5);
        return ('' === $path ? '/' : $path) . ($keys ? '?' . implode('&', $keys) : '');
    }

    private static function request_kind() {
        if (defined('DOING_CRON') && DOING_CRON) {
            return 'cron';
        }
        if (function_exists('wp_doing_ajax') && wp_doing_ajax()) {
            return 'ajax';
        }
        $uri = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '';
        if (false !== strpos($uri, '/wp-json/') || false !== strpos($uri, 'rest_route=')) {
            return 'rest';
        }
        if (function_exists('is_admin') && is_admin()) {
            return 'admin';
        }
        return 'front';
    }

    /** CPU milliseconds this PHP process used since the plugin loaded. */
    private static function cpu_ms_since_boot() {
        if (!is_array(self::$start_usage) || !function_exists('getrusage')) {
            return 0;
        }
        $now = @getrusage();
        if (!is_array($now)) {
            return 0;
        }
        $ms = function ($u) {
            return ($u['ru_utime.tv_sec'] + $u['ru_stime.tv_sec']) * 1000
                + ($u['ru_utime.tv_usec'] + $u['ru_stime.tv_usec']) / 1000;
        };
        return max(0, (int) round($ms($now) - $ms(self::$start_usage)));
    }

    /* ------------------------------------------------------------------
     * Reading
     * ------------------------------------------------------------------ */

    public static function minute($offset = 0) {
        return (int) floor(time() / 60) + $offset;
    }

    /** Visits counted in a minute (0 when tracking is unavailable). */
    public static function count($minute) {
        $file = self::path('c-' . (int) $minute, false);
        if (null === $file) {
            return 0;
        }
        clearstatcache(true, $file);
        return (int) @filesize($file);
    }

    /** Is tracking working on this site? */
    public static function available() {
        return null !== self::path('probe', true);
    }

    /**
     * Summary of the given minutes (oldest first), for reports and alerts.
     *
     * @param int[] $minutes
     * @param int   $top How many IPs, user agents and paths to list.
     */
    public static function summarize(array $minutes, $top = 10) {
        $counts = array();
        foreach ($minutes as $m) {
            $counts[] = self::count($m);
        }
        $total = array_sum($counts);

        $ips = array();
        $uas = array();
        $paths = array();
        $statuses = array('2xx' => 0, '3xx' => 0, '4xx' => 0, '5xx' => 0, 'other' => 0);
        $kinds = array();
        $sources = array();
        $ignored = 0;
        $wall = 0;
        $cpu = 0;
        $lines = 0;
        $capped = false;
        $source_names = array('r' => 'remote_addr', 'c' => 'cloudflare', 'p' => 'proxy', 'n' => 'none');

        foreach ($minutes as $i => $m) {
            if ($counts[$i] > self::MAX_DETAIL_LINES) {
                $capped = true;
            }
            $file = self::path('d-' . (int) $m, false);
            if (null === $file || !@is_file($file)) {
                continue;
            }
            $handle = @fopen($file, 'rb');
            if (!$handle) {
                continue;
            }
            while (false !== ($line = fgets($handle))) {
                $f = explode("\t", rtrim($line, "\n"));
                if (count($f) < 9) {
                    continue;
                }
                list(, $kind, $ip, , $status, $wall_ms, $cpu_ms, $path, $ua) = $f;
                $lines++;
                $wall += (int) $wall_ms;
                $cpu += (int) $cpu_ms;
                $kinds[$kind] = (isset($kinds[$kind]) ? $kinds[$kind] : 0) + 1;

                $src = isset($f[9]) ? $f[9] : '';
                $src_name = isset($source_names[substr($src, 0, 1)]) ? $source_names[substr($src, 0, 1)] : 'unknown';
                $sources[$src_name] = (isset($sources[$src_name]) ? $sources[$src_name] : 0) + 1;
                if ('!' === substr($src, 1, 1)) {
                    $ignored++;
                }

                $s = (int) $status;
                $bucket = ($s >= 200 && $s < 600) ? intdiv($s, 100) . 'xx' : 'other';
                $statuses[$bucket]++;

                $ip = '' === $ip ? 'unknown' : $ip;
                if (!isset($ips[$ip])) {
                    $ips[$ip] = array(0, 0);
                }
                $ips[$ip][0]++;
                $ips[$ip][1] += (int) $cpu_ms;

                $ua = '' === $ua ? '(none)' : $ua;
                $uas[$ua] = (isset($uas[$ua]) ? $uas[$ua] : 0) + 1;

                if (!isset($paths[$path])) {
                    $paths[$path] = array(0, 0, 0);
                }
                $paths[$path][0]++;
                $paths[$path][1] += (int) $cpu_ms;
                $paths[$path][2] += (int) $wall_ms;
            }
            fclose($handle);
        }

        $n = max(1, count($minutes));

        uasort($ips, function ($a, $b) { return $b[0] - $a[0]; });
        $top_ips = array();
        foreach (array_slice($ips, 0, $top, true) as $ip => $v) {
            $top_ips[] = array(
                'ip' => self::mask_ip((string) $ip),
                'requests' => $v[0],
                'cpu_seconds' => round($v[1] / 1000, 2),
            );
        }

        arsort($uas);
        $top_uas = array();
        foreach (array_slice($uas, 0, $top, true) as $ua => $count) {
            $top_uas[] = array(
                'user_agent' => (string) $ua,
                'requests' => $count,
                'bot' => '(none)' === $ua || (bool) preg_match(self::BOT_PATTERN, (string) $ua),
            );
        }

        uasort($paths, function ($a, $b) { return $b[0] - $a[0]; });
        $top_paths = array();
        foreach (array_slice($paths, 0, $top, true) as $path => $v) {
            $top_paths[] = array(
                'path' => (string) $path,
                'requests' => $v[0],
                'cpu_seconds' => round($v[1] / 1000, 2),
                'avg_ms' => $v[0] ? (int) round($v[2] / $v[0]) : 0,
            );
        }

        return array(
            'window_minutes' => count($minutes),
            'requests' => $total,
            'requests_per_minute' => (int) round($total / $n),
            'peak_per_minute' => $counts ? max($counts) : 0,
            'unique_ips' => count($ips),
            'detailed_requests' => $lines,
            'sampled' => $capped,
            'top_ips' => $top_ips,
            'top_user_agents' => $top_uas,
            'top_paths' => $top_paths,
            'status_codes' => $statuses,
            'kinds' => $kinds,
            // Where visitor IPs came from, and how many requests carried
            // forwarding headers that weren't trusted. A high share of those
            // means an unknown proxy: every visitor looks like the proxy.
            'ip_sources' => $sources,
            'ignored_forwarding_headers' => $ignored,
            'php' => array(
                'wall_seconds' => round($wall / 1000, 2),
                'cpu_seconds' => round($cpu / 1000, 2),
                'cpu_seconds_per_minute' => round($cpu / 1000 / $n, 2),
            ),
        );
    }

    /** The last $n complete minutes, oldest first. */
    public static function last_minutes($n) {
        $now = self::minute();
        $minutes = array();
        for ($i = $n; $i >= 1; $i--) {
            $minutes[] = $now - $i;
        }
        return $minutes;
    }

    /* ------------------------------------------------------------------
     * Small state file for alert cooldowns (instead of a transient per visit)
     * ------------------------------------------------------------------ */

    /** @return array|null null when tracking is unavailable. */
    public static function read_state($name) {
        $file = self::path('state-' . $name . '.json', false);
        if (null === $file) {
            return null;
        }
        $raw = @file_get_contents($file);
        $data = false === $raw ? array() : json_decode($raw, true);
        return is_array($data) ? $data : array();
    }

    public static function write_state($name, array $data) {
        $file = self::path('state-' . $name . '.json');
        if (null === $file) {
            return false;
        }
        // Write then rename, so a reader never sees a half-written file (which
        // would read as "no cooldowns" and let an alert repeat).
        $tmp = $file . '.' . getmypid() . '.' . str_replace('.', '', uniqid('', true)) . '.tmp';
        if (false === @file_put_contents($tmp, json_encode($data))) {
            return false;
        }
        if (!@rename($tmp, $file)) {
            @unlink($tmp);
            return false;
        }
        return true;
    }

    /**
     * Run $fn while holding an exclusive lock on $name, or return null without
     * running it if another request holds the lock (or locking isn't possible
     * because the traffic folder is unavailable, in which case $fn runs anyway).
     */
    public static function with_lock($name, callable $fn) {
        $file = self::path('lock-' . $name, true);
        if (null === $file) {
            return $fn();
        }
        $handle = @fopen($file, 'c');
        if (!$handle) {
            return $fn();
        }
        if (!flock($handle, LOCK_EX | LOCK_NB)) {
            fclose($handle);
            return null;
        }
        try {
            return $fn();
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    /* ------------------------------------------------------------------
     * Folder
     * ------------------------------------------------------------------ */

    /** For tests: use this folder. */
    public static function set_dir($dir) {
        self::$dir = $dir;
    }

    /**
     * Path of a file in the traffic folder, or null when there is no usable
     * folder. The folder sits inside Error-Vault's private folder (outside the
     * web root when the host allows it, otherwise a randomly named folder with
     * deny rules). Its path is kept in an autoloaded option so a visit costs no
     * database query.
     */
    private static function path($name, $create = true) {
        if (false === self::$dir) {
            return null;
        }
        if (null === self::$dir) {
            $dir = function_exists('get_option') ? get_option(self::DIR_OPTION) : '';
            if (is_string($dir) && 0 === strpos($dir, 'unavailable:')) {
                // Creating the folder failed recently; try again after an hour,
                // not on every visit.
                if ((int) substr($dir, 12) > time() - 3600) {
                    self::$dir = false;
                    return null;
                }
                $dir = '';
            }
            if (!is_string($dir) || '' === $dir) {
                if (!$create || !class_exists('EV_Backup_Helpers')) {
                    return null;
                }
                $private = EV_Backup_Helpers::private_dir(true);
                $dir = $private ? $private . '/traffic' : '';
                if ('' === $dir || (!@is_dir($dir) && !@mkdir($dir, 0755, true))) {
                    update_option(self::DIR_OPTION, 'unavailable:' . time(), true);
                    self::$dir = false;
                    return null;
                }
                EV_Backup_Helpers::write_deny_files($dir);
                update_option(self::DIR_OPTION, $dir, true);
            }
            self::$dir = $dir;
        }
        if ('probe' === $name) {
            return @is_dir(self::$dir) ? self::$dir : null;
        }
        return self::$dir . '/' . $name;
    }

    /** A write failed: if the folder is gone, forget it so the next visit makes a new one. */
    private static function forget_dir() {
        if (is_string(self::$dir) && !@is_dir(self::$dir) && function_exists('delete_option')) {
            delete_option(self::DIR_OPTION);
        }
        self::$dir = false;
    }

    /** Remove minute files older than KEEP_MINUTES. */
    public static function cleanup($now_minute) {
        $dir = self::path('probe', false);
        if (null === $dir) {
            return;
        }
        foreach ((array) @glob($dir . '/[cd]-*') as $file) {
            $minute = (int) substr(basename($file), 2);
            if ($minute < $now_minute - self::KEEP_MINUTES) {
                @unlink($file);
            }
        }
    }

    /** Remove the folder's files (plugin deactivation). */
    public static function purge() {
        $dir = self::path('probe', false);
        if (null === $dir) {
            return;
        }
        foreach ((array) @glob($dir . '/*') as $file) {
            if (preg_match('/^(c-|d-|state-)/', basename($file))) {
                @unlink($file);
            }
        }
    }
}
