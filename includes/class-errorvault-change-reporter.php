<?php
/**
 * Reports plugin, theme and WordPress changes to Error-Vault as they happen,
 * so the dashboard can show what changed just before an error started.
 *
 * Changes are queued in an option and sent by a cron event shortly after,
 * never during the request that made them. A failed send is retried on the
 * next queued change or within the hour; at most 50 changes are kept.
 *
 * Without this (plugins before 1.13.0) the dashboard still finds changes by
 * comparing daily security scans, but only to within a day.
 */

if (!defined('ABSPATH')) {
    exit;
}

class ErrorVault_Change_Reporter {

    const QUEUE_OPTION = 'errorvault_change_queue';
    const KNOWN_OPTION = 'errorvault_known_versions';
    const FLUSH_HOOK = 'errorvault_flush_changes';
    const MAX_QUEUE = 50;

    public static function init() {
        add_action('upgrader_process_complete', array(__CLASS__, 'after_upgrade'), 20, 2);
        add_action('activated_plugin', array(__CLASS__, 'plugin_activated'), 20, 1);
        add_action('deactivated_plugin', array(__CLASS__, 'plugin_deactivated'), 20, 1);
        add_action('deleted_plugin', array(__CLASS__, 'plugin_deleted'), 20, 2);
        add_action('switch_theme', array(__CLASS__, 'theme_switched'), 20, 2);
        add_action('_core_updated_successfully', array(__CLASS__, 'core_updated'), 20, 1);
        add_action(self::FLUSH_HOOK, array(__CLASS__, 'flush'));

        // Changes left queued (say, recorded before the site was connected)
        // go out once there's a token.
        $settings = get_option('errorvault_settings', array());
        if (!empty($settings['api_token']) && get_option(self::QUEUE_OPTION, array()) && !wp_next_scheduled(self::FLUSH_HOOK)) {
            wp_schedule_single_event(time() + 60, self::FLUSH_HOOK);
        }

        // Remember the versions installed now, so the first update after
        // installing this plugin can say what it updated from.
        if (false === get_option(self::KNOWN_OPTION, false)) {
            self::remember_versions();
        }
    }

    public static function deactivate() {
        wp_clear_scheduled_hook(self::FLUSH_HOOK);
    }

    /* ------------------------------------------------------------------
     * Hooks
     * ------------------------------------------------------------------ */

    /** Plugin and theme installs/updates (one at a time or in bulk). */
    public static function after_upgrade($upgrader, $extra) {
        $type = isset($extra['type']) ? $extra['type'] : '';
        $known = self::known();

        if ('plugin' === $type) {
            $plugins = self::installed_plugins();
            $files = array();
            if (!empty($extra['plugins']) && is_array($extra['plugins'])) {
                $files = $extra['plugins'];
            } elseif (!empty($extra['plugin'])) {
                $files = array($extra['plugin']);
            } elseif (is_object($upgrader) && method_exists($upgrader, 'plugin_info')) {
                $info = $upgrader->plugin_info();
                if ($info) {
                    $files = array($info);
                }
            }

            foreach ($files as $file) {
                $slug = self::plugin_slug($file);
                if (!isset($plugins[$slug])) {
                    continue;
                }
                $old = isset($known['plugins'][$slug]['version']) ? $known['plugins'][$slug]['version'] : null;
                $new = $plugins[$slug]['version'];
                if (null === $old) {
                    self::queue('plugin_installed', $slug, $plugins[$slug]['name'], null, $new);
                } elseif ($old !== $new) {
                    self::queue('plugin_updated', $slug, $plugins[$slug]['name'], $old, $new);
                }
            }
        } elseif ('theme' === $type) {
            $slugs = array();
            if (!empty($extra['themes']) && is_array($extra['themes'])) {
                $slugs = $extra['themes'];
            } elseif (!empty($extra['theme'])) {
                $slugs = array($extra['theme']);
            }

            foreach ($slugs as $slug) {
                $theme = wp_get_theme($slug);
                if (!$theme->exists()) {
                    continue;
                }
                $old = isset($known['themes'][$slug]) ? $known['themes'][$slug] : null;
                $new = (string) $theme->get('Version');
                if (null !== $old && $old !== $new) {
                    self::queue('theme_updated', $slug, (string) $theme->get('Name'), $old, $new);
                }
            }
        }

        self::remember_versions();
    }

    public static function plugin_activated($file) {
        $plugin = self::plugin_data($file);
        self::queue('plugin_activated', self::plugin_slug($file), $plugin['name'], null, $plugin['version']);
    }

    public static function plugin_deactivated($file) {
        $plugin = self::plugin_data($file);
        self::queue('plugin_deactivated', self::plugin_slug($file), $plugin['name'], null, $plugin['version']);
    }

    public static function plugin_deleted($file, $deleted) {
        if (!$deleted) {
            return;
        }
        $slug = self::plugin_slug($file);
        $known = self::known();
        $entry = isset($known['plugins'][$slug]) ? $known['plugins'][$slug] : array();
        self::queue('plugin_removed', $slug, isset($entry['name']) ? $entry['name'] : $slug, isset($entry['version']) ? $entry['version'] : null, null);
        self::remember_versions();
    }

    public static function theme_switched($new_name, $new_theme) {
        $slug = is_object($new_theme) && method_exists($new_theme, 'get_stylesheet') ? $new_theme->get_stylesheet() : sanitize_title($new_name);
        $version = is_object($new_theme) && method_exists($new_theme, 'get') ? (string) $new_theme->get('Version') : null;
        self::queue('theme_switched', $slug, (string) $new_name, null, $version);
    }

    public static function core_updated($wp_version) {
        $known = self::known();
        $old = isset($known['core']) ? $known['core'] : null;
        self::queue('core_updated', 'wordpress', 'WordPress', $old, (string) $wp_version);
        self::remember_versions((string) $wp_version);
    }

    /* ------------------------------------------------------------------
     * Queue and send
     * ------------------------------------------------------------------ */

    public static function queue($kind, $subject, $name, $from, $to) {
        $queue = get_option(self::QUEUE_OPTION, array());
        if (!is_array($queue)) {
            $queue = array();
        }

        $queue[] = array_filter(array(
            'id' => uniqid('', true),
            'kind' => $kind,
            'subject' => self::clip($subject, 200),
            'name' => self::clip($name, 300),
            'from_version' => self::clip($from, 50),
            'to_version' => self::clip($to, 50),
            'occurred_at' => gmdate('c'),
        ), function ($value) {
            return null !== $value && '' !== $value;
        });

        // Keep the newest; a site that can't reach the portal for days
        // shouldn't grow this option without limit.
        $queue = array_slice($queue, -self::MAX_QUEUE);
        update_option(self::QUEUE_OPTION, $queue, false);

        if (!wp_next_scheduled(self::FLUSH_HOOK)) {
            wp_schedule_single_event(time() + 15, self::FLUSH_HOOK);
        }
    }

    /** Send queued changes. Kept on failure and tried again within the hour. */
    public static function flush() {
        $queue = get_option(self::QUEUE_OPTION, array());
        if (empty($queue) || !is_array($queue)) {
            return;
        }

        $settings = get_option('errorvault_settings', array());
        if (empty($settings['api_token'])) {
            // Not connected yet: try again later (init() also retries once a token is saved).
            if (!wp_next_scheduled(self::FLUSH_HOOK)) {
                wp_schedule_single_event(time() + HOUR_IN_SECONDS, self::FLUSH_HOOK);
            }
            return;
        }

        // The portal ignores times more than two days old, so drop those.
        $cutoff = time() - 2 * DAY_IN_SECONDS;
        $send = array();
        $stale = array();
        foreach ($queue as $change) {
            $id = isset($change['id']) ? $change['id'] : null;
            if (isset($change['occurred_at']) && strtotime($change['occurred_at']) >= $cutoff) {
                $send[] = $change;
            } elseif (null !== $id) {
                $stale[] = $id;
            }
        }

        $sent = false;
        if (!empty($send)) {
            $body = array_map(function ($change) {
                unset($change['id']);
                return $change;
            }, $send);

            $response = wp_remote_post(ErrorVault_Security_Scanner::api_base() . '/changes', array(
                'timeout' => 10,
                'headers' => ErrorVault_Security_Scanner::headers(),
                'body' => wp_json_encode(array('changes' => $body)),
            ));

            $code = is_wp_error($response) ? 0 : (int) wp_remote_retrieve_response_code($response);
            // Sent, or refused as invalid (sending the same again won't help).
            $sent = ($code >= 200 && $code < 300) || 422 === $code;
        }

        // Remove only what was sent (or is stale), by id, from the queue as it
        // is now: changes queued while the request was out are kept.
        $done = $stale;
        if ($sent) {
            foreach ($send as $change) {
                if (isset($change['id'])) {
                    $done[] = $change['id'];
                }
            }
        }

        $current = get_option(self::QUEUE_OPTION, array());
        $remaining = array_values(array_filter(is_array($current) ? $current : array(), function ($change) use ($done, $sent, $cutoff) {
            if (isset($change['id'])) {
                return !in_array($change['id'], $done, true);
            }
            // Entries without an id (none are written that way): drop once sent or stale.
            return !$sent && isset($change['occurred_at']) && strtotime($change['occurred_at']) >= $cutoff;
        }));

        if (empty($remaining)) {
            delete_option(self::QUEUE_OPTION);
            return;
        }

        update_option(self::QUEUE_OPTION, $remaining, false);
        if (!wp_next_scheduled(self::FLUSH_HOOK)) {
            wp_schedule_single_event(time() + ($sent ? 15 : HOUR_IN_SECONDS), self::FLUSH_HOOK);
        }
    }

    /* ------------------------------------------------------------------
     * Versions
     * ------------------------------------------------------------------ */

    public static function remember_versions($core = null) {
        $plugins = array();
        foreach (self::installed_plugins() as $slug => $plugin) {
            $plugins[$slug] = array('version' => $plugin['version'], 'name' => $plugin['name']);
        }

        $themes = array();
        if (function_exists('wp_get_themes')) {
            foreach (wp_get_themes() as $slug => $theme) {
                $themes[$slug] = (string) $theme->get('Version');
            }
        }

        if (null === $core) {
            global $wp_version;
            $core = isset($wp_version) ? (string) $wp_version : null;
        }

        update_option(self::KNOWN_OPTION, array('plugins' => $plugins, 'themes' => $themes, 'core' => $core), false);
    }

    private static function known() {
        $known = get_option(self::KNOWN_OPTION, array());

        return is_array($known) ? $known + array('plugins' => array(), 'themes' => array(), 'core' => null) : array('plugins' => array(), 'themes' => array(), 'core' => null);
    }

    /** @return array<string, array{version: string, name: string}> keyed by slug */
    private static function installed_plugins() {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        // The cache may still hold the versions from before the upgrade.
        if (function_exists('wp_clean_plugins_cache')) {
            wp_clean_plugins_cache(false);
        }

        $out = array();
        foreach (get_plugins() as $file => $data) {
            $out[self::plugin_slug($file)] = array(
                'version' => isset($data['Version']) ? (string) $data['Version'] : '',
                'name' => isset($data['Name']) ? (string) $data['Name'] : self::plugin_slug($file),
            );
        }

        return $out;
    }

    private static function plugin_data($file) {
        $plugins = self::installed_plugins();
        $slug = self::plugin_slug($file);

        return isset($plugins[$slug]) ? $plugins[$slug] : array('version' => null, 'name' => $slug);
    }

    /** Same slug as the security scan uses: the folder, or the file name for a single-file plugin. */
    public static function plugin_slug($file) {
        $dir = dirname((string) $file);

        return '.' === $dir ? basename((string) $file, '.php') : $dir;
    }

    private static function clip($value, $max) {
        if (null === $value) {
            return null;
        }
        $value = (string) $value;

        return function_exists('mb_substr') ? mb_substr($value, 0, $max) : substr($value, 0, $max);
    }
}
