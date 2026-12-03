<?php
/**
 * Admin class for Error-Vault
 */

if (!defined('ABSPATH')) {
    exit;
}

class ErrorVault_Admin {

    /**
     * Settings
     */
    private $settings;

    /**
     * API instance
     */
    private $api;

    /**
     * Constructor
     */
    public function __construct() {
        $this->settings = get_option('errorvault_settings', array());
        $this->api = new ErrorVault_API();

        // Add admin menu
        add_action('admin_menu', array($this, 'add_admin_menu'));

        // Register settings
        add_action('admin_init', array($this, 'register_settings'));

        // Add admin scripts
        add_action('admin_enqueue_scripts', array($this, 'enqueue_scripts'));

        // Add dashboard widget
        add_action('wp_dashboard_setup', array($this, 'add_dashboard_widget'));

        // AJAX handlers
        add_action('wp_ajax_errorvault_verify_token', array($this, 'ajax_verify_token'));
        add_action('wp_ajax_errorvault_test_error', array($this, 'ajax_test_error'));
        add_action('wp_ajax_errorvault_clear_failures', array($this, 'ajax_clear_failures'));
        add_action('wp_ajax_errorvault_trigger_backup_poll', array($this, 'ajax_trigger_backup_poll'));
        add_action('wp_ajax_errorvault_get_backup_logs', array($this, 'ajax_get_backup_logs'));
        add_action('wp_ajax_errorvault_clear_backup_logs', array($this, 'ajax_clear_backup_logs'));
    }

    /**
     * Add admin menu
     */
    public function add_admin_menu() {
        add_options_page(
            __('Error-Vault Settings', 'errorvault'),
            __('Error-Vault', 'errorvault'),
            'manage_options',
            'errorvault',
            array($this, 'render_settings_page')
        );
    }

    /**
     * Register settings
     */
    public function register_settings() {
        register_setting('errorvault_settings', 'errorvault_settings', array($this, 'sanitize_settings'));
    }

    /**
     * Sanitize settings
     */
    public function sanitize_settings($input) {
        $input = is_array($input) ? $input : array();
        $sanitized = array();

        // Browsers don't submit unticked checkboxes. From the settings form (marked
        // with _form) a missing checkbox means "off"; for saves made in code, a
        // missing key keeps its default. Previously "Include PHP warnings" and
        // "Send immediately" could never be switched off.
        $from_form = !empty($input['_form']);
        $checkbox = function ($key, $default) use ($input, $from_form) {
            if (array_key_exists($key, $input)) {
                return (bool) $input[$key];
            }
            return $from_form ? false : $default;
        };

        $sanitized['api_token'] = isset($input['api_token']) ? sanitize_text_field($input['api_token']) : '';
        $sanitized['enabled'] = $checkbox('enabled', false);
        $sanitized['include_notices'] = $checkbox('include_notices', false);
        $sanitized['include_warnings'] = $checkbox('include_warnings', true);
        $sanitized['send_immediately'] = $checkbox('send_immediately', true);
        $sanitized['batch_size'] = isset($input['batch_size']) ? absint($input['batch_size']) : 10;

        // Textarea (one per line) from the form, or an array when saved in code.
        $patterns = isset($input['exclude_patterns']) ? $input['exclude_patterns'] : array();
        $patterns = is_array($patterns) ? $patterns : explode("\n", (string) $patterns);
        $sanitized['exclude_patterns'] = array_values(array_filter(array_map('trim', array_map('strval', $patterns))));

        // Health monitoring settings
        $sanitized['health_monitoring_enabled'] = $checkbox('health_monitoring_enabled', false);
        $sanitized['cpu_load_threshold'] = isset($input['cpu_load_threshold']) ? (float)$input['cpu_load_threshold'] : 2.0;
        $sanitized['memory_threshold'] = isset($input['memory_threshold']) ? absint($input['memory_threshold']) : 80;
        $sanitized['request_rate_threshold'] = isset($input['request_rate_threshold']) ? absint($input['request_rate_threshold']) : 100;
        $sanitized['request_spike_threshold'] = isset($input['request_spike_threshold']) ? (float)$input['request_spike_threshold'] : 3.0;
        $sanitized['alert_cooldown'] = isset($input['alert_cooldown']) ? absint($input['alert_cooldown']) : 300;

        // Response hardening is opt-in. These settings affect responses generated
        // by WordPress; host/CDN headers are left alone and verified externally.
        $sanitized['security_header_nosniff'] = $checkbox('security_header_nosniff', false);
        $sanitized['security_header_referrer_policy'] = $checkbox('security_header_referrer_policy', false);
        $sanitized['security_header_frame_options'] = $checkbox('security_header_frame_options', false);
        $sanitized['security_header_permissions_policy'] = $checkbox('security_header_permissions_policy', false);
        $sanitized['security_remove_powered_by'] = $checkbox('security_remove_powered_by', false);
        $policy = isset($input['security_permissions_policy']) ? $input['security_permissions_policy'] : ErrorVault_Security_Hardening::DEFAULT_PERMISSIONS_POLICY;
        $sanitized['security_permissions_policy'] = ErrorVault_Security_Hardening::sanitize_permissions_policy($policy);

        // Remote cleanup is powerful, so it is explicit opt-in. The legacy
        // disable_remote_actions flag is still honoured for wp-config/code saves.
        $sanitized['allow_remote_actions'] = $checkbox('allow_remote_actions', false);
        $sanitized['disable_remote_actions'] = !empty($input['disable_remote_actions']);

        // Draft pages from the dashboard are opt-in on their own: an owner may want
        // them without allowing remote cleanup, or the other way round.
        $sanitized['allow_content_drafts'] = $checkbox('allow_content_drafts', false);

        return $sanitized;
    }

    /**
     * Enqueue admin scripts
     */
    public function enqueue_scripts($hook) {
        if ($hook !== 'settings_page_errorvault') {
            return;
        }

        wp_enqueue_style(
            'errorvault-admin',
            ERRORVAULT_PLUGIN_URL . 'assets/css/admin.css',
            array(),
            ERRORVAULT_VERSION
        );

        wp_enqueue_script(
            'errorvault-admin',
            ERRORVAULT_PLUGIN_URL . 'assets/js/admin.js',
            array('jquery'),
            ERRORVAULT_VERSION,
            true
        );

        wp_localize_script('errorvault-admin', 'errorvaultAdmin', array(
            'ajaxUrl' => admin_url('admin-ajax.php'),
            'nonce' => wp_create_nonce('errorvault_admin'),
            'strings' => array(
                'verifying' => __('Verifying...', 'errorvault'),
                'verified' => __('Connection successful!', 'errorvault'),
                'failed' => __('Connection failed', 'errorvault'),
                'testing' => __('Sending test error...', 'errorvault'),
                'testSuccess' => __('Test error sent! Check your Error-Vault dashboard.', 'errorvault'),
                'testFailed' => __('Failed to send test error', 'errorvault'),
                'testingHealth' => __('Sending health report...', 'errorvault'),
                'testHealthSuccess' => __('Health report sent! Check your Error-Vault Server Health dashboard.', 'errorvault'),
                'testHealthFailed' => __('Failed to send health report', 'errorvault'),
                'triggeringBackup' => __('Triggering backup poll...', 'errorvault'),
                'backupTriggered' => __('Backup poll triggered! Check logs below.', 'errorvault'),
                'backupFailed' => __('Failed to trigger backup poll', 'errorvault'),
                'loadingLogs' => __('Loading logs...', 'errorvault'),
                'clearingLogs' => __('Clearing logs...', 'errorvault'),
                'logsCleared' => __('Logs cleared successfully', 'errorvault'),
                'startingScan' => __('Starting security scan...', 'errorvault'),
                'scanFailed' => __('Could not start the security scan', 'errorvault'),
                'scanSessionExpired' => __('Could not start the security scan: this page has expired. Reload it and try again.', 'errorvault'),
                'scanBlocked' => __('Could not start the security scan: the request was blocked (HTTP 403), possibly by a security plugin or firewall.', 'errorvault'),
                'scanLoggedOut' => __('Could not start the security scan: you have been signed out. Log in again and try again.', 'errorvault'),
                'scanUnexpected' => __('Could not start the security scan: the site sent an unexpected response, possibly from a security plugin or firewall.', 'errorvault'),
                /* translators: %s: HTTP status code */
                'scanServerError' => __('Could not start the security scan: the site returned an error (HTTP %s). Check the PHP error log.', 'errorvault'),
                'scanNoResponse' => __('Could not start the security scan: no response from the site. Check your connection and try again.', 'errorvault'),
            ),
        ));
    }

    /**
     * Render settings page
     */
    public function render_settings_page() {
        if (!current_user_can('manage_options')) {
            return;
        }

        $settings = get_option('errorvault_settings', array());
        ?>
        <div class="wrap errorvault-settings">
            <div class="errorvault-header" style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 20px; flex-wrap: wrap; gap: 10px;">
                <h1 style="margin: 0; flex: 1 1 auto;"><?php echo esc_html(get_admin_page_title()); ?></h1>
                <div class="errorvault-version" style="background: #635bff; color: #fff; padding: 6px 14px; border-radius: 4px; font-size: 13px; font-weight: 500; flex-shrink: 0;">
                    Version <?php echo esc_html(ERRORVAULT_VERSION); ?>
                </div>
            </div>

            <?php settings_errors(); ?>

            <form method="post" action="options.php">
                <?php settings_fields('errorvault_settings'); ?>
                <input type="hidden" name="errorvault_settings[_form]" value="1">

                <div class="errorvault-card">
                    <h2><?php _e('Connection Settings', 'errorvault'); ?></h2>

                    <table class="form-table">
                        <tr>
                            <th scope="row">
                                <label for="api_token"><?php _e('API Token', 'errorvault'); ?></label>
                            </th>
                            <td>
                                <input type="text" name="errorvault_settings[api_token]" id="api_token"
                                    value="<?php echo esc_attr($settings['api_token'] ?? ''); ?>"
                                    class="regular-text" placeholder="Your site API token">
                                <button type="button" id="verify-token" class="button button-secondary">
                                    <?php _e('Verify Connection', 'errorvault'); ?>
                                </button>
                                <span id="verify-result"></span>
                                <p class="description"><?php _e('Copy this from your site settings in the Error-Vault portal.', 'errorvault'); ?></p>
                            </td>
                        </tr>

                        <tr>
                            <th scope="row"><?php _e('Enable Logging', 'errorvault'); ?></th>
                            <td>
                                <label>
                                    <input type="checkbox" name="errorvault_settings[enabled]" value="1"
                                        <?php checked(!empty($settings['enabled'])); ?>>
                                    <?php _e('Send errors to Error-Vault', 'errorvault'); ?>
                                </label>
                            </td>
                        </tr>
                    </table>
                </div>

                <div class="errorvault-card">
                    <h2><?php _e('Logging Options', 'errorvault'); ?></h2>

                    <table class="form-table">
                        <tr>
                            <th scope="row"><?php _e('Log Levels', 'errorvault'); ?></th>
                            <td>
                                <fieldset>
                                    <label>
                                        <input type="checkbox" name="errorvault_settings[include_notices]" value="1"
                                            <?php checked(!empty($settings['include_notices'])); ?>>
                                        <?php _e('Include PHP Notices', 'errorvault'); ?>
                                    </label>
                                    <br>
                                    <label>
                                        <input type="checkbox" name="errorvault_settings[include_warnings]" value="1"
                                            <?php checked($settings['include_warnings'] ?? true); ?>>
                                        <?php _e('Include PHP Warnings', 'errorvault'); ?>
                                    </label>
                                    <br>
                                    <span class="description"><?php _e('Errors, Critical errors, and Fatal errors are always logged.', 'errorvault'); ?></span>
                                </fieldset>
                            </td>
                        </tr>

                        <tr>
                            <th scope="row"><?php _e('Sending Mode', 'errorvault'); ?></th>
                            <td>
                                <label>
                                    <input type="radio" name="errorvault_settings[send_immediately]" value="1"
                                        <?php checked($settings['send_immediately'] ?? true); ?>>
                                    <?php _e('Send errors immediately', 'errorvault'); ?>
                                </label>
                                <br>
                                <label>
                                    <input type="radio" name="errorvault_settings[send_immediately]" value="0"
                                        <?php checked(!($settings['send_immediately'] ?? true)); ?>>
                                    <?php _e('Batch errors and send at end of request', 'errorvault'); ?>
                                </label>
                            </td>
                        </tr>

                        <tr>
                            <th scope="row">
                                <label for="batch_size"><?php _e('Batch Size', 'errorvault'); ?></label>
                            </th>
                            <td>
                                <input type="number" name="errorvault_settings[batch_size]" id="batch_size"
                                    value="<?php echo esc_attr($settings['batch_size'] ?? 10); ?>"
                                    min="1" max="100" class="small-text">
                                <p class="description"><?php _e('Maximum errors per batch (only used when batching is enabled).', 'errorvault'); ?></p>
                            </td>
                        </tr>

                        <tr>
                            <th scope="row">
                                <label for="exclude_patterns"><?php _e('Exclude Patterns', 'errorvault'); ?></label>
                            </th>
                            <td>
                                <textarea name="errorvault_settings[exclude_patterns]" id="exclude_patterns"
                                    rows="5" class="large-text"><?php
                                    $patterns = isset($settings['exclude_patterns']) ? $settings['exclude_patterns'] : array();
                                    echo esc_textarea(implode("\n", $patterns));
                                ?></textarea>
                                <p class="description"><?php _e('Error messages containing these strings will be ignored. One pattern per line.', 'errorvault'); ?></p>
                            </td>
                        </tr>
                    </table>
                </div>

                <div class="errorvault-card">
                    <h2><?php _e('Health Monitoring', 'errorvault'); ?></h2>
                    <p class="description" style="margin-bottom: 15px;">
                        <?php _e('Monitor server health and get alerts for potential DDoS attacks, CPU overload, and memory pressure.', 'errorvault'); ?>
                    </p>

                    <table class="form-table">
                        <tr>
                            <th scope="row"><?php _e('Enable Health Monitoring', 'errorvault'); ?></th>
                            <td>
                                <label>
                                    <input type="checkbox" name="errorvault_settings[health_monitoring_enabled]" value="1"
                                        <?php checked(!empty($settings['health_monitoring_enabled'])); ?>>
                                    <?php _e('Monitor server health and send alerts', 'errorvault'); ?>
                                </label>
                            </td>
                        </tr>

                        <tr>
                            <th scope="row">
                                <label for="cpu_load_threshold"><?php _e('CPU Load Threshold', 'errorvault'); ?></label>
                            </th>
                            <td>
                                <input type="number" name="errorvault_settings[cpu_load_threshold]" id="cpu_load_threshold"
                                    value="<?php echo esc_attr($settings['cpu_load_threshold'] ?? 2.0); ?>"
                                    min="0.5" max="10" step="0.1" class="small-text">
                                <span>× CPU cores</span>
                                <p class="description"><?php _e('Alert when load average exceeds this multiple of CPU cores (e.g., 2.0 = 200% capacity). The load average is the whole server\'s. If the plugin can\'t read the core count, which is common on shared hosting, it sends no CPU alerts.', 'errorvault'); ?></p>
                            </td>
                        </tr>

                        <tr>
                            <th scope="row">
                                <label for="memory_threshold"><?php _e('Memory Threshold', 'errorvault'); ?></label>
                            </th>
                            <td>
                                <input type="number" name="errorvault_settings[memory_threshold]" id="memory_threshold"
                                    value="<?php echo esc_attr($settings['memory_threshold'] ?? 80); ?>"
                                    min="50" max="99" class="small-text">
                                <span>%</span>
                                <p class="description"><?php _e('Alert when memory usage exceeds this percentage of the PHP memory limit.', 'errorvault'); ?></p>
                            </td>
                        </tr>

                        <tr>
                            <th scope="row">
                                <label for="request_rate_threshold"><?php _e('Request Rate Threshold', 'errorvault'); ?></label>
                            </th>
                            <td>
                                <input type="number" name="errorvault_settings[request_rate_threshold]" id="request_rate_threshold"
                                    value="<?php echo esc_attr($settings['request_rate_threshold'] ?? 100); ?>"
                                    min="10" max="10000" class="small-text">
                                <span><?php _e('requests/minute', 'errorvault'); ?></span>
                                <p class="description"><?php _e('Alert when requests per minute exceed this threshold (potential DDoS indicator).', 'errorvault'); ?></p>
                            </td>
                        </tr>

                        <tr>
                            <th scope="row">
                                <label for="request_spike_threshold"><?php _e('Traffic Spike Detection', 'errorvault'); ?></label>
                            </th>
                            <td>
                                <input type="number" name="errorvault_settings[request_spike_threshold]" id="request_spike_threshold"
                                    value="<?php echo esc_attr($settings['request_spike_threshold'] ?? 3.0); ?>"
                                    min="1.5" max="10" step="0.5" class="small-text">
                                <span>× normal rate</span>
                                <p class="description"><?php _e('Alert when traffic suddenly increases by this factor (e.g., 3.0 = 300% increase).', 'errorvault'); ?></p>
                            </td>
                        </tr>

                        <tr>
                            <th scope="row">
                                <label for="alert_cooldown"><?php _e('Alert Cooldown', 'errorvault'); ?></label>
                            </th>
                            <td>
                                <select name="errorvault_settings[alert_cooldown]" id="alert_cooldown">
                                    <option value="60" <?php selected($settings['alert_cooldown'] ?? 300, 60); ?>><?php _e('1 minute', 'errorvault'); ?></option>
                                    <option value="300" <?php selected($settings['alert_cooldown'] ?? 300, 300); ?>><?php _e('5 minutes', 'errorvault'); ?></option>
                                    <option value="600" <?php selected($settings['alert_cooldown'] ?? 300, 600); ?>><?php _e('10 minutes', 'errorvault'); ?></option>
                                    <option value="1800" <?php selected($settings['alert_cooldown'] ?? 300, 1800); ?>><?php _e('30 minutes', 'errorvault'); ?></option>
                                    <option value="3600" <?php selected($settings['alert_cooldown'] ?? 300, 3600); ?>><?php _e('1 hour', 'errorvault'); ?></option>
                                </select>
                                <p class="description"><?php _e('Minimum time between alerts of the same type.', 'errorvault'); ?></p>
                            </td>
                        </tr>
                    </table>
                </div>

                <?php
                // Get diagnostics if health monitoring is enabled
                if (!empty($settings['health_monitoring_enabled'])) {
                    $health_monitor = new ErrorVault_Health_Monitor();
                    $diagnostics = $health_monitor->get_diagnostics();
                    $api = new ErrorVault_API();
                    $failures = $api->get_connection_failures();
                    ?>
                    <div class="errorvault-card">
                        <h2><?php _e('Connection Diagnostics', 'errorvault'); ?></h2>
                        <table class="widefat" style="margin-top: 10px;">
                            <tbody>
                                <tr>
                                    <td style="width: 30%; font-weight: 600;"><?php _e('Status', 'errorvault'); ?></td>
                                    <td>
                                        <?php if ($diagnostics['enabled']): ?>
                                            <span style="color: #46b450;">● <?php _e('Active', 'errorvault'); ?></span>
                                        <?php else: ?>
                                            <span style="color: #dc3232;">● <?php _e('Inactive', 'errorvault'); ?></span>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                                <tr>
                                    <td style="font-weight: 600;"><?php _e('Health Check Cron', 'errorvault'); ?></td>
                                    <td><?php echo esc_html($diagnostics['health_cron_scheduled']); ?></td>
                                </tr>
                                <tr>
                                    <td style="font-weight: 600;"><?php _e('Heartbeat Cron', 'errorvault'); ?></td>
                                    <td><?php echo esc_html($diagnostics['heartbeat_cron_scheduled']); ?></td>
                                </tr>
                                <tr>
                                    <td style="font-weight: 600;"><?php _e('Consecutive Failures', 'errorvault'); ?></td>
                                    <td>
                                        <?php 
                                        $consecutive = $diagnostics['consecutive_failures'];
                                        if ($consecutive > 0) {
                                            echo '<span style="color: #dc3232; font-weight: 600;">' . esc_html($consecutive) . '</span>';
                                        } else {
                                            echo '<span style="color: #46b450;">0</span>';
                                        }
                                        ?>
                                    </td>
                                </tr>
                                <tr>
                                    <td style="font-weight: 600;"><?php _e('Total Failures Logged', 'errorvault'); ?></td>
                                    <td><?php echo esc_html($diagnostics['total_failures']); ?></td>
                                </tr>
                            </tbody>
                        </table>

                        <?php if (!empty($diagnostics['recent_failures'])): ?>
                        <h3 style="margin-top: 20px;"><?php _e('Recent Connection Failures', 'errorvault'); ?></h3>
                        <table class="widefat" style="margin-top: 10px;">
                            <thead>
                                <tr>
                                    <th><?php _e('Time', 'errorvault'); ?></th>
                                    <th><?php _e('Type', 'errorvault'); ?></th>
                                    <th><?php _e('Error', 'errorvault'); ?></th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($diagnostics['recent_failures'] as $failure): ?>
                                <tr>
                                    <td><?php echo esc_html($failure['timestamp']); ?></td>
                                    <td><code><?php echo esc_html($failure['type']); ?></code></td>
                                    <td><?php echo esc_html($failure['message']); ?></td>
                                </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                        <p style="margin-top: 10px;">
                            <button type="button" id="clear-failure-log" class="button button-secondary">
                                <?php _e('Clear Failure Log', 'errorvault'); ?>
                            </button>
                        </p>
                        <?php endif; ?>
                    </div>
                    <?php
                }
                ?>

                <div class="errorvault-card">
                    <h2><?php _e('Security Hardening', 'errorvault'); ?></h2>
                    <p class="description" style="margin-bottom: 15px;">
                        <?php _e('Add selected headers to responses generated by WordPress. Existing headers are preserved. Cached pages, static files and server/CDN responses may bypass these settings, so run a new external scan after saving.', 'errorvault'); ?>
                    </p>

                    <table class="form-table">
                        <tr>
                            <th scope="row"><?php _e('MIME Sniffing', 'errorvault'); ?></th>
                            <td>
                                <label>
                                    <input type="checkbox" name="errorvault_settings[security_header_nosniff]" value="1"
                                        <?php checked(!empty($settings['security_header_nosniff'])); ?>>
                                    <?php _e('Send X-Content-Type-Options: nosniff', 'errorvault'); ?>
                                </label>
                                <p class="description"><?php _e('Prevents browsers from interpreting a response as a different content type.', 'errorvault'); ?></p>
                            </td>
                        </tr>
                        <tr>
                            <th scope="row"><?php _e('Referrer Policy', 'errorvault'); ?></th>
                            <td>
                                <label>
                                    <input type="checkbox" name="errorvault_settings[security_header_referrer_policy]" value="1"
                                        <?php checked(!empty($settings['security_header_referrer_policy'])); ?>>
                                    <?php _e('Send Referrer-Policy: strict-origin-when-cross-origin', 'errorvault'); ?>
                                </label>
                                <p class="description"><?php _e('Keeps full referrer details on this origin and sends only the origin to HTTPS destinations.', 'errorvault'); ?></p>
                            </td>
                        </tr>
                        <tr>
                            <th scope="row"><?php _e('Frame Protection', 'errorvault'); ?></th>
                            <td>
                                <label>
                                    <input type="checkbox" name="errorvault_settings[security_header_frame_options]" value="1"
                                        <?php checked(!empty($settings['security_header_frame_options'])); ?>>
                                    <?php _e('Send X-Frame-Options: SAMEORIGIN', 'errorvault'); ?>
                                </label>
                                <p class="description"><?php _e('Reduces clickjacking risk. Leave this off if another website must embed your pages in a frame.', 'errorvault'); ?></p>
                            </td>
                        </tr>
                        <tr>
                            <th scope="row"><?php _e('Browser Features', 'errorvault'); ?></th>
                            <td>
                                <label>
                                    <input type="checkbox" name="errorvault_settings[security_header_permissions_policy]" value="1"
                                        <?php checked(!empty($settings['security_header_permissions_policy'])); ?>>
                                    <?php _e('Send a Permissions-Policy header', 'errorvault'); ?>
                                </label>
                                <p style="margin-top: 8px;">
                                    <input type="text" name="errorvault_settings[security_permissions_policy]" id="security_permissions_policy"
                                        value="<?php echo esc_attr($settings['security_permissions_policy'] ?? ErrorVault_Security_Hardening::DEFAULT_PERMISSIONS_POLICY); ?>"
                                        class="large-text" maxlength="1000">
                                </p>
                                <p class="description"><?php _e('The default disables sensitive browser features. Adjust it before enabling if the site uses location, camera, microphone, payments or USB.', 'errorvault'); ?></p>
                            </td>
                        </tr>
                        <tr>
                            <th scope="row"><?php _e('Technology Disclosure', 'errorvault'); ?></th>
                            <td>
                                <label>
                                    <input type="checkbox" name="errorvault_settings[security_remove_powered_by]" value="1"
                                        <?php checked(!empty($settings['security_remove_powered_by'])); ?>>
                                    <?php _e('Remove X-Powered-By from PHP responses', 'errorvault'); ?>
                                </label>
                                <p class="description"><?php _e('Your host or CDN may add it again; disabling expose_php in PHP configuration is more complete.', 'errorvault'); ?></p>
                            </td>
                        </tr>
                    </table>

                    <p class="description">
                        <strong><?php _e('Not managed here:', 'errorvault'); ?></strong>
                        <?php _e('Configure HSTS at the web server or CDN only after every required subdomain supports HTTPS. A Content-Security-Policy needs site-specific testing and should begin in Report-Only mode.', 'errorvault'); ?>
                    </p>
                </div>

                <div class="errorvault-card">
                    <h2><?php _e('Backup Status', 'errorvault'); ?></h2>
                    <p class="description" style="margin-bottom: 15px;">
                        <?php _e('Monitor automated backup operations. Backups are triggered from your Error-Vault dashboard and run automatically.', 'errorvault'); ?>
                    </p>

                    <?php
                    $backup_status = EV_Backup_Helpers::get_backup_status();
                    $requirements = EV_Backup_Helpers::check_requirements();
                    ?>

                    <table class="widefat" style="margin-bottom: 15px;">
                        <tbody>
                            <tr>
                                <td style="font-weight: 600; width: 200px;"><?php _e('Cron Scheduled', 'errorvault'); ?></td>
                                <td>
                                    <?php if ($backup_status['cron_scheduled']): ?>
                                        <span style="color: #46b450;">✓ <?php _e('Active', 'errorvault'); ?></span>
                                    <?php else: ?>
                                        <span style="color: #dc3232;">✗ <?php _e('Not Scheduled', 'errorvault'); ?></span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                            <tr>
                                <td style="font-weight: 600;"><?php _e('Next Poll', 'errorvault'); ?></td>
                                <td>
                                    <?php if ($backup_status['next_poll_time']): ?>
                                        <?php echo esc_html(date('Y-m-d H:i:s', $backup_status['next_poll_time'])); ?>
                                        <span style="color: #666;">(in <?php echo esc_html($backup_status['next_poll_human']); ?>)</span>
                                    <?php else: ?>
                                        <span style="color: #999;">—</span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                            <tr>
                                <td style="font-weight: 600;"><?php _e('Backup In Progress', 'errorvault'); ?></td>
                                <td>
                                    <?php if ($backup_status['backup_in_progress']): ?>
                                        <span style="color: #f0b849;">⏳ <?php _e('Yes', 'errorvault'); ?></span>
                                    <?php else: ?>
                                        <span style="color: #666;"><?php _e('No', 'errorvault'); ?></span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                            <tr>
                                <td style="font-weight: 600;"><?php _e('Requirements', 'errorvault'); ?></td>
                                <td>
                                    <?php if ($requirements['all_met']): ?>
                                        <span style="color: #46b450;">✓ <?php _e('All requirements met', 'errorvault'); ?></span>
                                    <?php else: ?>
                                        <span style="color: #dc3232;">✗ <?php _e('Missing requirements', 'errorvault'); ?></span>
                                        <?php if (!$requirements['zip_available']): ?>
                                            <br><span style="color: #dc3232; font-size: 12px;">• ZipArchive extension not available</span>
                                        <?php endif; ?>
                                        <?php if (!$requirements['storage_writable']): ?>
                                            <br><span style="color: #dc3232; font-size: 12px;">• No writable private folder for backup files (the folder above WordPress or wp-content)</span>
                                        <?php endif; ?>
                                        <?php if (!$requirements['api_configured']): ?>
                                            <br><span style="color: #dc3232; font-size: 12px;">• API not configured</span>
                                        <?php endif; ?>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        </tbody>
                    </table>

                    <div style="display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-bottom: 15px;">
                        <button type="button" id="trigger-backup-poll" class="button button-secondary">
                            <?php _e('Trigger Backup Poll Now', 'errorvault'); ?>
                        </button>
                        <button type="button" id="view-backup-logs" class="button button-secondary">
                            <?php _e('View Recent Logs', 'errorvault'); ?>
                        </button>
                        <button type="button" id="clear-backup-logs" class="button button-secondary">
                            <?php _e('Clear Logs', 'errorvault'); ?>
                        </button>
                        <span id="backup-result"></span>
                    </div>

                    <div id="backup-logs-container" style="display: none; margin-top: 15px;">
                        <h3><?php _e('Recent Backup Logs', 'errorvault'); ?></h3>
                        <div id="backup-logs-content" style="background: #f5f5f5; padding: 15px; border-radius: 4px; max-height: 400px; overflow-y: auto; font-family: monospace; font-size: 12px; white-space: pre-wrap;">
                            <?php _e('Loading...', 'errorvault'); ?>
                        </div>
                    </div>
                </div>

                <div class="errorvault-card">
                    <h2><?php _e('Security Scan', 'errorvault'); ?></h2>
                    <p class="description" style="margin-bottom: 15px;">
                        <?php _e('Checks core files against WordPress.org, looks for rogue administrators, malicious plugins, webshells and backdoors, and reports the results to Error-Vault. Runs automatically every 24 hours.', 'errorvault'); ?>
                    </p>

                    <?php
                    $last_scan = ErrorVault_Security_Scanner::get_last_scan();
                    $status_labels = array(
                        'clean' => array(__('Clean', 'errorvault'), '#46b450'),
                        'at_risk' => array(__('At risk', 'errorvault'), '#f0b849'),
                        'suspicious' => array(__('Suspicious', 'errorvault'), '#e67e22'),
                        'compromised' => array(__('Compromised', 'errorvault'), '#dc3232'),
                    );
                    ?>
                    <table class="widefat" style="margin-bottom: 15px;">
                        <tbody>
                            <tr>
                                <td style="font-weight: 600; width: 200px;"><?php _e('Last Scan', 'errorvault'); ?></td>
                                <td>
                                    <?php if (!empty($last_scan['time'])): ?>
                                        <?php echo esc_html(sprintf(__('%s ago', 'errorvault'), human_time_diff($last_scan['time']))); ?>
                                    <?php else: ?>
                                        <span style="color: #999;"><?php _e('Not yet', 'errorvault'); ?></span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                            <tr>
                                <td style="font-weight: 600;"><?php _e('Result', 'errorvault'); ?></td>
                                <td>
                                    <?php if (!empty($last_scan['error'])): ?>
                                        <span style="color: #dc3232;"><?php echo esc_html(sprintf(__('Failed: %s', 'errorvault'), $last_scan['error'])); ?></span>
                                    <?php elseif (!empty($last_scan['status']) && isset($status_labels[$last_scan['status']])): ?>
                                        <strong style="color: <?php echo esc_attr($status_labels[$last_scan['status']][1]); ?>;"><?php echo esc_html($status_labels[$last_scan['status']][0]); ?></strong>
                                        <?php if (!empty($last_scan['url'])): ?>
                                            &nbsp;<a href="<?php echo esc_url($last_scan['url']); ?>" target="_blank" rel="noopener"><?php _e('View report in Error-Vault', 'errorvault'); ?> &rarr;</a>
                                        <?php endif; ?>
                                    <?php else: ?>
                                        <span style="color: #999;">—</span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                            <tr>
                                <td style="font-weight: 600;"><?php _e('wp2shell Protection', 'errorvault'); ?></td>
                                <td>
                                    <?php if (ErrorVault_Security_Scanner::virtual_patch_active()): ?>
                                        <span style="color: #f0b849;">⚠ <?php _e('Your WordPress version is vulnerable. Anonymous REST batch requests are being blocked. Update WordPress now.', 'errorvault'); ?></span>
                                    <?php elseif (ErrorVault_Security_Scanner::is_wp2shell_vulnerable(ErrorVault_Security_Scanner::installed_wp_version())): ?>
                                        <span style="color: #dc3232;">✗ <?php _e('Your WordPress version is vulnerable and the virtual patch is disabled. Update WordPress now.', 'errorvault'); ?></span>
                                    <?php else: ?>
                                        <span style="color: #46b450;">✓ <?php _e('This WordPress version is not affected', 'errorvault'); ?></span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                            <tr>
                                <td style="font-weight: 600;"><?php _e('Remote Cleanup', 'errorvault'); ?></td>
                                <td>
                                    <?php if (defined('ERRORVAULT_DISABLE_REMOTE_ACTIONS') && ERRORVAULT_DISABLE_REMOTE_ACTIONS): ?>
                                        <input type="hidden" name="errorvault_settings[allow_remote_actions]" value="<?php echo !empty($settings['allow_remote_actions']) ? '1' : ''; ?>">
                                        <span style="color: #666;"><?php _e('Disabled by ERRORVAULT_DISABLE_REMOTE_ACTIONS in wp-config.php', 'errorvault'); ?></span>
                                    <?php else: ?>
                                        <label>
                                            <input type="checkbox" name="errorvault_settings[allow_remote_actions]" value="1"
                                                <?php checked(!empty($settings['allow_remote_actions']) && empty($settings['disable_remote_actions'])); ?>>
                                            <?php _e('Allow actions requested from the Error-Vault dashboard', 'errorvault'); ?>
                                        </label>
                                        <p class="description"><?php _e('Off by default. Covers restoring backups and undoing a restore, quarantining flagged files (restorable), removing malicious plugins, reinstalling plugins/core from WordPress.org, deleting rogue admins and rotating salts. While it is off, these requests are refused and a notice appears here in wp-admin. Nothing sent by Error-Vault is ever run as code.', 'errorvault'); ?></p>
                                    <?php endif; ?>
                                </td>
                            </tr>
                            <tr>
                                <td style="font-weight: 600;"><?php _e('Draft Pages', 'errorvault'); ?></td>
                                <td>
                                    <?php if (defined('ERRORVAULT_DISABLE_REMOTE_ACTIONS') && ERRORVAULT_DISABLE_REMOTE_ACTIONS): ?>
                                        <input type="hidden" name="errorvault_settings[allow_content_drafts]" value="<?php echo !empty($settings['allow_content_drafts']) ? '1' : ''; ?>">
                                        <span style="color: #666;"><?php _e('Disabled by ERRORVAULT_DISABLE_REMOTE_ACTIONS in wp-config.php', 'errorvault'); ?></span>
                                    <?php else: ?>
                                        <label>
                                            <input type="checkbox" name="errorvault_settings[allow_content_drafts]" value="1"
                                                <?php checked(!empty($settings['allow_content_drafts'])); ?>>
                                            <?php _e('Allow draft pages from the Error-Vault dashboard', 'errorvault'); ?>
                                        </label>
                                        <p class="description"><?php _e('Off by default. Pages written in the dashboard from your AI visibility results are saved here as new draft pages for you to review and publish. Nothing is published, and existing pages are never changed. Only headings, paragraphs, lists, emphasis, quotes and links are kept.', 'errorvault'); ?></p>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        </tbody>
                    </table>

                    <div style="display: flex; gap: 10px; align-items: center; flex-wrap: wrap;">
                        <button type="button" id="run-security-scan" class="button button-secondary">
                            <?php _e('Run Security Scan Now', 'errorvault'); ?>
                        </button>
                        <span id="security-scan-result"></span>
                    </div>
                </div>

                <div class="errorvault-card">
                    <h2><?php _e('Test Connection', 'errorvault'); ?></h2>
                    <p><?php _e('Send a test error or health report to verify your connection is working.', 'errorvault'); ?></p>
                    <div style="display: flex; gap: 10px; align-items: center; flex-wrap: wrap;">
                        <button type="button" id="test-connection" class="button button-primary">
                            <?php _e('Test Connection (Ping)', 'errorvault'); ?>
                        </button>
                        <button type="button" id="send-test-error" class="button button-secondary">
                            <?php _e('Send Test Error', 'errorvault'); ?>
                        </button>
                        <button type="button" id="send-test-health" class="button button-secondary">
                            <?php _e('Send Test Health Report', 'errorvault'); ?>
                        </button>
                        <span id="test-result"></span>
                    </div>
                </div>

                <?php submit_button(__('Save Settings', 'errorvault')); ?>
            </form>
        </div>
        <?php
    }

    /**
     * Add dashboard widget
     */
    public function add_dashboard_widget() {
        if (!current_user_can('manage_options')) {
            return;
        }

        if (empty($this->settings['enabled']) || empty($this->settings['api_token'])) {
            return;
        }

        wp_add_dashboard_widget(
            'errorvault_dashboard_widget',
            __('Error-Vault Status', 'errorvault'),
            array($this, 'render_dashboard_widget')
        );
    }

    /**
     * Render dashboard widget
     */
    public function render_dashboard_widget() {
        $stats = $this->api->get_stats();

        if (!$stats) {
            echo '<p>' . __('Unable to load statistics. Check your connection settings.', 'errorvault') . '</p>';
            return;
        }
        ?>
        <div class="errorvault-widget">
            <div class="errorvault-stats">
                <div class="stat">
                    <span class="number"><?php echo number_format($stats['total_errors']); ?></span>
                    <span class="label"><?php _e('Total Errors', 'errorvault'); ?></span>
                </div>
                <div class="stat">
                    <span class="number error"><?php echo number_format($stats['new_errors']); ?></span>
                    <span class="label"><?php _e('New', 'errorvault'); ?></span>
                </div>
                <div class="stat">
                    <span class="number"><?php echo number_format($stats['last_24h']); ?></span>
                    <span class="label"><?php _e('Last 24h', 'errorvault'); ?></span>
                </div>
            </div>
            <p>
                <a href="https://error-vault.com/dashboard" target="_blank">
                    <?php _e('View Error-Vault Dashboard', 'errorvault'); ?> &rarr;
                </a>
            </p>
        </div>
        <?php
    }

    /**
     * AJAX: Verify token
     */
    public function ajax_verify_token() {
        check_ajax_referer('errorvault_admin', 'nonce');

        if (!current_user_can('manage_options')) {
            wp_send_json_error('Unauthorized');
        }

        $endpoint = isset($_POST['endpoint']) ? esc_url_raw($_POST['endpoint']) : '';
        $token = isset($_POST['token']) ? sanitize_text_field($_POST['token']) : '';

        $result = $this->api->verify_token($endpoint, $token);

        wp_send_json($result);
    }

    /**
     * AJAX: Send test error
     */
    public function ajax_test_error() {
        check_ajax_referer('errorvault_admin', 'nonce');

        if (!current_user_can('manage_options')) {
            wp_send_json_error('Unauthorized');
        }

        $error_data = array(
            'message' => 'Test error from Error-Vault WordPress plugin',
            'severity' => 'warning',
            'file' => __FILE__,
            'line' => __LINE__,
            'stack_trace' => 'This is a test error sent from the Error-Vault settings page.',
            'context' => array('test' => true),
            'php_version' => PHP_VERSION,
            'wp_version' => get_bloginfo('version'),
            'url' => admin_url('options-general.php?page=errorvault'),
            'request_method' => 'POST',
        );

        $success = $this->api->send_error($error_data);

        if ($success) {
            wp_send_json_success('Test error sent successfully');
        } else {
            wp_send_json_error('Failed to send test error');
        }
    }

    /**
     * AJAX: Clear connection failure log
     */
    public function ajax_clear_failures() {
        check_ajax_referer('errorvault_admin', 'nonce');

        if (!current_user_can('manage_options')) {
            wp_send_json_error('Unauthorized');
        }

        $this->api->clear_failure_log();

        wp_send_json_success('Failure log cleared successfully');
    }

    /**
     * AJAX: Trigger backup poll
     */
    public function ajax_trigger_backup_poll() {
        check_ajax_referer('errorvault_admin', 'nonce');

        if (!current_user_can('manage_options')) {
            wp_send_json_error('Unauthorized');
        }

        $result = EV_Backup_Helpers::trigger_manual_poll();

        if ($result['success']) {
            wp_send_json_success($result['message']);
        } else {
            wp_send_json_error($result['error']);
        }
    }

    /**
     * AJAX: Get backup logs
     */
    public function ajax_get_backup_logs() {
        check_ajax_referer('errorvault_admin', 'nonce');

        if (!current_user_can('manage_options')) {
            wp_send_json_error('Unauthorized');
        }

        $logs = EV_Backup_Helpers::get_recent_log_entries(100);

        if (empty($logs)) {
            wp_send_json_success(array(
                'logs' => 'No backup logs found. Logs will appear here after the first backup operation.'
            ));
        } else {
            wp_send_json_success(array(
                'logs' => implode("\n", $logs)
            ));
        }
    }

    /**
     * AJAX: Clear backup logs
     */
    public function ajax_clear_backup_logs() {
        check_ajax_referer('errorvault_admin', 'nonce');

        if (!current_user_can('manage_options')) {
            wp_send_json_error('Unauthorized');
        }

        EV_Backup_Helpers::clear_log();

        wp_send_json_success('Backup logs cleared successfully');
    }
}
