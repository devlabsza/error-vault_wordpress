=== Error-Vault ===
Contributors: errorvault
Tags: error logging, debugging, error monitoring, php errors, developer tools, server health
Requires at least: 5.8
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 1.14.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Send PHP errors to your centralized Error-Vault dashboard for easy monitoring across all your WordPress sites.

== Description ==

Error-Vault is a centralized error monitoring solution for WordPress. Instead of hunting through server log files, all your PHP errors, warnings, and notices are automatically sent to your Error-Vault dashboard.

**Features:**

* Real-time error logging to your Error-Vault portal
* Automatic grouping of identical errors
* Full stack traces for easy debugging
* Configurable severity levels (notices, warnings, errors, critical, fatal)
* Batch sending to minimize performance impact
* Exclude patterns to filter out known issues
* Dashboard widget showing error statistics
* Works with any hosting provider
* Opt-in response security headers with per-header controls

**How It Works:**

1. Create an account at your Error-Vault portal
2. Add your WordPress site and get an API token
3. Install this plugin and enter your API endpoint and token
4. Errors are automatically sent to your dashboard!

== Installation ==

**From WordPress Admin (Recommended):**
1. Go to Plugins > Add New > Upload Plugin
2. Choose the plugin zip file and click "Install Now"
3. Activate the plugin
4. Go to Settings > Error-Vault to configure your API endpoint and token
5. Click "Verify Connection" to test the connection
6. Enable logging and save settings

**Manual Installation:**
1. Download the plugin zip from GitHub releases
2. Extract the zip file
3. **Important:** Rename the extracted folder to `errorvault-wordpress` (GitHub names it as `error-vault_wordpress-X.X.X`)
4. Upload the `errorvault-wordpress` folder to `/wp-content/plugins/`
5. Activate the plugin through the 'Plugins' menu in WordPress
6. Go to Settings > Error-Vault to configure your API endpoint and token
7. Click "Verify Connection" to test the connection
8. Enable logging and save settings

**Note:** The folder must be named `errorvault-wordpress` for updates to work correctly.

== Frequently Asked Questions ==

= Does this plugin slow down my site? =

No. The plugin sends errors asynchronously (non-blocking) so it doesn't affect page load times. You can also enable batch mode to send multiple errors at once.

= What errors are logged? =

By default, the plugin logs PHP errors, critical errors, and fatal errors. You can optionally enable logging of warnings and notices in the settings.

= Can I exclude certain errors? =

Yes! In the settings, you can add exclude patterns. Any error message containing these strings will be ignored.

= Where do I get my API token? =

Log in to your Error-Vault portal, add your site, and the API token will be displayed in the site settings.

== Changelog ==

= 1.14.0 =
* Added: JavaScript error capture for the front end, switched on per site in the Error-Vault dashboard. Reports up to 5 distinct errors per page view, with a public key that can only add browser errors.

= 1.13.0 =
* Added: plugin, theme and WordPress updates, installs, activations and removals are reported to Error-Vault as they happen, so the dashboard can show what changed just before an error started.

= 1.12.1 =
* Security: a malformed range in ERRORVAULT_TRUSTED_PROXIES (such as "203.0.113.0/" or "/abc") trusted every address, letting visitors choose their IP again. Malformed ranges are now skipped.
* Fixed: with Cloudflare in front of a local proxy (nginx, Varnish, Docker), visitors showed as Cloudflare's IPs. The visitor's IP now comes from Cloudflare's header.
* Privacy: a query string like "?=value" recorded the value as a parameter name. Only names are recorded now.
* Fixed: without traffic tracking, this site's CPU share showed as 0% instead of unknown.
* Fixed: simultaneous visits during a flood could each send an alert. Alert cooldowns are now claimed under a lock.

= 1.12.0 =
* Security: visitor IPs come from the connection itself. Cloudflare and proxy headers count only when the request really comes through them. Extra proxies: ERRORVAULT_TRUSTED_PROXIES or the errorvault_trusted_proxies filter.
* Performance: health monitoring no longer writes to the database on every visit. Visits are counted in small files in Error-Vault's private folder.
* The CPU alert says it is the whole server's load (on shared hosting that includes other sites), and gives this site's own CPU time and share.
* Fixed: false "CPU overload" alerts on shared hosting. When the server's core count can't be read, the plugin no longer assumes one core (which made any busy shared server look overloaded); it sends no CPU alert and reports the core count as unknown.
* The 5-minute health report includes the top IPs (masked), user agents, paths, status codes and PHP time for the last five minutes.

= 1.11.1 =
* Fixed: a security scan requested from the Error-Vault dashboard was put off by five minutes when the same check-in also delivered a draft page.
* "Run Security Scan Now" now says why a scan couldn't start (expired page, signed out, blocked request, server error, no response, WP-Cron not running), and says when WP-Cron is turned off so the scan waits for the server's cron job.

= 1.11.0 =
* Draft pages: pages written in the Error-Vault dashboard from AI visibility results can be saved on the site as new draft pages. Off by default; turn on "Allow draft pages" under Settings, Error-Vault. Nothing is published and existing pages are never changed.
* Saving a draft page no longer triggers a full security scan.

= 1.10.2 =
* Add opt-in controls for nosniff, Referrer-Policy, SAMEORIGIN, Permissions-Policy and removal of X-Powered-By from WordPress responses.
* Preserve existing host/plugin headers and keep HSTS and CSP as explicit server/site-specific configuration.

= 1.10.1 =
* Security: only Error-Vault's own reported plugin file is exempt from the review for recently added plugins outside WordPress.org, preventing a lookalike plugin from avoiding review.
* Security: backup, quarantine and dependency-folder scan exclusions now apply only in their legitimate locations; PHP hidden in lookalike folders is inspected.
* Security: restored SQL is validated end to end; multi-table drops, data-copying statements, expressions and server-wide settings are refused.

= 1.10.0 =
* Security: database dumps, full-site backup archives (which include wp-config.php) and the backup log are now kept in a private folder, not the public uploads folder.
* Security: the scan detects webshells it missed (such as `echo shell_exec(...)`, short-tag code and compressed PHAR files) and no longer accepts a backdoored wp-includes/version.php as verified core.
* Security: error reports no longer include call arguments, such as passwords, from exception stack traces.
* Restore and undo: undo no longer deletes plugins, themes and uploads after a WordPress update; a restore that fails part-way puts everything back; the previous undo point is kept until a new restore succeeds; another install's tables in a shared database are never touched; symlinked plugins, .git and node_modules folders are kept.
* WordPress's fatal-error protection (the critical error page and recovery mode) works again on sites with Error-Vault enabled.
* Remote actions from the Error-Vault dashboard, including restore and undo, are now opt-in. wp-admin shows a notice when a request was refused.
* The scan now also reviews themes, WordPress drop-ins and PHP in mu-plugin subdirectories.

= 1.9.1 =
* Fix Wordfence and AIOS loader recognition and expand official WP-CLI checksums.
* Recognize WP Hide environment data and avoid treating uploads location alone as an infection indicator.
* Explain failed tool verification and report actual cron inspection counts.

= 1.9.0 =
* Verify AIOS bootstrap and official WP-CLI files using content evidence to reduce false alerts.
* Improve uploads and root PHP inspection, including double extensions.
* Inspect suspicious WP-Cron callbacks and arguments and readable system cron entries.
* Report incomplete scan coverage explicitly and invalidate reviewed-file trust when contents change.

= 1.3.2 =
* Fixed API endpoint placeholder to match actual portal URL (error-vault.com)
* Fixed CSS layout issue with settings notification overlapping version badge
* Added GitHub Actions workflow for automatic release packaging
* Improved updater to prefer properly named release assets
* Added fallback folder renaming for GitHub zipball downloads
* Updated installation documentation with clear manual setup instructions

= 1.3.1 =
* Added automatic update system from GitHub releases
* Plugin now checks for updates and notifies when new versions are available
* Seamless one-click updates directly from WordPress admin

= 1.3.0 =
* **Major Reliability Improvements**
* Added heartbeat/ping system to prevent sites from stopping reporting
* Dual cron jobs: Health check + Heartbeat (every 5 minutes each)
* Connection failure tracking with automatic logging
* Admin email notifications after 5 consecutive connection failures
* New diagnostics dashboard showing connection status and cron schedules
* Test Connection button for quick connectivity verification
* Connection failure history table with clear log functionality
* Non-blocking heartbeat requests for optimal performance
* Fixed open_basedir restriction warning for /proc/cpuinfo access

= 1.2.2 =
* Added URL tracking to health monitoring alerts
* Health alerts now include top targeted URLs during high traffic
* Enhanced portal display with formatted URL and IP tables
* Improved visual presentation of traffic spike data

= 1.2.0 =
* Added comprehensive server health monitoring
* CPU load monitoring with configurable thresholds
* Memory usage tracking and alerts
* Request rate monitoring for DDoS detection
* Traffic spike detection
* Configurable alert cooldowns
* Health report dashboard in portal
* Test health report functionality

= 1.0.0 =
* Initial release
* Real-time error logging to Error-Vault portal
* Automatic error grouping
* Full stack traces
* Configurable severity levels
* Batch sending support
* Exclude patterns
* Dashboard widget

== Upgrade Notice ==

= 1.10.2 =
Adds opt-in response hardening under Settings > Error-Vault. Enable only the headers appropriate for the site, purge page caches, and verify with a fresh external scan.

= 1.10.1 =
Important security hardening for malware scan exclusions, Error-Vault plugin identification and backup database imports. Update and run a fresh security scan.

= 1.10.0 =
Important security and restore fixes. Remote actions from the dashboard, including backup restore and undo, stay off until you turn them on in Settings > Error-Vault. Run a fresh security scan after updating.

= 1.9.1 =
Fixes known-tool recognition gaps in 1.9.0. Run a fresh scan after updating. Unverified executable uploads still require review.

= 1.9.0 =
Improves security scan accuracy and adds cron inspection. Run a fresh scan after updating; partial coverage and review findings do not establish that a site is clean.

= 1.3.1 =
Automatic updates from GitHub! Plugin now checks for new versions and allows one-click updates.

= 1.3.0 =
Major reliability update! Heartbeat system prevents sites from stopping reporting. Includes diagnostics dashboard and connection failure tracking.

= 1.2.2 =
Enhanced health monitoring with URL tracking during traffic spikes and attacks.

= 1.2.0 =
Server health monitoring added! Track CPU, memory, disk usage, and detect potential DDoS attacks.

= 1.0.0 =
Initial release of Error-Vault for WordPress.
