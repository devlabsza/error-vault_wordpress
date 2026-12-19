# Changelog

All notable changes to ErrorVault WordPress Plugin will be documented in this file.

## [1.14.0] - 2026-12-19

### Added
- **JavaScript error capture**, switched on per site in the Error-Vault dashboard (off by default). While it is on, a small script at the top of each front-end page reports uncaught JavaScript errors and unhandled promise rejections. It sends at most 5 distinct errors per page view, skips the opaque "Script error." from cross-origin scripts and errors from browser extensions, and drops query strings from URLs. It uses a public browser key that can only add browser errors; the site's API token never reaches the page.
- The plugin asks the dashboard for the setting twice a day and when its settings are saved, so switching capture on or off takes effect within about 12 hours (sooner if you save the plugin settings).

## [1.13.0] - 2026-12-19

### Added
- **Plugin, theme and WordPress changes are reported as they happen.** Updates, installs, activations, deactivations and removals of plugins, theme updates and switches, and WordPress core updates are sent to Error-Vault with the time they happened. The dashboard shows them on each error ("Changes before it started"), so an error that began after an update points straight at it. Before this, the dashboard could only work changes out from the daily security scan, to within a day.
- Changes are queued and sent by a cron event a few seconds later, never during the request that made them. A failed send is retried within the hour; at most 50 changes are kept, and changes older than two days are dropped.

## [1.12.1] - 2026-12-04

### Security
- **A malformed trusted-proxy range trusted every address.** A range in `ERRORVAULT_TRUSTED_PROXIES` or the `errorvault_trusted_proxies` filter with a bad prefix (`203.0.113.0/`, `/abc`, `/0`, a negative number, or one over 32 for IPv4 or 128 for IPv6) was read as `/0`, which matches every IPv4 address. Any visitor could then set their IP with `X-Forwarded-For`, which 1.12.0 had fixed. Malformed ranges are now skipped; other ranges in the list still apply.

### Fixed
- **Cloudflare in front of a local proxy recorded Cloudflare's IPs as visitors.** With Visitor → Cloudflare → nginx, Varnish or Docker on the same server → PHP, the connection comes from a local address and the proxy's `X-Forwarded-For` hop is a Cloudflare address, which wasn't trusted. A Cloudflare hop recorded by the site's own proxy is now trusted, and the visitor's IP is taken from `CF-Connecting-IP`. The hop is written by the site's own proxy, so a visitor going around Cloudflare can't fake it.
- **Query values could be recorded.** A parameter with an empty name (`/?=value`) recorded the value in the traffic paths, because `strtok()` skips a leading `=`. Only parameter names are recorded now.
- **"About 0% of the load" without traffic tracking.** When the traffic folder can't be created, this site's PHP time isn't measured. Reports now send `site_cpu_seconds_per_minute` and `site_share_percent` as null, and CPU alerts leave out the site's share.
- **Simultaneous alerts during a flood.** Cooldowns were checked and claimed without a lock, so visits at the same moment could each send an alert or overwrite another alert type's cooldown. They are now claimed under a file lock; a visit that finds it taken leaves alerting to the other. Temporary state files also get unique names.
- The request-rate alert says its unique-IP count covers the last 2 minutes, since the rate is for this minute.
- A core count of 0 from `nproc` or `sysctl` now falls through to the next method instead of being used.

## [1.12.0] - 2026-12-02

### Fixed
- **Visitor IPs could be faked.** The health monitor, error reports and the admin last-login record trusted `CF-Connecting-IP` and `X-Forwarded-For` from anyone, so a visitor could choose the IP Error-Vault saw. Now `REMOTE_ADDR` is used unless the connection really comes from Cloudflare (its published ranges) or from a proxy on the site's own network (a loopback or private address). Other proxies can be added with `ERRORVAULT_TRUSTED_PROXIES` (comma-separated) in wp-config.php or the `errorvault_trusted_proxies` filter.
  - **Sites behind another proxy** (Sucuri, CloudFront or a host's load balancer on public addresses) will now see that proxy's IP for every visitor until it is added. The health report shows this: `traffic.ip_sources` says where IPs came from, and `traffic.ignored_forwarding_headers` counts visits whose forwarding headers weren't trusted.
- **Health monitoring added database load of its own.** Every visit wrote three transients (about six database writes), and counts were lost when visits overlapped. Visits are now counted by appending to small files in Error-Vault's private folder, and a normal visit makes no database writes. Alert cooldowns are kept there too. If the folder can't be created, reports say traffic tracking is unavailable instead of falling back to the database.
- **The core count was looked up on every visit**, including a `shell_exec('nproc')` on hosts that hide `/proc`. It is now cached for a day.
- **False "CPU overload" alerts on shared hosting.** When the plugin couldn't read the core count (shared hosts often hide `/proc` and turn off `shell_exec`), it assumed one core. It then divided the whole server's load average by 1, so a load of 2 on a 32-core shared server raised a warning, and 3 a critical alert, which never cleared. Now an unreadable core count is treated as unknown: no CPU alert is sent, the overall status leaves load out, and the health report sends `cpu.cores: null`, `cpu.load_percent: null` and `cpu.cores_known: false`. The plugin also tries `/sys/devices/system/cpu/online` and `NUMBER_OF_PROCESSORS` before giving up, and caches an unknown result for a day so it isn't probed on every visit.

### Changed
- **The CPU figure says what it measures.** It is the server's load average, which on shared hosting includes every other site on the machine. Alerts now say so, and give this site's own PHP CPU time per minute and its estimated share of the server's load. Reports carry `cpu.scope: "server"`, `cpu.site_cpu_seconds_per_minute` and `cpu.site_share_percent`.
- **The 5-minute health report describes the traffic.** Before, `traffic` was a count for the current part-minute. It now covers the last five complete minutes:
  - requests, average and peak per minute, and unique IPs;
  - the top IPs (masked as before), with the CPU time each used;
  - the top user agents, flagged when they look like tools or crawlers;
  - the top paths, with their CPU time and average response time;
  - status codes, visit kinds (front, admin, AJAX, REST, cron) and total PHP time.

  Query values are never recorded, only parameter names, so `/?s=anything` groups as `/?s`.
- **Request-rate and traffic-spike alerts** include the top user agents and IPs.
  - The details are worked out only when an alert is about to be sent, not on every visit over the threshold.
  - The cooldown is claimed before that work, so visits arriving during a flood don't each send one.
  - Details cover this minute and the last. A visit's details are written when it finishes, so `detail_coverage_percent` says how many counted visits they cover, and `potential_ddos` is set only when that is at least 80%.
- wp-admin page views are recorded with their PHP time but still don't count towards the request rate.
- Deactivating the plugin removes the traffic files.

## [1.11.1] - 2026-11-18

### Fixed
- **A requested scan was put off when a draft page arrived.** Since 1.11.0, a check-in that delivered only draft pages skipped the scan. That included a scan that was due or had been asked for from the Error-Vault dashboard, so it ran one check-in (about five minutes) later. It now runs in the same check-in.

### Changed
- **"Run Security Scan Now" says why a scan couldn't start.** Before, every failed request showed "Could not start the security scan". It now says whether the page had expired (reload it), the request was blocked (HTTP 403, often a security plugin or firewall), the site returned an error (with the HTTP status), or there was no response.
- It also says when you've been signed out, and when the reply wasn't the plugin's (a firewall or challenge page) instead of spinning forever.
- If the scan can't be queued, the button shows WordPress's reason instead of reporting success. A scan already queued is not queued twice, and one that has waited over two minutes is reported as WP-Cron not running.
- When `DISABLE_WP_CRON` is set, the button says the scan starts at the server's next cron run, instead of "started".
- When a scan or cleanup action is already running, a queued manual scan is skipped and the plugin logs why, instead of failing silently.

## [1.11.0] - 2026-11-12

### Added
- **Draft pages from the dashboard.** The Error-Vault dashboard can write a page from a site's AI visibility results: a question ChatGPT didn't mention the business for, or a recommendation to add content. Once the owner has reviewed and edited it there, they can send it to the site. The plugin saves it as a new **draft** page owned by the longest-standing administrator, ready to check and publish in WordPress.
  - Off by default, under its own setting (**Allow draft pages from the Error-Vault dashboard** in Settings > Error-Vault), separate from remote cleanup actions. `ERRORVAULT_DISABLE_REMOTE_ACTIONS` turns it off too. A page sent while the setting is off is refused, and wp-admin says so.
  - Always a new page with status `draft`: nothing is published, scheduled or made private, and no existing post or page is changed.
  - Only headings (h2, h3), paragraphs, lists, bold, italics, quotes and links (http, https, mailto, tel or site-relative, with no other attributes) are kept. Scripts and similar elements are removed with their contents, and HTML comments (block markup) and registered shortcodes are removed.
  - The meta description is stored on the page and filled into Yoast SEO or Rank Math when either is active.

### Changed
- A check-in that only saved draft pages no longer runs a full security scan afterwards.

## [1.10.2] - 2026-09-17

### Added
- **Opt-in security headers.** Settings > Error-Vault now has individual controls for `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `X-Frame-Options: SAMEORIGIN`, a configurable `Permissions-Policy`, and removal of `X-Powered-By` from PHP responses. Existing response headers are preserved, except for the explicitly selected removal.
- Header values are stripped of control characters and bounded before use. HSTS remains a server/CDN decision, and CSP remains site-specific; the plugin does not enable either automatically.
- The settings page explains that page caches, static files and host/CDN responses can bypass WordPress headers and should be checked with a fresh external scan.

## [1.10.1] - 2026-09-17

### Security
- **A plugin could pose as Error-Vault to avoid review.** Error-Vault comes from GitHub, not WordPress.org, so the dashboard doesn't flag it as a recently added plugin that isn't on WordPress.org. It recognised Error-Vault by its file name (`errorvault.php`) and plugin name, which any plugin can copy. A malicious plugin using both raised no review warning and no alert, although its files were still scanned for malware. Scan reports now include Error-Vault's own plugin file (`self_plugin_file`), and the dashboard exempts only that plugin. Reports from older versions don't include it. For those, only `errorvault-wordpress/errorvault.php` (where the updater installs Error-Vault) is exempt, and only if no other plugin has the same file name and plugin name.
- **PHP could be hidden from the security scan in any folder named like an excluded one.** The scan skipped every folder called `node_modules`, `.git`, `updraft`, `ai1wm-backups`, `backups-dup-lite`, `upgrade-temp-backup`, `errorvault-backups` or `errorvault-quarantine*`, wherever it was. A webshell in, for example, `wp-content/uploads/2026/09/node_modules/` was never inspected, and the report only showed the scan as partial. Each exclusion now applies only where it belongs:
  - Backup folders are skipped only directly in `wp-content`: `updraft`, `ai1wm-backups`, `backups-dup-lite` and WordPress's own `upgrade-temp-backup`.
  - Error-Vault's quarantine and restore undo point are skipped only at the folders it recorded creating, directly in `wp-content`. A record pointing anywhere else, such as `uploads`, no longer hides that folder.
  - `node_modules` and `.git` folders are always scanned. Inside a plugin or theme they're scanned after every other check, within the scan's remaining time and file limits, and the report names any that those limits cut short. Sites with large `node_modules` folders in plugins or themes may take longer to scan.
  - The old `uploads/errorvault-backups` folder, which never held PHP and is emptied by the next backup, is scanned like the rest of uploads.
- **A crafted backup could run a few unintended statements while its database was imported.** The importer only checked the *start* of each statement in `database.sql`, then ran the rest as written. A tampered or hand-made dump could therefore reach the live database: ``DROP TABLE IF EXISTS `wp_a`, `wp_users` `` dropped the live `wp_users` (only the first name was redirected to the temporary `evr_` copy), ``INSERT INTO `wp_options` SELECT ... FROM another_db`` and ``ALTER TABLE `wp_options` RENAME TO ...`` ran, and a `SET` that began with an allowed assignment could still change a server-wide variable (`SET FOREIGN_KEY_CHECKS = 0, GLOBAL read_only = 1`). Each statement is now validated end to end against exactly the shapes `mysqldump` (MySQL and MariaDB) and the plugin's own exporter produce — a single-table `DROP`, a `CREATE TABLE ( ... )` (no trailing `SELECT`/`LIKE`/`AS`), an `INSERT`/`REPLACE ... VALUES` whose tuples contain dump literals only (no expressions, variables or nested `SELECT`), `ALTER TABLE ... DISABLE`/`ENABLE KEYS` only, and `SET` of a fixed list of session variables or user variables (never `GLOBAL`/`@@GLOBAL`/`PERSIST`) — and anything else is skipped. Legitimate `mysqldump` and plugin-exporter backups import exactly as before. This only mattered for a dump whose bytes differed from what this site recorded, which already needs a matching recorded SHA-256 or an administrator's approval to be restored; the guarantee that only this site's table data and session settings run during an import (the code comment and the 1.10.0 note above) now holds for crafted dumps too, not just well-formed ones.

### Changed
- `errorvault_security_scan_skip_dirs` entries are now paths relative to `wp-content`. A plain name such as `my-cache` skips only `wp-content/my-cache`, not every folder with that name; give deeper folders as a path (`uploads/my-backups`) or an absolute path. `node_modules` and `.git` in the list aren't skipped: inside plugins and themes they're scanned last. `errorvault-backups` is no longer in the default list.

## [1.10.0] - 2026-09-16

### Security
- **Backup files could be downloaded by anyone.** Database dumps and archives were built in `wp-content/uploads/errorvault-backups/`, and full backups include `wp-config.php`. The public `backup.log` named each backup while it ran. Dumps, archives and the log are now kept in a private folder with a random name, outside the web root when possible (otherwise in `wp-content`). Anything left in the old folder is deleted on the next backup.
- **Restoring a "Database + Uploads" backup could put a database dump back into public uploads.** Those archives contained the in-progress dump. They no longer do, and a restore never puts that folder back. With a symlinked uploads folder these archives also stored wrong file names, losing media; names now follow the uploads folder as it appears to WordPress.
- **Error reports could include passwords.** Stack traces of uncaught exceptions included call arguments whenever `zend.exception_ignore_args` is off, which is PHP's default. They are now sent without arguments, like error traces.
- **The security scan missed common webshells.** Code such as `echo shell_exec($_GET['cmd'])` wasn't detected, because a keyword was joined to the word after it before matching. Also detected now: short-tag code when the scanning process has `short_open_tag` off, and compressed PHAR files with a PHP name, which were treated as plain data.
- **A backdoored `wp-includes/version.php` was reported as verified core.** Only plain `$variable = value;` statements are accepted now, and the core version is read so that a commented-out line can't change it. The wp2shell virtual patch also stays on while the code a request runs is still vulnerable, for example after an update from WP-CLI.
- **Removing a plugin from the dashboard could delete a symlinked plugin's shared source** outside the WordPress install. Plugin removal now has the same safety checks as quarantine, and neither acts through symbolic links.

### Fixed: restore and undo
- **Undo could delete plugins, themes and uploads.** The undo copy was kept in `wp-content/upgrade`, which WordPress empties before any update. Undo then removed the live folders and had nothing to put back. The copy is now kept in a randomly named `wp-content/errorvault-restore-*` folder, and undo refuses to start if anything it needs is missing.
- **A restore that failed part-way deleted the site's current plugins and themes**, for example when `uploads` is a separate mount. Every folder already swapped is now put back.
- **A failed restore destroyed the undo point of the previous one.** The previous undo point is now only replaced once a new restore succeeds.
- **Another WordPress install sharing the database could be overwritten.** Tables of an install whose prefix starts with this site's (such as `wp_shop_` next to `wp_`) are no longer exported, imported, swapped or dropped.
- Symlinked plugins, `.git` and `node_modules` folders, which backups leave out, are no longer removed by a restore.
- `wp-content/.htaccess` is no longer lost when undoing a restore that also replaced the root `.htaccess`.
- Only this site's table data and session settings run while a dump is imported. GTID and binary-log settings and view statements are skipped instead of changing the live database or failing the restore.
- A restore is refused while a backup or another restore is running. A restore refused for lack of disk space no longer blocks backups for 3 hours.
- An unreadable folder in an expired undo point no longer stops the 5-minute check-in.

### Fixed: scanning and error reporting
- **Sites with Error-Vault enabled lost WordPress's fatal-error protection.** Uncaught exceptions were swallowed, so the "critical error" page, recovery mode and pausing of the broken plugin never happened. They are now reported and then passed back to PHP.
- A dense PHP file, such as a large data table, could exhaust memory and stop every scan. Each file is now tokenized once, and files too dense for the memory limit are reported as a coverage gap.
- One file that couldn't be read (deleted mid-scan, or in a folder that can be listed but not entered) no longer aborts the whole scan.
- A fatal error while a report was being sent no longer prevents that fatal error from being reported.
- Stack traces of errors no longer start with Error-Vault's own handler.

### Changed
- **Remote actions are now opt-in**, including backup restore and undo. Sites updating from earlier versions start with them off; turn them on in Settings > Error-Vault. When the dashboard asks for an action while they're off, wp-admin shows a notice.
- The scan also reviews themes (inactive themes with PHP, unrecognised theme folders), WordPress drop-ins and PHP in mu-plugin subdirectories.
- New signatures catch request input that is passed to a command, or called as a function, one assignment later. Method calls such as `$this->$action()` are not flagged.
- Backups need a writable folder above WordPress or a writable `wp-content` (shown under Requirements on the settings page), instead of a writable uploads folder.

## [1.9.1] - 2026-09-11

### Fixed
- Recognize complete Wordfence root loaders with checksum-verified firewall targets, and accept both AIOS bootstrap filename spellings with the same content checks.
- Expand pinned official WP-CLI SHA-512 checksums to releases 2.0.0–2.12.0; report why tool verification failed instead of only listing an unknown file.
- Recognize the guarded JSON environment generated by WP Hide and plain data files with PHP suffixes. Unverified executable uploads remain review findings, but location alone is not an infection indicator. Redux directories are not blanket-excluded.
- Report actual WP-Cron event, callback and readable system cron file counts. Existing reports remain compatible with the portal's API categories.
- Add regression cases for loader tampering, generated environment data, cron coverage and uploads review classification.

## [1.9.0] - 2026-09-11

### Security scanner accuracy
- Verify complete AIOS bootstrap templates and their official-checksum firewall target; verify WP-CLI PHAR bytes against official SHA-512 release checksums. Names and branding are not allowlists.
- Inspect root PHP even without core checksums, including previously exempt firewall filenames. Ignore signature examples in comments/literal data rather than exempting the scanner itself.
- Distinguish inert PHP guards and compiler-halted data from executable uploads; inspect double extensions and configured uploads outside wp-content. Upload PHP is a review finding, not a blanket deletion instruction.
- Review WP-Cron argument patterns and registered callback locations, and readable /etc/crontab and /etc/cron.d entries. Never execute jobs or serialize objects during inspection. State host/user scheduler visibility limits explicitly.
- Report oversized/unreadable/excluded files and capped checks as partial coverage; do not emit a clean signature pass for incomplete scans. Keep report payloads within the API's 500-finding limit.
- Bind reviewed-file trust to content hashes so changes to the same filename are flagged again.
- Add standalone PHP 7.4+ regression tests; fixtures are never executed and are excluded from release packages.

## [1.8.1] - 2026-09-10

### Fixed
- **Updates now state the WordPress and PHP versions they need.** The plugin header declares `Requires at least: 5.8` and `Requires PHP: 7.4`. The updater reads each release's own `readme.txt` ("Requires at least", "Requires PHP", "Tested up to") and passes them to WordPress:
  - A release that needs newer PHP is shown as "does not work with your version of PHP" and is never auto-updated.
  - A release that needs newer WordPress isn't offered, the same as on WordPress.org.
  - Before, the requirements were hardcoded, and "Tested up to 6.4" flagged the plugin as untested on current WordPress.

## [1.8.0] - 2026-09-10

### Added
- **Full-site backups.** The database plus all of `wp-content` (themes, plugins, must-use plugins, languages; uploads optional) and `wp-config.php`, `.htaccess`, `.user.ini`, `robots.txt`. Caches, other backup tools' archives and quarantine are skipped. WordPress core isn't included, since it's reinstalled from WordPress.org. Full backups can be up to 2 GB (`errorvault_backup_max_bytes` filter). Each archive includes a `manifest.json`.
- **One-click restore from the Error-Vault dashboard**, with **undo for 7 days**:
  - The database is imported into temporary tables first, so the live site is untouched while it loads. The tables are then switched over in one atomic step, and `wp-content` folders are swapped with renames.
  - Error-Vault itself and its settings, the site URL, `wp-config.php` and WordPress core are kept.
  - Only archives this site recorded (SHA-256) when it made them restore without asking. Older or unknown archives need an administrator to click **Approve restore** in wp-admin.
- `errorvault_backup_chunk_size` filter for hosts that reject large upload requests (HTTP 413).

### Fixed
- **Database backups made without `mysqldump` corrupted every value containing `%`.** WordPress's escaping function swaps `%` for a random placeholder. Values are now escaped directly, and restoring an older backup repairs the placeholders.
- `mysqldump` warnings were written into the SQL dump (`2>&1`), breaking imports.
- Backups included every table in a shared database; now only this site's tables are included.
- **Settings: "Include PHP warnings" and "Send immediately" couldn't be switched off.** An unticked checkbox fell back to "on". Saves made in code no longer reset "Remote Cleanup" or crash on `exclude_patterns`.

## [1.7.3] - 2026-09-10

### Fixed
- **Updates always reported "failed" and could leave the plugin deactivated.** WordPress passes the install folder with a trailing slash and the updater compared it without one, so every update installed the files, moved them aside, "restored" them and reported an error. When the update was started from wp-admin, WordPress then left the plugin inactive. The comparison is now path-normalised.
  - Release zips are now published as `error-vault-wordpress.zip` (same `errorvault-wordpress` folder inside), so sites still on ≤1.7.2 update through their working fallback path instead of the broken one.
- **Fatal error "Call to a member function get_queried_object() on null".** The error reporter assumed WordPress was fully loaded. When another plugin or theme hit a fatal error early in the page load, the reporter crashed as well and hid the real error. Every step of collecting error context is now guarded, and a failure inside the reporter can never replace the error it's reporting.
- Uncaught exceptions are now written to the PHP error log with an HTTP 500, instead of an empty 200 page.
- **Security scan flagged `wp-includes/version.php` as a modified core file** on sites whose language differs from their WordPress package's (e.g. an en_ZA package with the site set to English). Checksums now follow the installed package's language, as WordPress core does. `version.php` is only flagged if it contains anything other than version assignments.

## [1.7.2] - 2026-09-10

### Changed
- Renamed to **Error-Vault** everywhere in WordPress (plugin name, Settings menu, page title, notices, dashboard widget) to match error-vault.com. Internal identifiers (plugin folder, option names, text domain) are unchanged, so existing installs update normally.
- Activating the plugin now takes you straight to **Settings → Error-Vault** to enter your API token.

### Fixed
- The plugin info "author" link pointed at errorvault.com instead of error-vault.com.

## [1.7.1] - 2026-09-10

### Fixed
- **New releases can show up late.** The updater cached GitHub's latest release for 12 hours, and nothing cleared it, so even **Dashboard → Updates → Check again** kept reporting the old version. Now:
  - "Check again" clears the cache and really re-checks GitHub.
  - Sites that are already up to date re-check hourly instead of every 12 hours.
  - The cache is cleared after any update completes.

## [1.7.0] - 2026-09-10

### Added
- **One-click cleanup from the ErrorVault dashboard.** Actions are queued in the portal and run on the site's next check-in (within 5 minutes), followed by an automatic rescan:
  - Quarantine flagged files or folders. Files are copied (folders zipped) into a non-executable quarantine outside the web root where possible, and can be restored.
  - Remove a malicious or unknown plugin (deactivate + quarantine).
  - Reinstall a modified plugin from WordPress.org (same version only).
  - Update or reinstall WordPress core from WordPress.org.
  - Delete a rogue administrator, reassigning their content to another admin.
  - Rotate the security keys/salts in `wp-config.php`, with a restorable backup, and log out all users.
  - Remove `active_plugins` entries that point outside the plugins folder.
- Safety rails, enforced on the site: `wp-config.php`, genuine core files, the active theme, top-level folders, ErrorVault itself and anything outside the install are never quarantined, and the last administrator can't be deleted. Nothing sent by ErrorVault is ever written to disk or executed. Turn this off under **Settings → ErrorVault → Remote Cleanup** or with `define('ERRORVAULT_DISABLE_REMOTE_ACTIONS', true);`.
- **Database checks** in the security scan: obfuscated scripts injected into posts or options, `active_plugins` entries that load files from outside the plugins folder, and WP-Cron events carrying code.
- `ERRORVAULT_API_BASE` constant for developing against a local portal.

## [1.6.0] - 2026-09-10

### Added
- **On-site security scan**, reported to your ErrorVault dashboard. It runs every 24 hours, or on demand from the portal or the plugin settings page. It checks:
  - WordPress core files against the official WordPress.org checksums, including unknown PHP files in `wp-admin`, `wp-includes` and the site root
  - Administrator accounts, read directly from the database so malware that hides users from the Users screen is caught, with last login time and IP
  - Plugins against WordPress.org plugin checksums, for modified or extra files, plus PHP folders in `wp-content/plugins` that aren't real plugins
  - Webshell and backdoor signatures, known wp2shell malware file hashes and `fun-<hex>` / `fun-proof-<hex>` attacker folders
  - PHP files and PHP-enabling `.htaccess` files in uploads, `auto_prepend_file` persistence, tampered `wp-config.php`, open registration as an admin role, and disabled core auto-updates
- **wp2shell protection (CVE-2026-63030 / CVE-2026-60137).** On affected WordPress versions (6.9.0–6.9.4, 7.0.0–7.0.1), anonymous requests to the REST batch endpoint are blocked and an admin notice urges an immediate update. Disable with `add_filter('errorvault_wp2shell_virtual_patch', '__return_false');`.
- Records last login time and IP for administrators, shown in the ErrorVault security report.

## [1.5.2] - 2026-04-16

### Fixed
- **Plugin could disappear after a failed update.** The zipball-fallback path in the updater deleted the old plugin folder before moving the new one into place — if the move failed (permissions, disk, filesystem quirk), the plugin was gone. The updater now moves the old folder to a backup location, attempts the rename, and restores the backup if the rename fails.
- Update failures are now surfaced as a dismissible admin notice instead of only appearing in `error_log`.

## [1.5.1] - 2026-04-16

### Fixed
- **Verify Connection button** — no longer errors with "Please enter both endpoint and token." The removed endpoint field is no longer required; button now validates the API token only.
- **Health monitoring heartbeat** — was silently disabled on new installs because it still checked for the removed `api_endpoint` setting. Now posts directly to the hardcoded `https://error-vault.com/api/v1/ping`.
- Removed stale `api_endpoint` default from activation hook.

## [1.5.0] - 2026-03-04

### Changed
- **Simplified Configuration**
  - Removed API Endpoint field from settings page
  - API URL now hardcoded to `https://error-vault.com`
  - Users only need to enter their API token
  - Cleaner, simpler setup process

### Fixed
- **API Configuration**
  - Hardcoded API endpoint in all classes
  - Error handler uses `https://error-vault.com/api/v1/errors`
  - Backup manager uses `https://error-vault.com` as base URL
  - Health monitor uses hardcoded endpoint
  - Dashboard link points to `https://error-vault.com/dashboard`

### Removed
- API Endpoint input field from settings page
- API endpoint validation in settings sanitization
- API endpoint checks in health monitor and backup helpers

---

## [1.4.9] - 2026-02-26

### Fixed
- **Critical: Database Export Timeout on Very Large Databases**
  - PHP export was being killed silently by web server
  - Backups never completed, always showed "attempt 1/3"
  - Failure counter couldn't increment because export never threw exception

### Added
- **mysqldump Support (Primary Export Method)**
  - Automatically uses `mysqldump` if available (10-100x faster)
  - Falls back to PHP export if mysqldump not found
  - Handles large databases that timeout in PHP
  - Searches common paths: `/usr/bin/mysqldump`, `/usr/local/bin/mysqldump`, etc.
  - Uses `--single-transaction` and `--quick` for optimal performance

- **Fixed Failure Counter Variable Scope**
  - Re-reads failure count in catch block
  - Properly increments and saves to transient
  - Now correctly shows "attempt 1/3", "attempt 2/3", "attempt 3/3"
  - Stops after 3 failures and marks backup as failed on portal

### Changed
- **Export Method Priority**
  1. Try `mysqldump` first (fastest, handles any size)
  2. Fall back to PHP export if mysqldump unavailable
  3. Log which method is being used

### Performance
- **mysqldump Benefits**
  - Can export multi-GB databases in minutes
  - No PHP memory limits
  - No execution time limits
  - Native MySQL performance
  - Handles millions of rows efficiently

---

## [1.4.8] - 2026-02-26

### Fixed
- **Database Export Timeout for Very Large Databases**
  - Removed time limits (set to 0 = unlimited)
  - Increased memory limit to 1024M
  - Reduced batch size from 50 to 25 rows for better memory management
  - Added memory cleanup after each batch

### Added
- **Better Progress Tracking for Large Exports**
  - More frequent progress updates (every 250 rows instead of 500)
  - Log total export time in minutes instead of seconds
  - Log final SQL file size after export
  - Warning message if export takes longer than 20 minutes
  - Better visibility into which tables are being processed

### Changed
- **Batch Processing Optimization**
  - Reduced batch size to 25 rows (was 50) to prevent memory exhaustion
  - Added `unset($rows)` after each batch to free memory immediately
  - Reset time limit for each table to prevent mid-table timeouts
  - More aggressive memory management for multi-million row tables

### Performance
- **Unlimited Execution Time**
  - `set_time_limit(0)` for both backup manager and exporter
  - Allows backups to run as long as needed for very large databases
  - Better suited for shared hosting with large databases
  - Prevents timeout errors on databases with millions of rows

---

## [1.4.7] - 2026-02-26

### Fixed
- **Infinite Retry Loop on Failed Backups**
  - Backups now stop after 3 failed attempts
  - Portal is notified when backup permanently fails
  - Failure count tracked per backup ID
  - Prevents endless retry cycles

### Added
- **Failure Tracking System**
  - Track failure count per backup ID using transients
  - Log attempt number (1/3, 2/3, 3/3)
  - Auto-cancel after 3 failures
  - Clear failure count on successful backup

- **Portal Notification on Failure**
  - New `mark_backup_failed()` method
  - POST to `/api/v1/backups/{id}/fail`
  - Sends error message and timestamp
  - Allows portal to update backup status

### Changed
- Backup attempts now show "attempt X/3" in logs
- After 3 failures, backup is marked as failed and removed from queue
- Failure transients expire after 24 hours
- Better logging for failure tracking

### Backend API Required
- **New Endpoint:** `POST /api/v1/backups/{id}/fail`
  - Marks backup as permanently failed
  - Request body: `{"error": "error message", "failed_at": "timestamp"}`
  - Should update backup status to "failed" and remove from pending queue

---

## [1.4.6] - 2026-02-26

### Fixed
- **ZIP Archive Creation Failure**
  - Added file existence check before adding to ZIP
  - Added file readability check
  - Better error logging with actual file paths
  - Log SQL file size before adding to archive

### Added
- **Enhanced Diagnostic Logging**
  - Log when SQL file doesn't exist at expected path
  - Log when SQL file exists but isn't readable
  - Log SQL file size before ZIP creation
  - More specific error messages for troubleshooting

### Changed
- Improved error messages to include actual file paths
- Better visibility into ZIP creation process

---

## [1.4.5] - 2026-02-26

### Fixed
- **Critical: Plugin Deactivation After Update**
  - Fixed "Plugin file does not exist" error after auto-update
  - Added plugin-specific check in `after_install` hook
  - Added `upgrader_clear_destination` filter for better update handling
  - Set `destination_name` to ensure WordPress recognizes plugin folder
  - Enhanced logging to debug update process

### Changed
- `after_install` now only processes updates for errorvault-wordpress plugin
- Added `clear_destination` filter to handle pre-update cleanup
- Improved error logging with plugin basename tracking

### Technical Details
- Check `$hook_extra['plugin']` matches `$this->plugin_slug` before processing
- Set `$result['destination_name']` to 'errorvault-wordpress'
- Log plugin basename during update process
- Ensures WordPress maintains plugin activation state after update

---

## [1.4.4] - 2026-02-26

### Fixed
- **HTTP 413 Upload Errors (Payload Too Large)**
  - Replaced single-file upload with chunked multipart upload
  - Files are now uploaded in 5MB chunks to avoid server size limits
  - Fixes "HTTP 413" errors on backups larger than ~10MB

### Added
- **Chunked Multipart Upload System**
  - Three-phase upload: initiate, upload chunks, complete
  - 5MB chunk size for optimal performance
  - Progress logging every 5 chunks
  - Automatic abort on failure with cleanup
  - Per-chunk retry logic with exponential backoff (up to 3 retries)
  - ETag tracking for each uploaded part

### Changed
- Upload endpoint structure:
  - `POST /api/v1/backups/{id}/upload/initiate` - Start multipart upload
  - `POST /api/v1/backups/{id}/upload/part` - Upload individual chunk
  - `POST /api/v1/backups/{id}/upload/complete` - Finalize upload
  - `POST /api/v1/backups/{id}/upload/abort` - Cancel failed upload
- Improved error messages with specific failure points
- Better handling of 409 Conflict (backup no longer accepting uploads)
- Reduced memory usage by streaming file in chunks instead of loading entire file

### Technical Details
- Chunk size: 5MB (5 * 1024 * 1024 bytes)
- Max retries per chunk: 3 with exponential backoff (2^n seconds)
- Chunk timeout: 120 seconds
- Initiate/complete timeout: 30-60 seconds
- Headers: X-Upload-ID, X-Part-Number for chunk identification

---

## [1.4.3] - 2026-02-26

### Fixed
- **GitHub Auto-Update Installation Issues**
  - Fixed plugin slug handling to use hardcoded 'errorvault-wordpress' instead of dynamic dirname()
  - Added 'plugin' field to update data for proper WordPress plugin identification
  - Strip 'v' prefix from version tags for proper version comparison
  - Improved after_install hook to handle both release assets and zipball formats
  - Fixed folder renaming logic to properly handle extracted plugin directory

### Added
- **Debug Logging for Updates**
  - Log when release asset is found vs zipball fallback
  - Log version comparison (current -> new)
  - Log folder renaming operations in after_install
  - Log success/failure of folder move operations
  - Helps troubleshoot update installation issues

### Changed
- Version comparison now strips 'v' prefix from GitHub tags (v1.4.3 -> 1.4.3)
- Plugin info now uses release asset URL instead of always using zipball
- Improved error handling in after_install with detailed logging

---

## [1.4.2] - 2026-02-25

### Fixed
- **Database Export Timeout Issues**
  - Extended PHP execution time limit to 600 seconds (10 minutes)
  - Increased memory limit to 512M for large databases
  - Reduced batch size from 100 to 50 rows for better memory management
  - Added execution time extension in both backup manager and exporter

### Added
- **Enhanced Progress Logging**
  - Detailed per-table export progress with row counts and percentages
  - Progress updates every 500 rows for large tables
  - Time tracking for database export, archive creation, and total backup
  - PHP configuration logging (max_execution_time, memory_limit)
  - Warning when backup exceeds 5 minutes
- **Better Error Reporting**
  - Elapsed time included in all error messages
  - Detailed timing for each backup phase
  - Microtime precision for table export timing

### Changed
- Batch size reduced from 100 to 50 rows for improved performance
- Progress logging frequency increased (every 500 rows instead of 1000)
- Large tables (>1000 rows) now show detailed progress updates

---

## [1.4.1] - 2026-02-25

### Added
- **Backup Status UI** in admin settings page
  - Real-time status display (cron scheduled, next poll time, backup in progress)
  - System requirements check with detailed feedback
  - Manual backup poll trigger button
  - View recent backup logs (last 100 entries)
  - Clear backup logs functionality
- **AJAX Handlers** for backup operations
  - Trigger manual backup poll
  - Fetch recent backup logs
  - Clear backup logs
- **Enhanced Admin Interface**
  - Auto-refresh logs after manual trigger
  - Collapsible log viewer
  - Visual status indicators (✓/✗/⏳)
  - Inline error messages

### Changed
- Admin JavaScript updated with backup UI handlers
- Improved user feedback for backup operations

---

## [1.4.0] - 2026-02-25

### Added
- **Automated Backup System**: Complete backup functionality with API integration
  - Automatic polling for pending backups every 5 minutes
  - Database export to SQL (pure PHP, no mysqldump dependency)
  - ZIP archive creation with optional uploads folder inclusion
  - SHA256 checksum generation for backup verification
  - Multipart upload to ErrorVault API with retry logic
  - Transient locking to prevent concurrent backup runs
  - Comprehensive error handling and logging
- **Backup Components**:
  - `EV_Backup_Manager` - Main backup orchestration and API communication
  - `EV_DB_Exporter` - Shared hosting compatible database export
  - `EV_Cron` - Cron job management for backup polling
  - `EV_Backup_Helpers` - Utility functions for status, logs, and diagnostics
- **Backup Features**:
  - Database-only backups
  - Database + uploads backups
  - 500MB file size limit validation
  - Automatic cleanup of temporary files
  - Detailed logging to file and error_log
  - Manual trigger capability for testing
  - Status checking and requirement validation
  - Backup size estimation
- **Documentation**:
  - `BACKUP_IMPLEMENTATION.md` - Complete technical documentation
  - `BACKUP_QUICK_START.md` - User-friendly quick reference guide

### Changed
- Backup cron automatically scheduled on plugin activation
- Backup cron cleaned up on plugin deactivation
- Enhanced plugin initialization with backup system integration

### Technical Details
- API Endpoints: `/api/v1/backups/pending` and `/api/v1/backups/{id}/upload`
- Batched database export (100 rows per batch) for memory efficiency
- Exponential backoff retry logic (2 retries max)
- 300-second upload timeout for large files
- Logs stored in `wp-content/uploads/errorvault-backups/backup.log`

---

## [1.3.2] - 2026-02-02

### Added
- **GitHub Actions Workflow**: Automatic release packaging with properly named folders
- Release asset preference in updater (uses `errorvault-wordpress.zip` when available)
- Fallback folder renaming for GitHub zipball downloads

### Fixed
- API endpoint placeholder now matches actual portal URL (`error-vault.com`)
- CSS layout issue with settings notification overlapping version badge
- Header flex layout with proper wrapping and spacing
- WordPress settings errors now display correctly below header

### Changed
- Updated installation documentation with clear manual setup instructions
- Improved GITHUB_SETUP.md with GitHub Actions workflow explanation
- Enhanced readme.txt with both automatic and manual installation steps

---

## [1.3.1] - 2026-01-30

### Added
- **Automatic Update System**: Plugin now checks for updates from GitHub releases
- One-click updates directly from WordPress admin dashboard
- Update notifications when new versions are available

### Changed
- Improved update mechanism for seamless plugin maintenance

---

## [1.3.0] - 2026-01-30

### Added
- **Heartbeat/Ping System**: Prevents sites from stopping reporting to portal
  - Dual cron jobs running every 5 minutes (health check + heartbeat)
  - Non-blocking heartbeat requests for optimal performance
  - Lightweight ping endpoint for minimal overhead
- **Connection Failure Tracking**:
  - Automatic logging of all API connection failures
  - Consecutive failure counter
  - Admin email notifications after 5 consecutive failures (once per day)
  - Failure history stored (last 20 failures)
- **Diagnostics Dashboard**:
  - Connection status indicator (Active/Inactive)
  - Scheduled cron job information
  - Consecutive failures count
  - Recent failure history table
  - Clear failure log button
- **Test Connection Feature**:
  - Quick connectivity test button
  - Blocking requests for testing to detect actual failures
  - Detailed error messages for troubleshooting

### Fixed
- `open_basedir` restriction warning when accessing `/proc/cpuinfo`
- Added `@` error suppression for system file checks with proper fallbacks

### Changed
- Heartbeat implementation uses direct action hook pattern for simplicity
- Improved error handling with specific failure reasons
- Better diagnostics for troubleshooting connection issues

---

## [1.2.2] - 2026-01-28

### Added
- **URL Tracking in Health Monitoring**:
  - Top targeted URLs now included in high request rate alerts
  - Traffic spike alerts show which endpoints are being hit
  - Up to 10 URLs tracked per alert
- **Enhanced Portal Display**:
  - Formatted URL and IP tables in alert details
  - Visual badges showing request counts
  - Truncated URLs with hover tooltips

### Changed
- Health alert data structure now includes `top_urls` field
- Portal view updated with dedicated sections for URLs and IPs

---

## [1.2.0] - 2026-01-27

### Added
- **Comprehensive Server Health Monitoring**:
  - CPU load monitoring with configurable thresholds
  - Memory usage tracking and alerts
  - Disk space monitoring
  - Request rate monitoring for DDoS detection
  - Traffic spike detection
- **Health Alert System**:
  - Configurable alert thresholds for CPU, memory, and traffic
  - Alert cooldown periods to prevent spam
  - Severity levels (warning, critical)
  - Real-time alerts sent to portal
- **Health Reporting**:
  - Periodic health reports every 5 minutes
  - Dashboard showing CPU, memory, disk, and traffic metrics
  - Test health report functionality in admin
- **Portal Integration**:
  - Health alerts table and management
  - Health reports with historical data
  - Visual charts for metrics over time

### Changed
- Added health monitoring settings section to admin page
- Improved admin UI with card-based layout

---

## [1.0.0] - 2025-12-01

### Added
- Initial release of ErrorVault WordPress Plugin
- Real-time error logging to ErrorVault portal
- Automatic error grouping by message and file
- Full stack traces for debugging
- Configurable severity levels (notices, warnings, errors, critical, fatal)
- Batch sending to minimize performance impact
- Exclude patterns to filter out known issues
- Dashboard widget showing error statistics
- Non-blocking API requests
- Connection verification tool
- Test error sending functionality

### Features
- Works with any hosting provider
- Asynchronous error sending
- Minimal performance impact
- Easy configuration via WordPress admin
- API token authentication
- Comprehensive error context (URL, user agent, request method, etc.)
