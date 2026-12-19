<?php
/**
 * JavaScript error capture for the site's front end.
 *
 * Switched on per site in the Error-Vault dashboard. This plugin asks the
 * dashboard for the setting twice a day (and when the plugin's settings
 * are saved) and, while it is on, prints a small script at the top of each
 * front-end page. The script reports uncaught errors and unhandled promise
 * rejections with the site's browser key, which can only add browser
 * errors, never read anything; the API token never reaches the page.
 *
 * Per page it sends at most 5 distinct errors, skips the opaque
 * "Script error." from cross-origin scripts and errors from browser
 * extensions, and drops query strings from URLs.
 */

if (!defined('ABSPATH')) {
    exit;
}

class ErrorVault_Browser_Errors {

    const CONFIG_OPTION = 'errorvault_browser_config';
    const REFRESH_HOOK = 'errorvault_browser_config_refresh';

    public static function init() {
        add_action(self::REFRESH_HOOK, array(__CLASS__, 'refresh'));
        add_action('wp_head', array(__CLASS__, 'print_script'), 1);
        add_action('update_option_errorvault_settings', array(__CLASS__, 'settings_saved'), 10, 2);
        add_action('add_option_errorvault_settings', array(__CLASS__, 'settings_added'), 10, 2);

        if (!wp_next_scheduled(self::REFRESH_HOOK)) {
            wp_schedule_event(time() + 300, 'twicedaily', self::REFRESH_HOOK);
        }
    }

    public static function deactivate() {
        wp_clear_scheduled_hook(self::REFRESH_HOOK);
    }

    /** A different API token means a different site: stop using the old key at once. */
    public static function settings_saved($old, $new) {
        $old_token = is_array($old) && isset($old['api_token']) ? $old['api_token'] : '';
        $new_token = is_array($new) && isset($new['api_token']) ? $new['api_token'] : '';
        if ($old_token !== $new_token) {
            delete_option(self::CONFIG_OPTION);
        }
        self::refresh_soon();
    }

    public static function settings_added($option, $value) {
        delete_option(self::CONFIG_OPTION);
        self::refresh_soon();
    }

    public static function refresh_soon() {
        wp_schedule_single_event(time() + 30, self::REFRESH_HOOK);
    }

    /** Ask the dashboard whether capture is on, and for the browser key. */
    public static function refresh() {
        $settings = get_option('errorvault_settings', array());
        if (empty($settings['api_token'])) {
            delete_option(self::CONFIG_OPTION);
            return;
        }

        $response = wp_remote_get(ErrorVault_Security_Scanner::api_base() . '/browser-config', array(
            'timeout' => 10,
            'headers' => ErrorVault_Security_Scanner::headers(),
        ));

        if (is_wp_error($response)) {
            return; // Keep the last answer until the dashboard can be reached.
        }

        $code = (int) wp_remote_retrieve_response_code($response);
        if (401 === $code) {
            delete_option(self::CONFIG_OPTION);
            return;
        }
        if ($code < 200 || $code >= 300) {
            return;
        }

        $body = json_decode(wp_remote_retrieve_body($response), true);
        $data = isset($body['data']) && is_array($body['data']) ? $body['data'] : array();
        $config = self::validated($data);

        update_option(self::CONFIG_OPTION, $config, true);
    }

    /** Only what the script needs, and only an endpoint on the dashboard's own host. */
    public static function validated($data) {
        $enabled = !empty($data['enabled']);
        $key = isset($data['key']) ? (string) $data['key'] : '';
        $endpoint = isset($data['endpoint']) ? (string) $data['endpoint'] : '';

        $api_host = wp_parse_url(ErrorVault_Security_Scanner::api_base(), PHP_URL_HOST);
        $endpoint_ok = 0 === strpos($endpoint, 'https://') && wp_parse_url($endpoint, PHP_URL_HOST) === $api_host;

        if (!$enabled || !preg_match('/^evb_[A-Za-z0-9]{40}$/', $key) || !$endpoint_ok) {
            return array('enabled' => false);
        }

        return array('enabled' => true, 'key' => $key, 'endpoint' => $endpoint);
    }

    public static function print_script() {
        if (is_admin()) {
            return;
        }

        $config = get_option(self::CONFIG_OPTION, array());
        if (empty($config['enabled']) || empty($config['key']) || empty($config['endpoint'])) {
            return;
        }

        $js = self::script($config['key'], $config['endpoint']);

        if (function_exists('wp_print_inline_script_tag')) {
            wp_print_inline_script_tag($js, array('id' => 'errorvault-browser-errors'));
        } else {
            echo "<script id=\"errorvault-browser-errors\">" . $js . "</script>\n"; // phpcs:ignore
        }
    }

    public static function script($key, $endpoint) {
        $settings = wp_json_encode(array('k' => $key, 'e' => $endpoint));

        return <<<JS
(function(c){var max=5,sent=0,seen={},q=[],t,ext=/(chrome|moz|safari|safari-web|ms-browser)-extension:/;
function clean(u){return u?String(u).split(/[?#]/)[0]:null}
function cleanStack(st){return String(st).replace(/(\w+:\/\/[^\s?#()]+)[?#]\S*?(:\d+(?::\d+)?)?(?=\)?(?:\s|$))/g,'$1$2').slice(0,8000)}
function add(m,f,l,col,st){if(sent>=max)return;m=String(m||'').slice(0,1000);
if(!m||/^(Uncaught )?Script error\.?$/i.test(m)||ext.test(f||'')||ext.test(st||''))return;
var id=m+'|'+f+'|'+l;if(seen[id])return;seen[id]=1;sent++;
q.push({message:m,file:clean(f),line:l||null,column:col||null,stack:st?cleanStack(st):null,url:clean(location.href)});
clearTimeout(t);t=setTimeout(flush,1000)}
function flush(){if(!q.length)return;var b=JSON.stringify({key:c.k,errors:q.splice(0,5)});
try{if(navigator.sendBeacon&&navigator.sendBeacon(c.e,new Blob([b],{type:'text/plain'})))return}catch(x){}
try{fetch(c.e,{method:'POST',body:b,mode:'no-cors',keepalive:true,headers:{'Content-Type':'text/plain'}})}catch(x){}}
addEventListener('error',function(ev){if(ev.target&&ev.target!==window)return;var er=ev.error;
add(ev.message||(er&&er.message),ev.filename,ev.lineno,ev.colno,er&&er.stack)},true);
addEventListener('unhandledrejection',function(ev){var r=ev.reason;
add('Unhandled promise rejection: '+(r&&r.message?r.message:String(r)),null,null,null,r&&r.stack)});
addEventListener('pagehide',flush)})($settings);
JS;
    }
}
