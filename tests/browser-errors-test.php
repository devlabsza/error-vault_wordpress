<?php
/**
 * Standalone harness for ErrorVault_Browser_Errors: config handling, when
 * the script is printed, and (with node available) what the script sends.
 * Run: php tests/browser-errors-test.php
 */
define('ABSPATH', sys_get_temp_dir() . '/');
define('ERRORVAULT_VERSION', 'test');

$GLOBALS['options'] = array('errorvault_settings' => array('api_token' => 'token'));
$GLOBALS['is_admin'] = false;
$GLOBALS['next_get'] = null;
$GLOBALS['scheduled'] = array();

function get_option($n, $d = false) { return array_key_exists($n, $GLOBALS['options']) ? $GLOBALS['options'][$n] : $d; }
function update_option($n, $v, $a = null) { $GLOBALS['options'][$n] = $v; return true; }
function delete_option($n) { unset($GLOBALS['options'][$n]); return true; }
function add_action() {}
function wp_next_scheduled($h) { return in_array($h, $GLOBALS['scheduled'], true); }
function wp_schedule_event($t, $r, $h) { $GLOBALS['scheduled'][] = $h; }
function wp_schedule_single_event($t, $h) { $GLOBALS['scheduled'][] = $h; }
function wp_clear_scheduled_hook($h) {}
function is_admin() { return $GLOBALS['is_admin']; }
function wp_json_encode($v) { return json_encode($v, JSON_UNESCAPED_SLASHES); }
function wp_parse_url($u, $c = -1) { return parse_url($u, $c); }
function is_wp_error($r) { return $r === 'wp_error'; }
function wp_remote_get($u, $a) { $GLOBALS['last_get'] = $u; return $GLOBALS['next_get']; }
function wp_remote_retrieve_response_code($r) { return $r['code']; }
function wp_remote_retrieve_body($r) { return $r['body']; }
function wp_print_inline_script_tag($js, $attrs) { echo '<script id="' . $attrs['id'] . '">' . $js . '</script>'; }

class ErrorVault_Security_Scanner {
    public static function api_base() { return 'https://error-vault.com/api/v1'; }
    public static function headers() { return array('X-API-Token' => 'token'); }
}

require __DIR__ . '/../includes/class-errorvault-browser-errors.php';

$passed = 0; $failed = 0;
function check($label, $ok) { global $passed, $failed; if ($ok) { $passed++; } else { $failed++; echo "FAIL: $label\n"; } }
function printed() { ob_start(); ErrorVault_Browser_Errors::print_script(); return ob_get_clean(); }

$key = 'evb_' . str_repeat('a', 40);
$good = array('enabled' => true, 'key' => $key, 'endpoint' => 'https://error-vault.com/api/v1/browser-errors');

// Config validation
check('good config accepted', ErrorVault_Browser_Errors::validated($good)['enabled'] === true);
check('endpoint on another host refused', ErrorVault_Browser_Errors::validated(array('endpoint' => 'https://evil.example/x') + $good) === array('enabled' => false));
check('plain http refused', ErrorVault_Browser_Errors::validated(array('endpoint' => 'http://error-vault.com/api/v1/browser-errors') + $good) === array('enabled' => false));
check('malformed key refused', ErrorVault_Browser_Errors::validated(array('key' => 'ev_secret_api_token') + $good) === array('enabled' => false));
check('disabled', ErrorVault_Browser_Errors::validated(array('enabled' => false) + $good) === array('enabled' => false));

// Refresh
$GLOBALS['next_get'] = array('code' => 200, 'body' => json_encode(array('success' => true, 'data' => $good)));
ErrorVault_Browser_Errors::refresh();
check('refresh stores the config', get_option('errorvault_browser_config')['key'] === $key && $GLOBALS['last_get'] === 'https://error-vault.com/api/v1/browser-config');
$GLOBALS['next_get'] = 'wp_error';
ErrorVault_Browser_Errors::refresh();
check('network failure keeps the last config', get_option('errorvault_browser_config')['enabled'] === true);
$GLOBALS['next_get'] = array('code' => 401, 'body' => '{}');
ErrorVault_Browser_Errors::refresh();
check('401 removes it', get_option('errorvault_browser_config', null) === null);

// A new API token drops the old site's key straight away, even if the refresh then fails.
update_option('errorvault_browser_config', ErrorVault_Browser_Errors::validated($good));
ErrorVault_Browser_Errors::settings_saved(array('api_token' => 'site-a'), array('api_token' => 'site-b'));
$GLOBALS['next_get'] = 'wp_error';
ErrorVault_Browser_Errors::refresh();
check('token change clears the cached key', get_option('errorvault_browser_config', null) === null);
update_option('errorvault_browser_config', ErrorVault_Browser_Errors::validated($good));
ErrorVault_Browser_Errors::settings_saved(array('api_token' => 'site-a', 'x' => 1), array('api_token' => 'site-a', 'x' => 2));
check('other settings changes keep it', get_option('errorvault_browser_config')['enabled'] === true);
delete_option('errorvault_browser_config');

// Printing
check('nothing printed without config', printed() === '');
update_option('errorvault_browser_config', ErrorVault_Browser_Errors::validated($good));
$html = printed();
check('script printed with the key and endpoint', strpos($html, $key) !== false && strpos($html, 'https://error-vault.com/api/v1/browser-errors') !== false);
check('api token never in the page', strpos($html, 'token') === false || strpos($html, '"token"') === false);
$GLOBALS['is_admin'] = true;
check('not printed in wp-admin', printed() === '');
$GLOBALS['is_admin'] = false;
update_option('errorvault_browser_config', array('enabled' => false));
check('not printed when switched off', printed() === '');

// The script itself, run in node with a fake browser.
if (trim((string) shell_exec('command -v node'))) {
    $js = ErrorVault_Browser_Errors::script($key, $good['endpoint']);
    $harness = <<<'NODE'
var handlers={},beacons=[];
global.window=global;global.location={href:'https://shop.example/checkout/?coupon=SECRET#x'};
global.addEventListener=function(t,f){(handlers[t]=handlers[t]||[]).push(f)};
global.Blob=function(parts,o){this.text=parts.join('');this.type=o.type};
Object.defineProperty(global,'navigator',{configurable:true,value:{sendBeacon:function(u,b){beacons.push({u:u,type:b.type,body:JSON.parse(b.text)});return true}}});
global.fetch=function(){throw new Error('fetch should not be used')};
function fire(t,ev){(handlers[t]||[]).forEach(function(f){f(ev)})}
SCRIPT
fire('error',{target:window,message:'Uncaught TypeError: x is undefined',filename:'https://shop.example/a.js?ver=1',lineno:3,colno:9,error:{stack:'TypeError\n    at f (https://shop.example/a.js?token=SECRET:def(x):3:9)\n    at https://shop.example/b.js#frag:1:2\n    at https://shop.example/c.js?q=1'}});
fire('error',{target:window,message:'Uncaught TypeError: x is undefined',filename:'https://shop.example/a.js?ver=1',lineno:3,colno:9});
fire('error',{target:window,message:'Script error.',filename:'',lineno:0});
fire('error',{target:window,message:'Boom',filename:'chrome-extension://abc/inject.js',lineno:1});
fire('error',{target:{tagName:'IMG'},message:''});
fire('unhandledrejection',{reason:{message:'fetch failed',stack:'at b.js:1'}});
for(var i=0;i<10;i++)fire('error',{target:window,message:'Err '+i,filename:'https://shop.example/c.js',lineno:i});
fire('pagehide',{});
process.on('exit',function(){console.log(JSON.stringify(beacons))});
NODE;
    $file = tempnam(sys_get_temp_dir(), 'evjs') . '.js';
    file_put_contents($file, str_replace('SCRIPT', $js, $harness));
    $out = json_decode((string) shell_exec('node ' . escapeshellarg($file) . ' 2>&1'), true);
    @unlink($file);

    $sent = array();
    foreach ((array) $out as $b) { foreach ($b['body']['errors'] as $e) { $sent[] = $e; } }
    check('script runs and sends', is_array($out) && count($out) > 0);
    check('sent as text/plain to the endpoint with the key', $out[0]['type'] === 'text/plain' && $out[0]['u'] === $good['endpoint'] && $out[0]['body']['key'] === $key);
    check('at most 5 per page', count($sent) === 5);
    check('duplicates, Script error, extensions and resource errors skipped', $sent[0]['message'] === 'Uncaught TypeError: x is undefined' && $sent[1]['message'] === 'Unhandled promise rejection: fetch failed');
    check('query strings dropped', $sent[0]['file'] === 'https://shop.example/a.js' && $sent[0]['url'] === 'https://shop.example/checkout/');
    check('query strings dropped inside the stack, line numbers kept', strpos($sent[0]['stack'], 'SECRET') === false && strpos($sent[0]['stack'], 'frag') === false && strpos($sent[0]['stack'], 'https://shop.example/a.js:3:9') !== false && strpos($sent[0]['stack'], 'https://shop.example/b.js:1:2') !== false && strpos($sent[0]['stack'], 'def') === false && strpos($sent[0]['stack'], 'q=1') === false && strpos($sent[0]['stack'], 'https://shop.example/c.js') !== false);
} else {
    echo "(node not found: skipped script checks)\n";
}

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed ? 1 : 0);
