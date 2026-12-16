<?php
/**
 * Self-contained tests for Mercator.SecurityHeaders. No PHPUnit needed.
 *
 *   php plugins/mercator/securityheaders/tests/run.php
 *
 * Runs against a temporary copy of the project's SQLite database with an in-memory cache.
 * Your data and settings are not touched. The plugin must be installed and enabled.
 */
$root = dirname(__DIR__, 4);
chdir($root);
require 'bootstrap/autoload.php';

$source = getenv('TEST_SOURCE_DB') ?: $root . '/storage/database.sql';
if (!is_file($source)) exit("SQLite database not found. Set TEST_SOURCE_DB=/path/to/database\n");
$db = sys_get_temp_dir() . '/securityheaders-test-' . getmypid() . '.sqlite';
@unlink($db);
$pdo = new PDO('sqlite:' . $source);
$pdo->exec('VACUUM INTO ' . $pdo->quote($db));
$pdo = null;
register_shutdown_function(fn () => @unlink($db));

// Must be set before the framework boots, so nothing reaches the real database or cache
foreach (['DB_CONNECTION' => 'sqlite', 'DB_DATABASE' => $db, 'CACHE_DRIVER' => 'array', 'CACHE_STORE' => 'array'] as $k => $v) {
    putenv("$k=$v"); $_ENV[$k] = $_SERVER[$k] = $v;
}
$app = require 'bootstrap/app.php';
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
config(['cms.twigNoCache' => true]);
if (realpath(DB::connection()->getDatabaseName()) !== realpath($db)) exit("Refusing to run: not connected to the temporary database\n");
System\Classes\PluginManager::instance()->loadPlugins();
DB::table('system_settings')->where('item', 'mercator_securityheaders_settings')->delete();
DB::table('mercator_securityheaders_violations')->delete();
Mercator\SecurityHeaders\Models\Settings::clearInternalCache();
$failed = 0;
use Illuminate\Http\Request;
use Mercator\SecurityHeaders\Classes\{Context, PageOverride as P, Policy, ReportCollector as R};
use Mercator\SecurityHeaders\Middleware\AddSecurityHeaders as M;
use Mercator\SecurityHeaders\Models\{Settings as S, Violation as V};
function ok($c, $m) { global $failed; $failed += $c ? 0 : 1; echo ($c ? '  ok   ' : '  FAIL ') . $m . "
"; }
function send($path = '/', $page = [], $type = 'text/html') {
    return (new M)->handle(Request::create($path), function () use ($page, $type) {
        app(Context::class)->page = $page; return response('x', 200, ['Content-Type' => $type]);
    })->headers;
}
$ro = 'Content-Security-Policy-Report-Only';
$h = send();
ok($h->get('X-Content-Type-Options') === 'nosniff', 'nosniff');
ok($h->get('X-Frame-Options') === 'SAMEORIGIN', 'frame options default');
ok(str_contains((string)$h->get($ro), "'nonce-"), 'default is report-only with nonce');
ok(!$h->has('Content-Security-Policy') && !$h->has('Strict-Transport-Security'), 'no enforced CSP, no HSTS');
ok(send()->get($ro) !== send()->get($ro), 'nonce changes per request');
config(['cms.backendUri' => 'somewhere-else']);
ok(!send('/somewhere-else/cms')->has($ro) && !send('/somewhere-else/cms')->has('Permissions-Policy'), 'configured backend path gets no CSP or Permissions-Policy');
ok(send('/meradmin')->has('X-Frame-Options'), 'meradmin not hardcoded');
ok(!send('/', [], 'application/json')->has('X-Frame-Options'), 'non-HTML gets no HTML headers');
$h = send('/', ['securityFraming' => 'deny', 'securityCsp' => 'frame-src https://example.org']);
ok($h->get('X-Frame-Options') === 'DENY' && str_contains($h->get($ro), 'https://example.org'), 'page overrides');
ok(str_contains(send('/', ['securityPreset' => 'Vimeo'])->get($ro), 'player.vimeo.com'), 'preset');
S::set('csp_mode', 'enforce');
ok(str_contains((string)send()->get('Content-Security-Policy'), "frame-ancestors 'self'"), 'enforce');
S::set('csp_mode', 'off');
$h = send(); ok(!$h->has('Content-Security-Policy') && !$h->has($ro), 'off');
foreach (["script-src 'unsafe-inline'", 'script-src *', 'script-src https:', 'report-uri https://evil.example', "script-src 'unsafe-eval'"] as $b) ok(Policy::parse($b) === [], "parser rejects: $b");
$n = ['securityPreset' => 'a', 'securityCsp' => 'b', 'securityFraming' => 'any'];
ok(P::guard($n, [], false, 'admins') === [], 'guard admins');
ok(P::guard($n, [], false, 'presets') === ['securityPreset' => 'a'], 'guard presets');
ok(P::guard($n, [], false, 'free') === ['securityPreset' => 'a', 'securityCsp' => 'b'], 'guard free');
ok(P::guard($n, [], true, 'admins') === $n, 'guard manager');
ok(P::guard([], ['securityFraming' => 'deny'], false, 'admins') === ['securityFraming' => 'deny'], 'editor cannot remove admin value');
$body = json_encode(['csp-report' => ['document-uri' => 'https://x.test/login?token=secret', 'effective-directive' => 'script-src-elem', 'blocked-uri' => 'https://user:pw@cdn.example.com/a.js?k=secret']]);
R::store($body); R::store($body);
$r = V::first();
ok(V::count() === 1 && [$r->page, $r->directive, $r->blocked, (int)$r->hits] === ['/login', 'script-src', 'https://cdn.example.com', 2], 'report sanitised + deduplicated');
R::store('nope'); R::store(str_repeat('a', 20000)); R::store(json_encode(['csp-report' => ['effective-directive' => ['x']]]));
ok(V::count() === 1, 'garbage and oversized reports ignored');
echo "--- script modes\n";
S::set('csp_mode', 'report');
$twig = app('twig.environment.cms');
$twig->setLoader(new Twig\Loader\ArrayLoader([
  'a' => '<script>a()</script><SCRIPT src="{{ u }}"></SCRIPT>{{ evil|raw }}<p>x</p>',
  'b' => '<script nonce="{{ cspNonce }}">b()</script>',
  'c' => '<script>var s = "<script>";</script><script type="module">c()</script>',
]));
$vars = ['u' => '/x.js', 'evil' => '<script>steal()</script>', 'cspNonce' => 'MAN'];
foreach (['auto', 'manual', 'compatible'] as $mode) {
    S::set('script_mode', $mode);
    app()->instance(Context::class, $c = new Context);
    $n = ' nonce="' . $c->nonce() . '"';
    $a = $twig->render('a', $vars);
    if ($mode === 'auto') {
        ok(str_contains($a, "<script$n>a()"), 'auto: template script gets nonce');
        ok(str_contains($a, "<SCRIPT$n src=\"/x.js\">"), 'auto: tag with a variable in it gets nonce');
        ok(str_contains($a, '<script>steal()</script>'), 'auto: script from a variable gets NO nonce');
        ok(substr_count($twig->render('b', $vars), 'nonce=') === 1, 'auto: existing nonce not duplicated');
        $cc = $twig->render('c', $vars);
        ok(str_contains($cc, 'var s = "<script>";'), 'auto: <script> in a JS string untouched');
        ok(str_contains($cc, "<script$n type=\"module\">"), 'auto: following script still gets nonce');
    } else {
        ok(!str_contains($a, 'nonce='), "$mode: nothing added automatically");
    }
    $src = preg_match('/script-src[^;]*/', send()->get($ro), $mm) ? $mm[0] : '';
    ok(($mode === 'compatible') === str_contains($src, "'unsafe-inline'"), "$mode: unsafe-inline " . ($mode === 'compatible' ? 'sent' : 'not sent'));
    ok(($mode !== 'compatible') === str_contains($src, "'nonce-"), "$mode: nonce " . ($mode === 'compatible' ? 'not sent' : 'sent'));
}
echo "--- services\n";
use Mercator\SecurityHeaders\Classes\Services as Sv;
S::set('script_mode', 'auto'); S::set('services', []); S::set('own_services', '');
ok(!str_contains(send()->get($ro), 'google-analytics'), 'nothing added when nothing is ticked');
S::set('services', ['google_analytics', 'youtube']);
$p = send()->get($ro);
ok(str_contains($p, 'https://*.google-analytics.com') && str_contains($p, 'youtube-nocookie.com'), 'ticked services added');
S::set('own_services', "analytics.mercator.li\nhttps://stats.example.org/");
$p = send()->get($ro);
foreach (['script-src', 'connect-src', 'img-src'] as $d) { preg_match("/$d [^;]*/", $p, $mm); ok(str_contains($mm[0], 'https://analytics.mercator.li') && str_contains($mm[0], 'https://stats.example.org'), "own hosts in $d"); }
preg_match('/frame-src [^;]*/', $p, $mm); ok(!str_contains($mm[0], 'analytics.mercator.li'), 'own hosts not in frame-src');
foreach (['*', 'http://x.example.com', "'unsafe-eval'", 'https:'] as $b) { $e = []; ok(Sv::hosts($b, $e) === [] && $e, "own host rejects: $b"); }
echo "--- framing + permissions\n";
config(['app.url' => 'https://www.mercator.li']);
S::set('csp_mode', 'report'); S::set('framing', 'subdomains');
$h = send();
ok(!$h->has('X-Frame-Options') && $h->get('Content-Security-Policy') === "frame-ancestors 'self' https://mercator.li https://*.mercator.li", 'subdomains, enforced while report-only');
S::set('framing', 'list'); S::set('framing_sites', "partner.ch\n*.school.li");
ok(send()->get('Content-Security-Policy') === "frame-ancestors 'self' https://partner.ch https://*.school.li", 'site list');
S::set('csp_mode', 'off');
ok(str_contains((string)send()->get('Content-Security-Policy'), 'partner.ch'), 'site list with CSP off');
S::set('csp_mode', 'enforce');
ok(str_contains(send()->get('Content-Security-Policy'), "frame-ancestors 'self' https://partner.ch https://*.school.li"), 'site list in enforce');
S::set('framing_sites', '');
ok(send()->get('X-Frame-Options') === 'SAMEORIGIN', 'empty list falls back to same site');
S::set('framing', 'sameorigin');
$h = send('/', ['securityFraming' => 'list', 'securityFramingSites' => 'one.example.ch']);
ok(str_contains($h->get('Content-Security-Policy'), 'https://one.example.ch') && !$h->has('X-Frame-Options'), 'per-page list');
ok(!isset(P::guard(['securityFramingSites' => 'evil.example'], [], false, 'free')['securityFramingSites']), 'editor cannot set framing sites');
$pp = send()->get('Permissions-Policy');
ok(str_contains($pp, 'camera=(self)') && str_contains($pp, 'geolocation=(self)') && str_contains($pp, 'microphone=()'), 'permission defaults');
ok(!str_contains($pp, 'fullscreen') && !str_contains($pp, 'publickey'), 'leave-to-browser features not sent');
S::set('perm_camera', 'block'); S::set('perm_fullscreen', 'all');
S::set('perm_custom', [['feature' => 'xr-spatial-tracking', 'access' => 'origins', 'origins' => 'vr.example.ch']]);
$threw = false; try { S::set('perm_custom', [['feature' => "bad\nname", 'access' => 'all']]); } catch (Winter\Storm\Exception\ValidationException $e) { $threw = true; }
ok($threw, 'invalid feature name refused on save');
ok(Mercator\SecurityHeaders\Classes\Permissions::header(fn ($k, $d) => $k === 'perm_custom' ? [['feature' => "bad\nname", 'access' => 'all']] : $d) === Mercator\SecurityHeaders\Classes\Permissions::header(fn ($k, $d) => $d), 'invalid feature name dropped from header');
S::clearInternalCache();
S::set('perm_custom', [['feature' => 'xr-spatial-tracking', 'access' => 'origins', 'origins' => 'vr.example.ch']]);
$pp = send()->get('Permissions-Policy');
ok(str_contains($pp, 'camera=()') && str_contains($pp, 'fullscreen=*'), 'changed permissions');
ok(str_contains($pp, 'xr-spatial-tracking=(self "https://vr.example.ch")') && !str_contains($pp, 'bad'), 'custom feature, invalid name dropped');
echo "--- switches\n";
S::set('csp_mode', 'report'); S::set('script_mode', 'auto'); S::set('allow_event_handlers', false); S::set('allow_eval', false);
$p = send()->get($ro);
ok(!str_contains($p, 'script-src-attr') && !str_contains($p, 'unsafe-eval'), 'both off by default');
S::set('allow_event_handlers', true);
$p = send()->get($ro);
ok(str_contains($p, "script-src-attr 'unsafe-inline'") && !str_contains($p, 'unsafe-eval'), 'handlers only');
preg_match('/script-src [^;]*/', $p, $mm); ok(!str_contains($mm[0], 'unsafe-inline') && str_contains($mm[0], 'nonce-'), 'script tags still need the nonce');
S::set('allow_eval', true);
preg_match('/script-src [^;]*/', send()->get($ro), $mm); ok(str_contains($mm[0], "'unsafe-eval'"), 'eval on');
echo "--- backend headers, COOP, noindex\n";
config(['cms.backendUri' => 'somewhere-else']);
S::set('framing', 'any');
$h = send('/somewhere-else');
ok($h->get('X-Frame-Options') === 'SAMEORIGIN', 'backend: framing protected, whatever the site setting');
ok($h->get('X-Content-Type-Options') === 'nosniff' && $h->get('Referrer-Policy') === 'strict-origin-when-cross-origin', 'backend: nosniff and referrer policy');
ok(!$h->has('Cross-Origin-Opener-Policy') && !$h->has('Content-Security-Policy') && !$h->has($ro), 'backend: nothing else');
ok(!send('/somewhere-else', [], 'application/json')->has('X-Frame-Options'), 'backend: non-HTML gets no frame header');
S::set('backend_headers', false);
ok(!send('/somewhere-else')->has('X-Frame-Options'), 'backend headers can be switched off');
S::set('backend_headers', true); S::set('framing', 'sameorigin');
ok(send()->get('Cross-Origin-Opener-Policy') === 'same-origin-allow-popups', 'COOP default');
S::set('coop', 'same-origin');
ok(send()->get('Cross-Origin-Opener-Policy') === 'same-origin', 'COOP strict');
S::set('coop', 'unsafe-none');
ok(!send()->has('Cross-Origin-Opener-Policy'), 'COOP off');
ok(!send()->has('X-Robots-Tag') && !send('/', ['securityNoindex' => '0'])->has('X-Robots-Tag'), 'pages are indexable by default');
ok(send('/', ['securityNoindex' => '1'])->get('X-Robots-Tag') === 'noindex, nofollow', 'noindex per page');
ok(P::guard(['securityNoindex' => '1'], [], false, 'presets') === ['securityNoindex' => '1'], 'editor may hide a page in presets mode');
ok(P::guard(['securityNoindex' => '1'], [], false, 'admins') === [], 'editor may not in admins mode');
echo "--- Laravel Vite nonce\n";
use Illuminate\Support\Facades\Vite;
$run = function ($path = '/') {
    app()->forgetInstance(Illuminate\Foundation\Vite::class);
    Vite::clearResolvedInstances();
    $seen = null;
    $h = (new M)->handle(Request::create($path), function () use (&$seen) {
        $seen = Vite::cspNonce();
        return response('x', 200, ['Content-Type' => 'text/html']);
    })->headers;
    return [$seen, (string) $h->get('Content-Security-Policy-Report-Only')];
};
S::set('csp_mode', 'report'); S::set('script_mode', 'auto');
[$n, $p] = $run();
ok($n && str_contains($p, "'nonce-$n'"), 'auto: Vite::cspNonce() equals the nonce in the header');
S::set('script_mode', 'manual');
[$n, $p] = $run();
ok($n && str_contains($p, "'nonce-$n'"), 'manual: Vite::cspNonce() equals the nonce in the header');
S::set('script_mode', 'compatible');
ok($run()[0] === null, 'compatible: no Vite nonce');
S::set('script_mode', 'auto'); S::set('csp_mode', 'off');
ok($run()[0] === null, 'CSP off: no Vite nonce');
S::set('csp_mode', 'report');
config(['cms.backendUri' => 'somewhere-else']);
ok($run('/somewhere-else/cms')[0] === null, 'backend: no Vite nonce');
echo "--- Vite as the single source\n";
S::set('csp_mode', 'report'); S::set('script_mode', 'auto');
$request = function (callable $during) {
    $h = (new M)->handle(Request::create('/'), function () use ($during) {
        $during();
        return response('x', 200, ['Content-Type' => 'text/html']);
    })->headers;
    return (string) $h->get('Content-Security-Policy-Report-Only');
};
app()->forgetInstance(Illuminate\Foundation\Vite::class);
Vite::clearResolvedInstances();
Vite::useCspNonce('SetBefore123');
$seen = $attr = null;
$p = $request(function () use (&$seen, &$attr) { $seen = Vite::cspNonce(); $attr = Context::autoAttribute(); });
ok($seen === 'SetBefore123', 'nonce set before the request is adopted');
ok($attr === ' nonce="SetBefore123"', 'template scripts get the adopted nonce');
ok(str_contains($p, "'nonce-SetBefore123'"), 'header announces the adopted nonce');
ok(Vite::cspNonce() === null, 'nonce is cleared when the request ends');
$attr = null;
$p = $request(function () use (&$attr) { Vite::useCspNonce('SetAfter456'); $attr = Context::autoAttribute(); });
ok($attr === ' nonce="SetAfter456"', 'nonce set later, before rendering, is used by templates');
ok(str_contains($p, "'nonce-SetAfter456'"), 'header announces the nonce set later');
$a = $b = null;
$request(function () use (&$a) { $a = Vite::cspNonce(); });
$request(function () use (&$b) { $b = Vite::cspNonce(); });
ok($a && $b && $a !== $b, 'no carry-over: two requests get two nonces');
Vite::useCspNonce('bad"; script-src *');
$p = $request(function () {});
ok(!str_contains($p, 'script-src *') && str_contains($p, "'nonce-"), 'an invalid nonce is replaced');
try { $request(function () { throw new RuntimeException('boom'); }); } catch (RuntimeException $e) {}
ok(Vite::cspNonce() === null, 'nonce is cleared when the request throws');
echo $failed ? "\n$failed FAILED\n" : "\nAll tests passed\n";
exit($failed ? 1 : 0);
