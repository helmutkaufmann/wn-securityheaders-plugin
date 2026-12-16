<?php namespace Mercator\SecurityHeaders\Middleware;

use Closure;
use Config;
use Log;
use Mercator\SecurityHeaders\Classes\Context;
use Mercator\SecurityHeaders\Classes\Framing;
use Mercator\SecurityHeaders\Classes\Permissions;
use Mercator\SecurityHeaders\Classes\Policy;
use Mercator\SecurityHeaders\Classes\Services;
use Mercator\SecurityHeaders\Models\Settings;
use Throwable;

class AddSecurityHeaders
{
    public function handle($request, Closure $next)
    {
        // Fresh state per request
        app()->instance(Context::class, $context = new Context);

        $backend = trim((string) Config::get('cms.backendUri', 'backend'), '/');
        if ($backend !== '' && ($request->is($backend) || $request->is($backend . '/*'))) {
            $response = $next($request);
            $this->applyBackend($response);
            return $response;
        }

        $this->shareNonce($context);

        try {
            $response = $next($request);

            try {
                // Built after rendering, so the header carries the nonce the page actually used
                $this->apply($response, $context);
            } catch (Throwable $e) {
                Log::warning('Mercator.SecurityHeaders: ' . $e->getMessage());
            }
            return $response;
        } finally {
            $context->release();
        }
    }

    /**
     * Publishes the nonce the Laravel way, so other code can use Vite::cspNonce() without knowing this plugin.
     */
    protected function shareNonce(Context $context): void
    {
        try {
            if (Settings::get('csp_mode', 'report') !== 'off' && Settings::get('script_mode', 'auto') !== 'compatible') {
                $context->share();
            }
        } catch (Throwable $e) {
            Log::warning('Mercator.SecurityHeaders: ' . $e->getMessage());
        }
    }

    /**
     * The backend gets only the headers that are safe there: no CSP, no Permissions-Policy.
     */
    protected function applyBackend($response): void
    {
        try {
            if (!Settings::get('backend_headers', true)) {
                return;
            }
            $h = $response->headers;
            $headers = ['X-Content-Type-Options' => 'nosniff'];
            $type = (string) $h->get('Content-Type');
            if ($type === '' || stripos($type, 'text/html') !== false) {
                $headers += ['X-Frame-Options' => 'SAMEORIGIN', 'Referrer-Policy' => 'strict-origin-when-cross-origin'];
            }
            foreach ($headers as $name => $value) {
                if (!$h->has($name)) {
                    $h->set($name, $value);
                }
            }
        } catch (Throwable $e) {
            Log::warning('Mercator.SecurityHeaders: ' . $e->getMessage());
        }
    }

    protected function apply($response, Context $context): void
    {
        $h = $response->headers;
        $set = function (string $name, ?string $value) use ($h) {
            $value = trim(str_replace(["\r", "\n"], ' ', (string) $value));
            if ($value !== '' && !$h->has($name)) {
                $h->set($name, $value);
            }
        };

        if (Settings::get('nosniff', true)) {
            $set('X-Content-Type-Options', 'nosniff');
        }

        $type = (string) $h->get('Content-Type');
        if ($type !== '' && stripos($type, 'text/html') === false) {
            return;
        }

        $set('Referrer-Policy', Settings::get('referrer_policy', 'strict-origin-when-cross-origin'));
        $set('Permissions-Policy', Permissions::header(fn ($key, $default) => Settings::get($key, $default)));

        $page = $context->page;

        $coop = Settings::get('coop', 'same-origin-allow-popups');
        if (in_array($coop, ['same-origin-allow-popups', 'same-origin'], true)) {
            $set('Cross-Origin-Opener-Policy', $coop);
        }
        if (!empty($page['securityNoindex'])) {
            $set('X-Robots-Tag', 'noindex, nofollow');
        }
        [$xfo, $ancestors] = !empty($page['securityFraming'])
            ? Framing::resolve($page['securityFraming'], $page['securityFramingSites'] ?? null)
            : Framing::resolve(Settings::get('framing', 'sameorigin'), Settings::get('framing_sites'));
        $set('X-Frame-Options', $xfo);

        $mode = Settings::get('csp_mode', 'report');
        // Without X-Frame-Options only frame-ancestors protects, and browsers ignore it in report-only policies
        if ($mode !== 'enforce' && $ancestors && !$xfo) {
            $set('Content-Security-Policy', 'frame-ancestors ' . implode(' ', $ancestors));
        }
        if ($mode === 'off') {
            return;
        }

        $policy = Policy::merge(
            Policy::base(),
            Services::policy(Settings::get('services', []), Settings::get('own_services')),
            Policy::parse(Settings::get('extra_sources')),
            Policy::parse(Settings::presetRules($page['securityPreset'] ?? null)),
            Policy::parse($page['securityCsp'] ?? null)
        );
        // Never both: browsers ignore 'unsafe-inline' as soon as a nonce is present
        $policy['script-src'][] = Settings::get('script_mode', 'auto') === 'compatible'
            ? "'unsafe-inline'"
            : "'nonce-" . $context->nonce() . "'";
        if (Settings::get('allow_event_handlers', false)) {
            // Only for onclick="" and friends; <script> tags still need the nonce
            $policy['script-src-attr'] = ["'unsafe-inline'"];
        }
        if (Settings::get('allow_eval', false)) {
            $policy['script-src'][] = "'unsafe-eval'";
        }
        // Browsers ignore frame-ancestors in report-only policies
        if ($mode === 'enforce' && $ancestors) {
            $policy['frame-ancestors'] = $ancestors;
        }
        $policy['report-uri'] = ['/mercator-securityheaders/report'];

        $set(
            $mode === 'enforce' ? 'Content-Security-Policy' : 'Content-Security-Policy-Report-Only',
            Policy::render($policy)
        );
    }
}
