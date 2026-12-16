<?php namespace Mercator\SecurityHeaders\Classes;

use Illuminate\Support\Facades\Vite;
use Mercator\SecurityHeaders\Models\Settings;

/**
 * Per-request state: the nonce and the override values of the page being rendered.
 *
 * Laravel's Vite helper is the single source of truth for the nonce. A nonce already set there is used as is;
 * only if there is none does this class generate one and, while sharing is on, set it.
 */
class Context
{
    protected ?string $local = null;
    protected bool $sharing = false;
    public array $page = [];

    /** Called from compiled Twig templates for every <script> tag written in a template. */
    public static function autoAttribute(): string
    {
        if (Settings::get('script_mode', 'auto') !== 'auto' || Settings::get('csp_mode', 'report') === 'off') {
            return '';
        }
        return ' nonce="' . app(self::class)->nonce() . '"';
    }

    /** Publishes the nonce through Vite::cspNonce() for the rest of the request. */
    public function share(): void
    {
        $this->sharing = true;
        $this->nonce();
    }

    /** Removes the nonce from Vite, so it cannot carry over to the next request in a long-running worker. */
    public function release(): void
    {
        if ($this->sharing) {
            (function () {
                $this->nonce = null;
            })->call(Vite::getFacadeRoot());
            $this->sharing = false;
        }
    }

    public function nonce(): string
    {
        $current = Vite::cspNonce();
        // The value ends up in a header and in HTML, so only accept what a nonce may contain
        if (is_string($current) && preg_match('~^[A-Za-z0-9+/_-]+={0,2}$~D', $current)) {
            return $current;
        }
        $this->local ??= base64_encode(random_bytes(18));
        if ($this->sharing) {
            Vite::useCspNonce($this->local);
        }
        return $this->local;
    }
}
