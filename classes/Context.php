<?php namespace Mercator\SecurityHeaders\Classes;

use Mercator\SecurityHeaders\Models\Settings;

/**
 * Per-request state: the nonce and the override values of the page being rendered.
 */
class Context
{
    protected ?string $nonce = null;
    public array $page = [];

    /** Called from compiled Twig templates for every <script> tag written in a template. */
    public static function autoAttribute(): string
    {
        if (Settings::get('script_mode', 'auto') !== 'auto' || Settings::get('csp_mode', 'report') === 'off') {
            return '';
        }
        return ' nonce="' . app(self::class)->nonce() . '"';
    }

    public function nonce(): string
    {
        return $this->nonce ??= base64_encode(random_bytes(18));
    }
}
