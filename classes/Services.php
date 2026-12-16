<?php namespace Mercator\SecurityHeaders\Classes;

/**
 * Known third-party services and the CSP sources each one needs.
 */
class Services
{
    public static function all(): array
    {
        $ga = [
            'script-src'  => ['https://*.googletagmanager.com'],
            'connect-src' => ['https://*.googletagmanager.com', 'https://*.google-analytics.com', 'https://*.analytics.google.com'],
            'img-src'     => ['https://*.googletagmanager.com', 'https://*.google-analytics.com'],
        ];
        return [
            'google_analytics' => ['Google Analytics 4', $ga],
            'google_tag_manager' => ['Google Tag Manager', $ga + ['frame-src' => ['https://www.googletagmanager.com']]],
            'plausible' => ['Plausible', ['script-src' => ['https://plausible.io'], 'connect-src' => ['https://plausible.io']]],
            'recaptcha' => ['Google reCAPTCHA', [
                'script-src' => ['https://www.google.com', 'https://www.gstatic.com'],
                'connect-src' => ['https://www.google.com'],
                'frame-src' => ['https://www.google.com', 'https://recaptcha.google.com'],
            ]],
            'turnstile' => ['Cloudflare Turnstile', ['script-src' => ['https://challenges.cloudflare.com'], 'frame-src' => ['https://challenges.cloudflare.com']]],
            'google_fonts' => ['Google Fonts', ['style-src' => ['https://fonts.googleapis.com'], 'font-src' => ['https://fonts.gstatic.com']]],
            'google_maps' => ['Google Maps (embedded map)', ['frame-src' => ['https://www.google.com', 'https://maps.google.com']]],
            'youtube' => ['YouTube (embedded videos)', ['frame-src' => ['https://www.youtube.com', 'https://www.youtube-nocookie.com']]],
            'vimeo' => ['Vimeo (embedded videos)', ['frame-src' => ['https://player.vimeo.com']]],
        ];
    }

    /** Splits the "own services" field into origins. A bare host gets https://. */
    public static function hosts(?string $text, array &$errors = []): array
    {
        $out = [];
        foreach (preg_split('/[\s,;]+/', (string) $text, -1, PREG_SPLIT_NO_EMPTY) as $entry) {
            $origin = rtrim(str_contains($entry, '://') ? $entry : 'https://' . $entry, '/');
            if (str_starts_with(strtolower($origin), 'https://') && str_contains($origin, '.') && Policy::validSource($origin)) {
                $out[] = strtolower($origin);
            } else {
                $errors[] = $entry;
            }
        }
        return $out;
    }

    public static function policy($enabled, ?string $own): array
    {
        $policies = [];
        foreach ((array) $enabled as $code) {
            if (is_string($code) && isset(self::all()[$code])) {
                $policies[] = self::all()[$code][1];
            }
        }
        if ($hosts = self::hosts($own)) {
            $policies[] = ['script-src' => $hosts, 'connect-src' => $hosts, 'img-src' => $hosts];
        }
        return Policy::merge(...$policies);
    }
}
