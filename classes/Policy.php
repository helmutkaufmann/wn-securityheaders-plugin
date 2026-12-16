<?php namespace Mercator\SecurityHeaders\Classes;

/**
 * Pure CSP logic: parsing, validating, merging and rendering directives.
 */
class Policy
{
    /** Directives that admins, presets, page overrides and "allow this source" may extend. */
    const EXTENDABLE = [
        'script-src', 'style-src', 'img-src', 'font-src', 'connect-src',
        'frame-src', 'media-src', 'worker-src', 'form-action',
    ];

    public static function base(): array
    {
        $cdn = ['https://cdn.jsdelivr.net', 'https://unpkg.com'];
        return [
            'default-src' => ["'self'"],
            'script-src'  => array_merge(["'self'", 'https://code.jquery.com', 'https://cdn.tailwindcss.com'], $cdn),
            'style-src'   => array_merge(["'self'", "'unsafe-inline'"], $cdn),
            'img-src'     => ["'self'", 'data:', 'blob:', 'https:'],
            'font-src'    => array_merge(["'self'", 'data:'], $cdn),
            'connect-src' => ["'self'"],
            'frame-src'   => ["'self'"],
            'media-src'   => ["'self'"],
            'worker-src'  => ["'self'", 'blob:'],
            'form-action' => ["'self'"],
            'object-src'  => ["'none'"],
            'base-uri'    => ["'self'"],
        ];
    }

    public static function validSource(string $source): bool
    {
        return (bool) preg_match(
            '~^(?:(?:https|wss)://(?:\*\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::\d{1,5})?|data:|blob:)$~iD',
            $source
        );
    }

    /**
     * Parses "directive source source" lines. Anything not explicitly valid is dropped and listed in $errors.
     */
    public static function parse(?string $text, array &$errors = []): array
    {
        $out = [];
        foreach (preg_split('/[\r\n;]+/', (string) $text) as $line) {
            $parts = preg_split('/\s+/', trim($line), -1, PREG_SPLIT_NO_EMPTY);
            if (!$parts) {
                continue;
            }
            $directive = strtolower(array_shift($parts));
            if (!in_array($directive, self::EXTENDABLE, true) || !$parts) {
                $errors[] = trim($line);
                continue;
            }
            foreach ($parts as $source) {
                if (self::validSource($source)) {
                    $out[$directive][] = $source;
                } else {
                    $errors[] = $directive . ' ' . $source;
                }
            }
        }
        return $out;
    }

    public static function merge(array ...$policies): array
    {
        $out = [];
        foreach ($policies as $policy) {
            foreach ($policy as $directive => $sources) {
                $out[$directive] = array_values(array_unique(array_merge($out[$directive] ?? [], $sources)));
            }
        }
        return $out;
    }

    public static function render(array $policy): string
    {
        $parts = [];
        foreach ($policy as $directive => $sources) {
            $parts[] = $directive . ' ' . implode(' ', $sources);
        }
        return implode('; ', $parts);
    }
}
