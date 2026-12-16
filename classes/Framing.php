<?php namespace Mercator\SecurityHeaders\Classes;

use Config;

/**
 * Who may embed a page: translates the setting into frame-ancestors and X-Frame-Options.
 */
class Framing
{
    const MODES = ['sameorigin', 'deny', 'subdomains', 'list', 'any'];

    /**
     * @return array [?string X-Frame-Options value, ?array frame-ancestors sources]
     */
    public static function resolve(string $mode, ?string $sites): array
    {
        switch ($mode) {
            case 'any':
                return [null, null];
            case 'deny':
                return ['DENY', ["'none'"]];
            case 'subdomains':
                $host = preg_replace('/^www\./i', '', (string) parse_url(Config::get('app.url'), PHP_URL_HOST));
                $hosts = $host ? Services::hosts($host . "\n*." . $host) : [];
                break;
            case 'list':
                $hosts = Services::hosts($sites);
                break;
            default:
                $hosts = [];
        }
        // X-Frame-Options cannot express other origins, so it is omitted when there are any
        return $hosts ? [null, array_merge(["'self'"], $hosts)] : ['SAMEORIGIN', ["'self'"]];
    }
}
