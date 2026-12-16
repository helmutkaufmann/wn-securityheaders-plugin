<?php namespace Mercator\SecurityHeaders\Classes;

use Carbon\Carbon;
use Mercator\SecurityHeaders\Models\Violation;

class ReportCollector
{
    const MAX_ROWS = 2000;
    const KEEP_DAYS = 30;

    public static function store(string $body): void
    {
        if (strlen($body) > 16384) {
            return;
        }
        $report = json_decode($body, true)['csp-report'] ?? null;
        if (!is_array($report)) {
            return;
        }
        $str = fn ($key) => is_string($report[$key] ?? null) ? $report[$key] : '';

        $directive = strtok($str('effective-directive') ?: $str('violated-directive'), ' ');
        if (!$directive || !preg_match('/^[a-z-]{1,40}$/D', $directive)) {
            return;
        }
        $directive = preg_replace('/-(elem|attr)$/', '', $directive);

        $page = mb_substr(parse_url($str('document-uri'), PHP_URL_PATH) ?: '/', 0, 255);
        $blocked = self::source($str('blocked-uri'));

        $hash = hash('sha256', implode('|', [$page, $directive, $blocked]));
        $row = Violation::where('hash', $hash)->first();
        if ($row) {
            $row->increment('hits');
            return;
        }
        if (Violation::count() >= self::MAX_ROWS) {
            return;
        }
        Violation::insertOrIgnore([
            'hash' => $hash, 'page' => $page, 'directive' => $directive, 'blocked' => $blocked,
            'hits' => 1, 'created_at' => Carbon::now(), 'updated_at' => Carbon::now(),
        ]);
    }

    /** Reduces a blocked URI to its origin: no path, query, fragment or credentials. */
    public static function source(string $uri): string
    {
        $p = parse_url($uri);
        if (!empty($p['scheme']) && !empty($p['host'])) {
            $port = isset($p['port']) ? ':' . $p['port'] : '';
            return mb_substr(strtolower($p['scheme'] . '://' . $p['host']) . $port, 0, 255);
        }
        $word = strtolower(strtok($uri, ':') ?: 'unknown');
        if (in_array($word, ['data', 'blob'], true)) {
            return $word . ':';
        }
        return preg_match('/^[a-z-]{1,30}$/D', $word) ? $word : 'unknown';
    }

    public static function prune(): void
    {
        Violation::where('updated_at', '<', Carbon::now()->subDays(self::KEEP_DAYS))->delete();
    }
}
