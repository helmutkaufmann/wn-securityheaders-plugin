<?php namespace Mercator\SecurityHeaders\Classes;

/**
 * Builds the Permissions-Policy header.
 */
class Permissions
{
    /** Feature => default access */
    const FEATURES = [
        'camera' => 'self', 'geolocation' => 'self', 'microphone' => 'block',
        'payment' => 'block', 'usb' => 'block', 'serial' => 'block', 'bluetooth' => 'block', 'midi' => 'block',
        'fullscreen' => 'browser', 'autoplay' => 'browser', 'picture-in-picture' => 'browser',
        'publickey-credentials-get' => 'browser', 'publickey-credentials-create' => 'browser',
        'accelerometer' => 'browser', 'gyroscope' => 'browser', 'magnetometer' => 'browser', 'display-capture' => 'browser',
    ];

    const ACCESS = ['block', 'self', 'all', 'browser'];

    public static function field(string $feature): string
    {
        return 'perm_' . str_replace('-', '_', $feature);
    }

    public static function validName($name): bool
    {
        return is_string($name) && preg_match('/^[a-z][a-z0-9-]*$/D', $name);
    }

    /**
     * @param callable $get fn(string $key, $default) reading a setting
     */
    public static function header(callable $get): string
    {
        $out = [];
        foreach (self::FEATURES as $feature => $default) {
            $out[$feature] = self::value((string) $get(self::field($feature), $default));
        }
        foreach ((array) $get('perm_custom', []) as $row) {
            $name = $row['feature'] ?? null;
            if (!self::validName($name)) {
                continue;
            }
            $access = $row['access'] ?? 'block';
            if ($access === 'origins') {
                $hosts = Services::hosts($row['origins'] ?? '');
                $out[$name] = $hosts ? '(self "' . implode('" "', $hosts) . '")' : '(self)';
            } else {
                $out[$name] = self::value($access);
            }
        }
        $parts = [];
        foreach (array_filter($out) as $feature => $value) {
            $parts[] = $feature . '=' . $value;
        }
        return implode(', ', $parts);
    }

    protected static function value(string $access): ?string
    {
        return ['block' => '()', 'self' => '(self)', 'all' => '*'][$access] ?? null;
    }
}
