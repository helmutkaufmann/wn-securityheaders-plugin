<?php namespace Mercator\SecurityHeaders\Classes;

use BackendAuth;
use Mercator\SecurityHeaders\Models\Settings;

/**
 * Per-page values and the rules for who may change them.
 */
class PageOverride
{
    const KEYS = ['securityPreset', 'securityFraming', 'securityFramingSites', 'securityCsp', 'securityNoindex'];

    /**
     * Returns $new with every change the user is not allowed to make reverted to $old.
     */
    public static function guard(array $new, array $old, bool $isManager, string $mode): array
    {
        if ($isManager) {
            return $new;
        }
        $allowed = [
            'admins'  => [],
            'presets' => ['securityPreset', 'securityNoindex'],
            'free'    => ['securityPreset', 'securityCsp', 'securityNoindex'],
        ][$mode] ?? [];

        foreach (array_diff(self::KEYS, $allowed) as $key) {
            if (array_key_exists($key, $old)) {
                $new[$key] = $old[$key];
            } else {
                unset($new[$key]);
            }
        }
        return $new;
    }

    public static function isManager(): bool
    {
        $user = BackendAuth::getUser();
        return $user && $user->hasAccess('mercator.securityheaders.manage');
    }

    public static function fields(string $prefix): array
    {
        $manager = self::isManager();
        $mode = Settings::get('editor_mode', 'presets');
        if (!$manager && $mode === 'admins') {
            return [];
        }
        $l = 'mercator.securityheaders::lang.page.';
        $tab = ['tab' => $l . 'tab'];
        $fields = [
            "{$prefix}[securityPreset]" => $tab + [
                'label' => $l . 'preset', 'comment' => $l . 'preset_comment', 'type' => 'dropdown',
                'options' => ['' => $l . 'none'] + Settings::presetOptions(),
            ],
            "{$prefix}[securityNoindex]" => $tab + [
                'label' => $l . 'noindex', 'comment' => $l . 'noindex_comment', 'type' => 'checkbox',
            ],
        ];
        if ($manager || $mode === 'free') {
            $fields["{$prefix}[securityCsp]"] = $tab + [
                'label' => $l . 'csp', 'comment' => $l . 'csp_comment', 'type' => 'textarea', 'size' => 'small',
            ];
        }
        if ($manager) {
            $fields["{$prefix}[securityFraming]"] = $tab + [
                'label' => $l . 'framing', 'comment' => $l . 'framing_comment', 'type' => 'dropdown',
                'options' => [
                    '' => $l . 'framing_default', 'deny' => $l . 'framing_deny',
                    'sameorigin' => $l . 'framing_sameorigin', 'subdomains' => $l . 'framing_subdomains',
                    'list' => $l . 'framing_list', 'any' => $l . 'framing_any',
                ],
            ];
            $fields["{$prefix}[securityFramingSites]"] = $tab + [
                'label' => $l . 'framing_sites', 'comment' => $l . 'framing_sites_comment', 'type' => 'textarea', 'size' => 'tiny',
            ];
        }
        return $fields;
    }
}
