<?php namespace Mercator\SecurityHeaders\Models;

use Mercator\SecurityHeaders\Classes\Permissions;
use Mercator\SecurityHeaders\Classes\Policy;
use Mercator\SecurityHeaders\Classes\Services;
use Model;
use ValidationException;

class Settings extends Model
{
    use \Winter\Storm\Database\Traits\Validation;

    public $rules = [];
    public $implement = ['System.Behaviors.SettingsModel'];
    public $settingsCode = 'mercator_securityheaders_settings';
    public $settingsFields = 'fields.yaml';

    public function initSettingsData()
    {
        $this->nosniff = true;
        $this->referrer_policy = 'strict-origin-when-cross-origin';
        foreach (Permissions::FEATURES as $feature => $default) {
            $this->{Permissions::field($feature)} = $default;
        }
        $this->framing = 'sameorigin';
        $this->coop = 'same-origin-allow-popups';
        $this->backend_headers = true;
        $this->csp_mode = 'report';
        $this->script_mode = 'auto';
        $this->allow_event_handlers = false;
        $this->allow_eval = false;
        $this->editor_mode = 'presets';
        $this->presets = [
            ['name' => 'YouTube', 'rules' => 'frame-src https://www.youtube.com https://www.youtube-nocookie.com'],
            ['name' => 'Vimeo', 'rules' => 'frame-src https://player.vimeo.com'],
            ['name' => 'OpenStreetMap', 'rules' => 'frame-src https://www.openstreetmap.org'],
        ];
    }

    public function beforeValidate()
    {
        $errors = [];
        Policy::parse($this->extra_sources, $errors);
        Services::hosts($this->own_services, $errors);
        foreach ((array) $this->presets as $preset) {
            Policy::parse($preset['rules'] ?? '', $errors);
        }
        Services::hosts($this->framing_sites, $errors);
        foreach ((array) $this->perm_custom as $row) {
            if (!Permissions::validName($row['feature'] ?? null)) {
                $errors[] = (string) ($row['feature'] ?? '?');
            }
            Services::hosts($row['origins'] ?? '', $errors);
        }
        if ($errors) {
            throw new ValidationException(['extra_sources' => trans('mercator.securityheaders::lang.settings.invalid') . ' ' . implode(' | ', $errors)]);
        }
    }

    public function getDropdownOptions($field, $value = null)
    {
        foreach (Permissions::FEATURES as $feature => $default) {
            if ($field === Permissions::field($feature)) {
                // Default first, so a setting that was never saved displays (and saves) its default
                $options = [];
                foreach (array_unique(array_merge([$default], Permissions::ACCESS)) as $access) {
                    $options[$access] = 'mercator.securityheaders::lang.permissions.access_' . $access;
                }
                return $options;
            }
        }
        return [];
    }

    public function getServicesOptions()
    {
        return array_map(fn ($service) => $service[0], Services::all());
    }

    public static function presetOptions(): array
    {
        $names = array_filter(array_column((array) self::get('presets', []), 'name'));
        return array_combine($names, $names);
    }

    public static function presetRules(?string $name): string
    {
        foreach ((array) self::get('presets', []) as $preset) {
            if ($name !== null && $name !== '' && ($preset['name'] ?? null) === $name) {
                return (string) ($preset['rules'] ?? '');
            }
        }
        return '';
    }
}
