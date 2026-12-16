<?php namespace Mercator\SecurityHeaders\Controllers;

use Backend\Classes\Controller;
use BackendMenu;
use Flash;
use Mercator\SecurityHeaders\Classes\Policy;
use Mercator\SecurityHeaders\Classes\ReportCollector;
use Mercator\SecurityHeaders\Models\Settings;
use Mercator\SecurityHeaders\Models\Violation;
use Redirect;
use System\Classes\SettingsManager;
use ValidationException;

class Violations extends Controller
{
    public $requiredPermissions = ['mercator.securityheaders.manage'];

    public function __construct()
    {
        parent::__construct();
        BackendMenu::setContext('Winter.System', 'system', 'settings');
        SettingsManager::setContext('Mercator.SecurityHeaders', 'violations');
    }

    public function index()
    {
        $this->pageTitle = 'mercator.securityheaders::lang.violations.title';
        $this->addCss('/plugins/mercator/securityheaders/assets/css/violations.css');
        ReportCollector::prune();
        $this->vars['rows'] = Violation::orderByDesc('hits')->limit(300)->get();
    }

    public static function allowable(Violation $row): bool
    {
        return in_array($row->directive, Policy::EXTENDABLE, true) && Policy::validSource($row->blocked);
    }

    public function index_onAllow()
    {
        $row = Violation::findOrFail(post('id'));
        if (!self::allowable($row)) {
            throw new ValidationException(['id' => trans('mercator.securityheaders::lang.violations.not_allowable')]);
        }
        $lines = trim(Settings::get('extra_sources') . "\n" . $row->directive . ' ' . $row->blocked);
        Settings::set('extra_sources', $lines);
        Violation::where('directive', $row->directive)->where('blocked', $row->blocked)->delete();
        Flash::success(trans('mercator.securityheaders::lang.violations.allowed'));
        return Redirect::refresh();
    }

    public function index_onClear()
    {
        Violation::query()->delete();
        return Redirect::refresh();
    }
}
