<?php namespace Mercator\SecurityHeaders;

use Backend;
use Event;
use Illuminate\Contracts\Http\Kernel;
use Mercator\SecurityHeaders\Classes\Context;
use Mercator\SecurityHeaders\Classes\PageOverride;
use Mercator\SecurityHeaders\Classes\ReportCollector;
use Mercator\SecurityHeaders\Classes\Twig\NonceExtension;
use Mercator\SecurityHeaders\Middleware\AddSecurityHeaders;
use Mercator\SecurityHeaders\Models\Settings;
use System\Classes\PluginBase;

class Plugin extends PluginBase
{
    // The report endpoint and the middleware must also run for anonymous requests
    public $elevated = true;

    public function pluginDetails()
    {
        return [
            'name'        => 'mercator.securityheaders::lang.plugin.name',
            'description' => 'mercator.securityheaders::lang.plugin.description',
            'author'      => 'Helmut Kaufmann',
            'homepage'    => 'https://mercator.li',
            'icon'        => 'icon-shield',
        ];
    }

    public function register()
    {
        $this->app->singleton(Context::class);

        foreach (['twig.environment', 'twig.environment.cms'] as $abstract) {
            $this->app->extend($abstract, function ($twig) {
                if (!$twig->hasExtension(NonceExtension::class)) {
                    $twig->addExtension(new NonceExtension);
                }
                return $twig;
            });
        }
    }

    public function boot()
    {
        $this->app[Kernel::class]->pushMiddleware(AddSecurityHeaders::class);

        Event::listen('cms.page.beforeDisplay', function ($controller) {
            // Resolved when printed, not now: a component may still set the nonce
            $controller->vars['cspNonce'] = new class implements \Stringable {
                public function __toString(): string
                {
                    return app(Context::class)->nonce();
                }
            };
        });

        Event::listen('cms.page.init', function ($controller, $page) {
            $static = $page->apiBag['staticPage'] ?? null;
            $source = $static ? (array) $static->viewBag : $page->attributes;
            app(Context::class)->page = array_intersect_key($source, array_flip(PageOverride::KEYS));
        });

        Event::listen('backend.form.extendFields', function ($widget) {
            if ($widget->isNested) {
                return;
            }
            if ($widget->model instanceof Settings) {
                $widget->getController()->addCss('/plugins/mercator/securityheaders/assets/css/settings.css');
            }
            if ($widget->model instanceof \Cms\Classes\Page) {
                $widget->addFields(PageOverride::fields('settings'), 'secondary');
            } elseif (class_exists(\Winter\Pages\Classes\Page::class) && $widget->model instanceof \Winter\Pages\Classes\Page) {
                $widget->addFields(PageOverride::fields('viewBag'), 'secondary');
            }
        });

        // Server-side enforcement: hiding fields is not enough
        \Cms\Classes\Page::extend(function ($page) {
            $page->bindEvent('model.beforeSave', function () use ($page) {
                if (!app()->runningInBackend()) {
                    return;
                }
                $keys = array_flip(PageOverride::KEYS);
                $guarded = PageOverride::guard(
                    array_intersect_key($page->attributes, $keys),
                    array_intersect_key((array) $page->getOriginal(), $keys),
                    PageOverride::isManager(),
                    Settings::get('editor_mode', 'presets')
                );
                $page->attributes = array_diff_key($page->attributes, $keys) + $guarded;
            });
        });
        if (class_exists(\Winter\Pages\Classes\Page::class)) {
            \Winter\Pages\Classes\Page::extend(function ($page) {
                $page->bindEvent('model.beforeSave', function () use ($page) {
                    if (!app()->runningInBackend()) {
                        return;
                    }
                    $original = (array) $page->getOriginal();
                    $page->attributes['viewBag'] = PageOverride::guard(
                        (array) ($page->attributes['viewBag'] ?? []),
                        array_intersect_key((array) ($original['viewBag'] ?? []), array_flip(PageOverride::KEYS)),
                        PageOverride::isManager(),
                        Settings::get('editor_mode', 'presets')
                    );
                });
            });
        }
    }

    public function registerMarkupTags()
    {
        return ['functions' => ['csp_nonce' => fn () => app(Context::class)->nonce()]];
    }

    public function registerSchedule($schedule)
    {
        $schedule->call(fn () => ReportCollector::prune())->daily();
    }

    public function registerPermissions()
    {
        return [
            'mercator.securityheaders.manage' => [
                'tab'   => 'mercator.securityheaders::lang.plugin.name',
                'label' => 'mercator.securityheaders::lang.plugin.permission',
            ],
        ];
    }

    public function registerSettings()
    {
        $common = [
            'category'    => 'mercator.securityheaders::lang.plugin.name',
            'permissions' => ['mercator.securityheaders.manage'],
        ];
        return [
            'settings' => $common + [
                'label'       => 'mercator.securityheaders::lang.plugin.name',
                'description' => 'mercator.securityheaders::lang.plugin.description',
                'icon'        => 'icon-shield',
                'class'       => Settings::class,
            ],
            'violations' => $common + [
                'label'       => 'mercator.securityheaders::lang.violations.title',
                'description' => 'mercator.securityheaders::lang.violations.description',
                'icon'        => 'icon-list',
                'url'         => Backend::url('mercator/securityheaders/violations'),
            ],
        ];
    }
}
