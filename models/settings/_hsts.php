<?php
$value = null; $ok = false;
try {
    $response = Http::timeout(3)->withoutRedirecting()->withOptions(['verify' => !App::environment('local')])->head(url('/'));
    $ok = true;
    $value = $response->header('Strict-Transport-Security');
} catch (Throwable $e) {
}
?>
<p><code><?= e($ok ? ($value ?: trans('mercator.securityheaders::lang.settings.hsts_none')) : trans('mercator.securityheaders::lang.settings.hsts_unknown')) ?></code></p>
<p class="help-block"><?= e(trans('mercator.securityheaders::lang.settings.hsts_comment')) ?></p>
