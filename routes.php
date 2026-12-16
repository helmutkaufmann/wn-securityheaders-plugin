<?php

use Illuminate\Http\Request;
use Mercator\SecurityHeaders\Classes\ReportCollector;
use Mercator\SecurityHeaders\Models\Settings;

// Deliberately outside the "web" group: browsers post reports without session or CSRF token.
Route::post('mercator-securityheaders/report', function (Request $request) {
    if (Settings::get('csp_mode', 'report') !== 'off') {
        ReportCollector::store($request->getContent());
    }
    return response('', 204);
})->middleware('throttle:60,1');
