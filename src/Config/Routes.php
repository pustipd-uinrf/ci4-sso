<?php

namespace Pustipd\Ci4Sso\Config;

use CodeIgniter\Router\RouteCollection;
use Pustipd\Ci4Sso\Controllers\SsoOidcController;

/** @var RouteCollection $routes */
$ssoConfig = config('SsoUinrf') ?? new SsoUinrf();

if ($ssoConfig->routesEnabled) {
    $routes->get($ssoConfig->redirectPath, [SsoOidcController::class, 'redirect'], ['as' => 'sso.redirect']);
    $routes->get($ssoConfig->callbackPath, [SsoOidcController::class, 'callback'], ['as' => 'sso.callback']);

    if ($ssoConfig->registerLogoutRoute) {
        $routes->post($ssoConfig->logoutPath, [SsoOidcController::class, 'logout'], ['as' => 'sso.logout']);
        $routes->get('oauth/logout', [SsoOidcController::class, 'logout'], ['as' => 'sso.logout.get']);
    }
}
