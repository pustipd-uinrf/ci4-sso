<?php

use Pustipd\Ci4Sso\SsoManager;

if (! function_exists('sso_uinrf')) {
    function sso_uinrf(): SsoManager
    {
        /** @var SsoManager $manager */
        $manager = service('ssoUinrf');

        return $manager;
    }
}

if (! function_exists('sso_user')) {
    /**
     * @return array<string, mixed>|null
     */
    function sso_user(): ?array
    {
        return sso_uinrf()->user();
    }
}

if (! function_exists('sso_is_logged_in')) {
    function sso_is_logged_in(): bool
    {
        return sso_uinrf()->isAuthenticated();
    }
}

if (! function_exists('sso_login_url')) {
    function sso_login_url(): string
    {
        return site_url(ltrim(sso_uinrf()->config()->redirectPath, '/'));
    }
}

if (! function_exists('sso_logout_url')) {
    function sso_logout_url(): string
    {
        return site_url(ltrim(sso_uinrf()->config()->logoutPath, '/'));
    }
}
