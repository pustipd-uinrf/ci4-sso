<?php

namespace Pustipd\Ci4Sso\Config;

use Pustipd\Ci4Sso\Filters\EnsureSsoMfaFilter;
use Pustipd\Ci4Sso\Filters\RefreshSsoSessionFilter;
use Pustipd\Ci4Sso\Filters\RequireSsoAuthFilter;

class Registrar
{
    /**
     * Automatically registers SSO filter aliases into CodeIgniter 4's Config\Filters.
     *
     * @return array<string, mixed>
     */
    public static function Filters(): array
    {
        return [
            'aliases' => [
                'sso-auth'    => RequireSsoAuthFilter::class,
                'sso-refresh' => RefreshSsoSessionFilter::class,
                'sso-mfa'     => EnsureSsoMfaFilter::class,
            ],
        ];
    }
}
