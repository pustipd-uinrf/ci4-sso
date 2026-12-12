<?php

namespace Pustipd\Ci4Sso\Config;

use CodeIgniter\Config\BaseService;
use Pustipd\Ci4Sso\SsoManager;

class Services extends BaseService
{
    public static function ssoUinrf(bool $getShared = true): SsoManager
    {
        if ($getShared) {
            /** @var SsoManager $shared */
            $shared = static::getSharedInstance('ssoUinrf');

            return $shared;
        }

        /** @var SsoUinrf $config */
        $config = config('SsoUinrf') ?? new SsoUinrf();

        return new SsoManager($config);
    }
}
