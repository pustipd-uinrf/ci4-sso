<?php

namespace Pustipd\Ci4Sso\Filters;

use CodeIgniter\Filters\FilterInterface;
use CodeIgniter\HTTP\RequestInterface;
use CodeIgniter\HTTP\ResponseInterface;
use Pustipd\Ci4Sso\SsoManager;

class RefreshSsoSessionFilter implements FilterInterface
{
    public function before(RequestInterface $request, $arguments = null)
    {
        /** @var SsoManager $sso */
        $sso = service('ssoUinrf');

        if (! $sso->isAuthenticated()) {
            return null;
        }

        if (! $sso->refreshSessionIfNeeded()) {
            session()->destroy();

            return RequireSsoAuthFilter::deny(
                $request,
                $sso,
                'Sesi SSO Anda telah berakhir atau akun telah login di perangkat lain. Silakan login kembali.'
            );
        }

        return null;
    }

    public function after(RequestInterface $request, ResponseInterface $response, $arguments = null) {}
}
