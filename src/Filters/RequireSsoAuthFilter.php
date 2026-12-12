<?php

namespace Pustipd\Ci4Sso\Filters;

use CodeIgniter\Filters\FilterInterface;
use CodeIgniter\HTTP\IncomingRequest;
use CodeIgniter\HTTP\RequestInterface;
use CodeIgniter\HTTP\ResponseInterface;
use Pustipd\Ci4Sso\SsoManager;

class RequireSsoAuthFilter implements FilterInterface
{
    public function before(RequestInterface $request, $arguments = null)
    {
        /** @var SsoManager $sso */
        $sso = service('ssoUinrf');

        if (! $sso->isAuthenticated()) {
            if ($request instanceof IncomingRequest && ! $request->isAJAX()) {
                session()->set('sso_intended_url', current_url());
            }

            return self::deny($request, $sso, 'Silakan login melalui SSO UIN Raden Fatah terlebih dahulu.');
        }

        if (! $sso->refreshSessionIfNeeded()) {
            session()->destroy();

            return self::deny(
                $request,
                $sso,
                'Sesi SSO Anda telah berakhir atau akun telah login di perangkat lain. Silakan login kembali.'
            );
        }

        return null;
    }

    public function after(RequestInterface $request, ResponseInterface $response, $arguments = null) {}

    public static function deny(RequestInterface $request, SsoManager $sso, string $message): ResponseInterface
    {
        if ($request instanceof IncomingRequest && $request->isAJAX()) {
            return service('response')
                ->setStatusCode(401)
                ->setJSON(['message' => $message]);
        }

        $loginPath = $sso->config()->loginPath;
        $target = preg_match('#^https?://#i', $loginPath)
            ? $loginPath
            : site_url(ltrim($loginPath, '/'));

        return redirect()->to($target)->with('error', $message);
    }
}
