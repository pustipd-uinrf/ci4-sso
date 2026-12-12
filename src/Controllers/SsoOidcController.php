<?php

namespace Pustipd\Ci4Sso\Controllers;

use CodeIgniter\Controller;
use CodeIgniter\HTTP\IncomingRequest;
use CodeIgniter\HTTP\RedirectResponse;
use Pustipd\Ci4Sso\Exceptions\SsoAuthenticationException;
use Pustipd\Ci4Sso\SsoManager;

class SsoOidcController extends Controller
{
    protected function sso(): SsoManager
    {
        /** @var SsoManager $manager */
        $manager = service('ssoUinrf');

        return $manager;
    }

    public function redirect(): RedirectResponse
    {
        try {
            return redirect()->to($this->sso()->buildAuthorizationUrl());
        } catch (SsoAuthenticationException $e) {
            return $this->redirectToLoginWithError($e->getMessage());
        }
    }

    public function callback(): RedirectResponse
    {
        $sso = $this->sso();
        /** @var IncomingRequest $request */
        $request = $this->request;

        try {
            $ssoUser = $sso->exchangeCodeForSsoUser($request);

            if ($sso->config()->enforceMfa && ! $ssoUser->isMfaEnabled) {
                return redirect()->to($sso->config()->mfaUrl);
            }

            $resolvedSession = $sso->resolveUserSession($ssoUser, $request);
            if ($resolvedSession === false || $resolvedSession === null) {
                return $this->redirectToLoginWithError(
                    'Akun Anda (' . $ssoUser->username . ') belum terdaftar atau belum memiliki hak akses pada aplikasi ini.'
                );
            }

            $destination = $sso->establishSession($ssoUser, $resolvedSession);

            return redirect()->to($destination);
        } catch (SsoAuthenticationException $e) {
            return $this->redirectToLoginWithError($e->getMessage());
        }
    }

    public function logout(): RedirectResponse
    {
        $logoutUrl = $this->sso()->destroyLocalSessionAndBuildLogoutUrl();

        return redirect()->to($logoutUrl);
    }

    protected function redirectToLoginWithError(string $message): RedirectResponse
    {
        $loginPath = $this->sso()->config()->loginPath;
        $target = preg_match('#^https?://#i', $loginPath)
            ? $loginPath
            : site_url(ltrim($loginPath, '/'));

        return redirect()->to($target)->with('error', $message);
    }
}
