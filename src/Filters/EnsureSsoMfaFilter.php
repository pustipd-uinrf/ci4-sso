<?php

namespace Pustipd\Ci4Sso\Filters;

use CodeIgniter\Filters\FilterInterface;
use CodeIgniter\HTTP\IncomingRequest;
use CodeIgniter\HTTP\RequestInterface;
use CodeIgniter\HTTP\ResponseInterface;
use Pustipd\Ci4Sso\SsoManager;

class EnsureSsoMfaFilter implements FilterInterface
{
    public function before(RequestInterface $request, $arguments = null)
    {
        $authResult = (new RequireSsoAuthFilter())->before($request, $arguments);
        if ($authResult instanceof ResponseInterface) {
            return $authResult;
        }

        /** @var SsoManager $sso */
        $sso = service('ssoUinrf');

        if (! $sso->isMfaEnabled()) {
            $mfaUrl = $sso->config()->mfaUrl;

            if ($request instanceof IncomingRequest && $request->isAJAX()) {
                return service('response')
                    ->setStatusCode(403)
                    ->setJSON([
                        'message' => 'Fitur ini mewajibkan aktivasi Multi-Factor Authentication (MFA) pada portal SSO.',
                        'mfa_url' => $mfaUrl,
                    ]);
            }

            return redirect()->to($mfaUrl);
        }

        return null;
    }

    public function after(RequestInterface $request, ResponseInterface $response, $arguments = null) {}
}
