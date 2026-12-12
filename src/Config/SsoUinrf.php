<?php

namespace Pustipd\Ci4Sso\Config;

use CodeIgniter\Config\BaseConfig;

class SsoUinrf extends BaseConfig
{
    public string $issuer = 'https://sso.radenfatah.ac.id';
    public string $clientId = '';
    public string $clientSecret = '';
    public string $redirectUri = '';
    public string $postLogoutRedirectUri = '';
    public string $scopes = 'openid profile email offline_access kampus app_access';

    // App-to-App REST API (Authorization: AppID|Secret)
    public string $appId = '';
    public string $appSecret = '';
    public string $apiUrl = '';

    // Redirects, Routes, & Security Policy
    public string $loginPath = '/login';
    public string $homePath = '/dashboard';
    public bool $enforceMfa = false;
    public string $mfaUrl = 'https://sso.radenfatah.ac.id/mfa';

    public bool $routesEnabled = true;
    public string $redirectPath = 'oauth/redirect';
    public string $callbackPath = 'oauth/callback';
    public bool $registerLogoutRoute = true;
    public string $logoutPath = 'logout';

    public int $jwksCacheTtl = 3600;
    public int $jwtLeeway = 60;

    public function __construct()
    {
        parent::__construct();

        $this->issuer = rtrim((string) env('SSO_ISSUER', $this->issuer), '/');
        $this->clientId = (string) env('SSO_CLIENT_ID', $this->clientId);
        $this->clientSecret = (string) env('SSO_CLIENT_SECRET', $this->clientSecret);
        $this->redirectUri = (string) env('SSO_REDIRECT_URI', $this->redirectUri);
        $this->postLogoutRedirectUri = (string) env('SSO_POST_LOGOUT_REDIRECT_URI', $this->postLogoutRedirectUri);
        $this->scopes = (string) env('SSO_SCOPES', $this->scopes);

        $this->appId = (string) env('SSO_APP_ID', $this->appId);
        $this->appSecret = (string) env('SSO_APP_SECRET', $this->appSecret);
        $this->apiUrl = (string) env('SSO_API_URL', $this->apiUrl ?: ($this->issuer . '/api'));

        $this->loginPath = (string) env('SSO_LOGIN_PATH', $this->loginPath);
        $this->homePath = (string) env('SSO_HOME_PATH', $this->homePath);
        $this->enforceMfa = filter_var(env('SSO_ENFORCE_MFA', $this->enforceMfa), FILTER_VALIDATE_BOOLEAN);
        $this->mfaUrl = (string) env('SSO_MFA_URL', $this->issuer . '/mfa');

        $this->routesEnabled = filter_var(env('SSO_ROUTES_ENABLED', $this->routesEnabled), FILTER_VALIDATE_BOOLEAN);
        $this->redirectPath = (string) env('SSO_ROUTE_REDIRECT_PATH', $this->redirectPath);
        $this->callbackPath = (string) env('SSO_ROUTE_CALLBACK_PATH', $this->callbackPath);
        $this->registerLogoutRoute = filter_var(env('SSO_REGISTER_LOGOUT_ROUTE', $this->registerLogoutRoute), FILTER_VALIDATE_BOOLEAN);
        $this->logoutPath = (string) env('SSO_ROUTE_LOGOUT_PATH', $this->logoutPath);

        $this->jwksCacheTtl = (int) env('SSO_JWKS_CACHE_TTL', $this->jwksCacheTtl);
        $this->jwtLeeway = (int) env('SSO_JWT_LEEWAY', $this->jwtLeeway);
    }

    public function resolvedRedirectUri(): string
    {
        if (trim($this->redirectUri) !== '') {
            return trim($this->redirectUri);
        }

        return site_url(ltrim($this->callbackPath, '/'));
    }

    public function resolvedPostLogoutRedirectUri(): string
    {
        if (trim($this->postLogoutRedirectUri) !== '') {
            return trim($this->postLogoutRedirectUri);
        }

        return rtrim(site_url(), '/') . '/';
    }
}
