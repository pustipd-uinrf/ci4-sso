<?php

namespace Pustipd\Ci4Sso;

use Closure;
use CodeIgniter\HTTP\IncomingRequest;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use GuzzleHttp\Client;
use Pustipd\Ci4Sso\Config\SsoUinrf as SsoConfig;
use Pustipd\Ci4Sso\Data\SsoUser;
use Pustipd\Ci4Sso\Exceptions\SsoAuthenticationException;
use UnexpectedValueException;

class SsoManager
{
    public const SESSION_OIDC_KEY = 'sso_oidc';
    public const SESSION_USER_KEY = 'sso_user';
    private const JWKS_CACHE_KEY = 'sso_uinrf_oauth_jwks';
    private const DISCOVERY_ISSUER_CACHE_KEY = 'sso_uinrf_discovery_issuer';

    protected SsoConfig $config;
    protected Client $http;

    /**
     * Optional custom resolver mapping SsoUser into local session attributes (or false/null to reject).
     *
     * @var (Closure(SsoUser, IncomingRequest): (array<string, mixed>|false|null))|null
     */
    protected ?Closure $userResolver = null;

    public function __construct(?SsoConfig $config = null, ?Client $httpClient = null)
    {
        $this->config = $config ?? (config('SsoUinrf') ?? new SsoConfig());
        $this->http = $httpClient ?? new Client([
            'timeout'     => 15,
            'http_errors' => false,
        ]);
    }

    public function config(): SsoConfig
    {
        return $this->config;
    }

    public function issuer(): string
    {
        return rtrim($this->config->issuer, '/');
    }

    /**
     * Register a custom callback to validate/sync user against local CI4 database and return extra session keys.
     *
     * @param Closure(SsoUser, IncomingRequest): (array<string, mixed>|false|null) $callback
     */
    public function authenticateUsing(Closure $callback): self
    {
        $this->userResolver = $callback;

        return $this;
    }

    /**
     * Step 2: Generate PKCE (S256) + state + nonce, save in CI4 session, and return authorization URL.
     */
    public function buildAuthorizationUrl(): string
    {
        $clientId = trim($this->config->clientId);
        $redirectUri = $this->config->resolvedRedirectUri();
        $scopes = trim($this->config->scopes);

        if ($clientId === '' || $redirectUri === '') {
            throw new SsoAuthenticationException('Konfigurasi SSO OAuth (SSO_CLIENT_ID / SSO_REDIRECT_URI) belum lengkap.');
        }

        $state = bin2hex(random_bytes(20));
        $nonce = bin2hex(random_bytes(20));
        $codeVerifier = rtrim(strtr(base64_encode(random_bytes(48)), '+/', '-_'), '=');
        $codeChallenge = rtrim(strtr(base64_encode(hash('sha256', $codeVerifier, true)), '+/', '-_'), '=');

        session()->set([
            'oidc_state'         => $state,
            'oidc_nonce'         => $nonce,
            'oidc_code_verifier' => $codeVerifier,
        ]);

        $query = http_build_query([
            'client_id'             => $clientId,
            'redirect_uri'          => $redirectUri,
            'response_type'         => 'code',
            'scope'                 => $scopes,
            'state'                 => $state,
            'nonce'                 => $nonce,
            'code_challenge'        => $codeChallenge,
            'code_challenge_method' => 'S256',
        ], '', '&', PHP_QUERY_RFC3986);

        return $this->issuer() . '/oauth/authorize?' . $query;
    }

    /**
     * Step 3 & 4: Validate state, exchange code at /oauth/token, verify JWKS ID token, and return SsoUser.
     */
    public function exchangeCodeForSsoUser(IncomingRequest $request): SsoUser
    {
        $error = (string) ($request->getGet('error') ?? '');
        if ($error !== '') {
            $desc = (string) ($request->getGet('error_description') ?? '');
            $message = $error === 'access_denied'
                ? 'Akses ditolak oleh SSO: Akun Anda belum memiliki izin akses ke aplikasi ini.'
                : ($desc !== '' ? $desc : 'Autentikasi SSO gagal atau dibatalkan.');

            throw new SsoAuthenticationException($message);
        }

        $session = session();
        $expectedState = (string) ($session->get('oidc_state') ?? '');
        $expectedNonce = (string) ($session->get('oidc_nonce') ?? '');
        $codeVerifier = (string) ($session->get('oidc_code_verifier') ?? '');

        $session->remove(['oidc_state', 'oidc_nonce', 'oidc_code_verifier']);

        $receivedState = (string) ($request->getGet('state') ?? '');
        $code = (string) ($request->getGet('code') ?? '');

        if (
            $expectedState === '' ||
            $codeVerifier === '' ||
            $code === '' ||
            ! hash_equals($expectedState, $receivedState)
        ) {
            throw new SsoAuthenticationException(
                'Sesi login kedaluwarsa atau state OAuth tidak valid. Silakan klik tombol login SSO kembali.'
            );
        }

        $clientId = trim($this->config->clientId);
        $clientSecret = trim($this->config->clientSecret);

        $options = [
            'form_params' => [
                'grant_type'    => 'authorization_code',
                'code'          => $code,
                'redirect_uri'  => $this->config->resolvedRedirectUri(),
                'code_verifier' => $codeVerifier,
            ],
        ];

        if ($clientSecret !== '') {
            $options['auth'] = [$clientId, $clientSecret];
        } else {
            $options['form_params']['client_id'] = $clientId;
        }

        try {
            $response = $this->http->request('POST', $this->issuer() . '/oauth/token', $options);
        } catch (\Throwable $e) {
            log_message('error', 'SSO UINRF token exchange connection error: ' . $e->getMessage());
            throw new SsoAuthenticationException(
                'Tidak dapat menghubungi server SSO UIN Raden Fatah. Silakan coba beberapa saat lagi.'
            );
        }

        $status = $response->getStatusCode();
        $tokens = json_decode((string) $response->getBody(), true);

        if ($status < 200 || $status >= 300 || ! is_array($tokens)) {
            log_message('warning', 'SSO UINRF token exchange failed with HTTP ' . $status);
            throw new SsoAuthenticationException('Gagal memverifikasi kode otorisasi SSO. Silakan coba login kembali.');
        }

        $idToken = (string) ($tokens['id_token'] ?? '');
        if ($idToken === '') {
            throw new SsoAuthenticationException('Respons SSO tidak menyertakan ID Token (pastikan scope openid aktif).');
        }

        try {
            $claims = $this->decodeAndVerifyIdToken($idToken, $clientId, $expectedNonce);
        } catch (\Throwable $e) {
            log_message('warning', 'SSO UINRF ID token verification failed: ' . $e->getMessage());
            throw new SsoAuthenticationException('Verifikasi keamanan token SSO gagal. Silakan coba login kembali.');
        }

        if (empty($claims['name']) && ! empty($tokens['access_token'])) {
            try {
                $uRes = $this->http->request('GET', $this->issuer() . '/oauth/userinfo', [
                    'headers' => ['Authorization' => 'Bearer ' . $tokens['access_token']],
                    'timeout' => 10,
                ]);
                if ($uRes->getStatusCode() === 200) {
                    $uJson = json_decode((string) $uRes->getBody(), true);
                    if (is_array($uJson)) {
                        $claims = array_merge($uJson, $claims);
                    }
                }
            } catch (\Throwable $e) {
                log_message('notice', 'SSO UINRF userinfo fallback skipped: ' . $e->getMessage());
            }
        }

        $ssoUser = SsoUser::fromClaims($claims, $tokens);
        if ($ssoUser->username === '') {
            throw new SsoAuthenticationException('Identitas pengguna (NIM/NIP) dari SSO tidak ditemukan.');
        }

        return $ssoUser;
    }

    /**
     * Resolve local user session payload using custom callback (if registered) or default SsoUser attributes.
     *
     * @return array<string, mixed>|false|null
     */
    public function resolveUserSession(SsoUser $ssoUser, IncomingRequest $request): array|false|null
    {
        if ($this->userResolver !== null) {
            return ($this->userResolver)($ssoUser, $request);
        }

        return $ssoUser->toSessionArray();
    }

    /**
     * Establish authenticated CI4 session with Account-Switch Hygiene and return redirect destination URL.
     *
     * @param array<string, mixed> $customSessionData
     */
    public function establishSession(SsoUser $ssoUser, array $customSessionData = []): string
    {
        $session = session();
        $intendedUrl = (string) ($session->get('sso_intended_url') ?? '');

        // Account-Switch Hygiene: destroy prior session data and regenerate session ID
        $session->regenerate(true);
        foreach (array_keys($session->get()) as $key) {
            if (! str_starts_with((string) $key, '__ci_')) {
                $session->remove($key);
            }
        }

        $session->set(array_merge(
            [
                'isLoggedIn'           => true,
                self::SESSION_USER_KEY => $ssoUser->toSessionArray(),
                self::SESSION_OIDC_KEY => [
                    'sub'            => $ssoUser->username,
                    'id_token'       => $ssoUser->idToken(),
                    'access_token'   => $ssoUser->accessToken(),
                    'refresh_token'  => $ssoUser->refreshToken(),
                    'expires_at'     => time() + $ssoUser->expiresIn(),
                    'is_mfa_enabled' => $ssoUser->isMfaEnabled,
                    'app_id'         => $ssoUser->appId,
                    'level'          => $ssoUser->level,
                    'app_prodi_id'   => $ssoUser->appProdiId,
                ],
            ],
            $customSessionData
        ));

        if ($intendedUrl !== '') {
            return $intendedUrl;
        }

        return preg_match('#^https?://#i', $this->config->homePath)
            ? $this->config->homePath
            : site_url(ltrim($this->config->homePath, '/'));
    }

    /**
     * Step 5: Perform Refresh Token Rotation (with Introspection fallback).
     *
     * Returns false ONLY when SSO explicitly signals token revocation / invalid_grant / inactive session.
     */
    public function refreshSessionIfNeeded(): bool
    {
        $session = session();
        $ssoSession = $session->get(self::SESSION_OIDC_KEY);

        if (! is_array($ssoSession) || empty($ssoSession)) {
            return true;
        }

        $expiresAt = (int) ($ssoSession['expires_at'] ?? 0);
        if ($expiresAt > 0 && time() < ($expiresAt - 60)) {
            return true;
        }

        $clientId = trim($this->config->clientId);
        $clientSecret = trim($this->config->clientSecret);

        if (! empty($ssoSession['refresh_token']) && $clientId !== '') {
            $options = [
                'timeout'     => 10,
                'form_params' => [
                    'grant_type'    => 'refresh_token',
                    'refresh_token' => (string) $ssoSession['refresh_token'],
                ],
            ];

            if ($clientSecret !== '') {
                $options['auth'] = [$clientId, $clientSecret];
            } else {
                $options['form_params']['client_id'] = $clientId;
            }

            try {
                $response = $this->http->request('POST', $this->issuer() . '/oauth/token', $options);
                $status = $response->getStatusCode();

                if ($status >= 200 && $status < 300) {
                    $refreshed = json_decode((string) $response->getBody(), true);
                    if (is_array($refreshed)) {
                        $ssoSession['access_token'] = $refreshed['access_token'] ?? $ssoSession['access_token'];
                        $ssoSession['refresh_token'] = $refreshed['refresh_token'] ?? $ssoSession['refresh_token'];
                        if (! empty($refreshed['id_token'])) {
                            $ssoSession['id_token'] = $refreshed['id_token'];
                        }
                        $ssoSession['expires_at'] = time() + (int) ($refreshed['expires_in'] ?? 900);
                        $session->set(self::SESSION_OIDC_KEY, $ssoSession);

                        return true;
                    }
                }

                if ($status === 400 || $status === 401) {
                    return false;
                }
            } catch (\Throwable $e) {
                log_message('notice', 'SSO UINRF token refresh deferred due to network error: ' . $e->getMessage());
            }

            $ssoSession['expires_at'] = time() + 60;
            $session->set(self::SESSION_OIDC_KEY, $ssoSession);

            return true;
        }

        if (! empty($ssoSession['access_token']) && $clientId !== '' && $clientSecret !== '') {
            try {
                $introspected = $this->introspectToken((string) $ssoSession['access_token']);
                if (array_key_exists('active', $introspected) && $introspected['active'] === false) {
                    return false;
                }
            } catch (\Throwable $e) {
                log_message('notice', 'SSO UINRF token introspection deferred due to network error: ' . $e->getMessage());
            }

            $ssoSession['expires_at'] = time() + 60;
            $session->set(self::SESSION_OIDC_KEY, $ssoSession);
        }

        return true;
    }

    /**
     * Step 6: Revoke refresh token, destroy local CI4 session, and build RP-Initiated SSO logout URL.
     */
    public function destroyLocalSessionAndBuildLogoutUrl(): string
    {
        $session = session();
        $ssoSession = (array) ($session->get(self::SESSION_OIDC_KEY) ?? []);
        $clientId = trim($this->config->clientId);
        $clientSecret = trim($this->config->clientSecret);

        if (! empty($ssoSession['refresh_token']) && $clientId !== '') {
            $options = [
                'timeout'     => 5,
                'form_params' => ['token' => (string) $ssoSession['refresh_token']],
            ];
            if ($clientSecret !== '') {
                $options['auth'] = [$clientId, $clientSecret];
            } else {
                $options['form_params']['client_id'] = $clientId;
            }

            try {
                $this->http->request('POST', $this->issuer() . '/oauth/revoke', $options);
            } catch (\Throwable $e) {
                log_message('notice', 'SSO UINRF refresh token revocation failed during logout: ' . $e->getMessage());
            }
        }

        setcookie('ssoApp', '', time() - 3600, '/', '.radenfatah.ac.id');
        setcookie('ssoAuth', '', time() - 3600, '/', '.radenfatah.ac.id');

        $session->destroy();

        $params = array_filter([
            'id_token_hint'            => $ssoSession['id_token'] ?? null,
            'client_id'                => $clientId ?: null,
            'post_logout_redirect_uri' => $this->config->resolvedPostLogoutRedirectUri(),
        ], static fn ($value) => $value !== null && $value !== '');

        return $this->issuer() . '/oauth/logout?' . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    public function isAuthenticated(): bool
    {
        $session = session();

        return (bool) $session->get('isLoggedIn') && is_array($session->get(self::SESSION_OIDC_KEY));
    }

    public function isMfaEnabled(): bool
    {
        $oidc = session()->get(self::SESSION_OIDC_KEY);

        return is_array($oidc) && ! empty($oidc['is_mfa_enabled']);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function user(): ?array
    {
        $user = session()->get(self::SESSION_USER_KEY);

        return is_array($user) ? $user : null;
    }

    /*
    |--------------------------------------------------------------------------
    | OAuth 2.0 Introspection & Client Credentials (M2M)
    |--------------------------------------------------------------------------
    */

    /**
     * @return array<string, mixed>
     */
    public function introspectToken(string $token): array
    {
        $res = $this->http->request('POST', $this->issuer() . '/oauth/introspect', [
            'timeout'     => 8,
            'auth'        => [trim($this->config->clientId), trim($this->config->clientSecret)],
            'form_params' => ['token' => $token],
        ]);

        if ($res->getStatusCode() < 200 || $res->getStatusCode() >= 300) {
            throw new UnexpectedValueException('Token introspection failed with HTTP ' . $res->getStatusCode());
        }

        $decoded = json_decode((string) $res->getBody(), true);

        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @return array<string, mixed>
     */
    public function clientCredentialsToken(string $scope = ''): array
    {
        $form = ['grant_type' => 'client_credentials'];
        if ($scope !== '') {
            $form['scope'] = $scope;
        }

        $res = $this->http->request('POST', $this->issuer() . '/oauth/token', [
            'timeout'     => 10,
            'auth'        => [trim($this->config->clientId), trim($this->config->clientSecret)],
            'form_params' => $form,
        ]);

        if ($res->getStatusCode() < 200 || $res->getStatusCode() >= 300) {
            throw new UnexpectedValueException('Client credentials request failed with HTTP ' . $res->getStatusCode());
        }

        $decoded = json_decode((string) $res->getBody(), true);

        return is_array($decoded) ? $decoded : [];
    }

    /*
    |--------------------------------------------------------------------------
    | App-to-App REST API (Authorization: AppID|Secret)
    |--------------------------------------------------------------------------
    */

    /**
     * @return list<array{username: string, nama: string, email: ?string}>
     */
    public function searchUsers(string $query, int $limit = 20): array
    {
        $trimmed = trim($query);
        if (mb_strlen($trimmed) < 3) {
            return [];
        }

        $res = $this->appApiRequest('GET', 'user/search', [
            'query' => [
                'q'     => $trimmed,
                'limit' => max(1, min(100, $limit)),
            ],
        ]);

        if ($res['status'] !== 200 || ! isset($res['body']['data']) || ! is_array($res['body']['data'])) {
            return [];
        }

        return array_values($res['body']['data']);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findUser(string $username): ?array
    {
        $trimmed = trim($username);
        if ($trimmed === '') {
            return null;
        }

        $res = $this->appApiRequest('GET', 'user/' . rawurlencode($trimmed));

        return ($res['status'] === 200 && is_array($res['body'])) ? $res['body'] : null;
    }

    public function userExists(string $username): bool
    {
        $res = $this->appApiRequest('POST', 'user/check', [
            'json' => ['userid' => trim($username)],
        ]);

        return $res['status'] === 200;
    }

    public function checkAccess(string $username): bool
    {
        $res = $this->appApiRequest('POST', 'app/checkaccess', [
            'json' => ['userid' => trim($username)],
        ]);

        return $res['status'] === 200;
    }

    /**
     * @return list<string>
     */
    public function getUserProdi(string $username): array
    {
        $res = $this->appApiRequest('GET', 'app/prodi/' . rawurlencode(trim($username)));
        if ($res['status'] !== 200 || empty($res['body']['prodi'])) {
            return [];
        }

        $parts = array_map('trim', explode(',', (string) $res['body']['prodi']));

        return array_values(array_filter($parts, static fn ($v) => $v !== ''));
    }

    /**
     * @param string|int|array<int, string|int> $level
     * @param string|int|array<int, string|int>|null $prodiId
     */
    public function grantAccess(string $username, string|int|array $level, string|int|array|null $prodiId = ''): bool
    {
        $formattedLevel = is_array($level)
            ? implode(',', array_map(static fn ($v) => trim((string) $v), $level))
            : trim((string) $level);

        $formattedProdi = match (true) {
            is_array($prodiId) => implode(',', array_map(static fn ($v) => trim((string) $v), $prodiId)),
            $prodiId === null => '',
            default => trim((string) $prodiId),
        };

        $res = $this->appApiRequest('POST', 'app/grantaccess', [
            'json' => [
                'userid'  => trim($username),
                'level'   => $formattedLevel,
                'prodiid' => $formattedProdi,
            ],
        ]);

        return $res['status'] === 200;
    }

    public function deleteAccess(string $username): bool
    {
        $res = $this->appApiRequest('POST', 'app/deleteaccess', [
            'json' => ['userid' => trim($username)],
        ]);

        return $res['status'] === 200;
    }

    /*
    |--------------------------------------------------------------------------
    | Internal Helpers
    |--------------------------------------------------------------------------
    */

    /**
     * @return array<string, mixed>
     */
    protected function decodeAndVerifyIdToken(string $idToken, string $clientId, string $expectedNonce): array
    {
        JWT::$leeway = max(0, $this->config->jwtLeeway);

        $jwks = $this->getJwks(false);

        try {
            $decoded = (array) JWT::decode($idToken, JWK::parseKeySet($jwks, 'RS256'));
        } catch (UnexpectedValueException $e) {
            $jwks = $this->getJwks(true);
            $decoded = (array) JWT::decode($idToken, JWK::parseKeySet($jwks, 'RS256'));
        }

        $tokenIssuer = rtrim((string) ($decoded['iss'] ?? ''), '/');
        if ($tokenIssuer === '' || ! in_array($tokenIssuer, $this->allowedIssuers(), true)) {
            throw new UnexpectedValueException('Invalid ID token issuer: ' . $tokenIssuer);
        }

        $audiences = is_array($decoded['aud'] ?? null) ? $decoded['aud'] : [(string) ($decoded['aud'] ?? '')];
        if (! in_array($clientId, $audiences, true)) {
            throw new UnexpectedValueException('Invalid ID token audience.');
        }

        if ($expectedNonce === '' || ! hash_equals($expectedNonce, (string) ($decoded['nonce'] ?? ''))) {
            throw new UnexpectedValueException('Invalid ID token nonce.');
        }

        return $decoded;
    }

    /**
     * @return array<string, mixed>
     */
    protected function getJwks(bool $forceRefresh = false): array
    {
        $cache = cache();
        if ($forceRefresh) {
            $cache->delete(self::JWKS_CACHE_KEY);
        } else {
            $cached = $cache->get(self::JWKS_CACHE_KEY);
            if (is_array($cached) && ! empty($cached['keys'])) {
                return $cached;
            }
        }

        $res = $this->http->request('GET', $this->issuer() . '/.well-known/jwks.json', ['timeout' => 10]);
        if ($res->getStatusCode() !== 200) {
            throw new UnexpectedValueException('Failed to fetch JWKS from SSO.');
        }

        $jwks = json_decode((string) $res->getBody(), true);
        if (! is_array($jwks) || empty($jwks['keys'])) {
            throw new UnexpectedValueException('Malformed JWKS payload from SSO.');
        }

        $cache->save(self::JWKS_CACHE_KEY, $jwks, max(60, $this->config->jwksCacheTtl));

        return $jwks;
    }

    /**
     * @return list<string>
     */
    protected function allowedIssuers(): array
    {
        $configured = $this->issuer();
        $allowed = [$configured];
        $configuredHost = strtolower((string) parse_url($configured, PHP_URL_HOST));

        $cache = cache();
        $discovered = $cache->get(self::DISCOVERY_ISSUER_CACHE_KEY);

        if (! is_string($discovered) || $discovered === '') {
            try {
                $res = $this->http->request('GET', $configured . '/.well-known/openid-configuration', ['timeout' => 8]);
                if ($res->getStatusCode() === 200) {
                    $meta = json_decode((string) $res->getBody(), true);
                    $discovered = isset($meta['issuer']) ? rtrim((string) $meta['issuer'], '/') : '';
                    if ($discovered !== '') {
                        $cache->save(self::DISCOVERY_ISSUER_CACHE_KEY, $discovered, max(60, $this->config->jwksCacheTtl));
                    }
                }
            } catch (\Throwable $e) {
                $discovered = '';
            }
        }

        if (is_string($discovered) && $discovered !== '') {
            $discoveredHost = strtolower((string) parse_url($discovered, PHP_URL_HOST));
            if ($configuredHost !== '' && $discoveredHost === $configuredHost && ! in_array($discovered, $allowed, true)) {
                $allowed[] = $discovered;
            }
        }

        return $allowed;
    }

    /**
     * @param array<string, mixed> $options
     * @return array{status: int, body: array<string, mixed>|null}
     */
    protected function appApiRequest(string $method, string $path, array $options = []): array
    {
        $apiBase = trim($this->config->apiUrl) !== '' ? trim($this->config->apiUrl) : ($this->issuer() . '/api');
        $url = rtrim($apiBase, '/') . '/' . ltrim($path, '/');

        $options['timeout'] = $options['timeout'] ?? 10;
        $options['headers'] = array_merge(
            [
                'Authorization' => trim($this->config->appId) . '|' . trim($this->config->appSecret),
                'Accept'        => 'application/json',
            ],
            $options['headers'] ?? []
        );

        try {
            $res = $this->http->request($method, $url, $options);
            $decoded = json_decode((string) $res->getBody(), true);

            return [
                'status' => $res->getStatusCode(),
                'body'   => is_array($decoded) ? $decoded : null,
            ];
        } catch (\Throwable $e) {
            log_message('error', 'SSO UINRF App-to-App error: ' . $e->getMessage());

            return ['status' => 0, 'body' => null];
        }
    }
}
