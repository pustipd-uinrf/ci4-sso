<?php

namespace Pustipd\Ci4Sso\Data;

class SsoUser
{
    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $tokens
     */
    public function __construct(
        public readonly string $username,
        public readonly string $name,
        public readonly ?string $email,
        public readonly ?string $kodePegawai,
        public readonly ?string $kodeId,
        public readonly ?string $prodiId,
        public readonly bool $isMfaEnabled,
        public readonly ?string $appId,
        public readonly ?string $level,
        public readonly ?string $appProdiId,
        public readonly array $claims = [],
        public readonly array $tokens = [],
    ) {}

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $tokens
     */
    public static function fromClaims(array $claims, array $tokens = []): self
    {
        $username = trim((string) ($claims['sub'] ?? $claims['preferred_username'] ?? ''));
        $email = isset($claims['email']) && trim((string) $claims['email']) !== ''
            ? trim((string) $claims['email'])
            : null;

        return new self(
            username: $username,
            name: trim((string) ($claims['name'] ?? '')) ?: $username,
            email: $email,
            kodePegawai: isset($claims['kode_pegawai']) && $claims['kode_pegawai'] !== '' ? (string) $claims['kode_pegawai'] : null,
            kodeId: isset($claims['kode_id']) && $claims['kode_id'] !== '' ? (string) $claims['kode_id'] : null,
            prodiId: isset($claims['prodi_id']) && $claims['prodi_id'] !== '' ? (string) $claims['prodi_id'] : null,
            isMfaEnabled: (bool) ($claims['is_mfa_enabled'] ?? false),
            appId: isset($claims['app_id']) && $claims['app_id'] !== '' ? (string) $claims['app_id'] : null,
            level: isset($claims['level']) && $claims['level'] !== '' ? (string) $claims['level'] : null,
            appProdiId: isset($claims['app_prodi_id']) && $claims['app_prodi_id'] !== '' ? (string) $claims['app_prodi_id'] : null,
            claims: $claims,
            tokens: $tokens,
        );
    }

    /**
     * @return list<int>
     */
    public function levels(): array
    {
        if ($this->level === null || trim($this->level) === '') {
            return [];
        }

        $result = [];
        foreach (explode(',', $this->level) as $part) {
            $trimmed = trim($part);
            if ($trimmed !== '' && ctype_digit($trimmed)) {
                $id = (int) $trimmed;
                if ($id > 0 && ! in_array($id, $result, true)) {
                    $result[] = $id;
                }
            }
        }

        return $result;
    }

    /**
     * @return list<string>
     */
    public function prodiCodes(): array
    {
        $codes = [];

        foreach ([$this->appProdiId, $this->prodiId] as $source) {
            if ($source === null || trim($source) === '') {
                continue;
            }
            foreach (explode(',', $source) as $part) {
                $trimmed = trim($part);
                if ($trimmed !== '' && ! in_array($trimmed, $codes, true)) {
                    $codes[] = $trimmed;
                }
            }
        }

        return $codes;
    }

    public function idToken(): ?string
    {
        return isset($this->tokens['id_token']) ? (string) $this->tokens['id_token'] : null;
    }

    public function accessToken(): ?string
    {
        return isset($this->tokens['access_token']) ? (string) $this->tokens['access_token'] : null;
    }

    public function refreshToken(): ?string
    {
        return isset($this->tokens['refresh_token']) ? (string) $this->tokens['refresh_token'] : null;
    }

    public function expiresIn(): int
    {
        return (int) ($this->tokens['expires_in'] ?? 900);
    }

    /**
     * @return array<string, mixed>
     */
    public function toSessionArray(): array
    {
        return [
            'username'       => $this->username,
            'name'           => $this->name,
            'email'          => $this->email,
            'kode_pegawai'   => $this->kodePegawai,
            'kode_id'        => $this->kodeId,
            'prodi_id'       => $this->prodiId,
            'is_mfa_enabled' => $this->isMfaEnabled,
            'app_id'         => $this->appId,
            'level'          => $this->level,
            'levels'         => $this->levels(),
            'app_prodi_id'   => $this->appProdiId,
            'prodi_codes'    => $this->prodiCodes(),
        ];
    }
}
