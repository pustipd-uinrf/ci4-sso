# `pustipd/ci4-sso` — SDK CodeIgniter 4 SSO V2 UIN Raden Fatah Palembang

Library Composer resmi untuk **CodeIgniter 4 (`4.3+` s/d `4.6+`, PHP `8.1+`)** yang terintegrasi dengan **Single Sign-On (SSO V2) UIN Raden Fatah Palembang** (`https://sso.radenfatah.ac.id`) berbasis **OAuth 2.0 + OpenID Connect (OIDC) + PKCE (`S256`)**, **JWKS Verification**, **Refresh Token Rotation**, **RP-Initiated Global Logout**, **Auto-Discovered Filters**, dan **App-to-App REST API**.

---

## Fitur Utama di CodeIgniter 4

- **Zero-Config Auto-Discovery**: Otomatis mendaftarkan:
  - **Service**: `service('ssoUinrf')` dan helper global `sso_uinrf()`, `sso_user()`, `sso_login_url()`, `sso_logout_url()`, `sso_is_logged_in()`.
  - **Routes**: `GET /oauth/redirect` (`sso.redirect`), `GET /oauth/callback` (`sso.callback`), serta `POST /logout` & `GET /oauth/logout` (`sso.logout`).
  - **Filter Aliases** (via `Registrar::Filters()`): `sso-auth`, `sso-refresh`, dan `sso-mfa` langsung aktif tanpa perlu edit `app/Config/Filters.php`!

---

## 1. Instalasi via Composer

```bash
composer require pustipd/ci4-sso
```

---

## 2. Konfigurasi `.env`

Tambahkan konfigurasi berikut ke file `.env` CodeIgniter 4 Anda:

```ini
SSO_ISSUER = https://sso.radenfatah.ac.id
SSO_CLIENT_ID = NAMA_CLIENT_OAUTH
SSO_CLIENT_SECRET = SECRET_CLIENT_OAUTH
SSO_REDIRECT_URI = http://localhost:8080/oauth/callback
SSO_POST_LOGOUT_REDIRECT_URI = http://localhost:8080/
SSO_SCOPES = "openid profile email offline_access kampus app_access"

# Untuk fitur App-to-App API (searchUsers, findUser, grantAccess, deleteAccess)
SSO_APP_ID = KODE_APLIKASI
SSO_APP_SECRET = SECRET_TABEL_APLIKASI

# Tujuan redirect lokal aplikasi CI4
SSO_LOGIN_PATH = /login
SSO_HOME_PATH = /dashboard
SSO_ENFORCE_MFA = false
```

---

## 3. Halaman Login & Tombol Logout di View CI4

```php
<?php if (session()->getFlashdata('error')): ?>
    <div class="alert alert-danger"><?= esc(session()->getFlashdata('error')) ?></div>
<?php endif; ?>

<a href="<?= esc(sso_login_url()) ?>" class="btn btn-primary">
    Sign In dengan SSO UIN Raden Fatah
</a>
```

Untuk Logout (otomatis menjalankan *RP-Initiated Global Logout* ke SSO pusat):
```php
<form method="post" action="<?= esc(sso_logout_url()) ?>">
    <?= csrf_field() ?>
    <button type="submit">Sign Out</button>
</form>
```

---

## 4. Proteksi Route dengan Filter (`sso-auth` & `sso-mfa`)

Di `app/Config/Routes.php`, gunakan filter `sso-auth` (otomatis memeriksa login, melakukan *Refresh Token Rotation*, dan mendeteksi *Force Logout* / login di perangkat lain):

```php
$routes->group('', ['filter' => 'sso-auth'], static function ($routes) {
    $routes->get('dashboard', 'DashboardController::index');
});

// Untuk route sensitif yang wajib TOTP MFA aktif:
$routes->group('nilai', ['filter' => 'sso-mfa'], static function ($routes) {
    $routes->post('finalisasi', 'NilaiController::finalisasi');
});
```

---

## 5. Kustomisasi Sinkronisasi User & Role Lokal (`app/Config/Events.php`)

Jika Anda ingin mencocokkan atau menyimpan data user SSO ke tabel `users` lokal aplikasi CI4 sebelum sesi dibuat, daftarkan callback di `app/Config/Events.php`:

```php
use CodeIgniter\Events\Events;
use Pustipd\Ci4Sso\Data\SsoUser;
use Pustipd\Ci4Sso\Exceptions\SsoAuthenticationException;

Events::on('pre_system', static function () {
    sso_uinrf()->authenticateUsing(static function (SsoUser $ssoUser): array|false {
        $db = db_connect();
        $user = $db->table('users')->where('username', $ssoUser->username)->get()->getRowArray();
        $levels = $ssoUser->levels(); // Contoh: [1, 3]

        if (! $user && empty($levels)) {
            throw new SsoAuthenticationException(
                "Akun {$ssoUser->username} belum memiliki hak akses pada aplikasi ini."
            );
        }

        // Array yang dikembalikan otomatis disimpan ke session() CI4
        return [
            'user_id'  => $user['id'] ?? null,
            'username' => $ssoUser->username,
            'nama'     => $ssoUser->name,
            'email'    => $ssoUser->email,
            'role_id'  => $levels[0] ?? ($user['role_id'] ?? null),
            'levels'   => $levels,
        ];
    });
});
```

---

## 6. Pemakaian App-to-App REST API (`sso_uinrf()`)

```php
// 1. Cari user kampus (minimal 3 karakter: NIM, NIP, atau Nama)
$users = sso_uinrf()->searchUsers('bunyamin', limit: 20);

// 2. Ambil profil dasar berdasarkan username (NIM/NIP)
$profil = sso_uinrf()->findUser('199103252020121012');

// 3. Sinkronkan pemberian role ke Dashboard SSO
sso_uinrf()->grantAccess('199103252020121012', level: [1, 3], prodiId: '46201');

// 4. Cabut akses aplikasi dari Dashboard SSO
sso_uinrf()->deleteAccess('199103252020121012');

// 5. Cek akses & daftar prodi user
$aktif = sso_uinrf()->checkAccess('199103252020121012');
$prodi = sso_uinrf()->getUserProdi('199103252020121012');
```
