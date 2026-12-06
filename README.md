# 🔐 Home Assistant YubiKey TOTP MFA Authentication

[![HACS Custom](https://img.shields.io/badge/HACS-Custom-41BDF5.svg)](https://github.com/hacs/integration)
[![Architecture](https://img.shields.io/badge/Architecture-4--Layer%20Clean-2ea44f.svg)](#4-layer-clean-architecture)
[![MFA Protocol](https://img.shields.io/badge/MFA-RFC%206238%20TOTP%20%2F%20YubiKey%20OATH-84bd00.svg)](https://datatracker.ietf.org/doc/html/rfc6238)
[![Maintainer](https://img.shields.io/badge/Developer-seb5594-121826.svg)](https://github.com/seb5594)

A modern, full-featured **Home Assistant Custom Integration** providing **YubiKey OATH-TOTP Multi-Factor Authentication (`MultiFactorAuthModule`)** with a clean **4-layer architecture** and broad **Home Assistant Core compatibility (2024.1.0 – 2026.x+)**.

---

## ✨ Key Highlights

- **Native Home Assistant MFA Module (`yubikey_totp_mfa`):** Hooks directly into Home Assistant's built-in `MultiFactorAuthModule` pipeline—no `configuration.yaml` editing required!
- **YubiKey OATH-TOTP Ready:** Generates standard `otpauth://totp/...` provisioning URIs and crisp QR codes tailored for **YubiKey 5 NFC**, **YubiKey 5C**, **Yubico Authenticator**, and any RFC 6238 TOTP authenticator.
- **Anti-Replay & Clock-Drift Protection:** Enforces single-use time-step tracking (`last_verified_step`) so an intercepted 6-digit code can never be replayed within the same validity window, while supporting configurable ±1/±2 clock-skew windows.
- **Per-User Multi-Key Support:** Each Home Assistant user can enroll multiple YubiKeys (e.g., primary *YubiKey 5 NFC* + backup *YubiKey 5C*) and manage/revoke individual tokens.
- **Broad Home Assistant Core Compatibility:** Uses defensive runtime feature detection (`StaticPathConfig` with graceful fallback, typed `MultiFactorAuthModule`, pure-Python RFC 6238 HMAC-SHA1/256/512 + QR SVG generator with zero native C-compiler dependencies on Alpine Linux / `musl`).

---

## 🏗️ 4-Layer Clean Architecture

```text
custom_components/yubikey_totp_mfa/
├── domain/                 # Layer 1: Pure Python entities, RFC 6238 TOTP math, QR SVG & domain errors
├── application/            # Layer 2: Enrollment & verification use-cases, replay guard & rate limiter
├── infrastructure/         # Layer 3: Home Assistant .storage encrypted-at-rest credential repository
└── (root + mfa_module.py)  # Layer 4: HA MultiFactorAuthModule, ConfigFlow, Services & HTTP diagnostics
```

1. **Domain Layer (`domain/`):** Zero Home Assistant imports. Implements RFC 6238 / RFC 4226 TOTP generation & constant-time verification (`hmac.compare_digest`), Base32 secret generation, `otpauth://` URI building, and a zero-dependency QR code SVG encoder.
2. **Application Layer (`application/`):** Coordinates enrollment sessions, single-use TOTP step replay protection, failed-attempt throttling/lockout, and user token lifecycle management.
3. **Infrastructure Layer (`infrastructure/`):** Persists user TOTP credentials, hardware labels, algorithm parameters, and replay counters in Home Assistant's `.storage` via `homeassistant.helpers.storage.Store`.
4. **Presentation & HA Core Layer (`__init__.py`, `mfa_module.py`, `config_flow.py`, `services.py`):** Registers `YubiKeyTotpMfaModule` into `hass.auth._mfa_modules`, provides UI configuration (`ConfigFlow` + `OptionsFlow`), and exposes Home Assistant services (`list_tokens`, `revoke_token`, `reset_lockout`).

---

## 📦 Installation via HACS

1. Open **HACS** → **Integrations** → **⋮ (top right)** → **Custom repositories**.
2. Add `https://github.com/seb5594/hass-yubikey_totp_mfa_auth-integration` with category **Integration**.
3. Click **Install** on **YubiKey TOTP MFA Authentication** and restart Home Assistant.
4. Navigate to **Settings → Devices & Services → Add Integration → YubiKey TOTP MFA Authentication**.
5. Configure your Issuer Name (default: `Home Assistant`), TOTP digits (`6` or `8`), period (`30s`), and clock-skew tolerance.

---

## 🔑 Enrolling Your YubiKey (USB or NFC)

1. Open your **Home Assistant User Profile** (click your avatar in the bottom-left sidebar) → **Security** → **Multi-factor authentication modules**.
2. Click **Enable** next to **YubiKey TOTP Authentication**.
3. Plug in your **YubiKey 5 NFC** (or hold it to your smartphone's NFC antenna) with **Yubico Authenticator** open and scan the displayed QR code (or copy the Base32 setup secret).
4. Enter a friendly device name (e.g. `YubiKey 5 NFC Primary`) and the 6-digit code shown on your YubiKey to confirm enrollment.
5. Repeat the flow anytime to enroll a second backup YubiKey!

---

## 🛠️ Services

| Service | Description |
| :--- | :--- |
| `yubikey_totp_mfa.list_tokens` | Lists enrolled YubiKey TOTP tokens for a user (secrets are never exposed). |
| `yubikey_totp_mfa.revoke_token` | Revokes a specific YubiKey TOTP token by `token_id`. |
| `yubikey_totp_mfa.reset_lockout` | Clears temporary brute-force lockout counters for a Home Assistant user. |

---

## 📄 License

MIT License — Developed by **Sebastian Schmidt ([seb5594](https://github.com/seb5594))**.
