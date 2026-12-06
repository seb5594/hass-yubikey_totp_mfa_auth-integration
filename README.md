<!-- header:begin (generated from project metadata) -->
<h1 align="center">
  <img src="https://raw.githubusercontent.com/seb5594/hass-yubikey_totp_mfa_auth-integration/main/custom_components/yubikey_totp_mfa/brand/logo.png" alt="YubiKey TOTP MFA Authentication" width="320" height="160">
  <br>
  YubiKey TOTP MFA Authentication
</h1>

<p align="center">
  <a href="https://my.home-assistant.io/redirect/hacs_repository/?owner=seb5594&amp;repository=hass-yubikey_totp_mfa_auth-integration&amp;category=integration"><img src="https://img.shields.io/static/v1?label=HACS%20%C2%B7%20Marketplace&amp;message=Add%20integration&amp;color=41BDF5&amp;logo=homeassistantcommunitystore&amp;logoColor=white&amp;style=for-the-badge" alt="HACS · Marketplace" height="28"></a>
  <a href="https://github.com/seb5594/hass-yubikey_totp_mfa_auth-integration/actions/workflows/compat.yml"><img src="https://img.shields.io/static/v1?label=home%20assistant&amp;message=%E2%89%A5%202024.4.0&amp;color=1877A5&amp;style=for-the-badge" alt="home assistant" height="28"></a><br>
  <a href="https://github.com/seb5594/hass-yubikey_totp_mfa_auth-integration/releases"><img src="https://img.shields.io/static/v1?label=integration%20version&amp;message=1.0.0&amp;color=1877A5&amp;style=for-the-badge" alt="integration version" height="28"></a>
  <a href="https://github.com/seb5594/hass-yubikey_totp_mfa_auth-integration/releases"><img src="https://img.shields.io/github/downloads/seb5594/hass-yubikey_totp_mfa_auth-integration/latest/total?label=downloads&amp;color=1877A5&amp;style=for-the-badge" alt="downloads" height="28"></a><br>
  <a href="https://github.com/seb5594/hass-yubikey_totp_mfa_auth-integration/stargazers"><img src="https://img.shields.io/github/stars/seb5594/hass-yubikey_totp_mfa_auth-integration?label=stars&amp;style=flat" alt="stars" height="20"></a>
  <a href="https://github.com/seb5594/hass-yubikey_totp_mfa_auth-integration/forks"><img src="https://img.shields.io/github/forks/seb5594/hass-yubikey_totp_mfa_auth-integration?label=forks&amp;style=flat" alt="forks" height="20"></a>
  <a href="https://github.com/seb5594/hass-yubikey_totp_mfa_auth-integration/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/seb5594/hass-yubikey_totp_mfa_auth-integration/ci.yml?branch=main&amp;label=checks&amp;style=flat" alt="checks" height="20"></a>
  <a href="https://github.com/seb5594/hass-yubikey_totp_mfa_auth-integration/issues"><img src="https://img.shields.io/github/issues/seb5594/hass-yubikey_totp_mfa_auth-integration?label=issues&amp;style=flat" alt="issues" height="20"></a><br>
  <a href="https://paypal.me/seb5594"><img src="https://img.shields.io/static/v1?label=Support&amp;message=PayPal&amp;color=0070BA&amp;logo=paypal&amp;logoColor=white&amp;style=for-the-badge" alt="PayPal" height="24"></a>
  <a href="https://buymeacoffee.com/seb5594"><img src="https://raw.githubusercontent.com/seb5594/Home-Assistant-Apps/473dc258f963096745aac327df54950eb9b59066/.github/assets/support-beer.svg" alt="Buy me a beer" height="24"></a><br>
  <a href="https://github.com/seb5594/hass-yubikey_totp_mfa_auth-integration#license"><img src="https://img.shields.io/github/license/seb5594/hass-yubikey_totp_mfa_auth-integration?label=license&amp;style=flat" alt="license" height="20"></a>
</p>
<!-- header:end -->

## Overview

This custom integration adds **YubiKey OATH-TOTP** to Home Assistant's built-in multi-factor authentication (MFA) flow. After installing and configuring the integration, each user enrolls a key from **Profile → Security → Multi-factor authentication modules**. Home Assistant then asks for the current TOTP code after password sign-in.

The YubiKey stores the TOTP secret. Use **Yubico Authenticator** to write the credential to the key over USB or NFC. Home Assistant verifies standard RFC 6238 codes locally; it does not communicate with a USB or NFC key during login.

Features include:

- Native Home Assistant MFA setup and login challenge flows.
- Multiple named keys per user, with individual revocation.
- 6- or 8-digit codes, configurable period and HMAC algorithm.
- Replay protection across login attempts, including concurrent requests.
- Per-user throttling with a bounded exponential lockout.
- Private Home Assistant storage and token-list services that never return TOTP secrets.

## Requirements

- Home Assistant **2024.4.0 or later**.
- The normal Home Assistant username and password provider must remain available. MFA is not applied to trusted-network sign-in.
- Keep Home Assistant's system clock synchronized with the YubiKey authenticator.

## Installation

On Home Assistant **2026.11 or later**, add the repository through the built-in Marketplace using the repository link above. On earlier versions, add it in **HACS → Integrations → Custom repositories** with category **Integration**. Install the integration, then open **Settings → Devices & services → Add integration** and select **YubiKey TOTP MFA Authentication**.

The integration's options let an administrator set the issuer, code length, TOTP period, algorithm, clock-skew window, number of keys per user, and lockout policy. No `configuration.yaml` changes are required.

## Enroll a YubiKey

1. Open your Home Assistant **Profile → Security** page.
2. Under **Multi-factor authentication modules**, select **Enable** for **YubiKey TOTP**.
3. In Yubico Authenticator, scan the displayed QR code and save the TOTP credential to your YubiKey. If scanning is unavailable, enter the setup key manually.
4. Choose a label and enter the current code from Yubico Authenticator to confirm enrollment.
5. Repeat to enroll a backup YubiKey if multiple keys are allowed.

The QR code and setup key contain the shared TOTP secret. Treat them like a password while enrolling. Enroll a backup key and retain a working password sign-in before removing a key or disabling this MFA module. Disabling the module for a user removes that user's enrolled TOTP credentials.

## Services

| Service | Fields | Description |
| --- | --- | --- |
| `yubikey_totp_mfa.list_tokens` | Optional `user_id` | Lists token metadata. Omitting `user_id` lists every user's keys. Secrets are never included. |
| `yubikey_totp_mfa.revoke_token` | Required `token_id` | Revokes the named key. |
| `yubikey_totp_mfa.reset_lockout` | Required `user_id` | Clears the user's active MFA lockout. |

Treat the all-users token list and revocation services as administrator operations.

## Storage and compatibility

Enrolled secrets and replay counters are saved in Home Assistant's private `.storage` area. The storage file is not encrypted by this integration; protect Home Assistant's configuration directory and its backups. The service responses omit secrets.

Home Assistant does not currently offer a public runtime registration method for custom MFA modules. This integration registers through the active MFA module collection, with a guard that reports an incompatible Core change instead of silently appearing to work. The compatibility workflow tests the supported Core releases.

## Development

This repository follows [seb5594/hass-workflows](https://github.com/seb5594/hass-workflows). Unit tests live in `tests/`; Home Assistant Core integration tests live in `.github/ha_tests/`. The generated CI workflows run the shared integration checks, HACS validation, packaging, and Core compatibility matrix.

<!-- support:begin (generated, shared text) -->
## Say thanks ☕

I spend a lot of my free time building these projects because I genuinely enjoy turning new Home Assistant ideas into something useful and sharing them with the community. Many of the smart home gadgets I buy end up here sooner or later – preferably local and cloud-free! As much as I enjoy it, there is still a lot of time and work behind each project.

If you like one of my projects or it makes your everyday life a little easier, a GitHub star ⭐, feedback or a hot drink for my next sleepless night would mean a lot to me. Every bit of support keeps me motivated to bring more ideas to life!

[![PayPal](https://img.shields.io/static/v1?label=Support&message=PayPal&color=0070BA&logo=paypal&logoColor=white&style=for-the-badge)](https://paypal.me/seb5594) [![Buy me a beer](https://raw.githubusercontent.com/seb5594/Home-Assistant-Apps/473dc258f963096745aac327df54950eb9b59066/.github/assets/support-beer.svg)](https://buymeacoffee.com/seb5594)
<!-- support:end -->

<!-- license:begin (generated from the license file) -->
## License

[![license](https://img.shields.io/static/v1?label=license&message=MIT&color=5B6770&style=flat)](LICENSE)

Published under the [MIT License](LICENSE).
<!-- license:end -->
