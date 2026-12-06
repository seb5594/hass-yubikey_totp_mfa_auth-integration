<!-- header:begin (generated from project metadata) -->
<h1 align="center">
  <img src="https://raw.githubusercontent.com/seb5594/hass-yubikey_totp_mfa_auth-integration/main/custom_components/yubikey_totp_mfa/brand/logo.png" alt="YubiKey OTP MFA Authentication" width="320" height="160">
  <br>
  YubiKey OTP MFA Authentication
</h1>

<p align="center">
  <a href="https://my.home-assistant.io/redirect/hacs_repository/?owner=seb5594&amp;repository=hass-yubikey_totp_mfa_auth-integration&amp;category=integration"><img src="https://img.shields.io/static/v1?label=HACS%20%C2%B7%20Marketplace&amp;message=Add%20integration&amp;color=41BDF5&amp;logo=homeassistantcommunitystore&amp;logoColor=white&amp;style=for-the-badge" alt="HACS · Marketplace" height="28"></a>
  <a href="https://github.com/seb5594/hass-yubikey_totp_mfa_auth-integration/actions/workflows/compat.yml"><img src="https://img.shields.io/static/v1?label=home%20assistant&amp;message=%E2%89%A5%202021.11.5&amp;color=1877A5&amp;style=for-the-badge" alt="home assistant" height="28"></a><br>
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

## What it does

Want to use a YubiKey you already have to protect your Home Assistant sign-in? This integration adds two YubiKey methods to Home Assistant's own multi-factor authentication (MFA) screen: **OATH-TOTP** (the familiar 6- or 8-digit code) and **Yubico OTP** (the 44-character code older keys type when touched). Your password stays the first step; your key's one-time code is the second.

OATH-TOTP stays local: **Yubico Authenticator** reads the credential over USB or NFC, shows a short code, and Home Assistant checks it on the spot. The older 44-character Yubico OTP works differently: Home Assistant sends that one-time code to **YubiCloud over HTTPS** to validate it. Neither method needs Home Assistant to have a USB or NFC connection to the key.

## Quick setup

1. On Home Assistant **2026.11 or later**, add the repository from the built-in Marketplace. On older versions, use the HACS button above or add it under **HACS → Integrations → Custom repositories** with the **Integration** category.
2. Open **Settings → Devices & services → Add integration** and choose **YubiKey OTP MFA Authentication**. The defaults enable offline OATH-TOTP and work for most keys.
3. If your key types a 44-character OTP when touched, open the integration options and enable Yubico OTP. Add the client ID and API key from [Yubico's API key page](https://upgrade.yubico.com/getapikey/). The key's OTP slot must be provisioned for YubiCloud; a key set up for a private validation server will not work with YubiCloud.
4. Go to **Profile → Security → Multi-factor authentication modules** and enable **YubiKey MFA**.
5. Add a key and pick your method: scan the QR code into Yubico Authenticator for OATH-TOTP, or touch your YubiCloud-provisioned OTP key and enter all 44 characters. That's it.

Want a spare? Leave **Allow multiple YubiKeys** enabled and enroll the second key as its own credential.

## What sign-in looks like

1. Sign in with your usual Home Assistant password.
2. For OATH-TOTP, read the current 6- or 8-digit code in Yubico Authenticator. For Yubico OTP, touch the key and let it type its full 44-character code.
3. Enter the code on the Home Assistant sign-in screen. YubiCloud checks only the 44-character Yubico OTP; short OATH codes stay local.

MFA is not applied to trusted-network sign-ins.

## Settings

You can change these in the integration options at any time:

| Setting | Default | What it means |
| --- | --- | --- |
| Issuer | `Home Assistant` | Name shown next to the credential in Yubico Authenticator. |
| Code length | 6 digits | YubiKey OATH-TOTP supports 6- or 8-digit codes. |
| Code period | 30 seconds | How often the key generates a new code. |
| Algorithm | `SHA1` | The default works with most YubiKeys and authenticator apps. |
| Clock tolerance | 1 step | Allows a small clock difference of about 30 seconds. |
| Multiple keys | On | Lets each user add a spare key. |
| Failed attempts | 5 | Incorrect codes trigger a temporary, gradually increasing lockout. |
| Yubico OTP | Off | Enables validation of touch-triggered 44-character OTPs through YubiCloud. Requires a Yubico client ID and API key. |

Keep Home Assistant's clock in sync. If a code keeps failing, check the clock on both Home Assistant and the device running Yubico Authenticator.

## Services

| Service | Fields | What it does |
| --- | --- | --- |
| `yubikey_totp_mfa.list_tokens` | Optional `user_id` | Lists key metadata without revealing TOTP secrets. Available when the Core release supports service responses. |
| `yubikey_totp_mfa.revoke_token` | `token_id` | Removes one enrolled key. |
| `yubikey_totp_mfa.reset_lockout` | `user_id` | Clears a user's active MFA lockout. |

These are administrator tools. On older Core releases without service responses, use **Profile → Security** to disable the module for a user; that removes all of that user's enrolled keys.

## Keep your key safe

The QR code and setup key contain the shared TOTP secret. Treat them like a password and close the setup flow once enrollment is finished. A Yubico OTP credential stores its public key ID, not its private OTP secret. Enroll a spare key before you need one. Disabling YubiKey MFA for a user deletes all of that user's enrolled keys, so keep another working sign-in method available.

Home Assistant stores TOTP credentials, the YubiCloud API key, and replay counters in its `.storage` configuration. Home Assistant does not encrypt these files; protect your configuration directory and backups. Token-list responses contain labels and metadata only, never the TOTP secret or API key. When you use Yubico OTP, its 44-character one-time code is sent to Yubico over HTTPS for validation. The API key remains in Home Assistant and signs the request and response checks.

## Compatibility

Home Assistant has shipped its own TOTP MFA module since **Core 0.77.0** ([source in the 0.77.0 release](https://github.com/home-assistant/core/blob/0.77.0/homeassistant/auth/mfa_modules/totp.py)). This integration follows the rolling five-year compatibility matrix, currently starting at **2021.11.5**. The matrix tests monthly Core releases, and the supported minimum moves forward with that window.

Home Assistant does not expose a public runtime registration method for custom MFA modules. This integration registers with the active MFA module collection and checks that Core still exposes the expected interface.

## Development

Unit tests live in `.github/tests/`; tests against real Home Assistant Core live in `.github/ha_tests/`. The shared workflows run the full five-year Core matrix, HACS checks, packaging, and the regular project checks. See [seb5594/hass-workflows](https://github.com/seb5594/hass-workflows) for the workflow engine.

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
