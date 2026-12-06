# Changelog

## Unreleased

## 1.1.0

- Add touch-triggered 44-character Yubico OTP validation through signed YubiCloud requests while keeping OATH-TOTP fully local.
- Store Yubico OTP public IDs without persisting an OTP secret, bind each key to one Home Assistant user, and keep verifier outages out of failed-login lockouts.
- Explain both enrollment methods and YubiCloud data handling in English and German.
- Support the complete rolling five-year Home Assistant Core matrix, currently starting at 2021.11.5.
- Make service registration and storage options work across older Core APIs.
- Rewrite the English and German setup guides and add clearer translated field descriptions.
- Remove the unused example integration and use the shared integration workflows.
- Add manifest categories, HACS release ZIP metadata, and native MFA flow translations.
- Harden TOTP validation with serialized replay checks and bounded exponential lockouts.

## 0.1.0

- Initial YubiKey OATH-TOTP MFA implementation.
