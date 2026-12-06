"""Constants for the YubiKey TOTP MFA Authentication integration."""

from __future__ import annotations

DOMAIN = "yubikey_totp_mfa"
MFA_MODULE_ID = "yubikey_totp_mfa"
MFA_MODULE_NAME = "YubiKey TOTP Authentication"

CONF_ISSUER = "issuer"
CONF_DIGITS = "digits"
CONF_PERIOD = "period"
CONF_ALGORITHM = "algorithm"
CONF_SKEW_WINDOWS = "skew_windows"
CONF_MAX_ATTEMPTS = "max_attempts"
CONF_LOCKOUT_SECONDS = "lockout_seconds"
CONF_ALLOW_MULTIPLE_TOKENS = "allow_multiple_tokens"

DEFAULT_ISSUER = "Home Assistant"
DEFAULT_DIGITS = 6
DEFAULT_PERIOD = 30
DEFAULT_ALGORITHM = "SHA1"  # Standard YubiKey OATH-TOTP default
DEFAULT_SKEW_WINDOWS = 1
DEFAULT_MAX_ATTEMPTS = 5
DEFAULT_LOCKOUT_SECONDS = 300
DEFAULT_ALLOW_MULTIPLE_TOKENS = True

STORAGE_KEY = f"{DOMAIN}.credentials"
STORAGE_VERSION = 1

DATA_SERVICE = "totp_mfa_service"
DATA_REPOSITORY = "totp_repository"
DATA_MODULE = "mfa_module"
