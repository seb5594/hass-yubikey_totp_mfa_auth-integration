[🇬🇧 English](README.md) · **🇩🇪 Deutsch**

## Überblick

Diese Custom-Integration ergänzt die integrierte Multi-Faktor-Authentifizierung (MFA) von Home Assistant um **YubiKey OATH-TOTP**. Nach Installation und Einrichtung kann jeder Benutzer im **Profil → Sicherheit → Multi-Faktor-Authentifizierungsmodule** einen Schlüssel registrieren. Nach der Anmeldung mit Passwort fragt Home Assistant den aktuellen TOTP-Code ab.

Der YubiKey speichert das TOTP-Geheimnis. Mit **Yubico Authenticator** schreibst du den Zugang per USB oder NFC auf den Schlüssel. Home Assistant prüft beim Login lokal RFC-6238-Codes; während der Anmeldung kommuniziert Home Assistant nicht mit einem USB- oder NFC-Schlüssel.

Enthalten sind:

- Native Einrichtungs- und Anmeldeabläufe für Home Assistant MFA.
- Mehrere benannte Schlüssel pro Benutzer mit einzelner Sperrung.
- 6- oder 8-stellige Codes sowie einstellbare Zeitfenster und HMAC-Algorithmen.
- Schutz vor wiederverwendeten Codes, auch bei parallelen Anmeldeversuchen.
- Benutzerbezogene Drosselung mit begrenzter exponentieller Sperrdauer.
- Private Home-Assistant-Speicherung und Token-Dienste, die keine TOTP-Geheimnisse zurückgeben.

## Voraussetzungen

- Home Assistant **2024.4.0 oder neuer**.
- Der normale Home-Assistant-Anbieter für Benutzername und Passwort muss verfügbar bleiben. Bei vertrauenswürdigen Netzwerken wird MFA nicht abgefragt.
- Die Systemzeit von Home Assistant und Yubico Authenticator muss synchron sein.

## Installation

Ab Home Assistant **2026.11** fügst du das Repository über den integrierten Marketplace mit dem Repository-Link oben hinzu. Bei älteren Versionen fügst du es unter **HACS → Integrationen → Benutzerdefinierte Repositories** mit der Kategorie **Integration** hinzu. Installiere die Integration und öffne danach **Einstellungen → Geräte & Dienste → Integration hinzufügen**. Wähle **YubiKey TOTP MFA Authentication**.

In den Optionen legst du Aussteller, Code-Länge, TOTP-Intervall, Algorithmus, erlaubte Zeitabweichung, Anzahl der Schlüssel pro Benutzer und Sperrregeln fest. Änderungen an `configuration.yaml` sind nicht erforderlich.

## YubiKey registrieren

1. Öffne in Home Assistant **Profil → Sicherheit**.
2. Wähle unter **Multi-Faktor-Authentifizierungsmodule** bei **YubiKey TOTP** die Option **Aktivieren**.
3. Scanne den angezeigten QR-Code mit Yubico Authenticator und speichere den TOTP-Zugang auf deinem YubiKey. Falls das Scannen nicht funktioniert, gib den Einrichtungsschlüssel manuell ein.
4. Vergib einen Namen und gib zur Bestätigung den aktuellen Code aus Yubico Authenticator ein.
5. Registriere einen Ersatzschlüssel, falls mehrere Schlüssel erlaubt sind.

QR-Code und Einrichtungsschlüssel enthalten das gemeinsame TOTP-Geheimnis. Behandle sie während der Einrichtung wie ein Passwort. Registriere einen Ersatzschlüssel und behalte eine funktionierende Passwort-Anmeldung, bevor du einen Schlüssel entfernst oder MFA deaktivierst. Beim Deaktivieren dieses Moduls werden die registrierten TOTP-Zugänge des Benutzers gelöscht.

## Dienste

| Dienst | Felder | Beschreibung |
| --- | --- | --- |
| `yubikey_totp_mfa.list_tokens` | Optional `user_id` | Listet Token-Metadaten. Ohne `user_id` werden die Schlüssel aller Benutzer angezeigt. Geheimnisse sind nie enthalten. |
| `yubikey_totp_mfa.revoke_token` | Erforderlich `token_id` | Sperrt den angegebenen Schlüssel. |
| `yubikey_totp_mfa.reset_lockout` | Erforderlich `user_id` | Hebt die aktive MFA-Sperre des Benutzers auf. |

Die globale Tokenliste und Sperrung sind administrative Aktionen.

## Speicherung und Kompatibilität

Geheimnisse und Replay-Zähler liegen im privaten `.storage`-Bereich von Home Assistant. Diese Integration verschlüsselt die Speicherdatei nicht. Schütze daher das Home-Assistant-Konfigurationsverzeichnis und dessen Sicherungen. Die Service-Antworten enthalten keine Geheimnisse.

Home Assistant bietet derzeit keine öffentliche Laufzeitregistrierung für eigene MFA-Module. Diese Integration registriert das Modul deshalb in der aktiven MFA-Modulsammlung und meldet inkompatible Core-Änderungen explizit. Der Kompatibilitäts-Workflow testet die unterstützten Core-Versionen.

## Entwicklung

Dieses Repository verwendet [seb5594/hass-workflows](https://github.com/seb5594/hass-workflows). Unit-Tests liegen in `tests/`, Integrationstests mit echtem Home-Assistant-Core in `.github/ha_tests/`. Die generierten CI-Workflows führen gemeinsame Integrationsprüfungen, HACS-Validierung, Paketierung und die Core-Kompatibilitätsmatrix aus.
