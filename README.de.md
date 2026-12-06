[🇬🇧 English](README.md) · **🇩🇪 Deutsch**

## Worum geht's?

Du möchtest deinen Home-Assistant-Login mit einem YubiKey absichern, den du ohnehin nutzt? Diese Integration ergänzt die eingebaute Multi-Faktor-Authentifizierung (MFA) um **YubiKey OATH-TOTP**. Dein Passwort bleibt der erste Schritt; danach gibst du den aktuellen Einmalcode vom Schlüssel ein.

Das TOTP-Geheimnis liegt auf dem YubiKey. **Yubico Authenticator** liest den Zugang per USB oder NFC aus und zeigt den aktuellen Code an. Home Assistant prüft den Code lokal und muss selbst nie mit einem USB- oder NFC-Schlüssel verbunden sein.

## Schnell eingerichtet

1. Ab Home Assistant **2026.11** fügst du das Repository im integrierten Marketplace hinzu. Bei älteren Versionen nutzt du den HACS-Button oben oder fügst es unter **HACS → Integrationen → Benutzerdefinierte Repositories** mit der Kategorie **Integration** hinzu.
2. Öffne **Einstellungen → Geräte & Dienste → Integration hinzufügen** und wähle **YubiKey TOTP MFA Authentication**. Die Voreinstellungen passen für die meisten YubiKeys; du kannst sie erst einmal so lassen.
3. Öffne **Profil → Sicherheit → Multi-Faktor-Authentifizierungsmodule** und aktiviere **YubiKey TOTP**.
4. Öffne **Yubico Authenticator**, scanne den QR-Code und speichere den Zugang auf deinem YubiKey. Wenn das Scannen gerade nicht klappt, gib den Einrichtungsschlüssel unter dem QR-Code ein.
5. Gib den aktuellen Code aus Yubico Authenticator ein. Fertig.

Du möchtest einen Ersatzschlüssel? Lass **Mehrere YubiKeys erlauben** aktiviert und registriere den zweiten Schlüssel als eigenen Zugang.

## So läuft die Anmeldung

1. Melde dich wie gewohnt mit deinem Home-Assistant-Passwort an.
2. Öffne Yubico Authenticator mit angeschlossenem oder in der Nähe befindlichem Schlüssel und lies den aktuellen Code ab.
3. Gib den Code auf der Home-Assistant-Anmeldeseite ein.

Home Assistant spricht bei der Anmeldung nicht mit dem Schlüssel. Es prüft nur den Code. Bei vertrauenswürdigen Netzwerken wird MFA nicht abgefragt.

## Einstellungen

In den Optionen der Integration kannst du alles jederzeit anpassen:

| Einstellung | Vorgabe | Bedeutung |
| --- | --- | --- |
| Aussteller | `Home Assistant` | Name neben dem Zugang in Yubico Authenticator. |
| Codelänge | 6 Stellen | YubiKey OATH-TOTP unterstützt 6 oder 8 Stellen. |
| Codeintervall | 30 Sekunden | So oft erzeugt der Schlüssel einen neuen Code. |
| Algorithmus | `SHA1` | Funktioniert mit den meisten YubiKeys und Authenticator-Apps. |
| Zeittoleranz | 1 Schritt | Erlaubt einen kleinen Uhrzeitunterschied von ungefähr 30 Sekunden. |
| Mehrere Schlüssel | Ein | Jeder Benutzer kann einen Ersatzschlüssel registrieren. |
| Fehlversuche | 5 | Falsche Codes führen zu einer vorübergehenden, schrittweise längeren Sperre. |

Die Uhr von Home Assistant sollte stimmen. Wenn ein Code wiederholt fehlschlägt, prüfe auch die Uhr des Geräts, auf dem Yubico Authenticator läuft.

## Dienste

| Dienst | Felder | Was er tut |
| --- | --- | --- |
| `yubikey_totp_mfa.list_tokens` | Optional `user_id` | Listet Schlüsseldaten ohne TOTP-Geheimnisse. Verfügbar, wenn die Core-Version Service-Antworten unterstützt. |
| `yubikey_totp_mfa.revoke_token` | `token_id` | Entfernt einen registrierten Schlüssel. |
| `yubikey_totp_mfa.reset_lockout` | `user_id` | Hebt eine aktive MFA-Sperre des Benutzers auf. |

Das sind Verwaltungsdienste. Auf älteren Core-Versionen ohne Service-Antworten kannst du unter **Profil → Sicherheit** das Modul für einen Benutzer deaktivieren. Dabei werden alle seine registrierten Schlüssel gelöscht.

## Schlüssel und gespeicherte Daten

QR-Code und Einrichtungsschlüssel enthalten das gemeinsame TOTP-Geheimnis. Behandle beides wie ein Passwort und schließe den Einrichtungsdialog nach der Registrierung. Registriere einen Ersatzschlüssel, bevor du ihn brauchst. Wenn du YubiKey TOTP für einen Benutzer deaktivierst, löscht Home Assistant alle für diesen Benutzer gespeicherten Schlüssel. Sorge deshalb für eine weitere funktionierende Anmeldemöglichkeit.

Home Assistant legt Zugangsdaten und Replay-Zähler im privaten `.storage`-Bereich ab. Diese Integration verschlüsselt die Datei nicht. Schütze deshalb dein Konfigurationsverzeichnis und deine Backups. Tokenlisten enthalten nur Namen und Metadaten, nie das TOTP-Geheimnis.

## Kompatibilität

Das eingebaute TOTP-MFA-Modul gibt es seit **Home Assistant Core 0.77.0** ([Quelle im 0.77.0-Release](https://github.com/home-assistant/core/blob/0.77.0/homeassistant/auth/mfa_modules/totp.py)). Diese Integration folgt der rollierenden Kompatibilitätsmatrix der letzten fünf Jahre. Sie beginnt derzeit bei **2021.11.5** und testet monatliche Core-Versionen. Die unterstützte Mindestversion rückt mit dem Zeitfenster weiter.

Home Assistant bietet keine öffentliche Laufzeitregistrierung für eigene MFA-Module. Die Integration registriert sich deshalb in der aktiven MFA-Modulsammlung und prüft, ob Core die erwartete Schnittstelle weiterhin bereitstellt.

## Entwicklung

Unit-Tests liegen in `.github/tests/`, Tests mit echtem Home-Assistant-Core in `.github/ha_tests/`. Die gemeinsamen Workflows prüfen die vollständige Fünfjahresmatrix, HACS, Paketierung und den restlichen Projektstand. Details stehen in [seb5594/hass-workflows](https://github.com/seb5594/hass-workflows).
