[🇬🇧 English](README.md) · **🇩🇪 Deutsch**

## Worum geht's?

Du möchtest deinen Home-Assistant-Login mit einem YubiKey absichern, den du ohnehin nutzt? Diese Integration ergänzt die eingebaute Multi-Faktor-Authentifizierung (MFA) um zwei Verfahren: **OATH-TOTP** (den bekannten 6- oder 8-stelligen Code) und **Yubico OTP** (den 44-stelligen Code, den ältere Schlüssel nach Berührung eintippen). Dein Passwort bleibt der erste Schritt; danach gibst du den Einmalcode deines Schlüssels ein.

OATH-TOTP bleibt lokal: **Yubico Authenticator** liest den Zugang per USB oder NFC aus, zeigt den kurzen Code an und Home Assistant prüft ihn direkt. Das ältere 44-stellige Yubico OTP funktioniert anders: Home Assistant sendet den Einmalcode zur Prüfung **per HTTPS an YubiCloud**. Für keines der Verfahren muss Home Assistant selbst mit dem USB- oder NFC-Schlüssel verbunden sein.

## Schnell eingerichtet

1. Ab Home Assistant **2026.11** fügst du das Repository im integrierten Marketplace hinzu. Bei älteren Versionen nutzt du den HACS-Button oben oder fügst es unter **HACS → Integrationen → Benutzerdefinierte Repositories** mit der Kategorie **Integration** hinzu.
2. Öffne **Einstellungen → Geräte & Dienste → Integration hinzufügen** und wähle **YubiKey OTP MFA Authentication**. Die Voreinstellungen aktivieren das Offline-Verfahren OATH-TOTP und passen für die meisten Schlüssel.
3. Wenn dein Schlüssel nach Berührung einen 44-stelligen OTP eintippt, öffne die Integrationsoptionen und aktiviere Yubico OTP. Trage die Client-ID und den API-Schlüssel von [Yubicos API-Schlüsselseite](https://upgrade.yubico.com/getapikey/) ein. Der OTP-Slot des Schlüssels muss für YubiCloud eingerichtet sein; ein Schlüssel für einen privaten Prüfserver funktioniert nicht mit YubiCloud.
4. Öffne **Profil → Sicherheit → Multi-Faktor-Authentifizierungsmodule** und aktiviere **YubiKey MFA**.
5. Füge einen Schlüssel hinzu und wähle dein Verfahren: Scanne den QR-Code mit Yubico Authenticator für OATH-TOTP oder berühre deinen für YubiCloud eingerichteten OTP-Schlüssel und gib alle 44 Zeichen ein. Fertig.

Du möchtest einen Ersatzschlüssel? Lass **Mehrere YubiKeys erlauben** aktiviert und registriere den zweiten Schlüssel als eigenen Zugang.

## So läuft die Anmeldung

1. Melde dich wie gewohnt mit deinem Home-Assistant-Passwort an.
2. Für OATH-TOTP liest du den aktuellen 6- oder 8-stelligen Code in Yubico Authenticator ab. Für Yubico OTP berührst du den Schlüssel und lässt ihn den vollständigen 44-stelligen Code eintippen.
3. Gib den Code auf der Home-Assistant-Anmeldeseite ein. Nur Yubico OTP wird bei YubiCloud geprüft; kurze OATH-Codes bleiben lokal.

Bei vertrauenswürdigen Netzwerken wird MFA nicht abgefragt.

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
| Yubico OTP | Aus | Aktiviert die Prüfung der berührungsgesteuerten 44-stelligen Codes über YubiCloud. Benötigt eine Yubico-Client-ID und einen API-Schlüssel. |

Die Uhr von Home Assistant sollte stimmen. Wenn ein Code wiederholt fehlschlägt, prüfe auch die Uhr des Geräts, auf dem Yubico Authenticator läuft.

## Dienste

| Dienst | Felder | Was er tut |
| --- | --- | --- |
| `yubikey_totp_mfa.list_tokens` | Optional `user_id` | Listet Schlüsseldaten ohne TOTP-Geheimnisse. Verfügbar, wenn die Core-Version Service-Antworten unterstützt. |
| `yubikey_totp_mfa.revoke_token` | `token_id` | Entfernt einen registrierten Schlüssel. |
| `yubikey_totp_mfa.reset_lockout` | `user_id` | Hebt eine aktive MFA-Sperre des Benutzers auf. |

Das sind Verwaltungsdienste. Auf älteren Core-Versionen ohne Service-Antworten kannst du unter **Profil → Sicherheit** das Modul für einen Benutzer deaktivieren. Dabei werden alle seine registrierten Schlüssel gelöscht.

## Schlüssel und gespeicherte Daten

QR-Code und Einrichtungsschlüssel enthalten das gemeinsame TOTP-Geheimnis. Behandle beides wie ein Passwort und schließe den Einrichtungsdialog nach der Registrierung. Bei Yubico OTP speichert Home Assistant nur die öffentliche Schlüssel-ID, nicht das private OTP-Geheimnis. Registriere einen Ersatzschlüssel, bevor du ihn brauchst. Wenn du YubiKey MFA für einen Benutzer deaktivierst, löscht Home Assistant alle für diesen Benutzer gespeicherten Schlüssel. Sorge deshalb für eine weitere funktionierende Anmeldemöglichkeit.

Home Assistant speichert TOTP-Zugangsdaten, den YubiCloud-API-Schlüssel und Replay-Zähler in seinem `.storage`-Bereich. Home Assistant verschlüsselt diese Dateien nicht. Schütze deshalb dein Konfigurationsverzeichnis und deine Backups. Tokenlisten enthalten nur Namen und Metadaten, nie das TOTP-Geheimnis oder den API-Schlüssel. Bei Yubico OTP wird der 44-stellige Einmalcode zur Prüfung per HTTPS an Yubico gesendet. Der API-Schlüssel bleibt in Home Assistant und signiert die Anfrage sowie die Antwortprüfung.

## Kompatibilität

Das eingebaute TOTP-MFA-Modul gibt es seit **Home Assistant Core 0.77.0** ([Quelle im 0.77.0-Release](https://github.com/home-assistant/core/blob/0.77.0/homeassistant/auth/mfa_modules/totp.py)). Diese Integration folgt der rollierenden Kompatibilitätsmatrix der letzten fünf Jahre. Sie beginnt derzeit bei **2021.11.5** und testet monatliche Core-Versionen. Die unterstützte Mindestversion rückt mit dem Zeitfenster weiter.

Home Assistant bietet keine öffentliche Laufzeitregistrierung für eigene MFA-Module. Die Integration registriert sich deshalb in der aktiven MFA-Modulsammlung und prüft, ob Core die erwartete Schnittstelle weiterhin bereitstellt.

## Entwicklung

Unit-Tests liegen in `.github/tests/`, Tests mit echtem Home-Assistant-Core in `.github/ha_tests/`. Die gemeinsamen Workflows prüfen die vollständige Fünfjahresmatrix, HACS, Paketierung und den restlichen Projektstand. Details stehen in [seb5594/hass-workflows](https://github.com/seb5594/hass-workflows).
