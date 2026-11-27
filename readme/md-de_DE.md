<div align="center">
  <img src="../image/cpkg icon.jpg" alt="cpkg Icon" width="200">

  ![Lizenz](https://img.shields.io/badge/license-GPLv3-blue.svg)
  ![Plattform](https://img.shields.io/badge/platform-Linux-green.svg)
  ![Version](https://img.shields.io/badge/version-2.0.0--beta-brightgreen.svg)
  ![Status](https://img.shields.io/badge/status-öffentliche%20Beta-brightgreen.svg)

  **C-Bibliotheken einfach bauen, installieren und verwalten**
</div>

# cpkg - ein leichtgewichtiger C-Paketmanager

[English](../README.md) | [中文](md-zh_CN.md) | Deutsch

cpkg verpackt ein Verzeichnis mit C-Headern, Bibliotheken und Handbuchseiten in
eine einzelne `.cpl`-Datei, prüft sie mit SHA-256, installiert sie in die
Systemverzeichnisse eines Debian-ähnlichen Systems und protokolliert jede
installierte Datei, damit das Paket später sauber entfernt werden kann.

---

## Inhalt

- [Funktionen](#funktionen)
- [Voraussetzungen](#voraussetzungen)
- [Aus dem Quellcode bauen](#aus-dem-quellcode-bauen)
- [Schnellstart](#schnellstart)
- [Kommandozeile](#kommandozeile)
- [Konfiguration config.txt](#konfiguration-configtxt)
- [Dateiformat .cpl](#dateiformat-cpl)
- [Installationsorte](#installationsorte)
- [Sicherheitsmodell](#sicherheitsmodell)
- [Exit-Status](#exit-status)
- [Bekannte Einschränkungen](#bekannte-einschränkungen)
- [Entwicklung](#entwicklung)
- [Mitwirken](#mitwirken)
- [Lizenz](#lizenz)

## Funktionen

| Funktion | Status | Beschreibung |
|----------|--------|--------------|
| `build` | ✅ | Stellt Dateien in `.cpkg/` bereit, komprimiert sie und schreibt `<PocketName>-<version>.cpl` |
| `install` | ✅ | Prüft Magic Bytes und SHA-256, entpackt, installiert und schreibt das Manifest |
| `remove` | ✅ | Löscht nur Pfade unter `/usr/lib/`, `/usr/include/` und `/usr/share/cpkg/manual/` |
| `list` | ✅ | Zeigt die Metadaten aller Manifeste aus `/var/cache/cpkg` |
| `manual` | ✅ | Stellt `manual.txt` mit Markdown-Format und C-Syntaxhervorhebung dar |
| SHA-256-Prüfung | ✅ | Jede Änderung am Datenblock wird vor dem Entpacken erkannt |
| Schutz vor Pfad-Traversal | ✅ | Absolute Pfade und `..`-Einträge werden abgelehnt |
| Paketnamen-Prüfung | ✅ | `PocketName` erlaubt nur `[A-Za-z0-9._+-]` |
| Root-Prüfung | ✅ | `install` verweigert die Arbeit ohne `root` |

`strict`, `flatten`, `ignore_hidden`, `follow_symlinks`, `files.exclude` und
`files.special` werden **nur eingelesen, aber noch nicht umgesetzt** - siehe
[Bekannte Einschränkungen](#bekannte-einschränkungen).

## Voraussetzungen

- Linux mit 64-Bit-Multiarch-Layout (`/usr/lib/x86_64-linux-gnu`,
  `/usr/include/x86_64-linux-gnu`).
- Ein C99-Compiler (GCC >= 9 oder Clang >= 10) und CMake >= 3.16.
- Die Entwicklungs-Pakete der Abhängigkeiten:

| Abhängigkeit | Zweck | Lizenz |
|--------------|-------|--------|
| `libyaml-dev` | `config.txt` (YAML) lesen | MIT |
| `libarchive-dev` | gzip/tar lesen und schreiben | BSD-2-Clause |
| `libssl-dev` | SHA-256 (`EVP_*`) | Apache-2.0 |
| `libcjson-dev` | Manifeste und eingebettetes JSON lesen | MIT |

Unter Debian/Ubuntu:

```bash
sudo apt install build-essential cmake pkg-config \
                 libyaml-dev libarchive-dev libssl-dev libcjson-dev
```

## Aus dem Quellcode bauen

```bash
git clone https://github.com/Lemonade-NingYou/cpkg.git
cd cpkg
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
sudo cmake --install build
```

`cmake --install` installiert das Programm `cpkg`, `README.md` und `LICENSE`.
Für einen Debug-Build mit zusätzlichen Warnungen und dem GCC-Analyzer:

```bash
cmake -S . -B build-debug -DCMAKE_BUILD_TYPE=Debug -DCPKG_ANALYZER=ON
cmake --build build-debug
```

Zusätzlich gibt es das Ziel `debug-lint`: `cmake --build build --target debug-lint`
schreibt den `-fanalyzer`-Bericht nach `./debug.log`.

## Schnellstart

```bash
# 1. Bibliothek beschreiben
cat > config.txt <<'EOF'
PocketName: mylib
version: 1.2.3
license: MIT
description: Eine kleine Beispielbibliothek.
files:
  include:
    - include/*.h
  libs:
    - build/*.so
  manual:
    - docs/manual.txt
EOF

# 2. Paket bauen (erzeugt mylib-1.2.3.cpl)
cpkg -b .

# 3. Installieren (root erforderlich)
sudo cpkg -i mylib-1.2.3.cpl

# 4. Anzeigen und entfernen
cpkg -l
sudo cpkg -r mylib
```

## Kommandozeile

```text
Usage: cpkg [OPTION]...

  -b, --build <DIR>      Build a .cpl package from DIR/config.txt
  -i, --install <FILE>   Verify and install a .cpl package (needs root)
  -r, --remove <NAME>    Uninstall a package (needs root)
  -l, --list             List installed packages
  -m, --manual <NAME>    Show the manual of an installed package
  -h, --help             Show this help and exit
  -V, --version          Show version information and exit
```

Pro Aufruf ist genau eine Option erlaubt. Unbekannte Optionen, fehlende oder
überzählige Argumente werden auf `stderr` zusammen mit der Hilfe gemeldet.

### `-b, --build <DIR>`

1. Liest `<DIR>/config.txt` (YAML).
2. Leert und erzeugt `<DIR>/.cpkg/` neu, damit keine Reste ins nächste Paket
   gelangen.
3. Kopiert alle Treffer von `files.include`, `files.libs` und `files.manual`
   nach `.cpkg/include`, `.cpkg/libs` und `.cpkg/manual`.
4. Schreibt `.cpkg/config.json`, komprimiert Konfiguration und Nutzdaten,
   berechnet den SHA-256-Wert und erzeugt
   `<PocketName>-<version>.cpl` in `<DIR>`.

Einzelne Muster ohne Treffer erzeugen eine Warnung; trifft in einem Bereich
**kein** Muster zu, schlägt der Build fehl, statt ein leeres Paket zu erzeugen.

### `-i, --install <FILE>`

1. Benötigt `root`.
2. Prüft die Magic Bytes `CPKG` und den SHA-256-Wert.
3. Entpackt nach `/tmp/cpkg_temp/pocket`.
4. Bibliotheken nach `/usr/lib/x86_64-linux-gnu/`, Header nach
   `/usr/include/x86_64-linux-gnu/` **und** `/usr/include/`, Handbücher nach
   `/usr/share/cpkg/manual/<PocketName>/`.
5. Schreibt `/var/cache/cpkg/<PocketName>.json` und räumt temporäre Dateien auf.

### `-r, --remove <NAME>`

Liest `/var/cache/cpkg/<NAME>.json`, prüft jeden Pfad aus `installed_files`
gegen die erlaubten Präfixe und entfernt ihn danach, anschließend das (leere)
Handbuchverzeichnis und das Manifest selbst. Fehlgeschlagene oder abgelehnte
Löschungen werden gezählt und gemeldet; der Exit-Status ist dann ungleich 0.

### `-l, --list`

Gibt je Manifest Name, Version, Autoren, Lizenz, Beschreibung, Homepage und
Repository aus. Ein fehlendes `/var/cache/cpkg` ist kein Fehler.

### `-m, --manual <NAME>`

Stellt `/usr/share/cpkg/manual/<NAME>/manual.txt` im Terminal dar:

- ATX-Überschriften (`#` ... `######`) mit eigenem Stil pro Ebene;
- Inline-Code, **Fett**, *Kursiv*, ~~Durchgestrichen~~ und `[Text](URL)`-Links;
- eingezäunte Codeblöcke mit C-Syntaxhervorhebung (Schlüsselwörter, Typen,
  Literale, Kommentare, Präprozessor, Funktions- und Variablennamen).

Eine einzelne Sektion (`cpkg -m NAME SECTION`) ist noch nicht umgesetzt.

## Konfiguration config.txt

Die Konfiguration liegt im Projektverzeichnis und wird in YAML geschrieben.

```yaml
# config.txt - Beispielkonfiguration

PocketName: mylib          # erforderlich
version: 1.2.3             # erforderlich

authors:
  - Alice <alice@example.com>
  - Bob <bob@example.com>

license: MIT
description: |
  Eine Beispielbibliothek mit getrennten include/libs/manual-Pfaden.
homepage: https://example.com/mylib
repository: https://github.com/example/mylib

# Welche Dateien zum Paket gehören (glob(3)-Muster, relativ zum Verzeichnis
# von `cpkg -b`)
files:
  include:
    - include/*.h
  libs:
    - build/*.so
    - build/*.a
  manual:
    - docs/manual.txt

# Optional: Verzeichnisnamen innerhalb des Archivs (Standardwerte)
default_dirs:
  include: include
  libs: libs
  manual: manual

# Optionale Schalter - werden eingelesen und gespeichert, aber noch nicht
# umgesetzt.
strict: false
flatten: false
ignore_hidden: true
follow_symlinks: false
```

### Felder

| Feld | Typ | Pflicht | Verhalten |
|------|-----|---------|-----------|
| `PocketName` | String | **ja** | Paketname, nur `[A-Za-z0-9._+-]`, nicht mit `.` oder `-` beginnend. Bestimmt Dateiname, Installationsverzeichnis und Manifest. |
| `version` | String | **ja** | Versionsnummer für den Dateinamen. |
| `authors` | Liste von Strings | nein | Im Manifest gespeichert, von `cpkg -l` angezeigt. |
| `license` | String | nein | Im Manifest gespeichert. |
| `description` | String | nein | Im Manifest gespeichert. |
| `homepage` | String | nein | Im Manifest gespeichert. |
| `repository` | String | nein | Im Manifest gespeichert. |
| `files.include` | Musterliste | nein | Header für `.cpkg/include`. |
| `files.libs` | Musterliste | nein | Bibliotheken für `.cpkg/libs`. |
| `files.manual` | Musterliste | nein | Handbücher für `.cpkg/manual`. |
| `files.exclude` | Musterliste | nein | **Nur eingelesen, ohne Wirkung.** |
| `files.special` | Musterliste | nein | **Nur eingelesen, ohne Wirkung.** |
| `default_dirs.include` | String | nein | Präfix, das bei der Pfadberechnung entfernt wird (Standard `include`). |
| `default_dirs.libs` | String | nein | Wie oben, für Bibliotheken (Standard `libs`). |
| `default_dirs.manual` | String | nein | Wie oben, für Handbücher (Standard `manual`). |
| `strict` | Boolean | nein | **Nur eingelesen, ohne Wirkung.** |
| `flatten` | Boolean | nein | **Nur eingelesen, ohne Wirkung.** |
| `ignore_hidden` | Boolean | nein | **Nur eingelesen, ohne Wirkung.** |
| `follow_symlinks` | Boolean | nein | **Nur eingelesen, ohne Wirkung.** |

Hinweise:

- Muster werden mit `glob (3)` relativ zum Verzeichnis von `cpkg -b` expandiert;
  `~` wird **nicht** expandiert.
- Ein getroffenes Verzeichnis wird rekursiv mit Inhalt kopiert.
- Der im Manifest gespeicherte Installationspfad wird aus den enthaltenen
  Dateinamen abgeleitet: `libs/libfoo.a` wird zu `<prefix>/libfoo.a`.

## Dateiformat .cpl

Alle Ganzzahlen sind 32-Bit **Little-Endian**.

| Offset | Größe | Inhalt |
|--------|-------|--------|
| 0 | 4 | Magic Bytes `CPKG` |
| 4 | 32 | SHA-256 des folgenden Datenblocks |
| 36 | 4 | Länge des komprimierten Konfigurationsblocks (`json_size`) |
| 40 | `json_size` | gzip(tar)-Archiv mit einer `config.json` |
| ... | 4 | Länge des komprimierten Nutzblocks (`pocket_size`) |
| ... | `pocket_size` | gzip(tar)-Archiv mit `libs/`, `include/`, `manual/` |

Der Hash deckt `json_size | Konfigurationsblock | pocket_size | Nutzblock` ab,
also exakt die Bytes nach dem Hash.

## Installationsorte

| Archiveintrag | Installiert nach |
|---------------|------------------|
| `libs/<datei>` | `/usr/lib/x86_64-linux-gnu/<datei>` |
| `include/<datei>` | `/usr/include/x86_64-linux-gnu/<datei>` **und** `/usr/include/<datei>` |
| `manual/<datei>` | `/usr/share/cpkg/manual/<PocketName>/<datei>` |
| - | Manifest: `/var/cache/cpkg/<PocketName>.json` |
| - | Arbeitsverzeichnis (Lock): `/var/cache/cpkg/.lock` |
| - | Temporäres Entpackverzeichnis: `/tmp/cpkg_temp` |

## Sicherheitsmodell

- SHA-256 wird **vor** dem Entpacken und vor jedem Schreiben geprüft.
- Archiveinträge mit absolutem Pfad, mit `..` oder mit leerem Namen werden
  abgelehnt.
- `remove` lehnt jeden Pfad ab, der nicht absolut und unterhalb von
  `/usr/lib/`, `/usr/include/` oder `/usr/share/cpkg/manual/` liegt.
- `PocketName` wird beim Lesen der Konfiguration, beim Parsen des Pakets und
  beim Entfernen geprüft und kann sein Verzeichnis nicht verlassen.
- Jeder komprimierte Block ist auf 1 GiB begrenzt.

## Exit-Status

`0` bedeutet Erfolg; jeder andere Wert bezeichnet den fehlgeschlagenen Schritt
(vollständige Tabelle in `include/outerror.h`):

| Code | Bedeutung |
|------|-----------|
| 1 | `config.txt` fehlt oder ist ungültig |
| 2 | Projektverzeichnis nicht erreichbar |
| 6 / 8 / 15 | kein Treffer für Bibliothek / Header / Handbuch |
| 17 | ungültiger `PocketName` |
| 22 | keine `.cpl`-Datei (Magic Bytes falsch) |
| 27 | SHA-256 ungleich (beschädigt oder manipuliert) |
| 30 | eingebettete Konfiguration nicht lesbar |
| 31 | Nutzblock nicht entpackbar |
| 38 | root-Rechte erforderlich |
| 40 | mindestens eine Datei nicht löschbar |

## Bekannte Einschränkungen

1. **Multiarch-Pfade sind fest** auf `x86_64-linux-gnu` gesetzt; ARM/aarch64
   wird noch nicht unterstützt.
2. **`strict`, `flatten`, `ignore_hidden`, `follow_symlinks`, `files.exclude`
   und `files.special` haben keine Wirkung.**
3. **Das temporäre Verzeichnis ist ein fester Pfad** (`/tmp/cpkg_temp`) und nicht
   privat; parallele Aufrufe werden durch die Lock-Datei serialisiert, ein
   vorhersagbarer Pfad bleibt jedoch anfällig für Symlink-Angriffe.
4. **Kein Rollback bei Fehlern**: Schlägt das Installieren der Header fehl,
   bleiben bereits kopierte Bibliotheken zurück, ohne Manifest.
5. **Keine Abhängigkeitsverwaltung oder Aktualisierung.**
6. **`cpkg -m NAME SECTION` ist nicht umgesetzt.**
7. **Der Handbuch-Renderer färbt jeden Codeblock als C.**
8. **Noch keine automatisierten Tests** im Repository.

## Entwicklung

- Stil: [`docs/CODING_STYLE.md`](../docs/CODING_STYLE.md)
  (GNU/UNIX-C-Stil, durchgesetzt mit `.clang-format` und `.editorconfig`).
- Formatieren: `clang-format -i src/*.c include/*.h`.
- Warnungen: Standard-Build mit `-Wall -Wextra -Wpedantic`.

## Mitwirken

1. Fork des [cpkg-Repositories](https://github.com/Lemonade-NingYou/cpkg).
2. Themenbranch anlegen: `git switch -c fix/meine-aenderung`.
3. Commit mit konventionellem Präfix (`fix:`, `feat:`, `docs:`, `style:` ...).
4. Pull-Request gegen `main` erstellen.

Für größere Änderungen bitte zuerst ein Issue eröffnen.

## Kontakt

- Betreuer: Lemonade-NingYou (GitHub Issues oder E-Mail)
- Allgemeine Fragen zu Freier Software: [Free Software Foundation](https://www.fsf.org/).

## Lizenz

```text
Copyright (C) 2026 Lemonade-NingYou

Dieses Programm ist freie Software: Sie können es unter den Bedingungen der
GNU General Public License, wie von der Free Software Foundation veröffentlicht,
entweder Version 3 der Lizenz oder (nach Ihrer Wahl) jeder späteren Version,
weiterverteilen und/oder modifizieren.

Dieses Programm wird ohne jede Gewährleistung verteilt; selbst ohne die
implizite Gewährleistung der Marktgängigkeit oder Eignung für einen bestimmten
Zweck. Details finden Sie in der GNU General Public License.

Sie sollten eine Kopie der GNU General Public License zusammen mit diesem
Programm erhalten haben. Falls nicht: <https://www.gnu.org/licenses/>.
```

Der vollständige Text steht in [LICENSE](../LICENSE).
