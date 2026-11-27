<div align="center">
  <img src="image/cpkg icon.jpg" alt="cpkg Icon" width="200">

  ![License](https://img.shields.io/badge/license-GPLv3-blue.svg)
  ![Platform](https://img.shields.io/badge/platform-Linux-green.svg)
  ![Version](https://img.shields.io/badge/version-2.0.0--beta-brightgreen.svg)
  ![Status](https://img.shields.io/badge/status-public%20beta-brightgreen.svg)

  **Build, install and manage C libraries with confidence**
</div>

# cpkg - a lightweight C package manager

[English](README.md) | [中文](readme/md-zh_CN.md) | [Deutsch](readme/md-de_DE.md)

cpkg packages a directory of C headers, libraries and manual pages into a single
`.cpl` file, verifies it with SHA-256, installs it into the system directories of
a Debian-like system and records every installed file so that it can be removed
cleanly.

---

## Table of contents

- [Features](#features)
- [Requirements](#requirements)
- [Building from source](#building-from-source)
- [Quick start](#quick-start)
- [Command line](#command-line)
- [Configuration file (`config.txt`)](#configuration-file-configtxt)
- [File format (`.cpl`)](#file-format-cpl)
- [Installed layout](#installed-layout)
- [Security model](#security-model)
- [Exit status](#exit-status)
- [Known limitations](#known-limitations)
- [Development](#development)
- [Contributing](#contributing)
- [License](#license)

## Features

| Feature | Status | Notes |
|---------|--------|-------|
| `build` | ✅ | Stages files in `.cpkg/`, compresses them and writes `<PocketName>-<version>.cpl` |
| `install` | ✅ | Verifies magic number + SHA-256, extracts, installs, writes a manifest |
| `remove` | ✅ | Deletes only paths inside `/usr/lib/`, `/usr/include/` and `/usr/share/cpkg/manual/` |
| `list` | ✅ | Prints the metadata of every manifest found in `/var/cache/cpkg` |
| `manual` | ✅ | Renders `manual.txt` with Markdown styling and C syntax highlighting |
| SHA-256 integrity | ✅ | Any modification of the data block is detected before extraction |
| Path traversal guard | ✅ | Absolute paths and `..` members are rejected while extracting |
| Package name validation | ✅ | `PocketName` is restricted to `[A-Za-z0-9._+-]` |
| Root privilege check | ✅ | `install` refuses to continue without `root` |

`strict`, `flatten`, `ignore_hidden`, `follow_symlinks`, `files.exclude` and
`files.special` are **parsed but not implemented yet** - see
[Known limitations](#known-limitations).

## Requirements

- Linux with a 64-bit multiarch layout (`/usr/lib/x86_64-linux-gnu`,
  `/usr/include/x86_64-linux-gnu`).
- A C99 compiler (GCC >= 9 or Clang >= 10) and CMake >= 3.16.
- The development packages of the dependencies:

| Dependency | Purpose | License |
|------------|---------|---------|
| `libyaml-dev` | parse `config.txt` (YAML) | MIT |
| `libarchive-dev` | gzip/tar reading and writing | BSD-2-Clause |
| `libssl-dev` | SHA-256 (`EVP_*`) | Apache-2.0 |
| `libcjson-dev` | read manifests and the embedded JSON | MIT |

On Debian/Ubuntu:

```bash
sudo apt install build-essential cmake pkg-config \
                 libyaml-dev libarchive-dev libssl-dev libcjson-dev
```

## Building from source

```bash
git clone https://github.com/Lemonade-NingYou/cpkg.git
cd cpkg
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
sudo cmake --install build
```

`cmake --install` copies the `cpkg` binary, `README.md` and `LICENSE`.
For a debug build with extra warnings and the GCC static analyser:

```bash
cmake -S . -B build-debug -DCMAKE_BUILD_TYPE=Debug -DCPKG_ANALYZER=ON
cmake --build build-debug
```

A `debug-lint` target also exists: `cmake --build build --target debug-lint`
writes the `-fanalyzer` report to `./debug.log`.

## Quick start

```bash
# 1. describe the library
cat > config.txt <<'EOF'
PocketName: mylib
version: 1.2.3
license: MIT
description: A small example library.
files:
  include:
    - include/*.h
  libs:
    - build/*.so
  manual:
    - docs/manual.txt
EOF

# 2. build the package (creates mylib-1.2.3.cpl)
cpkg -b .

# 3. install it (root required)
sudo cpkg -i mylib-1.2.3.cpl

# 4. inspect and remove
cpkg -l
sudo cpkg -r mylib
```

## Command line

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

Exactly one option may be given per invocation. Unknown options, missing
arguments and trailing arguments are reported on `stderr` together with the
usage text.

### `-b, --build <DIR>`

1. Reads `<DIR>/config.txt` (YAML).
2. Empties and recreates `<DIR>/.cpkg/` so stale files cannot leak into the
   next package.
3. Copies every file matched by `files.include`, `files.libs` and
   `files.manual` into `.cpkg/include`, `.cpkg/libs` and `.cpkg/manual`.
4. Writes `.cpkg/config.json`, compresses it and the payload, computes the
   SHA-256 digest and writes `<PocketName>-<version>.cpl` into `<DIR>`.

Unmatched glob patterns produce a warning; when *no* pattern of one section
matches, the build fails with an error instead of producing an empty package.

### `-i, --install <FILE>`

1. Requires `root`.
2. Verifies the magic number `CPKG` and the SHA-256 digest.
3. Extracts the payload into `/tmp/cpkg_temp/pocket`.
4. Copies libraries to `/usr/lib/x86_64-linux-gnu/`, headers to
   `/usr/include/x86_64-linux-gnu/` **and** `/usr/include/`, manuals to
   `/usr/share/cpkg/manual/<PocketName>/`.
5. Writes `/var/cache/cpkg/<PocketName>.json` and removes the temporary files.

### `-r, --remove <NAME>`

Reads `/var/cache/cpkg/<NAME>.json` and unlinks every path listed in
`installed_files` after checking it against the allowed prefixes, then removes
the (empty) manual directory and the manifest itself. Files that disappeared or
were refused are counted and reported; the exit status is non-zero when any
file could not be removed.

### `-l, --list`

Prints one block per manifest: name, version, authors, license, description,
homepage and repository. A missing `/var/cache/cpkg` is not an error.

### `-m, --manual <NAME>`

Renders `/usr/share/cpkg/manual/<NAME>/manual.txt` to the terminal:

- ATX headings (`#` ... `######`) with a style per level;
- inline code, **bold**, *italic*, ~~strikethrough~~ and `[text](url)` links;
- fenced code blocks with C keyword, type, literal, comment, preprocessor,
  function and variable colouring.

Selecting a single section (`cpkg -m NAME SECTION`) is not implemented yet.

## Configuration file (`config.txt`)

The configuration lives in the project root and is written in YAML.

```yaml
# config.txt - sample configuration

PocketName: mylib          # required
version: 1.2.3             # required

authors:
  - Alice <alice@example.com>
  - Bob <bob@example.com>

license: MIT
description: |
  A sample library demonstrating separate include/libs/manual paths.
homepage: https://example.com/mylib
repository: https://github.com/example/mylib

# Which files belong to the package (glob(3) patterns, relative to the
# directory given to `cpkg -b`).
files:
  include:
    - include/*.h
  libs:
    - build/*.so
    - build/*.a
  manual:
    - docs/manual.txt

# Optional: directory names used inside the archive (defaults shown).
default_dirs:
  include: include
  libs: libs
  manual: manual

# Optional switches - accepted and stored, but not implemented yet.
strict: false
flatten: false
ignore_hidden: true
follow_symlinks: false
```

### Field reference

| Field | Type | Required | Behaviour |
|-------|------|----------|-----------|
| `PocketName` | string | **yes** | Package name. Only `[A-Za-z0-9._+-]`, may not start with `.` or `-`. Used for the output file, the install directory and the manifest. |
| `version` | string | **yes** | Version string, used in the output file name. |
| `authors` | list of strings | no | Stored in the manifest and shown by `cpkg -l`. |
| `license` | string | no | Stored in the manifest and shown by `cpkg -l`. |
| `description` | string | no | Stored in the manifest and shown by `cpkg -l`. |
| `homepage` | string | no | Stored in the manifest and shown by `cpkg -l`. |
| `repository` | string | no | Stored in the manifest and shown by `cpkg -l`. |
| `files.include` | list of patterns | no | Headers copied to `.cpkg/include`. |
| `files.libs` | list of patterns | no | Libraries copied to `.cpkg/libs`. |
| `files.manual` | list of patterns | no | Manual pages copied to `.cpkg/manual`. |
| `files.exclude` | list of patterns | no | **Parsed only - has no effect.** |
| `files.special` | list of patterns | no | **Parsed only - has no effect.** |
| `default_dirs.include` | string | no | Prefix stripped from matched header paths when computing the install path (default `include`). |
| `default_dirs.libs` | string | no | Same, for libraries (default `libs`). |
| `default_dirs.manual` | string | no | Same, for manuals (default `manual`). |
| `strict` | boolean | no | **Parsed only - has no effect.** |
| `flatten` | boolean | no | **Parsed only - has no effect.** |
| `ignore_hidden` | boolean | no | **Parsed only - has no effect.** |
| `follow_symlinks` | boolean | no | **Parsed only - has no effect.** |

Notes:

- Patterns are expanded with `glob (3)` relative to the directory passed to
  `cpkg -b`. `~` is **not** expanded; use relative or absolute paths.
- A matched directory is copied recursively together with its contents.
- The install path recorded in the manifest is derived from the *included*
  file names, not from `default_dirs`: `libs/libfoo.a` becomes
  `<prefix>/libfoo.a`.

## File format (`.cpl`)

All integers are unsigned 32-bit **little-endian** values.

| Offset | Size | Content |
|--------|------|---------|
| 0 | 4 | Magic bytes `CPKG` |
| 4 | 32 | SHA-256 digest of the data block below |
| 36 | 4 | Length of the compressed configuration (`json_size`) |
| 40 | `json_size` | gzip(tar) archive containing a single `config.json` |
| ... | 4 | Length of the compressed payload (`pocket_size`) |
| ... | `pocket_size` | gzip(tar) archive containing `libs/`, `include/`, `manual/` |

The digest covers `json_size | config_block | pocket_size | pocket_block`,
exactly the bytes that follow the digest. The inner configuration block is a
gzip-compressed tar archive that holds `config.json`.

`config.json` mirrors the manifest plus the resolved install paths:

```json
{
  "PocketName": "mylib",
  "version": "1.2.3",
  "authors": [],
  "license": "MIT",
  "description": "demo",
  "homepage": "",
  "repository": "",
  "include_patterns": ["/usr/include/x86_64-linux-gnu/t.h"],
  "lib_patterns": ["/usr/lib/x86_64-linux-gnu/libmylib.so"],
  "manual_patterns": ["/usr/share/cpkg/manual/docs/manual.txt"],
  "exclude_patterns": [],
  "special_files": [],
  "default_libs_dir": "libs",
  "default_include_dir": "include",
  "default_manual_dir": "manual",
  "strict": false,
  "flatten": false,
  "ignore_hidden": true,
  "follow_symlinks": false
}
```

## Installed layout

| Payload entry | Installed to |
|---------------|--------------|
| `libs/<file>` | `/usr/lib/x86_64-linux-gnu/<file>` |
| `include/<file>` | `/usr/include/x86_64-linux-gnu/<file>` **and** `/usr/include/<file>` |
| `manual/<file>` | `/usr/share/cpkg/manual/<PocketName>/<file>` |
| - | manifest: `/var/cache/cpkg/<PocketName>.json` |
| - | work directory (lock): `/var/cache/cpkg/.lock` |
| - | temporary extraction root: `/tmp/cpkg_temp` |

## Security model

- SHA-256 is verified **before** anything is extracted and before any write to
  the system directories.
- Archive members are refused when they are absolute, when they contain `..`
  or when they are empty.
- `remove` refuses any path that is not absolute and below `/usr/lib/`,
  `/usr/include/` or `/usr/share/cpkg/manual/`.
- `PocketName` is validated when reading `config.txt`, when parsing a package
  and when removing a package, so it can never escape its directory.
- Compressed blocks are limited to 1 GiB each so that a hostile package cannot
  exhaust memory before verification.

## Exit status

`0` means success. Any other value identifies the failing step; the full table
is `include/outerror.h`. The most important ones:

| Code | Meaning |
|------|---------|
| 1 | `config.txt` missing or invalid |
| 2 | cannot enter the project directory |
| 6 / 8 / 15 | no library / header / manual matched the patterns |
| 17 | invalid `PocketName` |
| 22 | not a `.cpl` file (magic mismatch) |
| 27 | SHA-256 mismatch (corrupted or tampered package) |
| 30 | embedded configuration cannot be parsed |
| 31 | payload cannot be extracted |
| 38 | root privileges required |
| 40 | one or more files could not be removed |

## Known limitations

The following items are known and tracked; contributions are welcome.

1. **Multiarch paths are hard-coded** to `x86_64-linux-gnu`; ARM/aarch64 hosts
   are not supported yet.
2. **`strict`, `flatten`, `ignore_hidden`, `follow_symlinks`,
   `files.exclude` and `files.special` do nothing.** They are only stored.
3. **The temporary directory is a fixed path** (`/tmp/cpkg_temp`) and is not
   private; a concurrent `install` is serialised by the lock file, but a
   predictable directory is still susceptible to symlink attacks. `mkdtemp (3)`
   with a `root`-only mode is the intended fix.
4. **No rollback on failure.** If installing the headers fails after the
   libraries were written, the libraries stay behind and no manifest is
   written.
5. **No dependency tracking or upgrade path.** `cpkg -i` does not know whether
   another package owns the same header.
6. **`cpkg -m NAME SECTION` is not implemented.**
7. **The manual renderer highlights every fenced block as C**; other languages
   are shown in C colours.
8. **No automated test suite** in the repository yet; see
   [Development](#development).

## Development

- Coding style: [`docs/CODING_STYLE.md`](docs/CODING_STYLE.md)
  (GNU/UNIX C style, enforced by `.clang-format` and `.editorconfig`).
- Formatting: `clang-format -i src/*.c include/*.h`.
- Warnings: the default build uses `-Wall -Wextra -Wpedantic`.

## Contributing

1. Fork the [cpkg GitHub repository](https://github.com/Lemonade-NingYou/cpkg).
2. Create a topic branch: `git switch -c fix/my-change`.
3. Commit with a conventional prefix (`fix:`, `feat:`, `docs:`, `style:` ...).
4. Open a pull request against `main`.

For larger changes, please open an issue first.

## Contact

- Maintainer: Lemonade-NingYou (GitHub issues or e-mail)
- General questions about free software and licensing:
  [Free Software Foundation](https://www.fsf.org/).

## License

```text
Copyright (C) 2026 Lemonade-NingYou

cpkg is free software: you can redistribute it and/or modify it under the terms
of the GNU General Public License as published by the Free Software Foundation,
either version 3 of the License, or (at your option) any later version.

cpkg is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE.  See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with
cpkg.  If not, see <https://www.gnu.org/licenses/>.
```

The full text is in [LICENSE](LICENSE) (also obtainable from the Free Software
Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA).
