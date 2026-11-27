/*
 * Copyright (C) 2026 Lemonade-NingYou
 *
 * This file is part of cpkg.
 *
 * cpkg is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * cpkg is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with cpkg. If not, see <https://www.gnu.org/licenses/>.
 */
#include <stdio.h>

#include "outerror.h"
#include "utils.h"

/* 下面的 switch 与 ErrorInfo 枚举一一对应：每个成员都要有分支，
 * 且保持相同的顺序，方便两张表对照审查。 */
void
ErrorArg (int error_code)
{
    switch (error_code)
    {
    case Successful:
        {
            fprintf (stderr, "cpkg: success.\n");
            break;
        }

    // ---------------- build 构建阶段 ----------------
    case ReadConfigFile:
        {
            fprintf (stderr, "cpkg: cannot read or parse config.txt.\n");
            break;
        }
    case ChangeDir:
        {
            fprintf (stderr, "cpkg: cannot change into the project directory.\n");
            break;
        }
    case CreateCpkgDir:
        {
            fprintf (stderr, "cpkg: cannot create the .cpkg work directory.\n");
            break;
        }
    case CreateConfigJsonFile:
        {
            fprintf (stderr, "cpkg: cannot create .cpkg/config.json.\n");
            break;
        }
    case CreateLibsDir:
        {
            fprintf (stderr, "cpkg: cannot create the .cpkg/libs directory.\n");
            break;
        }
    case LibNotExist:
        {
            fprintf (stderr, "cpkg: no library file matched files.libs.\n");
            break;
        }
    case CreateIncludeDir:
        {
            fprintf (stderr, "cpkg: cannot create the .cpkg/include directory.\n");
            break;
        }
    case IncludeNotExist:
        {
            fprintf (stderr, "cpkg: no header file matched files.include.\n");
            break;
        }
    case GzipConfigFile:
        {
            fprintf (stderr, "cpkg: cannot compress config.json.\n");
            break;
        }
    case MemoryAllocError:
        {
            fprintf (stderr, "cpkg: memory allocation failed.\n");
            break;
        }
    case HashComputeError:
        {
            fprintf (stderr, "cpkg: SHA-256 computation failed.\n");
            break;
        }
    case GzipPocketFile:
        {
            fprintf (stderr, "cpkg: cannot compress the libs/include/manual bundle.\n");
            break;
        }
    case ParseConfigFormat:
        {
            fprintf (stderr, "cpkg: cannot serialise the configuration to JSON.\n");
            break;
        }
    case CreateEndFile:
        {
            fprintf (stderr, "cpkg: cannot create the output .cpl file.\n");
            break;
        }
    case ManualNotExist:
        {
            fprintf (stderr, "cpkg: no manual file matched files.manual.\n");
            break;
        }
    case CreateManualDir:
        {
            fprintf (stderr, "cpkg: cannot create the .cpkg/manual directory.\n");
            break;
        }
    case InvalidPackageName:
        {
            fprintf (stderr, "cpkg: PocketName may only contain [A-Za-z0-9._+-] "
                             "and must not start with '.' or '-'.\n");
            break;
        }

    // ---------------- install 安装阶段 ----------------
    case OpenCPLFile:
        {
            fprintf (stderr, "cpkg: cannot open the .cpl package.\n");
            break;
        }
    case ReadHashError:
        {
            fprintf (stderr, "cpkg: cannot read the embedded SHA-256 digest.\n");
            break;
        }
    case InvalidMagicError:
        {
            fprintf (stderr, "cpkg: invalid magic bytes (not a .cpl package).\n");
            break;
        }
    case ReadJsonSizeError:
        {
            fprintf (stderr, "cpkg: cannot read the configuration block size.\n");
            break;
        }
    case ReadJsonMemoryError:
        {
            fprintf (stderr, "cpkg: cannot read the compressed configuration block.\n");
            break;
        }
    case ReadPocketSizeError:
        {
            fprintf (stderr, "cpkg: cannot read the payload block size.\n");
            break;
        }
    case ReadPocketMemoryError:
        {
            fprintf (stderr, "cpkg: cannot read the compressed payload block.\n");
            break;
        }
    case HashMismatchError:
        {
            fprintf (stderr, "cpkg: package digest mismatch (corrupted or tampered with).\n");
            break;
        }
    case DecompressJsonError:
        {
            fprintf (stderr, "cpkg: cannot decompress the configuration block.\n");
            break;
        }
    case WriteTempConfigError:
        {
            fprintf (stderr, "cpkg: cannot write the temporary configuration.\n");
            break;
        }
    case ParseConfigError:
        {
            fprintf (stderr, "cpkg: cannot parse the embedded configuration (invalid JSON).\n");
            break;
        }
    case DecompressPocketError:
        {
            fprintf (stderr, "cpkg: cannot extract the payload archive.\n");
            break;
        }
    case InstallLibsError:
        {
            fprintf (stderr, "cpkg: cannot install library files.\n");
            break;
        }
    case InstallIncludeError:
        {
            fprintf (stderr, "cpkg: cannot install header files.\n");
            break;
        }
    case CreateManifestError:
        {
            fprintf (stderr, "cpkg: cannot write the installation manifest.\n");
            break;
        }
    case CreateTempDirError:
        {
            fprintf (stderr, "cpkg: cannot create the temporary directory.\n");
            break;
        }
    case ReadRecordInformationError:
        {
            fprintf (stderr, "cpkg: cannot read the installation manifest.\n");
            break;
        }
    case InstallManualsError:
        {
            fprintf (stderr, "cpkg: cannot install manual files.\n");
            break;
        }
    case PermissionError:
        {
            fprintf (stderr, "cpkg: this operation writes to system directories; "
                             "run it as root (sudo).\n");
            break;
        }

    // ---------------- remove 卸载阶段 ----------------
    case RemoveFilesError:
        {
            fprintf (stderr, "cpkg: one or more files could not be removed.\n");
            break;
        }

    // ---------------- list 列表阶段 ----------------
    case OpenWorkDirError:
        {
            fprintf (stderr, "cpkg: cannot open the manifest directory %s.\n", WORK_DIR);
            break;
        }

    // ---------------- manual 手册阶段 ----------------
    case NoTranslationManual:
        {
            fprintf (stderr, "cpkg: no manual is installed for this package.\n");
            break;
        }
    case CantOpenManual:
        {
            fprintf (stderr, "cpkg: cannot open the manual file.\n");
            break;
        }

    default:
        {
            fprintf (stderr, "cpkg: unknown error code %d.\n", error_code);
            break;
        }
    }
}
