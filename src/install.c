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

/* strndup (3) 是 POSIX 扩展，严格 -std=c99 下不可见，需要显式声明。 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "openapi.h"
#include "outerror.h"
#include "utils.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

// 单个压缩块的长度上限，防止恶意包在校验摘要之前就耗尽内存。
#define MAX_BLOCK_SIZE (1024u * 1024u * 1024u)

static const char *const g_lib_dsts[] = { "/usr/lib/x86_64-linux-gnu", NULL };
static const char *const g_include_dsts[] = { "/usr/include/x86_64-linux-gnu", "/usr/include",
                                              NULL };

// 读取 .cpl 格式中 4 字节小端长度字段。
static int
ReadSizeField (FILE *stream, cpl_size_t *value)
{
    unsigned char raw[sizeof (cpl_size_t)];

    if (fread (raw, 1, sizeof (raw), stream) != sizeof (raw))
        return -1;

    memcpy (value, raw, sizeof (raw));

    if (*value == 0 || *value > MAX_BLOCK_SIZE)
        return -1;

    return 0;
}

// 读取 `size` 字节到新分配的缓冲区。
static unsigned char *
ReadBlock (FILE *stream, size_t size)
{
    unsigned char *buffer = malloc (size);

    if (buffer == NULL)
        return NULL;

    if (fread (buffer, 1, size, stream) != size)
    {
        free (buffer);
        return NULL;
    }

    return buffer;
}

// 读取并校验 4 字节魔术字。
static int
ReadMagic (FILE *stream)
{
    return VerifyMagic (stream);
}

// 重建 CPKG_build () 参与哈希的字节流并校验它。
static bool
VerifyPackageDigest (const unsigned char *expected, FILE *stream, const unsigned char *json_gzip,
                     size_t json_size, const unsigned char *pocket_gzip, size_t pocket_size)
{
    cpl_size_t json_field = (cpl_size_t) json_size;
    cpl_size_t pocket_field = (cpl_size_t) pocket_size;
    size_t total = sizeof (cpl_size_t) + json_size + sizeof (cpl_size_t) + pocket_size;
    unsigned char *block = malloc (total);
    bool ok;

    (void) stream;

    if (block == NULL)
        return false;

    memcpy (block, &json_field, sizeof (json_field));
    memcpy (block + sizeof (json_field), json_gzip, json_size);
    memcpy (block + sizeof (json_field) + json_size, &pocket_field, sizeof (pocket_field));
    memcpy (block + sizeof (json_field) + json_size + sizeof (pocket_field), pocket_gzip,
            pocket_size);

    ok = VerifyHash (expected, block, total);
    free (block);

    return ok;
}

// 解压配置块并把它解析成 C 字符串。
static Config *
LoadConfig (const unsigned char *json_gzip, size_t json_size)
{
    unsigned char *json_data = NULL;
    size_t json_text_len = 0;
    Config *config = NULL;

    json_data = DecompressGzipToMemory (json_gzip, json_size, &json_text_len);
    if (json_data == NULL)
        return NULL;

    config = ParseConfigFromJson ((const char *) json_data);
    free (json_data);

    return config;
}

// 在 TEMP_PATH 下创建一个干净的解压目录。
static int
PrepareTempDirectory (char *out, size_t out_size)
{
    if (remove_directory (TEMP_PATH) != 0 && errno != ENOENT)
        fprintf (stderr, "cpkg: warning: cannot clear %s.\n", TEMP_PATH);

    if (mkdir (TEMP_PATH, 0755) != 0 && errno != EEXIST)
        return CreateTempDirError;

    if (snprintf (out, out_size, "%s/pocket", TEMP_PATH) >= (int) out_size)
        return CreateTempDirError;

    return Successful;
}

// 把一个暂存目录安装到给定的目标目录。
static int
InstallDirectory (const char *staged, const char *const *destinations, int count,
                  InstallList *installed, int error_code)
{
    if (!is_dir (staged))
        return Successful;

    if (install_dir_to_multi (staged, destinations, count, installed) != 0)
        return error_code;

    return Successful;
}

// 把 `pocket_root` 中已解压的 libs/include/manual 安装到系统目录。
static int
InstallPayload (const char *pocket_root, const Config *config, InstallList *installed)
{
    char path[PATH_MAX];
    char manual_base[PATH_MAX];
    const char *manual_dsts[2];
    int result;

    if (snprintf (path, sizeof (path), "%s/libs", pocket_root) >= (int) sizeof (path) ||
        snprintf (manual_base, sizeof (manual_base), "%s%s", MANUAL_PATH, config->pocket_name) >=
            (int) sizeof (manual_base))
        return CreateTempDirError;

    printf ("Installing files to system directories...\n");

    printf ("  libraries -> %s\n", g_lib_dsts[0]);
    result = InstallDirectory (path, g_lib_dsts, 1, installed, InstallLibsError);
    if (result != Successful)
        return result;

    if (snprintf (path, sizeof (path), "%s/include", pocket_root) >= (int) sizeof (path))
        return CreateTempDirError;

    printf ("  headers   -> %s, %s\n", g_include_dsts[0], g_include_dsts[1]);
    result = InstallDirectory (path, g_include_dsts, 2, installed, InstallIncludeError);
    if (result != Successful)
        return result;

    if (snprintf (path, sizeof (path), "%s/manual", pocket_root) >= (int) sizeof (path))
        return CreateTempDirError;

    manual_dsts[0] = manual_base;
    manual_dsts[1] = NULL;

    printf ("  manuals   -> %s\n", manual_base);
    return InstallDirectory (path, manual_dsts, 1, installed, InstallManualsError);
}

// 写出 CPKG_remove () 后续依赖的安装清单。
static int
WriteManifest (const Config *config, const InstallList *installed)
{
    char manifest_path[PATH_MAX];
    FILE *fp = NULL;
    int result = Successful;
    int i;

    if (snprintf (manifest_path, sizeof (manifest_path), "%s/%s.json", WORK_DIR,
                  config->pocket_name) >= (int) sizeof (manifest_path))
        return CreateManifestError;

    fp = fopen (manifest_path, "wb");
    if (fp == NULL)
    {
        fprintf (stderr, "cpkg: cannot create manifest %s: %s\n", manifest_path, strerror (errno));
        return CreateManifestError;
    }

    fprintf (fp, "{\n  \"PocketName\": ");
    fprint_json_string (fp, config->pocket_name);
    fprintf (fp, ",\n  \"version\": ");
    fprint_json_string (fp, config->version);
    fprintf (fp, ",\n  \"authors\": [\n");
    for (i = 0; i < config->author_count; i++)
    {
        fprintf (fp, "    ");
        fprint_json_string (fp, config->authors[i]);
        fprintf (fp, i + 1 < config->author_count ? ",\n" : "\n");
    }
    fprintf (fp, "  ],\n  \"license\": ");
    fprint_json_string (fp, config->license);
    fprintf (fp, ",\n  \"description\": ");
    fprint_json_string (fp, config->description);
    fprintf (fp, ",\n  \"homepage\": ");
    fprint_json_string (fp, config->homepage);
    fprintf (fp, ",\n  \"repository\": ");
    fprint_json_string (fp, config->repository);
    fprintf (fp, ",\n  \"installed_files\": [\n");
    for (i = 0; i < installed->count; i++)
    {
        fprintf (fp, "    ");
        fprint_json_string (fp, installed->paths[i]);
        fprintf (fp, i + 1 < installed->count ? ",\n" : "\n");
    }
    fprintf (fp, "  ]\n}\n");

    if (ferror (fp) || fflush (fp) != 0)
    {
        fprintf (stderr, "cpkg: cannot write manifest %s: %s\n", manifest_path, strerror (errno));
        result = CreateManifestError;
    }

    if (fclose (fp) != 0 && result == Successful)
        result = CreateManifestError;

    if (result == Successful)
        printf ("  Manifest saved to %s\n", manifest_path);

    return result;
}

int
CPKG_install (char *install_path)
{
    FILE *package = NULL;
    unsigned char expected_hash[SHA256_LEN];
    unsigned char *json_gzip = NULL;
    unsigned char *pocket_gzip = NULL;
    Config *config = NULL;
    InstallList installed;
    char pocket_root[PATH_MAX];
    cpl_size_t json_size = 0;
    cpl_size_t pocket_size = 0;
    int result = Successful;

    if (install_path == NULL || install_path[0] == '\0')
        return OpenCPLFile;

    if (geteuid () != 0)
        return PermissionError;

    if (!is_dir (WORK_DIR))
        InitCpkg ();

    GetLock ();

    package = fopen (install_path, "rb");
    if (package == NULL)
    {
        result = OpenCPLFile;
        goto out;
    }

    result = ReadMagic (package);
    if (result != Successful)
        goto out;

    if (fread (expected_hash, 1, SHA256_LEN, package) != SHA256_LEN)
    {
        result = ReadHashError;
        goto out;
    }

    if (ReadSizeField (package, &json_size) != 0)
    {
        result = ReadJsonSizeError;
        goto out;
    }
    json_gzip = ReadBlock (package, json_size);
    if (json_gzip == NULL)
    {
        result = ReadJsonMemoryError;
        goto out;
    }

    if (ReadSizeField (package, &pocket_size) != 0)
    {
        result = ReadPocketSizeError;
        goto out;
    }
    pocket_gzip = ReadBlock (package, pocket_size);
    if (pocket_gzip == NULL)
    {
        result = ReadPocketMemoryError;
        goto out;
    }

    if (!VerifyPackageDigest (expected_hash, package, json_gzip, json_size, pocket_gzip,
                              pocket_size))
    {
        result = HashMismatchError;
        goto out;
    }

    config = LoadConfig (json_gzip, json_size);
    if (config == NULL)
    {
        result = ParseConfigError;
        goto out;
    }

    if (!IsSafePackageName (config->pocket_name))
    {
        result = InvalidPackageName;
        goto out;
    }

    result = PrepareTempDirectory (pocket_root, sizeof (pocket_root));
    if (result != Successful)
        goto out;

    if (DecompressPocketToDir (pocket_gzip, pocket_size, pocket_root) != 0)
    {
        result = DecompressPocketError;
        goto out;
    }

    install_list_init (&installed);
    result = InstallPayload (pocket_root, config, &installed);
    if (result == Successful)
        result = WriteManifest (config, &installed);
    install_list_free (&installed);

out:
    free (pocket_gzip);
    free (json_gzip);
    FreeConfig (config);
    if (package != NULL)
        fclose (package);

    printf ("Cleaning up temporary files...\n");
    remove_directory (TEMP_PATH);

    ReleaseLock ();

    if (result == Successful)
        printf ("Package installed successfully.\n");

    return result;
}
