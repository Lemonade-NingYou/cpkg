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

/* glob (3) 与 strdup (3) 属于 POSIX 扩展；这里显式声明特性宏，
 * 使代码在 CMakeLists.txt 使用的严格 -std=c99 下依然合法。 */
#define _XOPEN_SOURCE 700

#include <dirent.h>
#include <glob.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "openapi.h"
#include "outerror.h"
#include "utils.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define CPKG_DIR ".cpkg"
#define CONFIG_FILE "./config.txt"
#define OUT_NAME_SIZE 512

/* 把 `patterns` 匹配到的文件全部复制到 `destination`。
 * 单个模式未匹配只给警告；若所有模式都没匹配到，则返回 `pattern_error`。
 * 成功返回 0。 */
static int
CopyMatches (const char **patterns, int count, const char *destination, int pattern_error)
{
    int matched = 0;
    int i;

    for (i = 0; i < count; i++)
    {
        const char *pattern = patterns[i];
        glob_t matches;
        size_t j;
        int glob_result;

        if (pattern == NULL || pattern[0] == '\0')
            continue;

        memset (&matches, 0, sizeof (matches));
        glob_result = glob (pattern, 0, NULL, &matches);

        if (glob_result == GLOB_NOMATCH)
        {
            fprintf (stderr, "cpkg: warning: pattern '%s' matched no file.\n", pattern);
            globfree (&matches);
            continue;
        }
        if (glob_result != 0)
        {
            fprintf (stderr, "cpkg: cannot expand pattern '%s'.\n", pattern);
            globfree (&matches);
            return pattern_error;
        }

        for (j = 0; j < matches.gl_pathc; j++)
        {
            if (copy_path_incremental (matches.gl_pathv[j], destination) != 0)
            {
                fprintf (stderr, "cpkg: cannot copy %s to %s.\n", matches.gl_pathv[j], destination);
                globfree (&matches);
                return pattern_error;
            }
            matched++;
        }
        globfree (&matches);
    }

    if (count > 0 && matched == 0)
    {
        fprintf (stderr, "cpkg: none of the patterns for %s matched a file.\n", destination);
        return pattern_error;
    }

    return Successful;
}

/* 目录 `path` 尚不存在时创建它。 */
static bool
EnsureDirectory (const char *path)
{
    if (is_dir (path))
        return true;

    return mkdir (path, 0755) == 0;
}

/* 删除上一次的暂存目录，避免残留文件（例如已从 config.txt 中删掉的库）
 * 被再次打进新包。 */
static int
ResetStagingDir (void)
{
    struct stat st;

    if (lstat (CPKG_DIR, &st) != 0)
        return 0;

    if (S_ISLNK (st.st_mode))
    {
        fprintf (stderr,
                 "cpkg: %s is a symbolic link; refusing to package files "
                 "that are not part of the project.\n",
                 CPKG_DIR);
        return -1;
    }

    if (!S_ISDIR (st.st_mode))
    {
        fprintf (stderr, "cpkg: %s exists and is not a directory.\n", CPKG_DIR);
        return -1;
    }

    return remove_directory (CPKG_DIR);
}

/* 创建 .cpkg/libs、.cpkg/include、.cpkg/manual 三个目录。 */
static int
CreateStagingDirs (void)
{
    if (!EnsureDirectory (CPKG_DIR))
        return CreateCpkgDir;
    if (!EnsureDirectory (CPKG_DIR "/libs"))
        return CreateLibsDir;
    if (!EnsureDirectory (CPKG_DIR "/include"))
        return CreateIncludeDir;
    if (!EnsureDirectory (CPKG_DIR "/manual"))
        return CreateManualDir;

    return Successful;
}

/* 把 config.txt 引用的文件全部暂存到 .cpkg/ 下。 */
static int
StageFiles (const Config *config)
{
    int result;

    printf ("copying library files... ");
    fflush (stdout);
    result = CopyMatches ((const char **) config->lib_patterns, config->lib_count, CPKG_DIR "/libs",
                          LibNotExist);
    if (result != Successful)
        return result;
    printf ("done.\n");

    printf ("copying include files... ");
    fflush (stdout);
    result = CopyMatches ((const char **) config->include_patterns, config->include_count,
                          CPKG_DIR "/include", IncludeNotExist);
    if (result != Successful)
        return result;
    printf ("done.\n");

    printf ("copying manual files... ");
    fflush (stdout);
    result = CopyMatches ((const char **) config->manual_patterns, config->manual_count,
                          CPKG_DIR "/manual", ManualNotExist);
    if (result != Successful)
        return result;
    printf ("done.\n");

    return Successful;
}

/* 根据内存中的配置写出 .cpkg/config.json。 */
static int
WriteJsonConfig (const Config *config)
{
    FILE *fp = NULL;
    char *json = NULL;

    json = ChangeStructToJson (config);
    if (json == NULL)
        return ParseConfigFormat;

    fp = fopen (CPKG_DIR "/config.json", "wb");
    if (fp == NULL)
    {
        free (json);
        return CreateConfigJsonFile;
    }

    if (fputs (json, fp) == EOF || fflush (fp) != 0)
    {
        fclose (fp);
        free (json);
        return CreateConfigJsonFile;
    }

    free (json);
    if (fclose (fp) != 0)
        return CreateConfigJsonFile;

    return Successful;
}

/* 组装位于魔术字之后、参与哈希与存储的字节流：
     <json_size:u32> <json_gzip> <pocket_size:u32> <pocket_gzip> */
static unsigned char *
AssembleDataBlock (const unsigned char *json, size_t json_size, const unsigned char *pocket,
                   size_t pocket_size)
{
    cpl_size_t json_field = (cpl_size_t) json_size;
    cpl_size_t pocket_field = (cpl_size_t) pocket_size;
    size_t total = sizeof (cpl_size_t) + json_size + sizeof (cpl_size_t) + pocket_size;
    unsigned char *block = malloc (total);

    if (block == NULL)
        return NULL;

    memcpy (block, &json_field, sizeof (json_field));
    memcpy (block + sizeof (json_field), json, json_size);
    memcpy (block + sizeof (json_field) + json_size, &pocket_field, sizeof (pocket_field));
    memcpy (block + sizeof (json_field) + json_size + sizeof (pocket_field), pocket, pocket_size);

    return block;
}

/* 把魔术字 + 摘要 + 数据块写入 `file_name`。 */
static int
WritePackageFile (const char *file_name, const unsigned char *digest, unsigned int digest_len,
                  const unsigned char *data, size_t size)
{
    FILE *fp = NULL;
    int result = Successful;

    fp = fopen (file_name, "wb");
    if (fp == NULL)
        return CreateEndFile;

    if (fwrite (MAGIC, 1, MAGIC_LEN, fp) != MAGIC_LEN ||
        fwrite (digest, 1, digest_len, fp) != digest_len || fwrite (data, 1, size, fp) != size)
        result = CreateEndFile;

    if (fclose (fp) != 0)
        result = CreateEndFile;

    return result;
}

int
CPKG_build (char *build_path)
{
    char origin[PATH_MAX];
    char out_file[OUT_NAME_SIZE];
    Config *config = NULL;
    unsigned char *json_gzip = NULL;
    unsigned char *pocket_gzip = NULL;
    unsigned char *data_block = NULL;
    unsigned char digest[SHA256_LEN];
    unsigned int digest_len = 0;
    size_t json_size = 0;
    size_t pocket_size = 0;
    size_t data_size;
    int result = Successful;

    if (build_path == NULL || build_path[0] == '\0')
        return ChangeDir;

    // 记住调用者的当前目录：无论成功失败，进程最后都要回到这里。
    if (getcwd (origin, sizeof (origin)) == NULL)
        return ChangeDir;
    if (chdir (build_path) != 0)
    {
        fprintf (stderr, "cpkg: cannot enter %s.\n", build_path);
        return ChangeDir;
    }

    printf ("reading config.txt... ");
    config = ReadConfig (CONFIG_FILE);
    if (config == NULL)
    {
        result = ReadConfigFile;
        goto out;
    }
    printf ("done.\n");

    if (!IsSafePackageName (config->pocket_name))
    {
        fprintf (stderr, "cpkg: invalid PocketName '%s'.\n", config->pocket_name);
        result = InvalidPackageName;
        goto out;
    }

    printf ("preparing %s... ", CPKG_DIR);
    if (ResetStagingDir () != 0 || CreateStagingDirs () != Successful)
    {
        result = CreateCpkgDir;
        goto out;
    }
    printf ("done.\n");

    result = StageFiles (config);
    if (result != Successful)
        goto out;

    result = WriteJsonConfig (config);
    if (result != Successful)
        goto out;

    printf ("compressing configuration... ");
    json_gzip = GzipToMemory (CPKG_DIR "/config.json", &json_size);
    if (json_gzip == NULL || json_size == 0 || json_size > UINT32_MAX)
    {
        result = GzipConfigFile;
        goto out;
    }
    printf ("done.\n");

    printf ("compressing payload... ");
    pocket_gzip =
        GzipToMemoryDir (CPKG_DIR "/libs", CPKG_DIR "/include", CPKG_DIR "/manual", &pocket_size);
    if (pocket_gzip == NULL || pocket_size == 0 || pocket_size > UINT32_MAX)
    {
        result = GzipPocketFile;
        goto out;
    }
    printf ("done.\n");

    data_block = AssembleDataBlock (json_gzip, json_size, pocket_gzip, pocket_size);
    if (data_block == NULL)
    {
        result = MemoryAllocError;
        goto out;
    }
    data_size = sizeof (cpl_size_t) + json_size + sizeof (cpl_size_t) + pocket_size;

    printf ("calculating SHA-256 digest... ");
    if (ComputeSha256 (data_block, data_size, digest, &digest_len) != 0 || digest_len != SHA256_LEN)
    {
        result = HashComputeError;
        goto out;
    }
    printf ("done.\nSHA-256: ");
    for (unsigned int i = 0; i < digest_len; i++)
        printf ("%02x", digest[i]);
    printf ("\n");

    if (snprintf (out_file, sizeof (out_file), "%s-%s.cpl", config->pocket_name, config->version) >=
        (int) sizeof (out_file))
    {
        result = InvalidPackageName;
        goto out;
    }

    result = WritePackageFile (out_file, digest, digest_len, data_block, data_size);
    if (result != Successful)
        goto out;

    printf ("Package built successfully: %s\n", out_file);

out:
    free (data_block);
    free (pocket_gzip);
    free (json_gzip);
    FreeConfig (config);

    // 即使失败也回到调用目录。
    if (chdir (origin) != 0)
        fprintf (stderr, "cpkg: cannot return to %s.\n", origin);

    return result;
}
