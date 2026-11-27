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
#include <cjson/cJSON.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "openapi.h"
#include "outerror.h"
#include "utils.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* 只允许删除这些前缀之下的文件，
 * 避免被篡改的清单用来删除任意系统文件。 */
static const char *const g_allowed_prefixes[] = { "/usr/lib/", "/usr/include/", MANUAL_PATH, NULL };

/* 当 `path` 为绝对路径、不含路径穿越成分且以允许的前缀开头时返回 true。 */
static bool
IsSafeToUnlink (const char *path)
{
    size_t i;

    if (path == NULL || path[0] != '/')
        return false;
    if (strstr (path, "/../") != NULL)
        return false;

    for (i = 0; g_allowed_prefixes[i] != NULL; i++)
    {
        size_t prefix_len = strlen (g_allowed_prefixes[i]);

        if (strncmp (path, g_allowed_prefixes[i], prefix_len) == 0)
            return true;
    }

    return false;
}

/* 把整个文件读入以 NUL 结尾的堆缓冲区。 */
static char *
ReadWholeFile (const char *path)
{
    FILE *fp = NULL;
    char *buffer = NULL;
    long size;

    fp = fopen (path, "rb");
    if (fp == NULL)
        return NULL;

    if (fseek (fp, 0, SEEK_END) != 0 || (size = ftell (fp)) <= 0 || fseek (fp, 0, SEEK_SET) != 0)
        goto out;

    buffer = malloc ((size_t) size + 1);
    if (buffer == NULL)
        goto out;

    buffer[fread (buffer, 1, (size_t) size, fp)] = '\0';

out:
    fclose (fp);
    return buffer;
}

/* 删除 `files` 中的每个条目，返回失败个数。 */
static int
UnlinkInstalledFiles (const cJSON *files)
{
    const cJSON *item = NULL;
    int failures = 0;

    cJSON_ArrayForEach (item, files)
    {
        const char *file_path = NULL;

        if (!cJSON_IsString (item) || item->valuestring == NULL)
            continue;

        file_path = item->valuestring;
        if (!IsSafeToUnlink (file_path))
        {
            fprintf (stderr, "cpkg: warning: refusing to delete unsafe path %s\n", file_path);
            failures++;
            continue;
        }

        if (unlink (file_path) != 0)
        {
            fprintf (stderr, "cpkg: warning: cannot delete %s: %s\n", file_path, strerror (errno));
            failures++;
        }
    }

    return failures;
}

// 删除该包的手册目录；此处预期该目录已经为空。
static void
RemoveManualDirectory (const char *pocket_name)
{
    char manual_dir[PATH_MAX];

    if (snprintf (manual_dir, sizeof (manual_dir), "%s%s", MANUAL_PATH, pocket_name) >=
        (int) sizeof (manual_dir))
        return;

    if (rmdir (manual_dir) != 0 && errno != ENOENT && errno != ENOTEMPTY && errno != EEXIST)
        fprintf (stderr, "cpkg: warning: cannot remove %s: %s\n", manual_dir, strerror (errno));
}

int
CPKG_remove (char *pocket_name)
{
    char manifest_path[PATH_MAX];
    char *json_text = NULL;
    cJSON *root = NULL;
    const cJSON *files = NULL;
    int failures = 0;

    if (!IsSafePackageName (pocket_name))
        return InvalidPackageName;

    if (snprintf (manifest_path, sizeof (manifest_path), "%s/%s.json", WORK_DIR, pocket_name) >=
        (int) sizeof (manifest_path))
        return ReadRecordInformationError;

    GetLock ();

    json_text = ReadWholeFile (manifest_path);
    if (json_text == NULL)
    {
        ReleaseLock ();
        return ReadRecordInformationError;
    }

    root = cJSON_Parse (json_text);
    free (json_text);
    if (root == NULL)
    {
        ReleaseLock ();
        return ParseConfigError;
    }

    files = cJSON_GetObjectItemCaseSensitive (root, "installed_files");
    if (!cJSON_IsArray (files))
    {
        cJSON_Delete (root);
        ReleaseLock ();
        return ParseConfigError;
    }

    failures += UnlinkInstalledFiles (files);
    cJSON_Delete (root);

    RemoveManualDirectory (pocket_name);

    if (remove (manifest_path) != 0)
    {
        fprintf (stderr, "cpkg: warning: cannot remove manifest %s: %s\n", manifest_path,
                 strerror (errno));
        failures++;
    }

    ReleaseLock ();

    if (failures > 0)
    {
        fprintf (stderr, "cpkg: package removed with %d error(s).\n", failures);
        return RemoveFilesError;
    }

    printf ("Package %s removed successfully.\n", pocket_name);
    return Successful;
}
