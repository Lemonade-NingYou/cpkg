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
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "openapi.h"
#include "outerror.h"
#include "utils.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define MANIFEST_SUFFIX ".json"
#define MANIFEST_SUFFIX_LEN 5
#define AUTHORS_BUFFER_LEN 1024

/* 返回 JSON 字符串成员的可打印值，缺失时返回 "N/A"。 */
static const char *
JsonString (const cJSON *root, const char *key)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive (root, key);

    if (cJSON_IsString (item) && item->valuestring != NULL && item->valuestring[0] != '\0')
        return item->valuestring;

    return "N/A";
}

/* 把 authors 数组拼成以逗号分隔的单行文本。 */
static void
FormatAuthors (const cJSON *root, char *out, size_t out_size)
{
    const cJSON *authors = cJSON_GetObjectItemCaseSensitive (root, "authors");
    const cJSON *item = NULL;
    size_t used = 0;

    out[0] = '\0';
    if (!cJSON_IsArray (authors))
        return;

    cJSON_ArrayForEach (item, authors)
    {
        int written;

        if (!cJSON_IsString (item) || item->valuestring == NULL)
            continue;

        written =
            snprintf (out + used, out_size - used, "%s%s", used > 0 ? ", " : "", item->valuestring);
        if (written < 0 || (size_t) written >= out_size - used)
        {
            out[out_size - 1] = '\0'; // Truncated: keep the string terminated.
            return;
        }
        used += (size_t) written;
    }
}

/* 把整个清单文件读入以 NUL 结尾的缓冲区。 */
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

/* 打印单个清单。出错只给警告、绝不中断列表输出，
 * 这样某个文件损坏也不会导致其它包无法显示。 */
static void
PrintManifest (const char *file_path)
{
    char *content = NULL;
    cJSON *root = NULL;
    char authors[AUTHORS_BUFFER_LEN];

    content = ReadWholeFile (file_path);
    if (content == NULL)
    {
        fprintf (stderr, "cpkg: warning: cannot read %s: %s\n", file_path, strerror (errno));
        return;
    }

    root = cJSON_Parse (content);
    free (content);
    if (root == NULL)
    {
        fprintf (stderr, "cpkg: warning: invalid JSON in %s\n", file_path);
        return;
    }

    FormatAuthors (root, authors, sizeof (authors));

    printf ("Package: %s\n", JsonString (root, "PocketName"));
    printf ("  Version: %s\n", JsonString (root, "version"));
    printf ("  Authors: %s\n", authors[0] != '\0' ? authors : "None");
    printf ("  License: %s\n", JsonString (root, "license"));
    printf ("  Description: %s\n", JsonString (root, "description"));
    printf ("  Homepage: %s\n", JsonString (root, "homepage"));
    printf ("  Repository: %s\n", JsonString (root, "repository"));
    printf ("----------------------------------------\n");

    cJSON_Delete (root);
}

int
CPKG_list (void)
{
    DIR *dir = NULL;
    struct dirent *entry = NULL;
    int found = 0;

    dir = opendir (WORK_DIR);
    if (dir == NULL)
    {
        if (errno == ENOENT)
        {
            printf ("No installed packages found.\n");
            return Successful;
        }
        fprintf (stderr, "cpkg: cannot open %s: %s\n", WORK_DIR, strerror (errno));
        return OpenWorkDirError;
    }

    while ((entry = readdir (dir)) != NULL)
    {
        const char *name = entry->d_name;
        size_t len = strlen (name);
        char file_path[PATH_MAX];

        if (len <= MANIFEST_SUFFIX_LEN ||
            strcmp (name + len - MANIFEST_SUFFIX_LEN, MANIFEST_SUFFIX) != 0)
            continue;

        if (snprintf (file_path, sizeof (file_path), "%s/%s", WORK_DIR, name) >=
            (int) sizeof (file_path))
        {
            fprintf (stderr, "cpkg: warning: manifest path too long: %s\n", name);
            continue;
        }

        if (found == 0)
            printf ("Installed packages:\n");

        PrintManifest (file_path);
        found++;
    }

    closedir (dir);

    if (found == 0)
        printf ("No installed packages found.\n");

    return Successful;
}
