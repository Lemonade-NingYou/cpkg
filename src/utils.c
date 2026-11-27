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

// 下文用到的 POSIX/GNU 扩展：strdup (3)、strndup (3)、open_memstream (3)、
// nftw (3)、dirname (3)、fchmod (2)、fcntl (2) 记录锁。
#define _XOPEN_SOURCE 700
#define _GNU_SOURCE

#include <archive.h>
#include <archive_entry.h>
#include <cjson/cJSON.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <glob.h>
#include <libgen.h>
#include <limits.h>
#include <openssl/evp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <yaml.h>

#include "utils.h"
#include "outerror.h"

// ---------------- 模块状态 ----------------

static int g_lock_fd = -1;

// 下列 nftw (3) 回调所使用的上下文。
static uint64_t g_dir_size_total;
static const char *const *g_dst_bases;
static int g_dst_count;
static InstallList *g_install_list;
static const char *g_src_dir;

// ---------------- 小型工具 ----------------

static void
FreeStringArray (char **array, int count)
{
    int i;

    if (array == NULL)
        return;

    for (i = 0; i < count; i++)
        free (array[i]);
    free (array);
}

static void
SafeStrcpy (char *dest, const char *src, size_t dest_size)
{
    if (dest == NULL || src == NULL || dest_size == 0)
        return;

    strncpy (dest, src, dest_size - 1);
    dest[dest_size - 1] = '\0';
}

/* 递归创建目录，等价于 `mkdir -p`。成功返回 0。 */
static int
MakeDirs (const char *path)
{
    char buffer[PATH_MAX];
    size_t len;
    char *cursor;

    if (path == NULL || path[0] == '\0')
        return -1;

    len = strlen (path);
    if (len >= sizeof (buffer))
        return -1;
    memcpy (buffer, path, len + 1);

    while (len > 1 && buffer[len - 1] == '/')
        buffer[--len] = '\0';

    for (cursor = buffer + 1; *cursor != '\0'; cursor++)
    {
        if (*cursor != '/')
            continue;

        *cursor = '\0';
        if (mkdir (buffer, 0755) != 0 && errno != EEXIST)
            return -1;
        *cursor = '/';
    }

    if (mkdir (buffer, 0755) != 0 && errno != EEXIST)
        return -1;

    return 0;
}

/* 创建 `path` 的父目录（不创建 `path` 自身）。 */
static int
MakeParentDirs (const char *path)
{
    char buffer[PATH_MAX];
    char *slash = NULL;

    if (path == NULL || strlen (path) >= sizeof (buffer))
        return -1;

    strcpy (buffer, path);
    slash = strrchr (buffer, '/');
    if (slash == NULL || slash == buffer)
        return 0;

    *slash = '\0';
    return MakeDirs (buffer);
}

// ---------------- YAML 辅助 ----------------

static const char *
ScalarValue (yaml_node_t *node)
{
    if (node == NULL || node->type != YAML_SCALAR_NODE)
        return NULL;

    return (const char *) node->data.scalar.value;
}

/* 把 YAML 标量复制到 `dest`；当 `node` 不是标量时保持 `dest` 不变。 */
static void
CopyScalar (yaml_node_t *node, char *dest, size_t dest_size)
{
    const char *value = ScalarValue (node);

    if (value != NULL)
        SafeStrcpy (dest, value, dest_size);
}

/* 把 YAML 标量序列转换为以 NULL 结尾的字符串数组。 */
static char **
ParseSequence (yaml_document_t *document, yaml_node_t *sequence, int *out_count)
{
    char **array = NULL;
    yaml_node_item_t *item;
    int count;
    int index;

    *out_count = 0;
    if (sequence == NULL || sequence->type != YAML_SEQUENCE_NODE)
        return NULL;

    count = (int) (sequence->data.sequence.items.top - sequence->data.sequence.items.start);
    if (count <= 0)
        return NULL;

    array = malloc (sizeof (char *) * (size_t) count);
    if (array == NULL)
        return NULL;

    index = 0;
    for (item = sequence->data.sequence.items.start; item < sequence->data.sequence.items.top;
         item++, index++)
    {
        yaml_node_t *element = yaml_document_get_node (document, *item);
        const char *value = "";

        if (element != NULL && element->type == YAML_SCALAR_NODE)
            value = (const char *) element->data.scalar.value;

        array[index] = strdup (value);
        if (array[index] == NULL)
        {
            FreeStringArray (array, index);
            return NULL;
        }
    }

    *out_count = count;
    return array;
}

static bool
ParseBool (const char *text)
{
    if (text == NULL)
        return false;

    return strcmp (text, "true") == 0 || strcmp (text, "yes") == 0 || strcmp (text, "on") == 0 ||
           strcmp (text, "1") == 0;
}

/* 把 YAML 映射中的标量成员复制进 `config`。 */
static void
ReadScalarFields (yaml_document_t *document, yaml_node_t *root, Config *config)
{
    yaml_node_pair_t *pair;

    for (pair = root->data.mapping.pairs.start; pair < root->data.mapping.pairs.top; pair++)
    {
        yaml_node_t *key_node = yaml_document_get_node (document, pair->key);
        yaml_node_t *value_node = yaml_document_get_node (document, pair->value);
        const char *key;
        const char *value;

        if (key_node == NULL || value_node == NULL || key_node->type != YAML_SCALAR_NODE)
            continue;

        key = (const char *) key_node->data.scalar.value;
        value = ScalarValue (value_node);

        if (strcmp (key, "PocketName") == 0)
            CopyScalar (value_node, config->pocket_name, sizeof (config->pocket_name));
        else if (strcmp (key, "version") == 0)
            CopyScalar (value_node, config->version, sizeof (config->version));
        else if (strcmp (key, "license") == 0)
            CopyScalar (value_node, config->license, sizeof (config->license));
        else if (strcmp (key, "description") == 0)
            CopyScalar (value_node, config->description, sizeof (config->description));
        else if (strcmp (key, "homepage") == 0)
            CopyScalar (value_node, config->homepage, sizeof (config->homepage));
        else if (strcmp (key, "repository") == 0)
            CopyScalar (value_node, config->repository, sizeof (config->repository));
        else if (strcmp (key, "authors") == 0)
            config->authors = ParseSequence (document, value_node, &config->author_count);
        else if (strcmp (key, "strict") == 0)
            config->strict = ParseBool (value);
        else if (strcmp (key, "flatten") == 0)
            config->flatten = ParseBool (value);
        else if (strcmp (key, "ignore_hidden") == 0)
            config->ignore_hidden = ParseBool (value);
        else if (strcmp (key, "follow_symlinks") == 0)
            config->follow_symlinks = ParseBool (value);
    }
}

/* 把 `files:` 的各个键映射到 `config` 中对应的模式数组。 */
static void
ReadFilePatterns (yaml_document_t *document, yaml_node_t *mapping, Config *config)
{
    yaml_node_pair_t *entry;

    if (mapping == NULL || mapping->type != YAML_MAPPING_NODE)
        return;

    for (entry = mapping->data.mapping.pairs.start; entry < mapping->data.mapping.pairs.top;
         entry++)
    {
        yaml_node_t *name_node = yaml_document_get_node (document, entry->key);
        yaml_node_t *list_node = yaml_document_get_node (document, entry->value);
        const char *name;

        if (name_node == NULL || name_node->type != YAML_SCALAR_NODE)
            continue;

        name = (const char *) name_node->data.scalar.value;

        if (strcmp (name, "include") == 0)
            config->include_patterns = ParseSequence (document, list_node, &config->include_count);
        else if (strcmp (name, "libs") == 0)
            config->lib_patterns = ParseSequence (document, list_node, &config->lib_count);
        else if (strcmp (name, "manual") == 0)
            config->manual_patterns = ParseSequence (document, list_node, &config->manual_count);
        else if (strcmp (name, "exclude") == 0)
            config->exclude_patterns = ParseSequence (document, list_node, &config->exclude_count);
        else if (strcmp (name, "special") == 0)
            config->special_files = ParseSequence (document, list_node, &config->special_count);
    }
}

/* 把 `default_dirs:` 的各个键映射到目标目录名。 */
static void
ReadDefaultDirs (yaml_document_t *document, yaml_node_t *mapping, Config *config)
{
    yaml_node_pair_t *entry;

    if (mapping == NULL || mapping->type != YAML_MAPPING_NODE)
        return;

    for (entry = mapping->data.mapping.pairs.start; entry < mapping->data.mapping.pairs.top;
         entry++)
    {
        yaml_node_t *name_node = yaml_document_get_node (document, entry->key);
        yaml_node_t *dir_node = yaml_document_get_node (document, entry->value);
        const char *name;

        if (name_node == NULL || name_node->type != YAML_SCALAR_NODE)
            continue;

        name = (const char *) name_node->data.scalar.value;

        if (strcmp (name, "libs") == 0)
            CopyScalar (dir_node, config->default_libs_dir, sizeof (config->default_libs_dir));
        else if (strcmp (name, "include") == 0)
            CopyScalar (dir_node, config->default_include_dir,
                        sizeof (config->default_include_dir));
        else if (strcmp (name, "manual") == 0)
            CopyScalar (dir_node, config->default_manual_dir, sizeof (config->default_manual_dir));
    }
}

/* 遍历顶层映射，分发 `files:` 与 `default_dirs:` 两个子映射。 */
static void
ReadMappingFields (yaml_document_t *document, yaml_node_t *root, Config *config)
{
    yaml_node_pair_t *pair;

    ReadScalarFields (document, root, config);

    for (pair = root->data.mapping.pairs.start; pair < root->data.mapping.pairs.top; pair++)
    {
        yaml_node_t *key_node = yaml_document_get_node (document, pair->key);
        yaml_node_t *value_node = yaml_document_get_node (document, pair->value);
        const char *key;

        if (key_node == NULL || value_node == NULL || key_node->type != YAML_SCALAR_NODE)
            continue;

        key = (const char *) key_node->data.scalar.value;

        if (strcmp (key, "files") == 0)
            ReadFilePatterns (document, value_node, config);
        else if (strcmp (key, "default_dirs") == 0)
            ReadDefaultDirs (document, value_node, config);
    }
}

// ---------------- JSON 输出 ----------------

void
fprint_json_string (FILE *stream, const char *text)
{
    const unsigned char *cursor;

    if (text == NULL)
    {
        fputs ("null", stream);
        return;
    }

    fputc ('"', stream);
    for (cursor = (const unsigned char *) text; *cursor != '\0'; cursor++)
    {
        if (*cursor == '"')
        {
            fputs ("\\\"", stream);
        }
        else if (*cursor == '\\')
        {
            fputs ("\\\\", stream);
        }
        else if (*cursor == '\n')
        {
            fputs ("\\n", stream);
        }
        else if (*cursor == '\r')
        {
            fputs ("\\r", stream);
        }
        else if (*cursor == '\t')
        {
            fputs ("\\t", stream);
        }
        else if (*cursor < 0x20)
        {
            fprintf (stream, "\\u%04x", *cursor);
        }
        else
        {
            fputc (*cursor, stream);
        }
    }
    fputc ('"', stream);
}

static void
FprintJsonArray (FILE *stream, char **array, int count)
{
    int i;

    if (count <= 0 || array == NULL)
    {
        fputs ("[]", stream);
        return;
    }

    fputs ("[\n", stream);
    for (i = 0; i < count; i++)
    {
        fputs ("    ", stream);
        fprint_json_string (stream, array[i]);
        fputs (i + 1 < count ? ",\n" : "\n", stream);
    }
    fputs ("  ]", stream);
}

// ---------------- 安装路径推导 ----------------

/* 统计 `count` 个 glob 模式一共匹配到多少个文件。 */
static int
CountMatches (const char **patterns, int count)
{
    int total = 0;
    int i;

    for (i = 0; i < count; i++)
    {
        glob_t matches;

        if (patterns[i] == NULL)
            continue;

        memset (&matches, 0, sizeof (matches));
        if (glob (patterns[i], GLOB_NOSORT, NULL, &matches) == 0)
            total += (int) matches.gl_pathc;
        globfree (&matches);
    }

    return total;
}

/* 推导单个匹配文件的绝对安装路径。
 * `default_dir` 之下的文件会去掉该前缀，
 * 因此 `include/foo.h` 变成 `<prefix>/foo.h`。 */
static char *
BuildInstallPath (const char *source, const char *default_dir, const char *prefix)
{
    char installed[PATH_MAX];
    size_t prefix_len = strlen (default_dir);

    if (source[0] == '/')
    {
        SafeStrcpy (installed, source, sizeof (installed));
    }
    else
    {
        const char *relative = source;

        if (strncmp (source, default_dir, prefix_len) == 0 && source[prefix_len] == '/')
            relative = source + prefix_len + 1;

        if (snprintf (installed, sizeof (installed), "%s/%s", prefix, relative) >=
            (int) sizeof (installed))
            return NULL;
    }

    return strdup (installed);
}

/* 展开 `patterns`，为每个匹配到的文件存一条安装路径。 */
static int
ExpandPatternsToInstallPaths (const char **patterns, int count, const char *default_dir,
                              const char *prefix, char ***out, int *out_count)
{
    char **paths = NULL;
    int total;
    int index = 0;
    int i;

    *out = NULL;
    *out_count = 0;

    total = CountMatches (patterns, count);
    if (total == 0)
        return 0;

    paths = calloc ((size_t) total, sizeof (char *));
    if (paths == NULL)
        return -1;

    for (i = 0; i < count; i++)
    {
        glob_t matches;
        size_t j;

        if (patterns[i] == NULL)
            continue;

        memset (&matches, 0, sizeof (matches));
        if (glob (patterns[i], GLOB_NOSORT, NULL, &matches) != 0)
        {
            globfree (&matches);
            continue;
        }

        for (j = 0; j < matches.gl_pathc; j++)
        {
            paths[index] = BuildInstallPath (matches.gl_pathv[j], default_dir, prefix);
            if (paths[index] == NULL)
            {
                FreeStringArray (paths, index);
                globfree (&matches);
                return -1;
            }
            index++;
        }
        globfree (&matches);
    }

    *out = paths;
    *out_count = index;
    return 0;
}

// ---------------- 配置解析 ----------------

bool
IsSafePackageName (const char *name)
{
    const unsigned char *cursor;

    if (name == NULL || name[0] == '\0')
        return false;
    if (name[0] == '.' || name[0] == '-')
        return false;

    for (cursor = (const unsigned char *) name; *cursor != '\0'; cursor++)
    {
        if (isalnum (*cursor) || *cursor == '.' || *cursor == '_' || *cursor == '+' ||
            *cursor == '-')
            continue;
        return false;
    }

    return true;
}

Config *
ReadConfig (const char *config_path)
{
    FILE *file = NULL;
    Config *config = NULL;
    yaml_parser_t parser;
    yaml_document_t document;
    yaml_node_t *root;
    bool parser_ready = false;
    bool document_ready = false;

    file = fopen (config_path, "rb");
    if (file == NULL)
    {
        fprintf (stderr, "cpkg: cannot open %s: %s\n", config_path, strerror (errno));
        return NULL;
    }

    config = calloc (1, sizeof (Config));
    if (config == NULL)
        goto fail;

    SafeStrcpy (config->default_libs_dir, "libs", sizeof (config->default_libs_dir));
    SafeStrcpy (config->default_include_dir, "include", sizeof (config->default_include_dir));
    SafeStrcpy (config->default_manual_dir, "manual", sizeof (config->default_manual_dir));
    config->ignore_hidden = true;

    if (!yaml_parser_initialize (&parser))
        goto fail;
    parser_ready = true;
    yaml_parser_set_input_file (&parser, file);

    if (!yaml_parser_load (&parser, &document))
    {
        fprintf (stderr, "cpkg: cannot parse %s: %s\n", config_path,
                 parser.problem != NULL ? parser.problem : "invalid YAML");
        goto fail;
    }
    document_ready = true;

    root = yaml_document_get_root_node (&document);
    if (root == NULL || root->type != YAML_MAPPING_NODE)
    {
        fprintf (stderr, "cpkg: %s must contain a YAML mapping at the top level.\n", config_path);
        goto fail;
    }

    ReadMappingFields (&document, root, config);

    if (config->pocket_name[0] == '\0' || config->version[0] == '\0')
    {
        fprintf (stderr, "cpkg: missing required field: PocketName and version are mandatory.\n");
        goto fail;
    }
    if (!IsSafePackageName (config->pocket_name))
    {
        fprintf (stderr, "cpkg: invalid PocketName '%s'.\n", config->pocket_name);
        goto fail;
    }

    yaml_document_delete (&document);
    yaml_parser_delete (&parser);
    fclose (file);
    return config;

fail:
    if (document_ready)
        yaml_document_delete (&document);
    if (parser_ready)
        yaml_parser_delete (&parser);
    fclose (file);
    FreeConfig (config);
    return NULL;
}

void
FreeConfig (Config *config)
{
    if (config == NULL)
        return;

    FreeStringArray (config->authors, config->author_count);
    FreeStringArray (config->include_patterns, config->include_count);
    FreeStringArray (config->lib_patterns, config->lib_count);
    FreeStringArray (config->manual_patterns, config->manual_count);
    FreeStringArray (config->exclude_patterns, config->exclude_count);
    FreeStringArray (config->special_files, config->special_count);
    free (config);
}

/* 输出内嵌 JSON 配置中的元数据成员。 */
static void
WriteJsonMetadata (FILE *stream, const Config *cfg)
{
    fputs ("{\n  \"PocketName\": ", stream);
    fprint_json_string (stream, cfg->pocket_name);
    fputs (",\n  \"version\": ", stream);
    fprint_json_string (stream, cfg->version);
    fputs (",\n  \"authors\": ", stream);
    FprintJsonArray (stream, cfg->authors, cfg->author_count);
    fputs (",\n  \"license\": ", stream);
    fprint_json_string (stream, cfg->license);
    fputs (",\n  \"description\": ", stream);
    fprint_json_string (stream, cfg->description);
    fputs (",\n  \"homepage\": ", stream);
    fprint_json_string (stream, cfg->homepage);
    fputs (",\n  \"repository\": ", stream);
    fprint_json_string (stream, cfg->repository);
}

/* 输出安装路径数组以及其余选项。 */
static void
WriteJsonPaths (FILE *stream, const Config *cfg, char **include, int include_count, char **libs,
                int lib_count, char **manual, int manual_count)
{
    fputs (",\n  \"include_patterns\": ", stream);
    FprintJsonArray (stream, include, include_count);
    fputs (",\n  \"lib_patterns\": ", stream);
    FprintJsonArray (stream, libs, lib_count);
    fputs (",\n  \"manual_patterns\": ", stream);
    FprintJsonArray (stream, manual, manual_count);
    fputs (",\n  \"exclude_patterns\": ", stream);
    FprintJsonArray (stream, cfg->exclude_patterns, cfg->exclude_count);
    fputs (",\n  \"special_files\": ", stream);
    FprintJsonArray (stream, cfg->special_files, cfg->special_count);
    fputs (",\n  \"default_libs_dir\": ", stream);
    fprint_json_string (stream, cfg->default_libs_dir);
    fputs (",\n  \"default_include_dir\": ", stream);
    fprint_json_string (stream, cfg->default_include_dir);
    fputs (",\n  \"default_manual_dir\": ", stream);
    fprint_json_string (stream, cfg->default_manual_dir);
    fprintf (stream, ",\n  \"strict\": %s", cfg->strict ? "true" : "false");
    fprintf (stream, ",\n  \"flatten\": %s", cfg->flatten ? "true" : "false");
    fprintf (stream, ",\n  \"ignore_hidden\": %s", cfg->ignore_hidden ? "true" : "false");
    fprintf (stream, ",\n  \"follow_symlinks\": %s\n}\n", cfg->follow_symlinks ? "true" : "false");
}

char *
ChangeStructToJson (const Config *cfg)
{
    char **include_paths = NULL;
    char **lib_paths = NULL;
    char **manual_paths = NULL;
    char *buffer = NULL;
    size_t size = 0;
    FILE *stream = NULL;
    int include_count = 0;
    int lib_count = 0;
    int manual_count = 0;

    if (cfg == NULL)
        return NULL;

    if (ExpandPatternsToInstallPaths ((const char **) cfg->include_patterns, cfg->include_count,
                                      cfg->default_include_dir, "/usr/include/x86_64-linux-gnu",
                                      &include_paths, &include_count) != 0)
        goto fail;
    if (ExpandPatternsToInstallPaths ((const char **) cfg->lib_patterns, cfg->lib_count,
                                      cfg->default_libs_dir, "/usr/lib/x86_64-linux-gnu",
                                      &lib_paths, &lib_count) != 0)
        goto fail;
    if (ExpandPatternsToInstallPaths ((const char **) cfg->manual_patterns, cfg->manual_count,
                                      cfg->default_manual_dir, "/usr/share/cpkg/manual",
                                      &manual_paths, &manual_count) != 0)
        goto fail;

    stream = open_memstream (&buffer, &size);
    if (stream == NULL)
        goto fail;

    WriteJsonMetadata (stream, cfg);
    WriteJsonPaths (stream, cfg, include_paths, include_count, lib_paths, lib_count, manual_paths,
                    manual_count);

    if (fclose (stream) != 0)
    {
        stream = NULL;
        goto fail;
    }

    FreeStringArray (include_paths, include_count);
    FreeStringArray (lib_paths, lib_count);
    FreeStringArray (manual_paths, manual_count);
    return buffer;

fail:
    if (stream != NULL)
        fclose (stream);
    free (buffer);
    FreeStringArray (include_paths, include_count);
    FreeStringArray (lib_paths, lib_count);
    FreeStringArray (manual_paths, manual_count);
    return NULL;
}

// ---------------- 基础工具 ----------------

bool
is_dir (const char *path)
{
    struct stat st;

    return path != NULL && stat (path, &st) == 0 && S_ISDIR (st.st_mode);
}

bool
get_file_size (const char *path, uint64_t *size)
{
    struct stat st;

    if (path == NULL || size == NULL)
        return false;
    if (lstat (path, &st) != 0 || !S_ISREG (st.st_mode))
        return false;

    *size = (uint64_t) st.st_size;
    return true;
}

static int
NftwSizeCallback (const char *path, const struct stat *sb, int typeflag, struct FTW *ftw)
{
    (void) path;
    (void) ftw;

    if (typeflag == FTW_F)
        g_dir_size_total += (uint64_t) sb->st_size;

    return 0;
}

bool
get_directory_size (const char *path, uint64_t *total)
{
    if (path == NULL || total == NULL || !is_dir (path))
        return false;

    g_dir_size_total = 0;
    if (nftw (path, NftwSizeCallback, 20, FTW_PHYS) != 0)
        return false;

    *total = g_dir_size_total;
    return true;
}

// ---------------- 压缩 ----------------

typedef struct
{
    unsigned char *data;
    size_t capacity;
    size_t used;
} MemWriter;

static ssize_t
MemWriterCallback (struct archive *archive, void *client_data, const void *buffer, size_t length)
{
    MemWriter *writer = client_data;
    unsigned char *grown;
    size_t capacity;

    (void) archive;

    if (writer->used + length <= writer->capacity)
    {
        memcpy (writer->data + writer->used, buffer, length);
        writer->used += length;
        return (ssize_t) length;
    }

    capacity = writer->capacity != 0 ? writer->capacity : 4096;
    while (capacity < writer->used + length)
        capacity *= 2;

    grown = realloc (writer->data, capacity);
    if (grown == NULL)
        return -1;

    writer->data = grown;
    writer->capacity = capacity;
    memcpy (writer->data + writer->used, buffer, length);
    writer->used += length;

    return (ssize_t) length;
}

static int
MemCloseCallback (struct archive *archive, void *client_data)
{
    MemWriter *writer = client_data;
    unsigned char *shrunk;

    (void) archive;

    if (writer->used >= writer->capacity)
        return ARCHIVE_OK;

    shrunk = realloc (writer->data, writer->used);
    if (shrunk != NULL)
    {
        writer->data = shrunk;
        writer->capacity = writer->used;
    }

    return ARCHIVE_OK;
}

/* 创建以内存为后端的 gzip/tar 写入器。 */
static struct archive *
CreateMemoryGzipWriter (MemWriter *writer)
{
    struct archive *archive = archive_write_new ();

    memset (writer, 0, sizeof (*writer));
    if (archive == NULL)
        return NULL;

    if (archive_write_add_filter_gzip (archive) != ARCHIVE_OK ||
        archive_write_set_format_gnutar (archive) != ARCHIVE_OK ||
        archive_write_open (archive, writer, NULL, MemWriterCallback, MemCloseCallback) !=
            ARCHIVE_OK)
    {
        fprintf (stderr, "cpkg: cannot initialise the archive writer: %s\n",
                 archive_error_string (archive));
        archive_write_free (archive);
        return NULL;
    }

    return archive;
}

/* 把一个普通文件以 `entry_name` 为名追加进 `archive`。 */
static int
AddFileToArchive (struct archive *archive, const char *source, const char *entry_name,
                  const struct stat *st)
{
    struct archive_entry *entry = NULL;
    FILE *file = NULL;
    char buffer[CHUNK_SIZE];
    size_t read_bytes;
    int result = -1;

    entry = archive_entry_new ();
    if (entry == NULL)
        return -1;

    archive_entry_set_pathname (entry, entry_name);
    archive_entry_set_mode (entry, st->st_mode);
    archive_entry_set_size (entry, st->st_size);
    archive_entry_set_mtime (entry, st->st_mtime, 0);

    if (archive_write_header (archive, entry) != ARCHIVE_OK)
    {
        fprintf (stderr, "cpkg: cannot write archive header for %s: %s\n", entry_name,
                 archive_error_string (archive));
        goto out;
    }

    file = fopen (source, "rb");
    if (file == NULL)
    {
        fprintf (stderr, "cpkg: cannot open %s: %s\n", source, strerror (errno));
        goto out;
    }

    while ((read_bytes = fread (buffer, 1, sizeof (buffer), file)) > 0)
    {
        if (archive_write_data (archive, buffer, read_bytes) != (ssize_t) read_bytes)
        {
            fprintf (stderr, "cpkg: cannot write %s: %s\n", entry_name,
                     archive_error_string (archive));
            goto out;
        }
    }
    result = 0;

out:
    if (file != NULL)
        fclose (file);
    archive_entry_free (entry);
    return result;
}

/* 向 `archive` 追加一个目录条目（只写头部）。 */
static int
AddDirectoryEntry (struct archive *archive, const char *entry_name)
{
    struct archive_entry *entry = archive_entry_new ();
    int result = 0;

    if (entry == NULL)
        return -1;

    archive_entry_set_pathname (entry, entry_name);
    archive_entry_set_mode (entry, S_IFDIR | 0755);
    archive_entry_set_size (entry, 0);

    if (archive_write_header (archive, entry) != ARCHIVE_OK)
    {
        fprintf (stderr, "cpkg: cannot write directory header %s: %s\n", entry_name,
                 archive_error_string (archive));
        result = -1;
    }

    archive_entry_free (entry);
    return result;
}

/* 构造 `name` 在归档内的名称，相对于 `base`（`base` 可为 NULL）。 */
static int
BuildEntryName (char *out, size_t out_size, const char *base, const char *name)
{
    if (base == NULL)
    {
        SafeStrcpy (out, name, out_size);
        return 0;
    }

    if (snprintf (out, out_size, "%s/%s", base, name) >= (int) out_size)
        return -1;

    return 0;
}

/* 把 `path` 下的整棵目录树追加进 `archive`，条目名挂在 `base` 之下。 */
static int
AddDirectoryToArchive (struct archive *archive, const char *path, const char *base)
{
    DIR *directory = NULL;
    struct dirent *entry = NULL;
    int result = -1;

    directory = opendir (path);
    if (directory == NULL)
    {
        fprintf (stderr, "cpkg: cannot open %s: %s\n", path, strerror (errno));
        return -1;
    }

    while ((entry = readdir (directory)) != NULL)
    {
        char full_path[PATH_MAX];
        char entry_name[PATH_MAX];
        struct stat st;

        if (strcmp (entry->d_name, ".") == 0 || strcmp (entry->d_name, "..") == 0)
            continue;

        if (snprintf (full_path, sizeof (full_path), "%s/%s", path, entry->d_name) >=
                (int) sizeof (full_path) ||
            BuildEntryName (entry_name, sizeof (entry_name), base, entry->d_name) != 0)
        {
            fprintf (stderr, "cpkg: path too long below %s\n", path);
            goto out;
        }

        if (lstat (full_path, &st) != 0)
        {
            fprintf (stderr, "cpkg: cannot stat %s: %s\n", full_path, strerror (errno));
            goto out;
        }

        if (S_ISDIR (st.st_mode))
        {
            if (AddDirectoryEntry (archive, entry_name) != 0)
                goto out;
            if (AddDirectoryToArchive (archive, full_path, entry_name) != 0)
                goto out;
        }
        else if (S_ISREG (st.st_mode))
        {
            if (AddFileToArchive (archive, full_path, entry_name, &st) != 0)
                goto out;
        }
    }
    result = 0;

out:
    closedir (directory);
    return result;
}

unsigned char *
GzipToMemory (const char *file_path, size_t *out_size)
{
    struct archive *archive = NULL;
    struct stat st;
    MemWriter writer;
    const char *base = NULL;
    int result;

    if (file_path == NULL || out_size == NULL)
        return NULL;
    *out_size = 0;

    if (stat (file_path, &st) != 0 || !S_ISREG (st.st_mode))
    {
        fprintf (stderr, "cpkg: not a regular file: %s\n", file_path);
        return NULL;
    }

    archive = CreateMemoryGzipWriter (&writer);
    if (archive == NULL)
        return NULL;

    base = strrchr (file_path, '/');
    base = base != NULL ? base + 1 : file_path;

    result = AddFileToArchive (archive, file_path, base, &st);
    if (result == 0 && archive_write_close (archive) != ARCHIVE_OK)
        result = -1;
    archive_write_free (archive);

    if (result != 0)
    {
        free (writer.data);
        return NULL;
    }

    *out_size = writer.used;
    return writer.data;
}

unsigned char *
GzipToMemoryDir (const char *libs_path, const char *include_path, const char *manual_path,
                 size_t *out_size)
{
    struct archive *archive = NULL;
    MemWriter writer;
    int result = 0;

    if (libs_path == NULL || include_path == NULL || out_size == NULL)
        return NULL;
    *out_size = 0;

    if (!is_dir (libs_path) || !is_dir (include_path))
    {
        fprintf (stderr, "cpkg: libs and include must be directories.\n");
        return NULL;
    }

    archive = CreateMemoryGzipWriter (&writer);
    if (archive == NULL)
        return NULL;

    if (AddDirectoryToArchive (archive, libs_path, "libs") != 0 ||
        AddDirectoryToArchive (archive, include_path, "include") != 0)
        result = -1;
    if (result == 0 && manual_path != NULL && is_dir (manual_path) &&
        AddDirectoryToArchive (archive, manual_path, "manual") != 0)
        result = -1;

    if (result == 0 && archive_write_close (archive) != ARCHIVE_OK)
    {
        fprintf (stderr, "cpkg: cannot finalise the archive: %s\n", archive_error_string (archive));
        result = -1;
    }
    archive_write_free (archive);

    if (result != 0)
    {
        free (writer.data);
        return NULL;
    }

    *out_size = writer.used;
    return writer.data;
}

// ---------------- SHA-256 ----------------

int
ComputeSha256 (const unsigned char *data, size_t len, unsigned char *digest,
               unsigned int *digest_len)
{
    EVP_MD_CTX *context = NULL;
    int result = -1;

    if ((data == NULL && len != 0) || digest == NULL || digest_len == NULL)
        return -1;

    context = EVP_MD_CTX_new ();
    if (context == NULL)
        goto out;
    if (EVP_DigestInit_ex (context, EVP_sha256 (), NULL) != 1)
        goto out;
    if (EVP_DigestUpdate (context, data, len) != 1)
        goto out;
    if (EVP_DigestFinal_ex (context, digest, digest_len) != 1)
        goto out;

    result = 0;

out:
    if (context != NULL)
        EVP_MD_CTX_free (context);
    return result;
}

bool
VerifyHash (const unsigned char *expected_hash, const unsigned char *data, size_t data_len)
{
    unsigned char computed[SHA256_LEN];
    unsigned int len = 0;

    if (expected_hash == NULL)
        return false;
    if (ComputeSha256 (data, data_len, computed, &len) != 0 || len != SHA256_LEN)
        return false;

    return memcmp (expected_hash, computed, SHA256_LEN) == 0;
}

/* 故意不关闭 `stream`：句柄由调用者负责关闭。 */
int
VerifyMagic (FILE *stream)
{
    unsigned char magic[MAGIC_LEN];

    if (stream == NULL || fread (magic, 1, MAGIC_LEN, stream) != MAGIC_LEN)
        return InvalidMagicError;
    if (memcmp (magic, MAGIC, MAGIC_LEN) != 0)
        return InvalidMagicError;

    return Successful;
}

// ---------------- 锁与初始化 ----------------

void
InitCpkg (void)
{
    struct stat st;

    if (stat (WORK_DIR, &st) == 0)
    {
        if (!S_ISDIR (st.st_mode))
            fprintf (stderr, "cpkg: %s exists but is not a directory.\n", WORK_DIR);
        return;
    }

    if (mkdir (WORK_DIR, 0755) != 0 && errno != EEXIST)
        fprintf (stderr, "cpkg: cannot create %s: %s\n", WORK_DIR, strerror (errno));
}

/* 在已持有的锁文件里记录当前 PID，仅用于排查信息。 */
static void
WritePidToLock (void)
{
    char pid[32];
    int len;

    if (ftruncate (g_lock_fd, 0) != 0)
        return;

    len = snprintf (pid, sizeof (pid), "%d\n", (int) getpid ());
    if (len > 0 && write (g_lock_fd, pid, (size_t) len) != len)
        fprintf (stderr, "cpkg: warning: cannot record the PID in %s\n", LOCKFILE_PATH);
}

void
GetLock (void)
{
    struct flock lock_request;

    if (!is_dir (WORK_DIR))
        InitCpkg ();

    g_lock_fd = open (LOCKFILE_PATH, O_CREAT | O_RDWR, 0644);
    if (g_lock_fd == -1)
    {
        fprintf (stderr, "cpkg: cannot open the lock file %s: %s\n", LOCKFILE_PATH,
                 strerror (errno));
        return;
    }

    memset (&lock_request, 0, sizeof (lock_request));
    lock_request.l_type = F_WRLCK;
    lock_request.l_whence = SEEK_SET;

    while (fcntl (g_lock_fd, F_SETLKW, &lock_request) == -1)
    {
        if (errno == EINTR)
            continue;

        fprintf (stderr, "cpkg: cannot acquire the package lock: %s\n", strerror (errno));
        close (g_lock_fd);
        g_lock_fd = -1;
        return;
    }

    WritePidToLock ();
}

void
ReleaseLock (void)
{
    struct flock lock_request;

    if (g_lock_fd == -1)
        return;

    memset (&lock_request, 0, sizeof (lock_request));
    lock_request.l_type = F_UNLCK;
    lock_request.l_whence = SEEK_SET;

    if (fcntl (g_lock_fd, F_SETLK, &lock_request) == -1)
        fprintf (stderr, "cpkg: warning: cannot release the package lock: %s\n", strerror (errno));

    close (g_lock_fd);
    g_lock_fd = -1;
}

// ---------------- 复制 ----------------

/* 当 `destination` 不比 `source` 旧且大小相同时返回 true，
 * 即该文件可复用、无需再次复制。 */
static bool
IsUpToDate (const struct stat *source, const char *destination)
{
    struct stat st;

    if (stat (destination, &st) != 0)
        return false;

    return st.st_mtime >= source->st_mtime && st.st_size == source->st_size;
}

/* 把 `in` 的内容流式写入 `out`。 */
static int
StreamFile (FILE *in, FILE *out)
{
    char buffer[CHUNK_SIZE];
    size_t read_bytes;

    while ((read_bytes = fread (buffer, 1, sizeof (buffer), in)) > 0)
    {
        if (fwrite (buffer, 1, read_bytes, out) != read_bytes)
            return -1;
    }

    return 0;
}

static int
CopyFileIncremental (const char *source, const char *destination)
{
    struct stat st_source;
    FILE *in = NULL;
    FILE *out = NULL;
    int result = -1;

    if (stat (source, &st_source) != 0)
    {
        fprintf (stderr, "cpkg: cannot stat %s: %s\n", source, strerror (errno));
        return -1;
    }
    if (!S_ISREG (st_source.st_mode))
    {
        fprintf (stderr, "cpkg: not a regular file: %s\n", source);
        return -1;
    }

    if (IsUpToDate (&st_source, destination))
        return 0;

    if (MakeParentDirs (destination) != 0)
        return -1;

    in = fopen (source, "rb");
    if (in == NULL)
    {
        fprintf (stderr, "cpkg: cannot open %s: %s\n", source, strerror (errno));
        return -1;
    }

    out = fopen (destination, "wb");
    if (out == NULL)
    {
        fprintf (stderr, "cpkg: cannot create %s: %s\n", destination, strerror (errno));
        goto out;
    }

    if (StreamFile (in, out) != 0)
    {
        fprintf (stderr, "cpkg: cannot write %s: %s\n", destination, strerror (errno));
        goto out;
    }

    if (fchmod (fileno (out), st_source.st_mode & 0777) != 0)
        fprintf (stderr, "cpkg: warning: cannot set permissions on %s\n", destination);

    result = 0;

out:
    fclose (in);
    if (out != NULL && fclose (out) != 0)
        result = -1;
    return result;
}

/* 把 `source_dir` 复制到目录 `destination_dir`（不存在则创建）。 */
static int
CopyDirIncremental (const char *source_dir, const char *destination_dir)
{
    DIR *directory = NULL;
    struct dirent *entry = NULL;
    int result = 0;

    directory = opendir (source_dir);
    if (directory == NULL)
        return -1;

    if (mkdir (destination_dir, 0755) != 0 && errno != EEXIST)
    {
        fprintf (stderr, "cpkg: cannot create %s: %s\n", destination_dir, strerror (errno));
        closedir (directory);
        return -1;
    }

    while ((entry = readdir (directory)) != NULL)
    {
        char source_path[PATH_MAX];
        char destination_path[PATH_MAX];
        struct stat st;

        if (strcmp (entry->d_name, ".") == 0 || strcmp (entry->d_name, "..") == 0)
            continue;

        if (snprintf (source_path, sizeof (source_path), "%s/%s", source_dir, entry->d_name) >=
                (int) sizeof (source_path) ||
            snprintf (destination_path, sizeof (destination_path), "%s/%s", destination_dir,
                      entry->d_name) >= (int) sizeof (destination_path))
        {
            fprintf (stderr, "cpkg: path too long below %s\n", source_dir);
            result = -1;
            continue;
        }

        if (lstat (source_path, &st) != 0)
            continue;

        if (S_ISDIR (st.st_mode))
            result |= CopyDirIncremental (source_path, destination_path);
        else if (S_ISREG (st.st_mode))
            result |= CopyFileIncremental (source_path, destination_path);
    }

    closedir (directory);
    return result;
}

int
copy_path_incremental (const char *source, const char *destination_base)
{
    const char *base = NULL;
    char destination[PATH_MAX];
    struct stat st;

    if (source == NULL || destination_base == NULL)
        return -1;
    if (stat (source, &st) != 0)
    {
        fprintf (stderr, "cpkg: cannot stat %s: %s\n", source, strerror (errno));
        return -1;
    }

    base = strrchr (source, '/');
    base = base != NULL ? base + 1 : source;

    if (snprintf (destination, sizeof (destination), "%s/%s", destination_base, base) >=
        (int) sizeof (destination))
        return -1;

    if (S_ISDIR (st.st_mode))
        return CopyDirIncremental (source, destination);
    if (S_ISREG (st.st_mode))
        return CopyFileIncremental (source, destination);

    fprintf (stderr, "cpkg: unsupported file type: %s\n", source);
    return -1;
}

// ---------------- 解压 ----------------

/* 当归档成员名出于安全原因必须拒绝时返回 true。 */
static bool
IsUnsafeMemberName (const char *pathname)
{
    return pathname[0] == '/' || pathname[0] == '\0' || strstr (pathname, "../") != NULL ||
           strcmp (pathname, "..") == 0 || strcmp (pathname, ".") == 0;
}

/* 把 `archive` 当前成员的所有数据块追加到 `buffer`。 */
static int
ReadMemberData (struct archive *archive, unsigned char **buffer, size_t *total, size_t *capacity)
{
    for (;;)
    {
        const void *block = NULL;
        size_t size = 0;
        int64_t offset = 0;
        int status = archive_read_data_block (archive, &block, &size, &offset);

        if (status == ARCHIVE_EOF)
            return 0;
        if (status != ARCHIVE_OK)
            return -1;

        if (size == 0)
            continue;

        if (block == NULL)
            return -1;

        if (*total + size > *capacity)
        {
            size_t grown_capacity = *total + size + 4096;
            unsigned char *grown = realloc (*buffer, grown_capacity);

            if (grown == NULL)
                return -1;

            *buffer = grown;
            *capacity = grown_capacity;
        }

        if (*buffer == NULL)
            return -1;

        memcpy (*buffer + *total, block, size);
        *total += size;
    }
}

unsigned char *
DecompressGzipToMemory (const unsigned char *compressed_data, size_t compressed_len,
                        size_t *out_len)
{
    struct archive *archive = NULL;
    struct archive_entry *entry = NULL;
    unsigned char *buffer = NULL;
    unsigned char *shrunk = NULL;
    size_t total = 0;
    size_t capacity = 0;
    int result = -1;

    if (compressed_data == NULL || compressed_len == 0 || out_len == NULL)
        return NULL;
    *out_len = 0;

    archive = archive_read_new ();
    if (archive == NULL)
        return NULL;

    archive_read_support_filter_gzip (archive);
    archive_read_support_format_tar (archive);
    archive_read_support_format_raw (archive);

    if (archive_read_open_memory (archive, compressed_data, compressed_len) != ARCHIVE_OK)
        goto out;
    if (archive_read_next_header (archive, &entry) != ARCHIVE_OK)
        goto out;
    if (ReadMemberData (archive, &buffer, &total, &capacity) != 0)
        goto out;

    if (total > 0)
    {
        shrunk = realloc (buffer, total + 1);
        if (shrunk != NULL)
            buffer = shrunk;

        // 追加一个 NUL，使调用者可以把数据当作 C 字符串处理。
        buffer[total] = '\0';
    }

    *out_len = total;
    result = 0;

out:
    archive_read_free (archive);
    if (result != 0)
    {
        free (buffer);
        return NULL;
    }

    return buffer;
}

/* 把 `archive` 当前成员的数据写入 `dest_path`。 */
static int
ExtractMember (struct archive *archive, struct archive_entry *entry, const char *dest_path)
{
    FILE *file = NULL;
    int status;

    if (MakeParentDirs (dest_path) != 0)
        return -1;

    file = fopen (dest_path, "wb");
    if (file == NULL)
    {
        fprintf (stderr, "cpkg: cannot create %s: %s\n", dest_path, strerror (errno));
        return -1;
    }

    for (;;)
    {
        const void *block = NULL;
        size_t size = 0;
        int64_t offset = 0;

        status = archive_read_data_block (archive, &block, &size, &offset);
        if (status == ARCHIVE_EOF)
            break;
        if (status != ARCHIVE_OK)
        {
            fprintf (stderr, "cpkg: cannot read data for %s\n", dest_path);
            fclose (file);
            return -1;
        }
        if (fwrite (block, 1, size, file) != size)
        {
            fprintf (stderr, "cpkg: cannot write %s\n", dest_path);
            fclose (file);
            return -1;
        }
    }

    if (fclose (file) != 0)
        return -1;

    chmod (dest_path, archive_entry_mode (entry) & 0777);
    return 0;
}

int
DecompressPocketToDir (const unsigned char *pocket_gzip, size_t pocket_len, const char *dest_dir)
{
    struct archive *archive = NULL;
    struct archive_entry *entry = NULL;
    int status;
    int result = -1;

    if (pocket_gzip == NULL || pocket_len == 0 || dest_dir == NULL)
        return -1;

    if (mkdir (dest_dir, 0755) != 0 && errno != EEXIST)
        return -1;

    archive = archive_read_new ();
    if (archive == NULL)
        return -1;

    archive_read_support_filter_gzip (archive);
    archive_read_support_format_tar (archive);

    if (archive_read_open_memory (archive, pocket_gzip, pocket_len) != ARCHIVE_OK)
        goto out;

    while ((status = archive_read_next_header (archive, &entry)) == ARCHIVE_OK)
    {
        const char *pathname = archive_entry_pathname (entry);
        char dest_path[PATH_MAX];

        if (pathname == NULL)
            continue;

        if (IsUnsafeMemberName (pathname))
        {
            fprintf (stderr, "cpkg: refusing unsafe archive member: %s\n", pathname);
            goto out;
        }

        if (snprintf (dest_path, sizeof (dest_path), "%s/%s", dest_dir, pathname) >=
            (int) sizeof (dest_path))
        {
            fprintf (stderr, "cpkg: archive member path too long: %s\n", pathname);
            goto out;
        }

        if (archive_entry_filetype (entry) == AE_IFDIR)
        {
            if (MakeDirs (dest_path) != 0)
            {
                fprintf (stderr, "cpkg: cannot create %s: %s\n", dest_path, strerror (errno));
                goto out;
            }
            continue;
        }

        if (archive_entry_filetype (entry) == AE_IFREG &&
            ExtractMember (archive, entry, dest_path) != 0)
            goto out;
    }

    if (status != ARCHIVE_EOF)
    {
        fprintf (stderr, "cpkg: cannot read the archive: %s\n", archive_error_string (archive));
        goto out;
    }

    result = 0;

out:
    archive_read_free (archive);
    return result;
}

// ---------------- JSON 解析 ----------------

static void
ParseJsonString (const cJSON *root, const char *key, char *dest, size_t dest_size)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive (root, key);

    if (cJSON_IsString (item) && item->valuestring != NULL)
        SafeStrcpy (dest, item->valuestring, dest_size);
}

static bool
ParseJsonBool (const cJSON *root, const char *key)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive (root, key);

    return cJSON_IsBool (item) && cJSON_IsTrue (item);
}

static void
ParseJsonStringArray (const cJSON *root, const char *key, char ***array, int *count)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive (root, key);
    const cJSON *element = NULL;
    char **parsed = NULL;
    int size;
    int index = 0;

    if (!cJSON_IsArray (item))
        return;

    size = cJSON_GetArraySize (item);
    if (size <= 0)
        return;

    parsed = calloc ((size_t) size, sizeof (char *));
    if (parsed == NULL)
        return;

    cJSON_ArrayForEach (element, item)
    {
        const char *value = "";

        if (cJSON_IsString (element) && element->valuestring != NULL)
            value = element->valuestring;

        parsed[index] = strdup (value);
        if (parsed[index] == NULL)
        {
            FreeStringArray (parsed, index);
            return;
        }
        index++;
    }

    *array = parsed;
    *count = index;
}

Config *
ParseConfigFromJson (const char *json_text)
{
    cJSON *root = NULL;
    Config *config = NULL;

    if (json_text == NULL)
        return NULL;

    root = cJSON_Parse (json_text);
    if (root == NULL)
    {
        fprintf (stderr, "cpkg: cannot parse the embedded configuration JSON.\n");
        return NULL;
    }

    config = calloc (1, sizeof (Config));
    if (config == NULL)
    {
        cJSON_Delete (root);
        return NULL;
    }

    ParseJsonString (root, "PocketName", config->pocket_name, sizeof (config->pocket_name));
    ParseJsonString (root, "version", config->version, sizeof (config->version));
    ParseJsonString (root, "license", config->license, sizeof (config->license));
    ParseJsonString (root, "description", config->description, sizeof (config->description));
    ParseJsonString (root, "homepage", config->homepage, sizeof (config->homepage));
    ParseJsonString (root, "repository", config->repository, sizeof (config->repository));
    ParseJsonString (root, "default_libs_dir", config->default_libs_dir,
                     sizeof (config->default_libs_dir));
    ParseJsonString (root, "default_include_dir", config->default_include_dir,
                     sizeof (config->default_include_dir));
    ParseJsonString (root, "default_manual_dir", config->default_manual_dir,
                     sizeof (config->default_manual_dir));

    config->strict = ParseJsonBool (root, "strict");
    config->flatten = ParseJsonBool (root, "flatten");
    config->ignore_hidden = ParseJsonBool (root, "ignore_hidden");
    config->follow_symlinks = ParseJsonBool (root, "follow_symlinks");

    ParseJsonStringArray (root, "authors", &config->authors, &config->author_count);
    ParseJsonStringArray (root, "include_patterns", &config->include_patterns,
                          &config->include_count);
    ParseJsonStringArray (root, "lib_patterns", &config->lib_patterns, &config->lib_count);
    ParseJsonStringArray (root, "manual_patterns", &config->manual_patterns, &config->manual_count);
    ParseJsonStringArray (root, "exclude_patterns", &config->exclude_patterns,
                          &config->exclude_count);
    ParseJsonStringArray (root, "special_files", &config->special_files, &config->special_count);

    cJSON_Delete (root);
    return config;
}

// ---------------- 安装辅助 ----------------

int
copy_file_simple (const char *source, const char *destination)
{
    FILE *in = NULL;
    FILE *out = NULL;
    int result = -1;
    struct stat st;

    in = fopen (source, "rb");
    if (in == NULL)
        return -1;

    out = fopen (destination, "wb");
    if (out == NULL)
    {
        fclose (in);
        return -1;
    }

    if (StreamFile (in, out) != 0)
        goto out;

    if (stat (source, &st) == 0)
        fchmod (fileno (out), st.st_mode & 0777);
    result = 0;

out:
    fclose (in);
    if (fclose (out) != 0)
        result = -1;
    return result;
}

int
remove_directory (const char *path)
{
    DIR *directory = NULL;
    struct dirent *entry = NULL;
    char full_path[PATH_MAX];

    directory = opendir (path);
    if (directory == NULL)
        return -1;

    while ((entry = readdir (directory)) != NULL)
    {
        struct stat st;

        if (strcmp (entry->d_name, ".") == 0 || strcmp (entry->d_name, "..") == 0)
            continue;
        if (snprintf (full_path, sizeof (full_path), "%s/%s", path, entry->d_name) >=
            (int) sizeof (full_path))
            continue;
        if (lstat (full_path, &st) != 0)
            continue;

        if (S_ISDIR (st.st_mode))
            remove_directory (full_path);
        else
            unlink (full_path);
    }

    closedir (directory);
    return rmdir (path);
}

void
install_list_init (InstallList *list)
{
    if (list == NULL)
        return;

    list->paths = NULL;
    list->count = 0;
    list->capacity = 0;
}

/* 为再添加一个条目腾出空间，成功返回 0。 */
static int
GrowInstallList (InstallList *list)
{
    char **grown;
    int capacity;

    if (list->count < list->capacity)
        return 0;

    capacity = list->capacity != 0 ? list->capacity * 2 : 16;
    grown = realloc (list->paths, sizeof (char *) * (size_t) capacity);
    if (grown == NULL)
        return -1;

    list->paths = grown;
    list->capacity = capacity;
    return 0;
}

int
install_list_add (InstallList *list, const char *path)
{
    if (list == NULL || path == NULL)
        return -1;
    if (GrowInstallList (list) != 0)
        return -1;

    list->paths[list->count] = strdup (path);
    if (list->paths[list->count] == NULL)
        return -1;

    list->count++;
    return 0;
}

void
install_list_free (InstallList *list)
{
    if (list == NULL)
        return;

    FreeStringArray (list->paths, list->count);
    install_list_init (list);
}

/* 把一个载荷文件复制到每个目标基目录并记录下来。
 * 相对路径基于 g_src_dir 计算，从而保留载荷的目录结构而不被扁平化。 */
static int
InstallOneFile (const char *path, const char *relative)
{
    int i;

    for (i = 0; i < g_dst_count; i++)
    {
        char destination[PATH_MAX];

        if (g_dst_bases[i] == NULL)
            continue;
        if (snprintf (destination, sizeof (destination), "%s/%s", g_dst_bases[i], relative) >=
            (int) sizeof (destination))
        {
            fprintf (stderr, "cpkg: destination path too long: %s\n", relative);
            return -1;
        }
        if (MakeParentDirs (destination) != 0)
        {
            fprintf (stderr, "cpkg: cannot create the directory for %s: %s\n", destination,
                     strerror (errno));
            return -1;
        }
        if (copy_file_simple (path, destination) != 0)
        {
            fprintf (stderr, "cpkg: cannot copy %s to %s\n", path, destination);
            return -1;
        }
        if (install_list_add (g_install_list, destination) != 0)
        {
            fprintf (stderr, "cpkg: cannot record %s\n", destination);
            return -1;
        }
    }

    return 0;
}

/* 在每个目标基目录下创建载荷中的一个目录。 */
static int
InstallOneDirectory (const char *relative)
{
    int i;

    for (i = 0; i < g_dst_count; i++)
    {
        char destination[PATH_MAX];

        if (g_dst_bases[i] == NULL)
            continue;
        if (snprintf (destination, sizeof (destination), "%s/%s", g_dst_bases[i], relative) >=
            (int) sizeof (destination))
        {
            fprintf (stderr, "cpkg: destination path too long: %s\n", relative);
            return -1;
        }
        if (MakeDirs (destination) != 0)
        {
            fprintf (stderr, "cpkg: cannot create %s: %s\n", destination, strerror (errno));
            return -1;
        }
    }

    return 0;
}

static int
NftwInstallCallback (const char *path, const struct stat *sb, int typeflag, struct FTW *ftw)
{
    const char *relative;
    size_t source_len;

    (void) sb;
    (void) ftw;

    source_len = strlen (g_src_dir);
    relative = path + source_len;
    if (*relative == '/')
        relative++;
    if (*relative == '\0')
        return 0;

    if (typeflag == FTW_F)
        return InstallOneFile (path, relative);
    if (typeflag == FTW_D)
        return InstallOneDirectory (relative);

    return 0;
}

int
install_dir_to_multi (const char *src_dir, const char *const *dst_bases, int dst_count,
                      InstallList *list)
{
    int i;

    if (src_dir == NULL || dst_bases == NULL || dst_count <= 0 || list == NULL)
        return -1;

    for (i = 0; i < dst_count; i++)
    {
        if (dst_bases[i] == NULL)
            continue;
        if (MakeDirs (dst_bases[i]) != 0)
        {
            fprintf (stderr, "cpkg: cannot create %s: %s\n", dst_bases[i], strerror (errno));
            return -1;
        }
    }

    g_dst_bases = dst_bases;
    g_dst_count = dst_count;
    g_install_list = list;
    g_src_dir = src_dir;

    if (nftw (src_dir, NftwInstallCallback, 20, FTW_PHYS) != 0)
    {
        fprintf (stderr, "cpkg: cannot traverse %s\n", src_dir);
        return -1;
    }

    return 0;
}
