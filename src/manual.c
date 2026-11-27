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
#include <ctype.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "openapi.h"
#include "outerror.h"
#include "utils.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define LINE_MAX_LEN 1024
#define WORD_MAX_LEN 64

// ANSI SGR 转义序列，按语法类别分组。
#define VS_COMMENT "\033[38;5;71m"
#define VS_PREPROC "\033[38;5;176m"
#define VS_TYPE "\033[38;5;74m"
#define VS_STMT "\033[38;5;176m"
#define VS_STRING "\033[38;5;173m"
#define VS_NUMBER "\033[38;5;151m"
#define VS_FUNC "\033[38;5;187m"
#define VS_VAR "\033[38;5;117m"
#define VS_RESET "\033[0m"

#define INLINE_CODE "\033[38;5;245m"
#define INLINE_BOLD "\033[1m"
#define INLINE_ITALIC "\033[3m"
#define INLINE_STRIKE "\033[9m"
#define INLINE_LINK "\033[4;38;5;39m"
#define INLINE_URL "\033[38;5;245m"

#define HEADING_1 "\033[1;4;38;5;44m"
#define HEADING_2 "\033[1;38;5;39m"
#define HEADING_3 "\033[1;38;5;176m"
#define HEADING_4 "\033[1;38;5;180m"
#define HEADING_5 "\033[1;38;5;114m"
#define HEADING_6 "\033[1;38;5;245m"

static const char *const g_stmt_keywords[] = { "if",     "else", "for",     "while", "do",
                                               "switch", "case", "default", "break", "continue",
                                               "return", "goto", NULL };

static const char *const g_type_keywords[] = {
    "int",       "char",           "void",     "float",    "double",   "long",    "short",
    "signed",    "unsigned",       "struct",   "union",    "enum",     "typedef", "const",
    "static",    "extern",         "register", "volatile", "inline",   "sizeof",  "_Bool",
    "_Complex",  "_Imaginary",     "restrict", "_Alignas", "_Alignof", "_Atomic", "_Thread_local",
    "_Noreturn", "_Static_assert", "_Generic", "auto",     NULL
};

static const char *const g_preproc_keywords[] = { "include", "define", "ifdef",   "ifndef", "endif",
                                                  "pragma",  "error",  "warning", "undef",  "if",
                                                  "else",    "elif",   "line",    NULL };

// ---------------- C 语法高亮 ----------------

/* 当 `word` 出现在以 NULL 结尾的表 `table` 中时返回 true。 */
static bool
IsKeyword (const char *word, const char *const *table)
{
    int i;

    for (i = 0; table[i] != NULL; i++)
    {
        if (strcmp (word, table[i]) == 0)
            return true;
    }

    return false;
}

/* 查找从 `p` 开始的块注释的结束标记；注释延续到下一行时返回 NULL。 */
static const char *
FindBlockCommentEnd (const char *p)
{
    return strstr (p + 2, "*/");
}

/* 以 `colour` 输出一段注释，返回继续扫描的位置。 */
static const char *
EmitComment (const char *p, const char *colour)
{
    const char *end = FindBlockCommentEnd (p);

    if (end == NULL)
    {
        printf ("%s%s" VS_RESET, colour, p);
        return p + strlen (p);
    }

    printf ("%s%.*s" VS_RESET, colour, (int) (end - p + 2), p);
    return end + 2;
}

/* 输出一个引号字面量，返回结束引号之后的位置。 */
static const char *
EmitQuoted (const char *p, char quote)
{
    printf (VS_STRING);
    putchar (*p++);

    while (*p != '\0' && *p != quote)
    {
        if (*p == '\\' && *(p + 1) != '\0')
        {
            printf ("%c%c", *p, *(p + 1));
            p += 2;
            continue;
        }
        putchar (*p++);
    }

    if (*p == quote)
        putchar (*p++);
    printf (VS_RESET);

    return p;
}

/* 输出一个标识符，按关键字表决定颜色。 */
static const char *
EmitIdentifier (const char *p)
{
    const char *start = p;
    const char *lookahead = NULL;
    char word[WORD_MAX_LEN];
    int len;

    while (isalnum ((unsigned char) *p) || *p == '_')
        p++;

    len = (int) (p - start);
    if (len >= (int) sizeof (word))
    {
        printf ("%.*s", len, start);
        return p;
    }

    memcpy (word, start, (size_t) len);
    word[len] = '\0';

    if (IsKeyword (word, g_preproc_keywords))
    {
        printf (VS_PREPROC "%s" VS_RESET, word);
        return p;
    }
    if (IsKeyword (word, g_stmt_keywords))
    {
        printf (VS_STMT "%s" VS_RESET, word);
        return p;
    }
    if (IsKeyword (word, g_type_keywords))
    {
        printf (VS_TYPE "%s" VS_RESET, word);
        return p;
    }

    lookahead = p;
    while (*lookahead == ' ' || *lookahead == '\t')
        lookahead++;

    printf (*lookahead == '(' ? VS_FUNC "%s" VS_RESET : VS_VAR "%s" VS_RESET, word);
    return p;
}

/* 输出一个数字字面量。 */
static const char *
EmitNumber (const char *p)
{
    printf (VS_NUMBER);
    while (isdigit ((unsigned char) *p) || *p == '.')
        putchar (*p++);
    printf (VS_RESET);

    return p;
}

/* 输出 #include 指令中的 `<header>` 部分。 */
static const char *
EmitAngleHeader (const char *p)
{
    printf (VS_STRING);
    while (*p != '\0')
    {
        putchar (*p);
        if (*p++ == '>')
            break;
    }
    printf (VS_RESET);

    return p;
}

/* 该行是否为 #include 指令（忽略行首空白）。 */
static bool
IsIncludeLine (const char *line)
{
    const char *p = line;

    while (*p == ' ' || *p == '\t')
        p++;

    return *p == '#' && strncmp (p, "#include", 8) == 0;
}

/* 输出一行带语法高亮的 C 源码。 */
static void
HighlightCLine (const char *line)
{
    bool include_line = IsIncludeLine (line);
    bool in_angle = false;
    const char *p = line;

    while (*p != '\0')
    {
        if (*p == '/' && *(p + 1) == '/')
        {
            EmitComment (p, VS_COMMENT);
            break;
        }
        if (*p == '/' && *(p + 1) == '*')
        {
            p = EmitComment (p, VS_COMMENT);
        }
        else if (in_angle)
        {
            p = EmitAngleHeader (p);
            in_angle = false;
        }
        else if (*p == '"')
        {
            p = EmitQuoted (p, '"');
        }
        else if (*p == '\'')
        {
            p = EmitQuoted (p, '\'');
        }
        else if (include_line && *p == '<')
        {
            in_angle = true;
            p = EmitAngleHeader (p);
            in_angle = false;
        }
        else if (p == line && *p == '#')
        {
            printf (VS_PREPROC "%c" VS_RESET, *p++);
        }
        else if (isdigit ((unsigned char) *p))
        {
            p = EmitNumber (p);
        }
        else if (isalpha ((unsigned char) *p) || *p == '_')
        {
            p = EmitIdentifier (p);
        }
        else
        {
            putchar (*p++);
        }
    }

    putchar ('\n');
}

// ---------------- Markdown 渲染 ----------------

/* 以 `colour` 输出 `text` 这段 `len` 字节的文本。 */
static void
EmitSpan (const char *text, size_t len, const char *colour)
{
    printf ("%s%.*s" VS_RESET, colour, (int) len, text);
}

/* 输出 `[text](url)` 链接，返回链接之后的位置；
 * 若 `p` 处不是完整链接则返回 NULL。 */
static const char *
EmitLink (const char *p)
{
    const char *close_bracket = strchr (p + 1, ']');
    const char *close_paren = NULL;

    if (close_bracket == NULL || *(close_bracket + 1) != '(')
        return NULL;

    close_paren = strchr (close_bracket + 2, ')');
    if (close_paren == NULL)
        return NULL;

    EmitSpan (p + 1, (size_t) (close_bracket - p - 1), INLINE_LINK);
    printf (" (");
    EmitSpan (close_bracket + 2, (size_t) (close_paren - close_bracket - 2), INLINE_URL);
    printf (")");

    return close_paren + 1;
}

/* 输出 `**加粗**` 或 `~~删除线~~`，返回该片段之后的位置；
 * 若不是完整片段则返回 NULL。 */
static const char *
EmitDoubleDelimited (const char *p, const char *delimiter, const char *colour)
{
    const char *end = strstr (p + 2, delimiter);

    if (end == NULL)
        return NULL;

    EmitSpan (p + 2, (size_t) (end - p - 2), colour);
    return end + 2;
}

/* 输出 `*斜体*`；若不是完整片段则返回 NULL。 */
static const char *
EmitStarItalic (const char *p)
{
    const char *end = strchr (p + 1, '*');

    if (end == NULL || end == p + 1)
        return NULL;

    EmitSpan (p + 1, (size_t) (end - p - 1), INLINE_ITALIC);
    return end + 1;
}

/* 输出 `_斜体_`。单词内部的连续下划线（如 camel_case_name）不作处理，
 * 与常见 Markdown 实现保持一致。 */
static const char *
EmitUnderscoreItalic (const char *p, const char *line)
{
    const char *end = NULL;
    bool left_boundary;

    left_boundary = (p == line) || !isalnum ((unsigned char) *(p - 1));
    if (!left_boundary)
        return NULL;

    end = strchr (p + 1, '_');
    if (end == NULL || end == p + 1 || isalnum ((unsigned char) *(end + 1)))
        return NULL;

    EmitSpan (p + 1, (size_t) (end - p - 1), INLINE_ITALIC);
    return end + 1;
}

/* 输出反引号包裹的行内代码；反引号未闭合时返回 NULL。 */
static const char *
EmitInlineCode (const char *p)
{
    const char *end = strchr (p + 1, '`');

    if (end == NULL)
        return NULL;

    EmitSpan (p + 1, (size_t) (end - p - 1), INLINE_CODE);
    return end + 1;
}

/* 处理 `p` 处的行内结构，返回新的位置；
 * 若 `p` 处不是任何结构、应当原样输出则返回 NULL。 */
static const char *
RenderInlineConstruct (const char *p, const char *line)
{
    if (*p == '`')
        return EmitInlineCode (p);
    if (*p == '*' && *(p + 1) == '*')
    {
        const char *next = EmitDoubleDelimited (p, "**", INLINE_BOLD);

        if (next != NULL)
            return next;
    }
    if (*p == '~' && *(p + 1) == '~')
    {
        const char *next = EmitDoubleDelimited (p, "~~", INLINE_STRIKE);

        if (next != NULL)
            return next;
    }
    if (*p == '*')
        return EmitStarItalic (p);
    if (*p == '_')
        return EmitUnderscoreItalic (p, line);
    if (*p == '[')
        return EmitLink (p);

    return NULL;
}

/* 渲染行内 Markdown：代码、加粗、斜体、删除线与链接。 */
static void
RenderInlineText (const char *line)
{
    const char *p = line;

    while (*p != '\0')
    {
        const char *next = NULL;

        if (*p == '\\' && *(p + 1) != '\0')
        {
            putchar (*(p + 1));
            p += 2;
            continue;
        }

        next = RenderInlineConstruct (p, line);
        if (next != NULL)
        {
            p = next;
            continue;
        }

        putchar (*p++);
    }
}

/* 原地去掉 ATX 标题末尾的空白与收尾的 '#'。 */
static void
TrimHeading (char *text)
{
    size_t len = strlen (text);

    while (len > 0 && (text[len - 1] == '#' || text[len - 1] == ' ' || text[len - 1] == '\t'))
        text[--len] = '\0';
}

/* 以 `level`（1..6）级标题的样式输出 `text`。 */
static void
EmitHeading (int level, const char *text)
{
    static const char *const styles[] = { HEADING_1, HEADING_2, HEADING_3,
                                          HEADING_4, HEADING_5, HEADING_6 };

    if (level == 1)
        putchar ('\n');
    printf ("%s%s" VS_RESET "\n", styles[level - 1], text);
}

/* 输出 ATX 标题行；当 `text` 确实是标题时返回 true。 */
static bool
TryRenderHeading (char *text)
{
    int level = 0;
    int offset;
    char *heading = NULL;

    while (level < 6 && text[level] == '#')
        level++;
    if (level == 0)
        return false;
    if (text[level] != ' ' && text[level] != '\t' && text[level] != '\0')
        return false;

    offset = level;
    while (text[offset] == ' ' || text[offset] == '\t')
        offset++;

    heading = text + offset;
    TrimHeading (heading);
    EmitHeading (level, heading);

    return true;
}

// ---------------- 手册入口 ----------------

/* 构造已安装手册的目录与文件路径，成功返回 0。 */
static int
BuildManualPaths (const char *pocket_name, char *dir, size_t dir_size, char *file, size_t file_size)
{
    if (snprintf (dir, dir_size, "%s%s", MANUAL_PATH, pocket_name) >= (int) dir_size)
        return -1;
    if (snprintf (file, file_size, "%s/manual.txt", dir) >= (int) file_size)
        return -1;

    return 0;
}

/* 去掉行尾换行并返回第一个非空白字符。 */
static char *
StripLine (char *line)
{
    size_t len = strlen (line);
    char *trimmed = line;

    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
        line[--len] = '\0';
    while (*trimmed == ' ' || *trimmed == '\t')
        trimmed++;

    return trimmed;
}

/* 渲染手册中一行非代码内容。 */
static void
RenderMarkdownLine (char *line)
{
    char *trimmed = StripLine (line);

    if (TryRenderHeading (trimmed))
        return;

    RenderInlineText (line);
    putchar ('\n');
}

/* 逐行渲染手册文件，遇到围栏代码块时切换为 C 语法高亮。 */
static void
RenderManual (FILE *manual)
{
    char line[LINE_MAX_LEN];
    bool in_code_block = false;

    while (fgets (line, sizeof (line), manual) != NULL)
    {
        char *trimmed = StripLine (line);

        // 围栏代码块可以带语言标记（例如 ```c）。
        if (strncmp (trimmed, "```", 3) == 0)
        {
            in_code_block = !in_code_block;
            continue;
        }

        if (in_code_block)
            HighlightCLine (line);
        else
            RenderMarkdownLine (line);
    }
}

int
CPKG_manual (const char *pocket_name, char *node)
{
    char manual_dir[PATH_MAX];
    char manual_path[PATH_MAX];
    FILE *manual = NULL;

    (void) node; // 章节选择功能尚未实现。

    if (!IsSafePackageName (pocket_name))
        return InvalidPackageName;

    if (BuildManualPaths (pocket_name, manual_dir, sizeof (manual_dir), manual_path,
                          sizeof (manual_path)) != 0)
        return NoTranslationManual;

    if (!is_dir (manual_dir))
        return NoTranslationManual;

    manual = fopen (manual_path, "r");
    if (manual == NULL)
        return CantOpenManual;

    RenderManual (manual);
    fclose (manual);

    return Successful;
}
