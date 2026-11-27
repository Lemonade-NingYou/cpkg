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

/* getopt_long () 是 GNU 扩展；这里显式声明特性宏，
 * 使代码在 CMakeLists.txt 使用的严格 -std=c99 下依然合法。 */
#define _GNU_SOURCE

#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>

#include "openapi.h"
#include "outerror.h"

/* 长选项表。每个条目都必须在 g_short_options 中有对应的短选项，
 * 并且在 PrintUsage () 中有说明。 */
static const struct option g_long_options[] = {
    { "build", required_argument, NULL, 'b' },  { "install", required_argument, NULL, 'i' },
    { "remove", required_argument, NULL, 'r' }, { "list", no_argument, NULL, 'l' },
    { "manual", required_argument, NULL, 'm' }, { "help", no_argument, NULL, 'h' },
    { "version", no_argument, NULL, 'V' },      { NULL, 0, NULL, 0 }
};

static const char g_short_options[] = "b:i:r:lm:hV";

static void
PrintUsage (FILE *stream, const char *program)
{
    fprintf (stream, "Usage: %s [OPTION]...\n\n", program);
    fprintf (stream, "  -b, --build <DIR>      Build a .cpl package from DIR/config.txt\n");
    fprintf (stream, "  -i, --install <FILE>   Verify and install a .cpl package (needs root)\n");
    fprintf (stream, "  -r, --remove <NAME>    Uninstall a package (needs root)\n");
    fprintf (stream, "  -l, --list             List installed packages\n");
    fprintf (stream, "  -m, --manual <NAME>    Show the manual of an installed package\n");
    fprintf (stream, "  -h, --help             Show this help and exit\n");
    fprintf (stream, "  -V, --version          Show version information and exit\n\n");
    fprintf (stream, "Exit status is 0 on success; any other value identifies the error\n");
    fprintf (stream, "(see include/outerror.h).\n");
}

/* 把 ErrorInfo 返回值转换为进程退出码。 */
static int
ReportResult (int result)
{
    if (result == Successful)
        return EXIT_SUCCESS;

    ErrorArg (result);
    return EXIT_FAILURE;
}

int
main (int argc, char *argv[])
{
    int opt;

    if (argc == 1)
    {
        PrintUsage (stderr, argv[0]);
        return EXIT_FAILURE;
    }

    while ((opt = getopt_long (argc, argv, g_short_options, g_long_options, NULL)) != -1)
    {
        switch (opt)
        {
        case 'b':
            {
                return ReportResult (CPKG_build (optarg));
            }
        case 'i':
            {
                return ReportResult (CPKG_install (optarg));
            }
        case 'r':
            {
                return ReportResult (CPKG_remove (optarg));
            }
        case 'm':
            {
                return ReportResult (CPKG_manual (optarg, NULL));
            }
        case 'l':
            {
                return ReportResult (CPKG_list ());
            }
        case 'h':
            {
                PrintUsage (stdout, argv[0]);
                return EXIT_SUCCESS;
            }
        case 'V':
            {
                printf ("cpkg %s\n", CPKG_VERSION);
                return EXIT_SUCCESS;
            }
        default:
            {
                // getopt_long () 已经输出过诊断信息。
                PrintUsage (stderr, argv[0]);
                return EXIT_FAILURE;
            }
        }
    }

    if (optind < argc)
    {
        fprintf (stderr, "cpkg: unexpected argument: %s\n", argv[optind]);
        PrintUsage (stderr, argv[0]);
        return EXIT_FAILURE;
    }

    PrintUsage (stderr, argv[0]);
    return EXIT_FAILURE;
}
