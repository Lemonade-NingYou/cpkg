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
#ifndef CPKG_OPENAPI_H
#define CPKG_OPENAPI_H

#include <stdbool.h>
#include <stdio.h>

// `cpkg -V` 输出的版本号，必须与 CMakeLists.txt 中的 CPKG_VERSION 保持一致。
#define CPKG_VERSION "2.0.0-beta"

/* 把 `build_path` 处的项目打包成 .cpl 文件。
 * 以下所有入口成功时返回 Successful (0)，失败时返回 ErrorInfo 错误码。 */
int CPKG_build (char *build_path);
int CPKG_install (char *install_path);
int CPKG_remove (char *pocket_name);
int CPKG_list (void);

/* 渲染已安装包的手册。`node` 用于选择章节，目前尚未实现，请传 NULL。 */
int CPKG_manual (const char *pocket_name, char *node);

#endif /* CPKG_OPENAPI_H */
