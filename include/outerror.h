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
#ifndef CPKG_OUTERROR_H
#define CPKG_OUTERROR_H

/* 所有 CPKG_* 入口函数的返回码。
 *
 * 数值属于公开接口：它们会直接成为进程退出码。禁止重排已有成员；
 * 新错误码只能在所属分段的末尾追加，并同步在 ErrorArg () 中添加分支。 */
typedef enum ErrorInfo
{
    Successful = 0,           // 操作成功

    // ---------------- build 构建阶段 (1..19) ----------------
    ReadConfigFile = 1,       // 无法读取或解析 config.txt
    ChangeDir = 2,            // 无法进入项目目录
    CreateCpkgDir = 3,        // 无法创建 .cpkg 工作目录
    CreateConfigJsonFile = 4, // 无法创建 .cpkg/config.json
    CreateLibsDir = 5,        // 无法创建 .cpkg/libs 目录
    LibNotExist = 6,          // 没有库文件匹配 files.libs 中的模式
    CreateIncludeDir = 7,     // 无法创建 .cpkg/include 目录
    IncludeNotExist = 8,      // 没有头文件匹配 files.include 中的模式
    GzipConfigFile = 9,       // 无法压缩 config.json
    MemoryAllocError = 10,    // 内存分配失败
    HashComputeError = 11,    // SHA-256 计算失败
    GzipPocketFile = 12,      // 无法压缩 libs/include/manual 载荷
    ParseConfigFormat = 13,   // 无法把配置序列化为 JSON
    CreateEndFile = 14,       // 无法创建最终的 .cpl 文件
    ManualNotExist = 15,      // 没有手册文件匹配 files.manual 中的模式
    CreateManualDir = 16,     // 无法创建 .cpkg/manual 目录
    InvalidPackageName = 17,  // 包名含有对路径不安全的字符

    // ---------------- install 安装阶段 (20..39) ----------------
    OpenCPLFile = 20,                // 无法打开 .cpl 包文件
    ReadHashError = 21,              // 无法读取包内的 SHA-256 摘要
    InvalidMagicError = 22,          // 魔术字不符，不是 .cpl 包
    ReadJsonSizeError = 23,          // 无法读取配置块长度
    ReadJsonMemoryError = 24,        // 无法读取压缩的配置块
    ReadPocketSizeError = 25,        // 无法读取载荷块长度
    ReadPocketMemoryError = 26,      // 无法读取压缩的载荷块
    HashMismatchError = 27,          // 摘要不符：包已损坏或被篡改
    DecompressJsonError = 28,        // 无法解压配置块
    WriteTempConfigError = 29,       // 无法写入临时配置
    ParseConfigError = 30,           // 无法解析包内嵌的配置
    DecompressPocketError = 31,      // 无法解压载荷归档
    InstallLibsError = 32,           // 无法安装库文件
    InstallIncludeError = 33,        // 无法安装头文件
    CreateManifestError = 34,        // 无法写入安装清单
    CreateTempDirError = 35,         // 无法创建临时目录
    ReadRecordInformationError = 36, // 无法读取安装清单
    InstallManualsError = 37,        // 无法安装手册文件
    PermissionError = 38,            // 该操作需要 root 权限

    // ---------------- remove 卸载阶段 (40..49) ----------------
    RemoveFilesError = 40, // 有一个或多个文件无法删除

    // ---------------- list 列表阶段 (50..54) ----------------
    OpenWorkDirError = 50, // 无法打开清单目录

    // ---------------- manual 手册阶段 (60..64) ----------------
    NoTranslationManual = 60, // 该包没有安装手册
    CantOpenManual = 61,      // 无法打开手册文件
} ErrorInfo;

/* 把错误码对应的中文说明输出到 stderr。 */
void ErrorArg (int error_code);

#endif /* CPKG_OUTERROR_H */
