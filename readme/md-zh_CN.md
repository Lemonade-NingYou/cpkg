<div align="center">
  <img src="../image/cpkg icon.jpg" alt="cpkg Icon" width="200">

  ![License](https://img.shields.io/badge/license-GPLv3-blue.svg)
  ![Platform](https://img.shields.io/badge/platform-Linux-green.svg)
  ![Version](https://img.shields.io/badge/version-2.0.0--beta-brightgreen.svg)
  ![Status](https://img.shields.io/badge/status-公测版-brightgreen.svg)

  **轻松构建、安装与管理 C 库**
</div>

# cpkg - 一个轻量级的 C 包管理器

[English](../README.md) | 中文 | [Deutsch](md-de_DE.md)

cpkg 把一组 C 头文件、库文件和手册页打包成单个 `.cpl` 文件，使用 SHA-256
校验完整性，安装到类 Debian 系统的系统目录，并记录每个已安装文件以便干净卸载。

---

## 目录

- [特性](#特性)
- [环境要求](#环境要求)
- [从源码构建](#从源码构建)
- [快速开始](#快速开始)
- [命令行](#命令行)
- [配置文件 config.txt](#配置文件-configtxt)
- [文件格式 .cpl](#文件格式-cpl)
- [安装位置](#安装位置)
- [安全模型](#安全模型)
- [退出码](#退出码)
- [已知限制](#已知限制)
- [开发](#开发)
- [贡献](#贡献)
- [许可证](#许可证)

## 特性

| 功能 | 状态 | 说明 |
|------|------|------|
| `build` | ✅ | 在 `.cpkg/` 中暂存文件，压缩后生成 `<PocketName>-<version>.cpl` |
| `install` | ✅ | 校验魔术字与 SHA-256，解压、安装并写入清单 |
| `remove` | ✅ | 只删除 `/usr/lib/`、`/usr/include/`、`/usr/share/cpkg/manual/` 下的文件 |
| `list` | ✅ | 列出 `/var/cache/cpkg` 中所有清单的元数据 |
| `manual` | ✅ | 以 Markdown 样式与 C 语法高亮渲染 `manual.txt` |
| SHA-256 校验 | ✅ | 数据块任何改动都会在解压前被发现 |
| 路径穿越防护 | ✅ | 解压时拒绝绝对路径与 `..` 成员 |
| 包名校验 | ✅ | `PocketName` 只允许 `[A-Za-z0-9._+-]` |
| root 检查 | ✅ | `install` 在非 root 环境下明确拒绝执行 |

`strict`、`flatten`、`ignore_hidden`、`follow_symlinks`、`files.exclude`、
`files.special` **目前只解析、未实现**，详见[已知限制](#已知限制)。

## 环境要求

- Linux，且为 64 位 multiarch 布局（`/usr/lib/x86_64-linux-gnu`、
  `/usr/include/x86_64-linux-gnu`）。
- C99 编译器（GCC >= 9 或 Clang >= 10）与 CMake >= 3.16。
- 依赖库的开发包：

| 依赖 | 用途 | 许可证 |
|------|------|--------|
| `libyaml-dev` | 解析 `config.txt`（YAML） | MIT |
| `libarchive-dev` | gzip/tar 读写 | BSD-2-Clause |
| `libssl-dev` | SHA-256（`EVP_*`） | Apache-2.0 |
| `libcjson-dev` | 读取清单与内嵌 JSON | MIT |

Debian/Ubuntu：

```bash
sudo apt install build-essential cmake pkg-config \
                 libyaml-dev libarchive-dev libssl-dev libcjson-dev
```

## 从源码构建

```bash
git clone https://github.com/Lemonade-NingYou/cpkg.git
cd cpkg
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
sudo cmake --install build
```

`cmake --install` 会安装 `cpkg` 可执行文件、`README.md` 与 `LICENSE`。
需要带静态分析器的调试构建时：

```bash
cmake -S . -B build-debug -DCMAKE_BUILD_TYPE=Debug -DCPKG_ANALYZER=ON
cmake --build build-debug
```

另有 `debug-lint` 目标：`cmake --build build --target debug-lint`，
会把 GCC `-fanalyzer` 的报告写入 `./debug.log`。

## 快速开始

```bash
# 1. 描述库的信息
cat > config.txt <<'EOF'
PocketName: mylib
version: 1.2.3
license: MIT
description: 一个示例库。
files:
  include:
    - include/*.h
  libs:
    - build/*.so
  manual:
    - docs/manual.txt
EOF

# 2. 构建（生成 mylib-1.2.3.cpl）
cpkg -b .

# 3. 安装（需要 root）
sudo cpkg -i mylib-1.2.3.cpl

# 4. 查看与卸载
cpkg -l
sudo cpkg -r mylib
```

## 命令行

```text
Usage: cpkg [OPTION]...

  -b, --build <DIR>      Build a .cpl package from DIR/config.txt
  -i, --install <FILE>   Verify and install a .cpl package (needs root)
  -r, --remove <NAME>    Uninstall a package (needs root)
  -l, --list             List installed packages
  -m, --manual <NAME>    Show the manual of an installed package
  -h, --help             Show this help and exit
  -V, --version          Show version information and exit
```

每次调用只能给一个选项。未知选项、缺少参数或多余参数都会在 `stderr` 输出
提示并附带用法说明。

### `-b, --build <DIR>`

1. 读取 `<DIR>/config.txt`（YAML）。
2. 清空并重建 `<DIR>/.cpkg/`，避免上次构建的残留文件混入新包。
3. 把 `files.include`、`files.libs`、`files.manual` 匹配到的文件分别复制到
   `.cpkg/include`、`.cpkg/libs`、`.cpkg/manual`。
4. 写出 `.cpkg/config.json`，压缩配置与载荷，计算 SHA-256，
   并在 `<DIR>` 下生成 `<PocketName>-<version>.cpl`。

单个通配模式未匹配会给警告；若某一类**所有**模式都未匹配，则构建失败，
而不是静默生成空包。

### `-i, --install <FILE>`

1. 要求 root 权限。
2. 校验魔术字 `CPKG` 与 SHA-256。
3. 解压到 `/tmp/cpkg_temp/pocket`。
4. 库文件 → `/usr/lib/x86_64-linux-gnu/`；头文件 →
   `/usr/include/x86_64-linux-gnu/` **和** `/usr/include/`；手册 →
   `/usr/share/cpkg/manual/<PocketName>/`。
5. 写入 `/var/cache/cpkg/<PocketName>.json` 并清理临时文件。

### `-r, --remove <NAME>`

读取 `/var/cache/cpkg/<NAME>.json`，对 `installed_files` 中的每个路径先做
前缀白名单校验再删除，随后删除（空的）手册目录与清单文件本身。
无法删除或拒绝删除的文件会计数报告，只要有失败即返回非零退出码。

### `-l, --list`

逐个打印清单：名称、版本、作者、许可证、描述、主页、仓库。
`/var/cache/cpkg` 不存在不算错误。

### `-m, --manual <NAME>`

渲染 `/usr/share/cpkg/manual/<NAME>/manual.txt`：

- ATX 标题（`#` ... `######`），每级样式不同；
- 行内代码、**加粗**、*斜体*、~~删除线~~、`[文字](url)` 链接；
- 围栏代码块中的 C 语法高亮（关键字、类型、字面量、注释、预处理、
  函数名、变量名）。

按章节查看（`cpkg -m NAME SECTION`）尚未实现。

## 配置文件 config.txt

配置文件放在项目根目录，使用 YAML 语法。

```yaml
# config.txt - 示例配置

PocketName: mylib          # 必需
version: 1.2.3             # 必需

authors:
  - Alice <alice@example.com>
  - Bob <bob@example.com>

license: MIT
description: |
  示例库，演示 include/libs/manual 分开配置。
homepage: https://example.com/mylib
repository: https://github.com/example/mylib

# 打包哪些文件（glob(3) 模式，相对于 `cpkg -b` 的目录）
files:
  include:
    - include/*.h
  libs:
    - build/*.so
    - build/*.a
  manual:
    - docs/manual.txt

# 可选：归档内的目录名（默认值如下）
default_dirs:
  include: include
  libs: libs
  manual: manual

# 可选开关：接受并记录，但尚未实现
strict: false
flatten: false
ignore_hidden: true
follow_symlinks: false
```

### 字段说明

| 字段 | 类型 | 必需 | 行为 |
|------|------|------|------|
| `PocketName` | 字符串 | **是** | 包名。仅 `[A-Za-z0-9._+-]`，不能以 `.` 或 `-` 开头。用于输出文件名、安装目录和清单。 |
| `version` | 字符串 | **是** | 版本号，用于输出文件名。 |
| `authors` | 字符串列表 | 否 | 写入清单，`cpkg -l` 显示。 |
| `license` | 字符串 | 否 | 写入清单，`cpkg -l` 显示。 |
| `description` | 字符串 | 否 | 写入清单，`cpkg -l` 显示。 |
| `homepage` | 字符串 | 否 | 写入清单，`cpkg -l` 显示。 |
| `repository` | 字符串 | 否 | 写入清单，`cpkg -l` 显示。 |
| `files.include` | 模式列表 | 否 | 复制到 `.cpkg/include` 的头文件。 |
| `files.libs` | 模式列表 | 否 | 复制到 `.cpkg/libs` 的库文件。 |
| `files.manual` | 模式列表 | 否 | 复制到 `.cpkg/manual` 的手册。 |
| `files.exclude` | 模式列表 | 否 | **仅解析，无效果。** |
| `files.special` | 模式列表 | 否 | **仅解析，无效果。** |
| `default_dirs.include` | 字符串 | 否 | 计算安装路径时从头文件路径中去掉的前缀（默认 `include`）。 |
| `default_dirs.libs` | 字符串 | 否 | 同上，库文件（默认 `libs`）。 |
| `default_dirs.manual` | 字符串 | 否 | 同上，手册（默认 `manual`）。 |
| `strict` | 布尔 | 否 | **仅解析，无效果。** |
| `flatten` | 布尔 | 否 | **仅解析，无效果。** |
| `ignore_hidden` | 布尔 | 否 | **仅解析，无效果。** |
| `follow_symlinks` | 布尔 | 否 | **仅解析，无效果。** |

注意：

- 模式由 `glob (3)` 相对 `cpkg -b` 的目录展开，**不会**展开 `~`；
  请使用相对或绝对路径。
- 匹配到目录时会递归复制其内容。
- 清单中记录的安装路径由**被包含的文件名**推导，而不是 `default_dirs`：
  `libs/libfoo.a` 会变成 `<prefix>/libfoo.a`。

## 文件格式 .cpl

所有整数均为 32 位无符号**小端序**。

| 偏移 | 大小 | 内容 |
|------|------|------|
| 0 | 4 | 魔术字 `CPKG` |
| 4 | 32 | 下方数据块的 SHA-256 |
| 36 | 4 | 压缩配置块长度（`json_size`） |
| 40 | `json_size` | gzip(tar) 归档，内含单个 `config.json` |
| ... | 4 | 压缩载荷长度（`pocket_size`） |
| ... | `pocket_size` | gzip(tar) 归档，内含 `libs/`、`include/`、`manual/` |

哈希覆盖 `json_size | 配置块 | pocket_size | 载荷块`，即哈希之后的全部字节。
内层配置块是 gzip 压缩的 tar 归档，其中存放 `config.json`。

## 安装位置

| 归档条目 | 安装到 |
|----------|--------|
| `libs/<file>` | `/usr/lib/x86_64-linux-gnu/<file>` |
| `include/<file>` | `/usr/include/x86_64-linux-gnu/<file>` **和** `/usr/include/<file>` |
| `manual/<file>` | `/usr/share/cpkg/manual/<PocketName>/<file>` |
| - | 清单：`/var/cache/cpkg/<PocketName>.json` |
| - | 工作目录（锁）：`/var/cache/cpkg/.lock` |
| - | 临时解压根目录：`/tmp/cpkg_temp` |

## 安全模型

- 在解压、写入系统目录**之前**先校验 SHA-256。
- 解压时拒绝绝对路径、包含 `..` 或为空的归档成员。
- 卸载时拒绝任何不是绝对路径、或不在 `/usr/lib/`、`/usr/include/`、
  `/usr/share/cpkg/manual/` 之下的路径。
- `PocketName` 在读配置、解析包、卸载时都会校验，不可能逃出所属目录。
- 单个压缩块上限 1 GiB，恶意包无法在校验前耗尽内存。

## 退出码

`0` 表示成功，其余值表示出错的步骤（完整表见 `include/outerror.h`）：

| 退出码 | 含义 |
|--------|------|
| 1 | `config.txt` 缺失或非法 |
| 2 | 无法进入项目目录 |
| 6 / 8 / 15 | 库 / 头文件 / 手册没有匹配到文件 |
| 17 | `PocketName` 非法 |
| 22 | 不是 `.cpl` 文件（魔术字不符） |
| 27 | SHA-256 不符（包损坏或被篡改） |
| 30 | 内嵌配置无法解析 |
| 31 | 载荷无法解压 |
| 38 | 需要 root 权限 |
| 40 | 有文件无法删除 |

## 已知限制

1. **multiarch 路径写死**为 `x86_64-linux-gnu`，暂不支持 ARM/aarch64。
2. **`strict`、`flatten`、`ignore_hidden`、`follow_symlinks`、`files.exclude`、
   `files.special` 无实际效果**，只是被记录。
3. **临时目录是固定路径**（`/tmp/cpkg_temp`）且不私有；并发安装由锁文件串行化，
   但可预测的目录仍可能被符号链接攻击。计划改用 `mkdtemp (3)` 且权限仅 root。
4. **失败不回滚**：若库文件已写入而后安装头文件失败，库文件会残留且不写清单。
5. **没有依赖跟踪与升级**：`cpkg -i` 不知道同一头文件是否已被其他包占用。
6. **`cpkg -m NAME SECTION` 未实现。**
7. **手册渲染器把所有围栏代码块当作 C**，其他语言会显示 C 配色。
8. **仓库中还没有自动化测试**，见[开发](#开发)。

## 开发

- 代码规范：[`docs/CODING_STYLE.md`](../docs/CODING_STYLE.md)
  （GNU/UNIX C 风格，由 `.clang-format` 与 `.editorconfig` 约束）。
- 格式化：`clang-format -i src/*.c include/*.h`。
- 告警：默认构建使用 `-Wall -Wextra -Wpedantic`。

## 贡献

1. Fork [cpkg GitHub 仓库](https://github.com/Lemonade-NingYou/cpkg)。
2. 创建分支：`git switch -c fix/my-change`。
3. 使用约定式前缀提交（`fix:`、`feat:`、`docs:`、`style:` ...）。
4. 向 `main` 发起 pull request。

较大的改动请先开 issue 讨论。

## 联系方式

- 维护者：Lemonade-NingYou（GitHub issue 或邮件）
- 关于自由软件与许可的通用问题：[自由软件基金会](https://www.fsf.org/)。

## 许可证

```text
Copyright (C) 2026 Lemonade-NingYou

本程序是自由软件：你可以根据自由软件基金会发布的 GNU 通用公共许可证
（GPL）第 3 版或（你选择的）任何后续版本的条款重新分发和/或修改它。

本程序的分发是希望它有用，但不提供任何担保；甚至没有适销性或特定用途
适用性的隐含担保。详情请参阅 GNU 通用公共许可证。

你应该已经随本程序收到一份 GNU 通用公共许可证的副本；如果没有，
请访问 <https://www.gnu.org/licenses/>。
```

完整文本见 [LICENSE](../LICENSE)（也可向 Free Software Foundation, Inc.,
51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA 索取）。
