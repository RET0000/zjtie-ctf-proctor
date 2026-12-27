# 经院杯监考系统

Rust 工作区包含原生客户端、服务端和内嵌的管理后台。两个程序共用根目录的 `Cargo.lock`。考试网站需另行部署。

## 下载与试用

从 [GitHub Releases](https://github.com/RET0000/zjtie-ctf-proctor/releases) 下载与操作系统匹配的二进制包。Windows x64 用户下载 `zjtie-exam-windows-x86_64.zip`，无需安装 Rust 或 Node.js。

1. 完整解压，双击 `start-local.cmd`，保留控制台窗口。脚本只监听本机，使用端口 8787。
2. 打开 [管理后台](http://127.0.0.1:8787/admin/)。首次启动时从控制台读取管理密码。试用数据存放在 `%LOCALAPPDATA%\ExamProctor\local-demo`，再次登录可查看其中的 `admin.json`。如果指定了 `ADMIN_PASSWORD`，则使用该密码。
3. 双击 `exam-client-rs.exe` 验证连接。正式使用前在后台设置实际考试地址、接入策略和权限。仅在获得授权的设备上开始监考，提前告知考生截图、设备信息和事件记录的采集范围。
4. 结束会话并退出客户端，在服务端窗口按 Ctrl+C 关闭服务。

**局域网部署**请单独启动 [服务端](exam-server-rs/README.md)，配置 `DATA_DIR` 并限制网络访问。直接运行服务端默认监听所有网卡。考生只需对应平台的客户端和 `config.json`，将 `serverUrl` 改为考生能访问的服务器地址，`websocketUrl` 留空即可自动使用同端口的 `/ws`。不要分发管理密码和服务端数据。

## 构建和测试

安装 Rust stable 和 Clippy。Windows 使用 MSVC 工具链及 Windows SDK。首次构建需要下载依赖，已有 Cargo 缓存时可加 `--offline`。从工程根目录运行命令。

```powershell
cargo test --workspace --locked
cargo build --workspace --release --locked
```

只构建一端时，将 `--workspace` 改为 `-p exam-server-rs` 或 `-p exam-client-rs`。两个程序生成在 `target/release/`。服务端已包含管理页，运行时无需 Node.js。

| 平台 | 打包命令 | 输出 |
| --- | --- | --- |
| Windows x64 | `.\build-all-rust.ps1 -WindowsOnly` | `dist/windows/` 和 `dist/zjtie-exam-windows-x86_64.zip` |
| Linux | `bash build-linux.sh` | `dist/linux/` 和 `dist/debian/` |
| Debian 服务端 | `bash build-debian.sh` | `dist/debian/`。已安装 `dpkg-deb` 时生成安装包 |
| macOS | `bash build-macos.sh` | `dist-macos/`，含客户端应用包 |

Windows 脚本省略 `-WindowsOnly` 时还会尝试使用本机 Docker 或 Zig 工具链跨平台构建。Linux 系统依赖见[构建工作流](.github/workflows/build-release.yml)。脚本在检测到 Node.js 时检查所有管理页脚本和浏览器测试脚本，建议使用 Node.js 22 或更高版本。

Windows 构建遇到问题时可按以下方式排查。

- `rustc.exe` 或依赖构建脚本报 `0xc0000142` 时，先在本机普通 PowerShell 运行 `rustc -vV` 和 `.\build-all-rust.ps1 -WindowsOnly`，对比受限环境的结果。
- MSVC 报 `D8050` 时可将 `CARGO_TARGET_DIR` 指向当前用户可写的纯英文目录。工程路径含非 ASCII 字符、临时目录为纯英文且未指定该变量时，Windows 脚本会自动选用 `%TEMP%\zjtie-exam-<路径摘要>` 作为编译缓存，并打印实际位置。打包结果始终在 `dist/`。

## Windows 本机试运行

```powershell
$env:HOST = "127.0.0.1"
$env:PUBLIC_HOST = "127.0.0.1"
$env:DATA_DIR = Join-Path $env:LOCALAPPDATA "ExamProctor\server"
.\target\release\exam-server-rs.exe
```

打开 [管理后台](http://127.0.0.1:8787/admin/)。首次启动且没有指定 `ADMIN_PASSWORD` 时，控制台显示生成的密码。客户端默认连接本机，可用 `--server` 临时指定其他地址。

**请把运行数据放在工程外。** 如果未设置 `DATA_DIR`，服务端会在当前工作目录创建 `data/`。恢复历史数据前先停止服务，完整复制同一套数据库、WAL 文件、配置和截图，再将 `DATA_DIR` 指向该副本。请勿合并不同场次的目录。清理缓存前确认 `target/` 和发布目录中没有运行数据或需要保留的报告。

## 目录与验证

- [客户端](exam-client-rs/README.md) 包含原生界面、设备适配、配置与离线队列。
- [服务端](exam-server-rs/README.md) 包含 HTTP、WebSocket、SQLite 和 `public/admin/`。制作 Chrome 扩展包需要另备 `plugin-template/`，本工程未附该模板。
- `assets/logo.png` 供两端共用。`scripts/` 存放构建辅助脚本。
- [测试与不变量](exam-server-rs/tests/INVARIANTS.md) 记录浏览器测试、诊断构建和本机压测方法。两项依赖本机 TCP、DNS 和进程状态的 Windows 测试默认忽略，按需在获准的设备上单独运行。
- [历史重构说明](docs/重构说明.md) 和 [实时监考压测](docs/实时监考压测.md) 保留当时的测量条件。历史程序、原始压测结果和账号数据均不随源码分发。

```powershell
cargo clippy --workspace --all-targets --all-features --locked
cargo test --locked -p exam-server-rs --features live-trace
node scripts/check-js.cjs
```
