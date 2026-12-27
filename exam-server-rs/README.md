# 浙江经济职业技术学院 · 经院杯监考服务端与管理后台（Rust 重构版）

服务端使用 Rust、Axum、Tokio 和 SQLite，管理后台随二进制嵌入。可与同一工作区的 [Rust 客户端](../exam-client-rs/README.md) 配合使用。升级前请先备份旧库和截图，在副本上测试迁移。构建与数据目录约定见[工程说明](../README.md)。

## 主要改进

- **单文件零依赖部署**：内置 SQLite（`rusqlite` bundled）与管理后台前端静态资源，不依赖 Node.js 运行时。
- **高并发低内存**：Tokio 异步网络 + Axum HTTP + 独立 WebSocket 推流/信令 Hub。
- **实时画面双模兼容**：同时支持原版 WebRTC（`offer`/`answer`/`ice`，兼容 Chrome 扩展与 Electron 客户端）和 Rust 客户端低延迟直推（`live_frame`）。
- **AI 工具使用预警**：自动识别客户端上报的 `ai_traffic` / `ai_window` 事件并强制标记为 `warning`，计算 `ai_detected` 高风险标记；新增 `/admin/api/alerts` 预警接口，管理后台会话页实时轮询展示红色“AI 预警”卡片，并支持通过策略中的 `aiDetect` 开关控制是否启用。
- **内置匹配插件构建器**：支持后台 `/admin/api/plugin.zip` 下载与命令行 `--build-plugin` 一键生成匹配当前 IP/端口/令牌的 Chrome 插件包。

## 启动与环境变量

以下命令从工程根目录执行，仅监听本机。先停止服务再尝试命令行打包。Chrome 扩展模板是可选的外部资源，使用插件打包功能前需设置 `PLUGIN_TEMPLATE_DIR` 或提供 `plugin-template/`。普通客户端和管理后台不需要模板。

```powershell
cargo build --locked --release -p exam-server-rs
$env:HOST = "127.0.0.1"
$env:PUBLIC_HOST = "127.0.0.1"
$env:DATA_DIR = Join-Path $env:LOCALAPPDATA "ExamProctor\server"
.\target\release\exam-server-rs.exe

# 生成匹配 Chrome 插件包（可选指定 IP）
.\target\release\exam-server-rs.exe --build-plugin
.\target\release\exam-server-rs.exe --build-plugin --host 10.20.73.109
```

服务端读取以下环境变量。

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `HTTP_PORT` | `8787` | HTTP API 与管理后台端口 |
| `WS_PORT` | `8788` | 旧客户端的兼容端口，设为 0 可关闭。新客户端使用 HTTP 端口下的 `/ws` |
| `HOST` | `0.0.0.0` | 监听地址 |
| `PUBLIC_HOST` | 空 | 手动指定对外访问 IP（默认按有线 > 无线 > 其他自动识别物理网卡） |
| `DATA_DIR` | `./data` | 数据库、策略、密码与截图保存目录 |
| `ADMIN_PASSWORD` | 空 | 管理后台密码（未设置时首次自动生成 12 位随机密码并写入 `data/admin.json`） |
| `PLUGIN_TEMPLATE_DIR` | 自动查找 | `plugin-template/` 模板目录路径 |

## 编译与测试

```powershell
cargo test --locked -p exam-server-rs
cargo build --release --locked -p exam-server-rs
```

属性测试、Z3 模型、反例、验证边界以及本地复测命令见 [不变量与回归验证](tests/INVARIANTS.md)。

## 会话详情刷新

`GET /admin/api/sessions/{id}` 默认返回完整的 `session`、`events` 和 `screenshots`。管理页面首次请求加上 `X-History-Version: initial`，再将响应的 `historyVersion` 原样用于下一次同会话刷新。每次响应都包含最新的会话信息。缺失的历史字段沿用上一份，返回的数组应整体替换旧内容，空数组表示该类记录已清空。页面切换、丢失本地历史时须重新获取完整数据。旧服务端忽略请求头，页面仍能读取完整响应。

版本标记只存在于当前 SQLite 连接的临时表中。首次打开旧库会新增两个账号和设备的组合索引，保留旧索引。升级前请备份并为建索引预留磁盘空间和启动时间。
