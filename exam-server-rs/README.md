# 浙江经济职业技术学院 · 经院杯监考服务端与管理后台（Rust 重构版）

使用 Rust（Axum + Tokio + Tokio-Tungstenite + Rusqlite）完全重写的单二进制监考服务端，与原 Node.js 版 `exam-server`、Chrome 监考插件（1.2.34）、Electron 监考客户端以及纯 Rust 监考客户端 `exam-client-rs` **协议 100% 兼容**，并可直接打开原有 SQLite 数据库（`data/proctor.db`）。

## 主要改进

- **单文件零依赖部署**：内置 SQLite（`rusqlite` bundled）与管理后台前端静态资源，不依赖 Node.js 运行时。
- **高并发低内存**：Tokio 异步网络 + Axum HTTP + 独立 WebSocket 推流/信令 Hub。
- **实时画面双模兼容**：同时支持原版 WebRTC（`offer`/`answer`/`ice`，兼容 Chrome 扩展与 Electron 客户端）和 Rust 客户端低延迟直推（`live_frame`）。
- **AI 工具使用预警**：自动识别客户端上报的 `ai_traffic` / `ai_window` 事件并强制标记为 `warning`，计算 `ai_detected` 高风险标记；新增 `/admin/api/alerts` 预警接口，管理后台会话页实时轮询展示红色“AI 预警”卡片，并支持通过策略中的 `aiDetect` 开关控制是否启用。
- **内置匹配插件构建器**：支持后台 `/admin/api/plugin.zip` 下载与命令行 `--build-plugin` 一键生成匹配当前 IP/端口/令牌的 Chrome 插件包。

## 启动与环境变量

```powershell
# 直接运行编译好的单文件可执行程序
.\target\release\exam-server-rs.exe

# 生成匹配 Chrome 插件包（可选指定 IP）
.\target\release\exam-server-rs.exe --build-plugin
.\target\release\exam-server-rs.exe --build-plugin --host 10.20.73.109
```

支持的环境变量与原版完全一致：

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `HTTP_PORT` | `8787` | HTTP API 与管理后台端口 |
| `WS_PORT` | `8788` | WebSocket 截图与实时推流端口 |
| `HOST` | `0.0.0.0` | 监听地址 |
| `PUBLIC_HOST` | 空 | 手动指定对外访问 IP（默认按有线 > 无线 > 其他自动识别物理网卡） |
| `DATA_DIR` | `./data` | 数据库、策略、密码与截图保存目录 |
| `ADMIN_PASSWORD` | 空 | 管理后台密码（未设置时首次自动生成 12 位随机密码并写入 `data/admin.json`） |
| `PLUGIN_TEMPLATE_DIR` | 自动查找 | `plugin-template/` 模板目录路径 |

## 编译与测试

```powershell
cargo test
cargo build --release
```
