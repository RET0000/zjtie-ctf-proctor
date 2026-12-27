# 浙江经济职业技术学院 · 经院杯监考客户端（纯 Rust 原生 GUI 版）

基于纯 Rust + `eframe/egui` + Windows 原生 Win32 API 重构的轻量级独立监考客户端（无 Electron / 无内置浏览器，配合系统浏览器使用），配套使用 [Rust 服务端](../exam-server-rs/README.md)。

## 核心特性

- **轻量单文件绿色版**：告别 ~85MB Electron 运行时，单文件原生 Windows 可执行程序，极速启动、低内存占用。
- **原生 Win32 整屏采集**：基于 GDI `BitBlt` + `CAPTUREBLT` 全虚拟屏幕采集，按策略自动定时 JPEG 截图上传，并在检测到常用 AI 工具时自动触发连拍（Burst），在教师端看屏时自动低延迟直推实时画面（`live_frame`）。
- **原生前台窗口切屏检测**：每 300ms 检测系统前台窗口与进程切换，自动识别离开/返回考试浏览器行为，记录 `window_away` / `window_back` / `screen_switch`。
- **AI 工具流量检测**：用户态免驱动多路信号监测（含 Antigravity/反重力及 Google Agent 工具、第三方 AI 中转站域名特征、常用 AI API 调用路径特征与本地 AI 服务端口探活），命中后立即向服务端上报预警并触发连拍。
- **设备与虚拟机检测**：通过 Win32 API 与注册表直接采集真实 CPU、内存、多显示器列表、显卡型号及 BIOS/硬件特征，支持疑似虚拟机检测与策略拦截。
- **精简静默考生端界面**：考生端不展示实时检测日志，不保留本地工具箱，所有监考事件与预警直接后台上传至服务端。
- **自动绕过系统代理**：内置 `no_proxy` 直连局域网监考服务器，避免学生开启代理软件导致无法连接内网监考端。

## AI 工具流量检测

客户端在用户态通过多路信号持续检测常见 AI 工具、Agent 工具、第三方中转站与本地大模型服务（无需管理员权限、无需安装驱动或抓包）：

1. **TCP 连接表与进程识别（`GetExtendedTcpTable`）**：每 3 秒扫描本机 IPv4/IPv6 TCP 连接元数据与所属进程，匹配已知 AI 服务/聚合站公网 IP（`ESTABLISHED`）及本地 AI/Agent 进程（如 Antigravity/反重力、Gemini CLI、Claude Code、Codex、ChatGPT、Claude、Cursor、Windsurf、Trae、Ollama、llama.cpp、vLLM、One-API/New-API 等）。
2. **本地 AI / 本机中转端口 HTTP 接口探活**：对本机监听端口主动轻量探测 `/v1/models`、`/api/tags`、`/props`、`/api/v1/models`、`/api/config`、`/v1/responses`、`/api/response` 等典型 AI 接口特征，即便修改本地 AI 进程名和端口仍可识别，并在有进程连接该回环端口时立即报警。
3. **进程命令行 AI 路径与 Agent 参数检测**：通过 Win32 PEB 读取同用户活跃联网进程的命令行参数，识别常用 AI 调用路径（`/v1/chat/completions`、`/v1/responses`、`/api/response`、`/api/chat`、`/api/generate`、`/v1/messages`、`:generateContent` 等）及 CLI Agent 启动参数。
4. **全量本机 DNS 缓存探测（`DnsQuery_W` + `DnsGetCacheDataTable`）**：每 10 秒检查本机 DNS 缓存中预设 AI/Google Agent 域名以及疑似第三方中转站域名特征（如 `one-api`、`new-api`、`aiproxy`、`openai-proxy`、`openrouter` 等），不主动向外发包。
5. **前台窗口特征识别**：在 300ms 前台窗口轮询中识别 AI/Agent 进程、窗口标题关键词及 API 路径特征。

- **隐私与边界**：仅读取本机连接元数据、本机 DNS 缓存域名、同用户联网进程命令行及对本机 `127.0.0.1` 监听端口做接口特征探测，不抓包、不解密外部 TLS 报文内容。
- **预警与连拍**：命中检测后立即向监考服务端发送预警事件（`ai_traffic` / `ai_window`），并触发 AI 检测连拍。
- **已知局限**：HTTP/3 (QUIC)、代理/VPN、浏览器 DoH 或外部 HTTPS 加密自定义无特征中转域名仍可能存在漏检；部分共享 IP 可能误报，需结合服务端截图墙人工复核。可在管理后台“考试策略配置”中通过 `aiDetect` 开关停用。

## 配置与命令行参数

从[工程根目录](../README.md)构建。配置按下列顺序覆盖，后者优先。内置默认配置 → 程序同目录 `config.json` → 环境变量（`EXAM_SERVER_URL` / `EXAM_WS_URL` / `EXAM_ENROLLMENT_TOKEN`）→ 命令行参数。

```powershell
.\target\release\exam-client-rs.exe --server http://127.0.0.1:8787
```

## 编译与测试

```powershell
cargo test --locked -p exam-client-rs
cargo build --release --locked -p exam-client-rs
```
