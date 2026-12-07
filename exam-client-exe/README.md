# 浙江经济职业技术学院 · 经院杯监考客户端（Windows EXE）

基于 Electron 封装的 Windows 桌面版实时监考客户端，与 `exam-server` 监考服务端（HTTP 8787 + WebSocket 8788）协议完全兼容。

## 功能特性

- **与原插件完全一致的配置与协议**：自动拉取 `/api/policy`，支持 `examUrl`、`allowedOrigins`、`screenshotIntervalSeconds`、`switchInterval`、`switchCount`、`examNotice`、`collectDevice`、`vmCheck`、`blockSuspectedVM`、`enrollmentToken`。
- **内置考试浏览器**：直接打开 `ZJTIE::CTF`（默认 `http://10.20.73.202/`），自动识别 GZCTF 登录账号（`/api/account/profile` 与页面 DOM），无需安装 Chrome 扩展。
- **实时监控**：
  - 整屏实时采集（强制整屏，不可仅共享单窗口/标签页）
  - WebRTC 实时直播画面（后台管理端可直接实时看屏）
  - 定时全屏 JPEG 截图上传
  - 切屏/失焦/最小化检测与切屏连拍（`screen_switch` + burst 截图）
  - 窗口焦点、全屏、最小化、页面跳转等事件实时上报
- **设备与虚拟机检测**：上报真实 CPU、内存、多显示器列表、GPU 渲染器，并支持疑似虚拟机检测与拦截。
- **考试工具箱**：页面内保留原版可拖动悬浮工具箱（HEX、MD5、Base32、URL、Base64、XOR、AES-GCM，纯本地计算）。

## 默认配置与免重新打包改配置

客户端内置默认配置（`config.default.json`）：

```json
{
  "serverUrl": "http://10.20.73.109:8787",
  "websocketUrl": "ws://10.20.73.109:8788",
  "enrollmentToken": ""
}
```

如需更换服务端 IP、端口或接入令牌，**无需重新打包**：直接在 `浙江经济职业技术学院-经院杯监考客户端.exe` 同目录下放置同名 `config.json` 即可自动覆盖默认配置；也支持命令行参数：

```powershell
.\浙江经济职业技术学院-经院杯监考客户端.exe --server http://10.20.73.109:8787 --ws ws://10.20.73.109:8788
```

## 重新打包命令

```powershell
cd exam-client-exe
npm install
npm run build-exe
```

打包产物位于 `exam-client-exe/dist/`：
- 单文件绿色版：`dist/浙江经济职业技术学院-经院杯监考客户端.exe`
- 解压直启版：`dist/win-unpacked/浙江经济职业技术学院-经院杯监考客户端.exe`
