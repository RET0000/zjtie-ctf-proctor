经院杯监考系统  |  Windows x64

本机试用
1. 完整解压 ZIP，双击 start-local.cmd。此脚本仅监听本机，请保留控制台窗口。
2. 在浏览器打开 http://127.0.0.1:8787/admin/ 。首次启动请从控制台读取管理密码。
   试用数据保存到 %LOCALAPPDATA%\ExamProctor\local-demo，密码文件为 admin.json。
   如果设置了 ADMIN_PASSWORD，则使用该环境变量指定的密码。
3. 双击 exam-client-rs.exe，核对连接地址和监考说明。只在获得授权的设备上测试。
   考试网站需要另外部署，请在管理后台确认考试地址和策略后再开始会话。
4. 结束会话，退出客户端，再回到服务端窗口按 Ctrl+C 关闭服务。

局域网部署
直接运行 exam-server-rs.exe 默认监听所有网卡，数据存放在当前工作目录的 data 下。
请先设置独立的 DATA_DIR，限制访问范围，并在可信网络中部署。
仅分发客户端和 config.json。将 serverUrl 改成考生可访问的服务地址，
websocketUrl 保持空白即可自动使用同一端口的 /ws。
升级前停止旧服务并备份数据。不要分发管理密码、数据目录、截图或旧配置。

文档和版本下载
https://github.com/RET0000/zjtie-ctf-proctor
