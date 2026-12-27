use crate::monitor::ProctorMonitor;
use futures_util::future::join_all;
use hickory_resolver::TokioAsyncResolver;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use url::Url;

#[derive(Debug, Clone, Copy)]
pub struct AiHost {
    pub host: &'static str,
    pub tool: &'static str,
    pub ip_match: bool,
}

pub const AI_HOSTS: &[AiHost] = &[
    // ip_match = true: dedicated AI endpoints & major API relays
    AiHost { host: "chatgpt.com", tool: "ChatGPT", ip_match: true },
    AiHost { host: "chat.openai.com", tool: "ChatGPT", ip_match: true },
    AiHost { host: "api.openai.com", tool: "ChatGPT", ip_match: true },
    AiHost { host: "ab.chatgpt.com", tool: "ChatGPT", ip_match: true },
    AiHost { host: "claude.ai", tool: "Claude", ip_match: true },
    AiHost { host: "api.anthropic.com", tool: "Claude", ip_match: true },
    AiHost { host: "www.perplexity.ai", tool: "Perplexity", ip_match: true },
    AiHost { host: "perplexity.ai", tool: "Perplexity", ip_match: true },
    AiHost { host: "poe.com", tool: "Poe", ip_match: true },
    AiHost { host: "grok.com", tool: "Grok", ip_match: true },
    AiHost { host: "api.x.ai", tool: "Grok API", ip_match: true },
    AiHost { host: "chat.mistral.ai", tool: "Mistral", ip_match: true },
    AiHost { host: "api.mistral.ai", tool: "Mistral", ip_match: true },
    AiHost { host: "api2.cursor.sh", tool: "Cursor", ip_match: true },
    AiHost { host: "codeium.com", tool: "Windsurf", ip_match: true },
    AiHost { host: "server.codeium.com", tool: "Windsurf", ip_match: true },
    AiHost { host: "chat.deepseek.com", tool: "DeepSeek", ip_match: true },
    AiHost { host: "api.deepseek.com", tool: "DeepSeek", ip_match: true },
    AiHost { host: "harness.deepseek.com", tool: "DeepSeek Harness", ip_match: true },
    AiHost { host: "pi.dev", tool: "Pi Agent", ip_match: true },
    AiHost { host: "api.pi.dev", tool: "Pi Agent", ip_match: true },
    AiHost { host: "kimi.moonshot.cn", tool: "Kimi", ip_match: true },
    AiHost { host: "www.kimi.com", tool: "Kimi", ip_match: true },
    AiHost { host: "kimi.com", tool: "Kimi", ip_match: true },
    AiHost { host: "api.moonshot.cn", tool: "Kimi", ip_match: true },
    AiHost { host: "chatglm.cn", tool: "智谱清言", ip_match: true },
    AiHost { host: "open.bigmodel.cn", tool: "智谱清言", ip_match: true },
    AiHost { host: "metaso.cn", tool: "秘塔AI搜索", ip_match: true },
    AiHost { host: "hailuoai.com", tool: "海螺AI", ip_match: true },
    AiHost { host: "yuewen.cn", tool: "跃问", ip_match: true },
    AiHost { host: "chat.qwen.ai", tool: "通义千问", ip_match: true },
    AiHost { host: "www.tiangong.cn", tool: "天工AI", ip_match: true },
    AiHost { host: "openrouter.ai", tool: "OpenRouter 中转站", ip_match: true },
    AiHost { host: "api.siliconflow.cn", tool: "硅基流动 API", ip_match: true },
    AiHost { host: "api.groq.com", tool: "Groq API", ip_match: true },
    AiHost { host: "api.together.xyz", tool: "Together AI", ip_match: true },
    AiHost { host: "api.fireworks.ai", tool: "Fireworks AI", ip_match: true },
    AiHost { host: "api.cohere.com", tool: "Cohere API", ip_match: true },
    AiHost { host: "api.cerebras.ai", tool: "Cerebras API", ip_match: true },
    AiHost { host: "api.stepfun.com", tool: "阶跃星辰 API", ip_match: true },
    AiHost { host: "api.minimaxi.com", tool: "MiniMax API", ip_match: true },
    AiHost { host: "api.baichuan-ai.com", tool: "百川智能 API", ip_match: true },
    AiHost { host: "api.lingyiwanwu.com", tool: "零一万物 API", ip_match: true },
    // ip_match = false: shared CDN / Google / cloud frontend domains (DNS cache probe only)
    AiHost { host: "openai.com", tool: "ChatGPT", ip_match: false },
    AiHost { host: "cdn.oaistatic.com", tool: "ChatGPT", ip_match: false },
    AiHost { host: "anthropic.com", tool: "Claude", ip_match: false },
    AiHost { host: "claude.com", tool: "Claude", ip_match: false },
    // Google AI & Antigravity / Agent tools
    AiHost { host: "antigravity.google", tool: "Antigravity (反重力)", ip_match: false },
    AiHost { host: "antigravity.dev", tool: "Antigravity (反重力)", ip_match: false },
    AiHost { host: "daily-cloudcode-pa.googleapis.com", tool: "Antigravity / Cloud Code", ip_match: false },
    AiHost { host: "cloudcode-pa.googleapis.com", tool: "Antigravity / Cloud Code", ip_match: false },
    AiHost { host: "autopush-cloudcode-pa.googleapis.com", tool: "Antigravity / Cloud Code", ip_match: false },
    AiHost { host: "codeassist.google.com", tool: "Gemini Code Assist", ip_match: false },
    AiHost { host: "jules.google.com", tool: "Google Jules", ip_match: false },
    AiHost { host: "studio.firebase.google.com", tool: "Firebase Studio", ip_match: false },
    AiHost { host: "idx.google.com", tool: "Project IDX", ip_match: false },
    AiHost { host: "opal.withgoogle.com", tool: "Google Opal", ip_match: false },
    AiHost { host: "labs.google", tool: "Google Labs", ip_match: false },
    AiHost { host: "labs.google.com", tool: "Google Labs", ip_match: false },
    AiHost { host: "ai.google.dev", tool: "Google AI Studio", ip_match: false },
    AiHost { host: "gemini.google.com", tool: "Gemini", ip_match: false },
    AiHost { host: "aistudio.google.com", tool: "Google AI Studio", ip_match: false },
    AiHost { host: "generativelanguage.googleapis.com", tool: "Gemini API", ip_match: false },
    AiHost { host: "aiplatform.googleapis.com", tool: "Google Vertex AI", ip_match: false },
    AiHost { host: "vertexai.googleapis.com", tool: "Google Vertex AI", ip_match: false },
    AiHost { host: "notebooklm.google.com", tool: "NotebookLM", ip_match: false },
    AiHost { host: "deepmind.google", tool: "Google DeepMind", ip_match: false },
    // Other shared CDN / cloud API frontends
    AiHost { host: "copilot.microsoft.com", tool: "Microsoft Copilot", ip_match: false },
    AiHost { host: "api.githubcopilot.com", tool: "GitHub Copilot", ip_match: false },
    AiHost { host: "copilot-proxy.githubusercontent.com", tool: "GitHub Copilot", ip_match: false },
    AiHost { host: "cursor.com", tool: "Cursor", ip_match: false },
    AiHost { host: "windsurf.com", tool: "Windsurf", ip_match: false },
    AiHost { host: "kiro.dev", tool: "Kiro", ip_match: false },
    AiHost { host: "www.deepseek.com", tool: "DeepSeek", ip_match: false },
    AiHost { host: "deepseek.com", tool: "DeepSeek", ip_match: false },
    AiHost { host: "www.doubao.com", tool: "豆包", ip_match: false },
    AiHost { host: "doubao.com", tool: "豆包", ip_match: false },
    AiHost { host: "ark.cn-beijing.volces.com", tool: "火山方舟 / 豆包 API", ip_match: false },
    AiHost { host: "yiyan.baidu.com", tool: "文心一言", ip_match: false },
    AiHost { host: "qianfan.baidubce.com", tool: "百度千帆 API", ip_match: false },
    AiHost { host: "tongyi.aliyun.com", tool: "通义千问", ip_match: false },
    AiHost { host: "qianwen.aliyun.com", tool: "通义千问", ip_match: false },
    AiHost { host: "www.tongyi.com", tool: "通义千问", ip_match: false },
    AiHost { host: "dashscope.aliyuncs.com", tool: "阿里云百炼 / 通义 API", ip_match: false },
    AiHost { host: "yuanbao.tencent.com", tool: "腾讯元宝", ip_match: false },
    AiHost { host: "api.lkeap.cloud.tencent.com", tool: "腾讯云大模型 API", ip_match: false },
    AiHost { host: "xinghuo.xfyun.cn", tool: "讯飞星火", ip_match: false },
    AiHost { host: "www.coze.cn", tool: "扣子", ip_match: false },
    AiHost { host: "coze.cn", tool: "扣子", ip_match: false },
    AiHost { host: "www.trae.ai", tool: "Trae", ip_match: false },
    AiHost { host: "www.trae.com.cn", tool: "Trae", ip_match: false },
    AiHost { host: "zhida.zhihu.com", tool: "知乎直答", ip_match: false },
    AiHost { host: "siliconflow.cn", tool: "硅基流动", ip_match: false },
    AiHost { host: "shittycodingagent.ai", tool: "Pi Agent", ip_match: false },
    AiHost { host: "openclaw.ai", tool: "OpenClaw", ip_match: false },
    AiHost { host: "ampcode.com", tool: "Amp Agent", ip_match: false },
    AiHost { host: "factory.ai", tool: "Factory Droid", ip_match: false },
    AiHost { host: "all-hands.dev", tool: "OpenHands", ip_match: false },
    AiHost { host: "devin.ai", tool: "Devin", ip_match: false },
];

pub const AI_PROCESSES: &[(&str, &str)] = &[
    // Antigravity & Google Agents
    ("antigravity.exe", "Antigravity (反重力)"),
    ("agy.exe", "Antigravity (反重力)"),
    ("antigravity-cli.exe", "Antigravity (反重力)"),
    ("language_server_windows_x64.exe", "Antigravity / Windsurf Agent"),
    ("language_server_linux_x64", "Antigravity / Windsurf Agent"),
    ("language_server_macos_arm", "Antigravity / Windsurf Agent"),
    ("language_server_macos_x64", "Antigravity / Windsurf Agent"),
    ("gemini.exe", "Gemini CLI"),
    ("gemini-cli.exe", "Gemini CLI"),
    // Desktop AI apps & Coding Agents / Harnesses
    ("dsh.exe", "DeepSeek Harness"),
    ("deepseek-harness.exe", "DeepSeek Harness"),
    ("pi.exe", "Pi Agent"),
    ("pi-agent.exe", "Pi Agent"),
    ("pi-coding-agent.exe", "Pi Agent"),
    ("openclaw.exe", "OpenClaw"),
    ("openhands.exe", "OpenHands"),
    ("goose.exe", "Goose Agent"),
    ("amp.exe", "Amp Agent"),
    ("droid.exe", "Factory Droid"),
    ("qwen-code.exe", "Qwen Code"),
    ("kimi-cli.exe", "Kimi CLI"),
    ("chatgpt.exe", "ChatGPT"),
    ("claude.exe", "Claude"),
    ("claude-code.exe", "Claude Code"),
    ("codex.exe", "Codex CLI"),
    ("doubao.exe", "豆包"),
    ("kimi.exe", "Kimi"),
    ("deepseek.exe", "DeepSeek"),
    ("yuanbao.exe", "腾讯元宝"),
    ("tongyi.exe", "通义千问"),
    ("qianwen.exe", "通义千问"),
    ("wenxiaoyan.exe", "文心一言"),
    ("perplexity.exe", "Perplexity"),
    ("cursor.exe", "Cursor"),
    ("windsurf.exe", "Windsurf"),
    ("trae.exe", "Trae"),
    ("trae cn.exe", "Trae"),
    ("kiro.exe", "Kiro"),
    ("opencode.exe", "OpenCode"),
    ("aider.exe", "Aider"),
    ("cline.exe", "Cline"),
    ("chatbox.exe", "Chatbox"),
    ("cherry studio.exe", "Cherry Studio"),
    ("lobechat.exe", "LobeChat"),
    ("nextchat.exe", "NextChat"),
    // Local AI engines & local API relays
    ("lm studio.exe", "LM Studio"),
    ("ollama.exe", "Ollama"),
    ("ollama app.exe", "Ollama"),
    ("llama-server.exe", "llama.cpp"),
    ("llama-cli.exe", "llama.cpp"),
    ("vllm.exe", "vLLM"),
    ("koboldcpp.exe", "KoboldCpp"),
    ("localai.exe", "LocalAI"),
    ("tabby.exe", "Tabby"),
    ("open-webui.exe", "Open WebUI"),
    ("one-api.exe", "One-API 中转站"),
    ("new-api.exe", "New-API 中转站"),
    ("litellm.exe", "LiteLLM 中转站"),
    ("jan.exe", "Jan"),
    ("anythingllm.exe", "AnythingLLM"),
    ("gpt4all.exe", "GPT4All"),
];

pub const AI_TITLE_KEYWORDS: &[(&str, &str)] = &[
    // Antigravity & Google AI / Agents
    ("antigravity", "Antigravity (反重力)"),
    ("反重力", "Antigravity (反重力)"),
    ("ai studio", "Google AI Studio"),
    ("firebase studio", "Firebase Studio"),
    ("project idx", "Project IDX"),
    ("jules", "Google Jules"),
    ("notebooklm", "NotebookLM"),
    ("gemini cli", "Gemini CLI"),
    ("gemini", "Gemini"),
    // Other AI tools & Agents
    ("chatgpt", "ChatGPT"),
    ("openai", "ChatGPT"),
    ("claude code", "Claude Code"),
    ("claude", "Claude"),
    ("codex", "Codex"),
    ("deepseek harness", "DeepSeek Harness"),
    ("deepseek-harness", "DeepSeek Harness"),
    ("deepseek", "DeepSeek"),
    ("pi coding agent", "Pi Agent"),
    ("pi-coding-agent", "Pi Agent"),
    ("pi agent", "Pi Agent"),
    ("openclaw", "OpenClaw"),
    ("openhands", "OpenHands"),
    ("roocode", "Roo Code"),
    ("roo code", "Roo Code"),
    ("cline", "Cline"),
    ("qwen code", "Qwen Code"),
    ("kimi", "Kimi"),
    ("豆包", "豆包"),
    ("doubao", "豆包"),
    ("文心一言", "文心一言"),
    ("文小言", "文小言"),
    ("通义", "通义千问"),
    ("千问", "通义千问"),
    ("qwen", "通义千问"),
    ("智谱清言", "智谱清言"),
    ("chatglm", "智谱清言"),
    ("腾讯元宝", "腾讯元宝"),
    ("讯飞星火", "讯飞星火"),
    ("copilot", "Copilot"),
    ("perplexity", "Perplexity"),
    ("grok", "Grok"),
    ("秘塔", "秘塔AI搜索"),
    ("天工ai", "天工AI"),
    ("海螺ai", "海螺AI"),
    ("跃问", "跃问"),
    ("知乎直答", "知乎直答"),
    ("cursor", "Cursor"),
    ("windsurf", "Windsurf"),
    ("trae", "Trae"),
    ("kiro", "Kiro"),
    ("opencode", "OpenCode"),
    ("openrouter", "OpenRouter"),
    ("硅基流动", "硅基流动"),
    ("siliconflow", "硅基流动"),
    ("cherry studio", "Cherry Studio"),
    ("lm studio", "LM Studio"),
    ("ollama", "Ollama"),
    ("open webui", "Open WebUI"),
    ("chatbox", "Chatbox"),
    ("lobechat", "LobeChat"),
    ("one-api", "One-API"),
    ("new-api", "New-API"),
];

/// Common AI / LLM HTTP API endpoint path signatures (used to detect relays and local AI calls)
pub const AI_API_PATH_SIGNATURES: &[&str] = &[
    "/v1/chat/completions",
    "/v1/responses",
    "/v1/messages",
    "/v1/completions",
    "/v1/models",
    "/v1/embeddings",
    "/v1/interactions",
    "/v1alpha/interactions",
    "/api/response",
    "/api/responses",
    "/api/chat",
    "/api/generate",
    "/api/tags",
    "/api/v1/chat/completions",
    "/api/v1/responses",
    "/api/v1/messages",
    "/chat/completions",
    ":generatecontent",
    ":streamgeneratecontent",
    "/v1beta/models",
    "/openai/deployments/",
    "/backend-api/conversation",
    "/backend-api/f/conversation",
];

/// Process command-line signatures for CLI Agents, SDKs, local AI servers, and relay scripts
pub const AI_CMDLINE_KEYWORDS: &[(&str, &str)] = &[
    ("antigravity", "Antigravity (反重力)"),
    ("@deepseek-ai/dsh", "DeepSeek Harness"),
    ("deepseek-harness", "DeepSeek Harness"),
    ("deepseek_harness", "DeepSeek Harness"),
    ("@mariozechner/pi-coding-agent", "Pi Agent"),
    ("@earendil-works/pi-coding-agent", "Pi Agent"),
    ("pi-coding-agent", "Pi Agent"),
    ("pi-agent", "Pi Agent"),
    ("openclaw", "OpenClaw"),
    ("openhands", "OpenHands"),
    ("@sourcegraph/amp", "Amp Agent"),
    ("@qwen-code/qwen-code", "Qwen Code"),
    ("qwen-code", "Qwen Code"),
    ("kimi-cli", "Kimi CLI"),
    ("block/goose", "Goose Agent"),
    ("@google/gemini-cli", "Gemini CLI"),
    ("gemini-cli", "Gemini CLI"),
    ("@anthropic-ai/claude-code", "Claude Code"),
    ("claude-code", "Claude Code"),
    ("@openai/codex", "Codex CLI"),
    ("codex-cli", "Codex CLI"),
    ("opencode", "OpenCode"),
    ("aider", "Aider"),
    ("ollama", "Ollama"),
    ("vllm.entrypoints", "vLLM"),
    ("llama-server", "llama.cpp"),
    ("llama_cpp.server", "llama.cpp"),
    ("lmstudio", "LM Studio"),
    ("litellm", "LiteLLM 中转站"),
    ("one-api", "One-API 中转站"),
    ("new-api", "New-API 中转站"),
    ("open-webui", "Open WebUI"),
    ("open_webui", "Open WebUI"),
    ("koboldcpp", "KoboldCpp"),
    ("openrouter.ai", "OpenRouter 中转站"),
    ("openai_base_url", "OpenAI API 中转配置"),
    ("anthropic_base_url", "Anthropic API 中转配置"),
    ("gemini_api_key", "Gemini API 调用"),
    ("openai_api_key", "OpenAI API 调用"),
];

/// Substring heuristics for detecting unknown third-party AI relay domains in DNS cache
const AI_RELAY_DOMAIN_TOKENS: &[(&str, &str)] = &[
    ("antigravity", "Antigravity (反重力)"),
    ("deepseek-harness", "DeepSeek Harness"),
    ("openclaw", "OpenClaw"),
    ("cloudcode-pa", "Antigravity / Cloud Code"),
    ("oneapi", "One-API 中转站"),
    ("one-api", "One-API 中转站"),
    ("newapi", "New-API 中转站"),
    ("new-api", "New-API 中转站"),
    ("openai-proxy", "OpenAI 中转站"),
    ("claude-proxy", "Claude 中转站"),
    ("gemini-proxy", "Gemini 中转站"),
    ("deepseek-api", "DeepSeek 中转站"),
    ("aiproxy", "AI 中转站"),
    ("ai-proxy", "AI 中转站"),
    ("gptapi", "AI 中转站"),
    ("gpt-api", "AI 中转站"),
    ("llm-api", "LLM 中转站"),
    ("chatapi", "AI 中转站"),
    ("chat-api", "AI 中转站"),
    ("openrouter", "OpenRouter 中转站"),
    ("siliconflow", "硅基流动"),
    ("chatgpt", "ChatGPT / 中转站"),
    ("anthropic", "Claude / 中转站"),
    ("deepseek", "DeepSeek / 中转站"),
    ("generativelanguage", "Gemini API"),
];

/// Known stealth / anti-capture / window-hiding cheating tools (process names)
pub const STEALTH_TOOL_PROCESSES: &[(&str, &str)] = &[
    ("cluely.exe", "Cluely 隐身助手"),
    ("interviewcoder.exe", "Interview Coder 隐身助手"),
    ("interview coder.exe", "Interview Coder 隐身助手"),
    ("invisiwind.exe", "Invisiwind 防截屏隐藏工具"),
    ("hidewindow.exe", "HideWindow 窗口隐藏工具"),
    ("windowhider.exe", "WindowHider 窗口隐藏工具"),
    ("bosskey.exe", "BossKey 窗口隐藏工具"),
    ("glass2k.exe", "Glass2k 窗口透明工具"),
    ("parakeetai.exe", "ParakeetAI 隐身助手"),
    ("ultrainterview.exe", "UltraInterview 隐身助手"),
    ("finalroundai.exe", "FinalRoundAI 面试助手"),
    ("lockedin ai.exe", "LockedIn AI 隐身助手"),
    ("ghostwindow.exe", "GhostWindow 窗口隐藏工具"),
];

/// Window title keywords for known stealth / anti-capture tools
pub const STEALTH_TOOL_KEYWORDS: &[(&str, &str)] = &[
    ("cluely", "Cluely 隐身助手"),
    ("interview coder", "Interview Coder 隐身助手"),
    ("interviewcoder", "Interview Coder 隐身助手"),
    ("invisiwind", "Invisiwind 防截屏隐藏工具"),
    ("window hider", "窗口隐藏工具"),
    ("hide window", "窗口隐藏工具"),
    ("bosskey", "BossKey 窗口隐藏工具"),
    ("parakeetai", "ParakeetAI 隐身助手"),
    ("lockedin ai", "LockedIn AI 隐身助手"),
    ("防截屏", "防截屏隐藏工具"),
    ("反录屏", "反录屏隐藏工具"),
];

/// Built-in remote desktop / remote control software signatures
pub const REMOTE_CONTROL_HOSTS: &[AiHost] = &[
    AiHost { host: "sunlogin.oray.com", tool: "向日葵远控", ip_match: false },
    AiHost { host: "oray.com", tool: "向日葵远控", ip_match: false },
    AiHost { host: "todesk.com", tool: "ToDesk 远控", ip_match: false },
    AiHost { host: "anydesk.com", tool: "AnyDesk 远控", ip_match: false },
    AiHost { host: "rustdesk.com", tool: "RustDesk 远控", ip_match: false },
    AiHost { host: "teamviewer.com", tool: "TeamViewer 远控", ip_match: false },
];

pub const REMOTE_CONTROL_PROCESSES: &[(&str, &str)] = &[
    ("sunloginclient.exe", "向日葵远控"),
    ("sunloginremote.exe", "向日葵远控"),
    ("sunlogincore.exe", "向日葵远控"),
    ("sunloginservice.exe", "向日葵远控"),
    ("orayremote.exe", "向日葵远控"),
    ("todesk.exe", "ToDesk 远控"),
    ("todesk_service.exe", "ToDesk 远控"),
    ("todesk_desktop.exe", "ToDesk 远控"),
    ("todesk_session.exe", "ToDesk 远控"),
    ("todesk-client", "ToDesk 远控"),
    ("anydesk.exe", "AnyDesk 远控"),
    ("rustdesk.exe", "RustDesk 远控"),
    ("teamviewer.exe", "TeamViewer 远控"),
    ("teamviewer_service.exe", "TeamViewer 远控"),
    ("tv_w32.exe", "TeamViewer 远控"),
    ("tv_x64.exe", "TeamViewer 远控"),
    ("tvnserver.exe", "TightVNC 远控"),
    ("tvnviewer.exe", "TightVNC 远控"),
    ("vncserver.exe", "VNC 远控"),
    ("vncviewer.exe", "VNC 远控"),
    ("winvnc.exe", "VNC 远控"),
    ("uvnc_service.exe", "UltraVNC 远控"),
    ("realvnc.exe", "RealVNC 远控"),
    ("tigervnc.exe", "TigerVNC 远控"),
    ("x11vnc", "X11VNC 远控"),
    ("xvnc", "VNC 远控"),
    ("screensharingd", "macOS 屏幕共享远控"),
    ("applevncserver", "macOS VNC 远控"),
    ("xfreerdp", "FreeRDP 远程桌面"),
    ("remmina", "Remmina 远程桌面"),
    ("mstsc.exe", "RDP 远程桌面"),
    ("rdpclip.exe", "RDP 远程桌面"),
];

pub const REMOTE_CONTROL_TITLE_KEYWORDS: &[(&str, &str)] = &[
    ("向日葵远程控制", "向日葵远控"),
    ("向日葵", "向日葵远控"),
    ("sunlogin", "向日葵远控"),
    ("todesk", "ToDesk 远控"),
    ("anydesk", "AnyDesk 远控"),
    ("rustdesk", "RustDesk 远控"),
    ("teamviewer", "TeamViewer 远控"),
    ("vnc viewer", "VNC 远控"),
    ("tightvnc", "TightVNC 远控"),
    ("ultravnc", "UltraVNC 远控"),
    ("realvnc", "RealVNC 远控"),
    ("远程桌面连接", "RDP 远程桌面"),
];

pub const REMOTE_CONTROL_PORTS: &[(u16, &str)] = &[
    (3389, "RDP 远程桌面"),
    (5900, "VNC 远控"),
    (5901, "VNC 远控"),
    (5938, "TeamViewer 远控"),
    (7070, "AnyDesk 远控"),
    (21115, "RustDesk 远控"),
    (21116, "RustDesk 远控"),
    (21117, "RustDesk 远控"),
    (21118, "RustDesk 远控"),
    (21119, "RustDesk 远控"),
];

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RemoteRulesOverlay {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub processes: Vec<String>,
    #[serde(default)]
    pub cmdlines: Vec<String>,
    #[serde(rename = "apiPaths", default)]
    pub api_paths: Vec<String>,
    #[serde(rename = "windowKeywords", default)]
    pub window_keywords: Vec<String>,
    #[serde(rename = "remotePorts", default)]
    pub remote_ports: Vec<u16>,
}

#[derive(Debug, Clone)]
pub struct HostRule {
    pub host: String,
    pub tool: String,
    pub ip_match: bool,
}

#[derive(Debug, Clone)]
pub struct DetectionRuleSet {
    pub version: u64,
    pub hosts: Vec<HostRule>,
    pub relay_domain_tokens: Vec<(String, String)>,
    pub processes: Vec<(String, String)>,
    pub stealth_processes: Vec<(String, String)>,
    pub title_keywords: Vec<(String, String)>,
    pub stealth_title_keywords: Vec<(String, String)>,
    pub cmdline_keywords: Vec<(String, String)>,
    pub api_path_signatures: Vec<String>,
    pub remote_control_ports: Vec<(u16, String)>,
}

impl DetectionRuleSet {
    pub fn default_builtin() -> Self {
        let mut hosts: Vec<HostRule> = AI_HOSTS
            .iter()
            .chain(REMOTE_CONTROL_HOSTS.iter())
            .map(|h| HostRule {
                host: h.host.to_string(),
                tool: h.tool.to_string(),
                ip_match: h.ip_match,
            })
            .collect();
        let processes: Vec<(String, String)> = AI_PROCESSES
            .iter()
            .chain(REMOTE_CONTROL_PROCESSES.iter())
            .map(|&(p, t)| (p.to_string(), t.to_string()))
            .collect();
        let title_keywords: Vec<(String, String)> = AI_TITLE_KEYWORDS
            .iter()
            .chain(REMOTE_CONTROL_TITLE_KEYWORDS.iter())
            .map(|&(k, t)| (k.to_string(), t.to_string()))
            .collect();
        hosts.dedup_by(|a, b| a.host == b.host);
        Self {
            version: 0,
            hosts,
            relay_domain_tokens: AI_RELAY_DOMAIN_TOKENS
                .iter()
                .map(|&(k, t)| (k.to_string(), t.to_string()))
                .collect(),
            processes,
            stealth_processes: STEALTH_TOOL_PROCESSES
                .iter()
                .map(|&(p, t)| (p.to_string(), t.to_string()))
                .collect(),
            title_keywords,
            stealth_title_keywords: STEALTH_TOOL_KEYWORDS
                .iter()
                .map(|&(k, t)| (k.to_string(), t.to_string()))
                .collect(),
            cmdline_keywords: AI_CMDLINE_KEYWORDS
                .iter()
                .map(|&(k, t)| (k.to_string(), t.to_string()))
                .collect(),
            api_path_signatures: AI_API_PATH_SIGNATURES.iter().map(|s| s.to_string()).collect(),
            remote_control_ports: REMOTE_CONTROL_PORTS
                .iter()
                .map(|&(p, t)| (p, t.to_string()))
                .collect(),
        }
    }

    pub fn from_overlay(version: u64, overlay: &RemoteRulesOverlay) -> Self {
        let mut rules = Self::default_builtin();
        rules.version = version;
        rules.merge_custom_overlay(overlay);
        rules
    }

    fn merge_custom_network_rules(&mut self, overlay: &RemoteRulesOverlay) {
        for raw_domain in &overlay.domains {
            let domain = raw_domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if !domain.is_empty() && !self.hosts.iter().any(|h| h.host == domain) {
                self.hosts.push(HostRule {
                    tool: format!("自定义黑名单域名 ({domain})"),
                    host: domain,
                    ip_match: true,
                });
            }
        }
        for &port in &overlay.remote_ports {
            if port > 0 && !self.remote_control_ports.iter().any(|(p, _)| *p == port) {
                self.remote_control_ports.push((port, format!("自定义远控端口 ({port})")));
            }
        }
    }

    fn merge_custom_overlay(&mut self, overlay: &RemoteRulesOverlay) {
        self.merge_custom_network_rules(overlay);
        for raw_proc in &overlay.processes {
            let proc_name = raw_proc.trim().to_ascii_lowercase();
            if !proc_name.is_empty() && !self.processes.iter().any(|(p, _)| p == &proc_name) {
                self.processes.push((proc_name.clone(), format!("自定义黑名单进程 ({proc_name})")));
            }
        }
        for raw_cmd in &overlay.cmdlines {
            let cmd = raw_cmd.trim().to_lowercase();
            if !cmd.is_empty() && !self.cmdline_keywords.iter().any(|(k, _)| k == &cmd) {
                self.cmdline_keywords.push((cmd.clone(), format!("自定义命令行规则 ({cmd})")));
            }
        }
        for raw_path in &overlay.api_paths {
            let sig = raw_path.trim().to_ascii_lowercase();
            if !sig.is_empty() && !self.api_path_signatures.iter().any(|s| s == &sig) {
                self.api_path_signatures.push(sig);
            }
        }
        for raw_kw in &overlay.window_keywords {
            let kw = raw_kw.trim().to_lowercase();
            if !kw.is_empty() && !self.title_keywords.iter().any(|(k, _)| k == &kw) {
                self.title_keywords.push((kw.clone(), format!("自定义窗口规则 ({kw})")));
            }
        }
    }

    pub fn match_process(&self, exe: &str) -> Option<String> {
        match_owned_process(exe, &self.processes)
    }

    pub fn match_stealth_process(&self, exe: &str) -> Option<String> {
        match_owned_process(exe, &self.stealth_processes)
    }

    pub fn match_stealth_title(&self, title: &str) -> Option<String> {
        let lower = title.trim().to_lowercase();
        if lower.is_empty() {
            return None;
        }
        self.stealth_title_keywords
            .iter()
            .find(|(kw, _)| lower.contains(kw.as_str()))
            .map(|(_, tool)| tool.clone())
    }

    pub fn match_api_path(&self, text: &str) -> Option<String> {
        let lower = text.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        self.api_path_signatures
            .iter()
            .find(|sig| lower.contains(sig.as_str()))
            .cloned()
    }

    pub fn match_cmdline(&self, cmdline: &str) -> Option<(String, String)> {
        if cmdline.trim().is_empty() {
            return None;
        }
        if let Some(path_sig) = self.match_api_path(cmdline) {
            return Some(("AI API 路径特征".to_string(), path_sig));
        }
        let normalized = cmdline.to_lowercase().replace('\\', "/");
        self.cmdline_keywords
            .iter()
            .find(|(kw, _)| normalized.contains(kw.as_str()))
            .map(|(kw, tool)| (tool.clone(), kw.clone()))
    }

    pub fn match_window(&self, process_name: &str, title: &str) -> Option<String> {
        if let Some(tool) = self.match_process(process_name) {
            return Some(tool);
        }
        let lower_title = title.trim().to_lowercase();
        if lower_title.is_empty() {
            return None;
        }
        if let Some(sig) = self.match_api_path(title) {
            return Some(sig);
        }
        self.title_keywords
            .iter()
            .find(|(kw, _)| lower_title.contains(kw.as_str()))
            .map(|(_, tool)| tool.clone())
    }

    pub fn match_domain(&self, host: &str) -> Option<String> {
        let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty()
            || !lower.contains('.')
            || lower.ends_with(".local")
            || lower.ends_with(".lan")
            || lower.ends_with(".arpa")
            || lower.ends_with(".internal")
            || lower == "localhost"
        {
            return None;
        }
        if let Some(rule) = self
            .hosts
            .iter()
            .find(|rule| lower == rule.host || lower.ends_with(&format!(".{}", rule.host)))
        {
            return Some(rule.tool.clone());
        }
        self.relay_domain_tokens
            .iter()
            .find(|(token, _)| lower.contains(token.as_str()))
            .map(|(_, label)| label.clone())
    }

    pub fn match_remote_control_port(&self, conn: &TcpConn) -> Option<(u16, String)> {
        if conn.state != 5 || is_loopback_ip(&conn.remote.ip()) {
            return None;
        }
        let remote_port = conn.remote.port();
        if let Some((_, tool)) = self.remote_control_ports.iter().find(|(p, _)| *p == remote_port) {
            return Some((remote_port, tool.clone()));
        }
        let local_port = conn.local.port();
        self.remote_control_ports
            .iter()
            .find(|(p, _)| *p == local_port)
            .map(|(_, tool)| (local_port, tool.clone()))
    }
}

fn match_owned_process(exe: &str, table: &[(String, String)]) -> Option<String> {
    let lower = exe.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let bare = lower.strip_suffix(".exe").unwrap_or(&lower);
    table
        .iter()
        .find(|(proc_name, _)| {
            proc_name == &lower || proc_name.strip_suffix(".exe").unwrap_or(proc_name) == bare
        })
        .map(|(_, tool)| tool.clone())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpConn {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: u32,
    pub pid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAiService {
    pub service: &'static str,
    pub endpoint: &'static str,
}

#[cfg(test)]
fn match_process_in_table(exe: &str, table: &[(&str, &'static str)]) -> Option<&'static str> {
    let lower = exe.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let bare = lower.strip_suffix(".exe").unwrap_or(&lower);
    table
        .iter()
        .find(|&&(proc_name, _)| {
            proc_name == lower || proc_name.strip_suffix(".exe").unwrap_or(proc_name) == bare
        })
        .map(|&(_, tool)| tool)
}

#[cfg(test)]
pub fn match_ai_process(exe: &str) -> Option<&'static str> {
    match_process_in_table(exe, AI_PROCESSES)
}

#[cfg(test)]
pub fn match_stealth_process(exe: &str) -> Option<&'static str> {
    match_process_in_table(exe, STEALTH_TOOL_PROCESSES)
}

#[cfg(test)]
pub fn match_stealth_title(title: &str) -> Option<&'static str> {
    if title.trim().is_empty() {
        return None;
    }
    let lower = title.to_lowercase();
    STEALTH_TOOL_KEYWORDS
        .iter()
        .find(|&&(keyword, _)| lower.contains(keyword))
        .map(|&(_, tool)| tool)
}

#[cfg(test)]
pub fn match_ai_api_path(text: &str) -> Option<&'static str> {
    if text.trim().is_empty() {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    AI_API_PATH_SIGNATURES
        .iter()
        .copied()
        .find(|&signature| lower.contains(signature))
}

#[cfg(test)]
pub fn match_ai_cmdline(cmdline: &str) -> Option<(&'static str, &'static str)> {
    if cmdline.trim().is_empty() {
        return None;
    }
    if let Some(path_sig) = match_ai_api_path(cmdline) {
        return Some(("AI API 路径特征", path_sig));
    }
    let normalized = cmdline.to_lowercase().replace('\\', "/");
    AI_CMDLINE_KEYWORDS
        .iter()
        .find(|&&(keyword, _)| normalized.contains(keyword))
        .map(|&(keyword, tool)| (tool, keyword))
}

#[cfg(test)]
pub fn match_ai_window(process_name: &str, title: &str) -> Option<&'static str> {
    if let Some(tool) = match_ai_process(process_name) {
        return Some(tool);
    }
    if title.trim().is_empty() {
        return None;
    }
    if let Some(signature) = match_ai_api_path(title) {
        return Some(signature);
    }
    let lower_title = title.to_lowercase();
    AI_TITLE_KEYWORDS
        .iter()
        .find(|&&(keyword, _)| lower_title.contains(keyword))
        .map(|&(_, tool)| tool)
}

#[cfg(test)]
pub fn match_ai_relay_domain(host: &str) -> Option<&'static str> {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || !lower.contains('.')
        || lower.ends_with(".local")
        || lower.ends_with(".lan")
        || lower.ends_with(".arpa")
        || lower.ends_with(".internal")
        || lower == "localhost"
    {
        return None;
    }
    if let Some(ai_host) = AI_HOSTS
        .iter()
        .find(|ai_host| lower == ai_host.host || lower.ends_with(&format!(".{}", ai_host.host)))
    {
        return Some(ai_host.tool);
    }
    AI_RELAY_DOMAIN_TOKENS
        .iter()
        .find(|&&(token, _)| lower.contains(token))
        .map(|&(_, label)| label)
}

fn classify_openai_models_response(endpoint: &'static str, status: u16, lower: &str) -> Option<LocalAiService> {
    if status == 200
        && lower.contains("\"data\"")
        && (lower.contains("\"object\":\"list\"")
            || lower.contains("\"object\": \"list\"")
            || lower.contains("\"owned_by\""))
    {
        return Some(LocalAiService { service: "本地 OpenAI 兼容 AI / 中转服务", endpoint });
    }
    if matches!(status, 401 | 403)
        && (lower.contains("invalid_api_key")
            || lower.contains("one-api")
            || lower.contains("new-api")
            || (lower.contains("authorization") && lower.contains("openai")))
    {
        return Some(LocalAiService { service: "本地 AI API 中转站（需密钥）", endpoint });
    }
    None
}

fn classify_responses_api_response(endpoint: &'static str, status: u16, lower: &str) -> Option<LocalAiService> {
    let matches_status = matches!(status, 400 | 401 | 405 | 422);
    let matches_body = lower.contains("invalid_api_key")
        || lower.contains("invalid_request_error")
        || lower.contains("missing required parameter")
        || lower.contains("openai")
        || lower.contains("one-api")
        || lower.contains("new-api");
    (matches_status && matches_body).then_some(LocalAiService {
        service: "本地 AI Responses API / 中转服务",
        endpoint,
    })
}

pub fn classify_local_ai_response(endpoint: &'static str, status: u16, body: &str) -> Option<LocalAiService> {
    let lower = body.to_ascii_lowercase();
    match endpoint {
        "/api/tags"
            if status == 200
                && lower.contains("\"models\"")
                && (lower.contains("\"digest\"") || lower.contains("\"modified_at\"") || lower.contains("\"model\"")) =>
        {
            Some(LocalAiService { service: "Ollama 本地大模型", endpoint })
        }
        "/api/version" if status == 200 && lower.contains("\"version\"") && lower.contains("ollama") => {
            Some(LocalAiService { service: "Ollama 本地大模型", endpoint })
        }
        "/v1/models" | "/api/v1/models" => classify_openai_models_response(endpoint, status, &lower),
        "/props"
            if status == 200
                && (lower.contains("default_generation_settings")
                    || lower.contains("\"total_slots\"")
                    || lower.contains("\"chat_template\"")) =>
        {
            Some(LocalAiService { service: "llama.cpp 本地模型服务", endpoint })
        }
        "/api/config"
            if status == 200
                && (lower.contains("\"default_models\"")
                    || (lower.contains("open webui") && lower.contains("\"features\""))) =>
        {
            Some(LocalAiService { service: "Open WebUI 本地界面", endpoint })
        }
        "/v1/responses" | "/api/response" | "/api/responses" => {
            classify_responses_api_response(endpoint, status, &lower)
        }
        _ => None,
    }
}

async fn probe_local_ai_service(http: &reqwest::Client, port: u16) -> Option<LocalAiService> {
    const PROBE_ENDPOINTS: &[&str] = &[
        "/v1/models", "/api/tags", "/props", "/api/v1/models", "/api/config", "/v1/responses", "/api/response",
    ];
    for &endpoint in PROBE_ENDPOINTS {
        let url = format!("http://127.0.0.1:{port}{endpoint}");
        let Ok(Ok(response)) = tokio::time::timeout(Duration::from_millis(450), http.get(&url).send()).await else {
            continue;
        };
        let status = response.status().as_u16();
        if status == 404 || status >= 500 {
            continue;
        }
        let Ok(Ok(body_text)) = tokio::time::timeout(Duration::from_millis(450), response.text()).await else {
            continue;
        };
        let clipped: String = body_text.chars().take(4096).collect();
        if let Some(found) = classify_local_ai_response(endpoint, status, &clipped) {
            return Some(found);
        }
    }
    None
}

pub fn is_public_ip(ip: &IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ipv4) => {
            let octets = ipv4.octets();
            !(ipv4.is_unspecified()
                || ipv4.is_loopback()
                || ipv4.is_private()
                || ipv4.is_link_local()
                || ipv4.is_multicast()
                || ipv4.is_broadcast()
                || octets[0] == 0
                || (octets[0] == 169 && octets[1] == 254)
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
                || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)))
        }
        IpAddr::V6(ipv6) => {
            let first_segment = ipv6.segments()[0];
            !(ipv6.is_unspecified()
                || ipv6.is_loopback()
                || ipv6.is_multicast()
                || (first_segment & 0xfe00) == 0xfc00
                || (first_segment & 0xffc0) == 0xfe80)
        }
    }
}

fn is_loopback_ip(ip: &IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ipv4) => ipv4.is_loopback(),
        IpAddr::V6(ipv6) => ipv6.is_loopback(),
    }
}

fn is_system_port(port: u16) -> bool {
    matches!(port, 0 | 135 | 139 | 445 | 5040 | 5357 | 7680 | 49152..=65535)
}

pub fn parse_tcp4_table(buf: &[u8]) -> Vec<TcpConn> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let declared_count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_count = declared_count.min((buf.len() - 4) / 24);
    let mut connections = Vec::with_capacity(row_count);
    for row_index in 0..row_count {
        let row = &buf[4 + row_index * 24..4 + (row_index + 1) * 24];
        let state = u32::from_ne_bytes([row[0], row[1], row[2], row[3]]);
        let local_ip = Ipv4Addr::new(row[4], row[5], row[6], row[7]);
        let local_port = u16::from_be_bytes([row[8], row[9]]);
        let remote_ip = Ipv4Addr::new(row[12], row[13], row[14], row[15]);
        let remote_port = u16::from_be_bytes([row[16], row[17]]);
        let pid = u32::from_ne_bytes([row[20], row[21], row[22], row[23]]);
        connections.push(TcpConn {
            local: SocketAddr::V4(SocketAddrV4::new(local_ip, local_port)),
            remote: SocketAddr::V4(SocketAddrV4::new(remote_ip, remote_port)),
            state,
            pid,
        });
    }
    connections
}

pub fn parse_tcp6_table(buf: &[u8]) -> Vec<TcpConn> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let declared_count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_count = declared_count.min((buf.len() - 4) / 56);
    let mut connections = Vec::with_capacity(row_count);
    for row_index in 0..row_count {
        let row = &buf[4 + row_index * 56..4 + (row_index + 1) * 56];
        let local_bytes: [u8; 16] = row[0..16].try_into().unwrap();
        let local_scope = u32::from_ne_bytes([row[16], row[17], row[18], row[19]]);
        let local_port = u16::from_be_bytes([row[20], row[21]]);
        let remote_bytes: [u8; 16] = row[24..40].try_into().unwrap();
        let remote_scope = u32::from_ne_bytes([row[40], row[41], row[42], row[43]]);
        let remote_port = u16::from_be_bytes([row[44], row[45]]);
        let state = u32::from_ne_bytes([row[48], row[49], row[50], row[51]]);
        let pid = u32::from_ne_bytes([row[52], row[53], row[54], row[55]]);
        connections.push(TcpConn {
            local: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(local_bytes), local_port, 0, local_scope)),
            remote: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(remote_bytes), remote_port, 0, remote_scope)),
            state,
            pid,
        });
    }
    connections
}

fn state_label(state: u32) -> String {
    match state {
        2 => "LISTEN".to_string(),
        5 => "ESTABLISHED".to_string(),
        other => format!("STATE{other}"),
    }
}

#[cfg(windows)]
fn query_windows_tcp_family(address_family: u32) -> Vec<TcpConn> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, TCP_TABLE_OWNER_PID_ALL,
    };

    let mut required_size: u32 = 0;
    let probe_status = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(), &mut required_size, 0, address_family, TCP_TABLE_OWNER_PID_ALL, 0,
        )
    };
    if (probe_status != ERROR_INSUFFICIENT_BUFFER && probe_status != 0) || required_size == 0 {
        return Vec::new();
    }
    let mut aligned_buf = vec![0u64; (required_size as usize + 4096).div_ceil(8)];
    for _ in 0..4 {
        let mut request_size = (aligned_buf.len() * 8) as u32;
        let query_status = unsafe {
            GetExtendedTcpTable(
                aligned_buf.as_mut_ptr() as *mut core::ffi::c_void, &mut request_size,
                0, address_family, TCP_TABLE_OWNER_PID_ALL, 0,
            )
        };
        if query_status == 0 {
            let valid_len = (request_size as usize).min(aligned_buf.len() * 8);
            let bytes = unsafe { std::slice::from_raw_parts(aligned_buf.as_ptr() as *const u8, valid_len) };
            return if address_family == 2 { parse_tcp4_table(bytes) } else { parse_tcp6_table(bytes) };
        }
        if query_status == ERROR_INSUFFICIENT_BUFFER {
            aligned_buf.resize((request_size as usize).saturating_add(4096).div_ceil(8), 0);
        } else {
            break;
        }
    }
    Vec::new()
}

#[cfg(windows)]
pub fn snapshot_tcp_connections() -> Vec<TcpConn> {
    let mut connections = query_windows_tcp_family(2);
    connections.extend(query_windows_tcp_family(23));
    connections
}

#[cfg(target_os = "macos")]
pub fn snapshot_tcp_connections() -> Vec<TcpConn> {
    crate::platform::macos::snapshot_tcp_connections_raw()
        .into_iter()
        .map(|(local, remote, state, pid)| TcpConn { local, remote, state, pid })
        .collect()
}

#[cfg(target_os = "linux")]
pub fn snapshot_tcp_connections() -> Vec<TcpConn> {
    crate::platform::linux::snapshot_tcp_connections_raw()
        .into_iter()
        .map(|(local, remote, state, pid)| TcpConn { local, remote, state, pid })
        .collect()
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
pub fn snapshot_tcp_connections() -> Vec<TcpConn> {
    Vec::new()
}

#[cfg(windows)]
unsafe fn collect_dns_record_ips(
    record_head: *mut windows_sys::Win32::NetworkManagement::Dns::DNS_RECORDA,
    ips: &mut Vec<IpAddr>,
) {
    use windows_sys::Win32::NetworkManagement::Dns::{DNS_TYPE_A, DNS_TYPE_AAAA};

    let mut current_record = record_head;
    while !current_record.is_null() {
        let record = unsafe { &*current_record };
        let parsed_ip = match record.wType {
            DNS_TYPE_A => Some(IpAddr::V4(Ipv4Addr::from(
                unsafe { record.Data.A.IpAddress }.to_ne_bytes(),
            ))),
            DNS_TYPE_AAAA => Some(IpAddr::V6(Ipv6Addr::from(
                unsafe { record.Data.AAAA.Ip6Address.IP6Byte },
            ))),
            _ => None,
        };
        if let Some(canonical) = parsed_ip.map(|ip| ip.to_canonical())
            && is_public_ip(&canonical) && !ips.contains(&canonical)
        {
            ips.push(canonical);
        }
        current_record = record.pNext;
    }
}

#[cfg(windows)]
pub fn probe_dns_cache(host: &str) -> Option<Vec<IpAddr>> {
    use windows_sys::Win32::NetworkManagement::Dns::{
        DnsFree, DnsFreeRecordList, DnsQuery_W, DNS_QUERY_NO_HOSTS_FILE, DNS_QUERY_NO_WIRE_QUERY,
        DNS_RECORDA, DNS_TYPE_A, DNS_TYPE_AAAA,
    };

    let wide_host: Vec<u16> = host.encode_utf16().chain(Some(0)).collect();
    let query_options = DNS_QUERY_NO_WIRE_QUERY | DNS_QUERY_NO_HOSTS_FILE;
    let mut ips: Vec<IpAddr> = Vec::new();
    for query_type in [DNS_TYPE_A, DNS_TYPE_AAAA] {
        let mut record_list: *mut DNS_RECORDA = std::ptr::null_mut();
        let query_status = unsafe {
            DnsQuery_W(
                wide_host.as_ptr(), query_type, query_options,
                std::ptr::null_mut(), &mut record_list, std::ptr::null_mut(),
            )
        };
        if query_status == 0 && !record_list.is_null() {
            unsafe {
                collect_dns_record_ips(record_list, &mut ips);
                DnsFree(record_list as *const core::ffi::c_void, DnsFreeRecordList);
            }
        }
    }
    (!ips.is_empty()).then_some(ips)
}

#[cfg(not(windows))]
pub fn probe_dns_cache(_host: &str) -> Option<Vec<IpAddr>> {
    None
}

#[cfg(windows)]
#[repr(C)]
struct DnsCacheEntry {
    p_next: *mut DnsCacheEntry,
    psz_name: *mut u16,
    w_type: u16,
    w_data_length: u16,
    dw_flags: u32,
}

#[cfg(windows)]
unsafe fn drain_dns_cache_list(head: *mut DnsCacheEntry) -> Vec<String> {
    use windows_sys::Win32::NetworkManagement::Dns::{DnsFree, DnsFreeFlat};

    let mut hosts = Vec::new();
    let mut seen_hosts = HashSet::new();
    let mut current = head;
    while !current.is_null() {
        let next = unsafe { (*current).p_next };
        let name_ptr = unsafe { (*current).psz_name };
        if !name_ptr.is_null() {
            let mut len = 0usize;
            while len < 512 && unsafe { *name_ptr.add(len) } != 0 {
                len += 1;
            }
            if len > 0 {
                let hostname = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(name_ptr, len) })
                    .trim()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !hostname.is_empty() && seen_hosts.insert(hostname.clone()) {
                    hosts.push(hostname);
                }
            }
            unsafe { DnsFree(name_ptr as *const core::ffi::c_void, DnsFreeFlat) };
        }
        unsafe { DnsFree(current as *const core::ffi::c_void, DnsFreeFlat) };
        current = next;
    }
    hosts
}

/// Enumerate all hostnames currently present in the Windows local DNS resolver cache
/// via `dnsapi.dll!DnsGetCacheDataTable` (no admin privileges required).
#[cfg(windows)]
pub fn enumerate_dns_cache_hosts() -> Vec<String> {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    type DnsGetCacheDataTableFn = unsafe extern "system" fn(*mut *mut DnsCacheEntry) -> i32;
    let dll_name: Vec<u16> = "dnsapi.dll\0".encode_utf16().collect();
    unsafe {
        let dnsapi_module = LoadLibraryW(dll_name.as_ptr());
        if dnsapi_module.is_null() {
            return Vec::new();
        }
        let mut hosts = Vec::new();
        if let Some(proc_ptr) = GetProcAddress(dnsapi_module, c"DnsGetCacheDataTable".as_ptr() as *const u8) {
            let get_cache_table: DnsGetCacheDataTableFn = std::mem::transmute(proc_ptr);
            let mut list_head: *mut DnsCacheEntry = std::ptr::null_mut();
            if get_cache_table(&mut list_head) != 0 && !list_head.is_null() {
                hosts = drain_dns_cache_list(list_head);
            }
        }
        FreeLibrary(dnsapi_module);
        hosts
    }
}

#[cfg(not(windows))]
pub fn enumerate_dns_cache_hosts() -> Vec<String> {
    Vec::new()
}

async fn resolve_host_ips(
    resolver: Option<&TokioAsyncResolver>,
    host: &str,
) -> Vec<IpAddr> {
    let mut resolved_ips = Vec::new();
    let lookup_fut = async {
        if let Some(async_resolver) = resolver {
            if let Ok(lookup) = async_resolver.lookup_ip(host).await {
                for ip in lookup.iter() {
                    let canonical = ip.to_canonical();
                    if is_public_ip(&canonical) && !resolved_ips.contains(&canonical) {
                        resolved_ips.push(canonical);
                    }
                }
            }
        } else if let Ok(addrs) = tokio::net::lookup_host((host, 443)).await {
            for socket_addr in addrs {
                let canonical = socket_addr.ip().to_canonical();
                if is_public_ip(&canonical) && !resolved_ips.contains(&canonical) {
                    resolved_ips.push(canonical);
                }
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(4), lookup_fut).await;
    resolved_ips
}

fn should_report(
    last_report: &mut HashMap<String, Instant>,
    rule: &str,
    tool: &str,
    now: Instant,
) -> bool {
    let dedup_key = format!("{rule}|{tool}");
    if last_report
        .get(&dedup_key)
        .is_some_and(|prev| now.duration_since(*prev) < Duration::from_secs(120))
    {
        return false;
    }
    last_report.insert(dedup_key, now);
    true
}

fn excluded_local_ports(monitor: &ProctorMonitor) -> HashSet<u16> {
    let mut ports = HashSet::new();
    let deployment = monitor.get_deployment();
    let mut raw_urls = vec![deployment.server_url, deployment.websocket_url];
    if let Some(policy) = monitor.get_policy() {
        raw_urls.push(policy.exam_url);
    }
    for raw_url in raw_urls {
        if let Some(port) = Url::parse(&raw_url).ok().and_then(|url| url.port_or_known_default()) {
            ports.insert(port);
        }
    }
    ports
}

fn excluded_exam_hosts(monitor: &ProctorMonitor) -> HashSet<String> {
    let mut hosts = HashSet::new();
    let deployment = monitor.get_deployment();
    let mut raw_urls = vec![deployment.server_url, deployment.websocket_url];
    if let Some(policy) = monitor.get_policy() {
        raw_urls.push(policy.exam_url);
    }
    for raw_url in raw_urls {
        if let Some(host) = Url::parse(&raw_url)
            .ok()
            .and_then(|url| url.host_str().map(|text| text.to_ascii_lowercase()))
        {
            hosts.insert(host);
        }
    }
    hosts
}

fn process_display_name(process_name: &str) -> &str {
    if process_name.is_empty() { "未知进程" } else { process_name }
}

struct AiTrafficDetector {
    monitor: ProctorMonitor,
    resolver: Option<TokioAsyncResolver>,
    local_http: reqwest::Client,
    excluded_ports: HashSet<u16>,
    excluded_hosts: HashSet<String>,
    ip_map: HashMap<IpAddr, (String, String)>,
    resolved_rules_version: u64,
    cached_hosts: HashSet<String>,
    first_dns_scan: bool,
    last_report: HashMap<String, Instant>,
    pid_names: HashMap<u32, String>,
    pid_cmdlines: HashMap<u32, Option<String>>,
    probed_local_ports: HashMap<u16, (u32, Instant, Option<LocalAiService>)>,
    last_tcp_by_pid: HashMap<u32, Vec<SocketAddr>>,
    self_pid: u32,
}

impl AiTrafficDetector {
    fn new(monitor: ProctorMonitor) -> (Self, bool) {
        let resolver = TokioAsyncResolver::tokio_from_system_conf().ok();
        let dns_probe_enabled = resolver.is_some();
        let local_http = reqwest::Client::builder()
            .timeout(Duration::from_millis(500))
            .no_proxy()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let excluded_ports = excluded_local_ports(&monitor);
        let excluded_hosts = excluded_exam_hosts(&monitor);
        let detector = Self {
            monitor,
            resolver,
            local_http,
            excluded_ports,
            excluded_hosts,
            ip_map: HashMap::new(),
            resolved_rules_version: u64::MAX,
            cached_hosts: HashSet::new(),
            first_dns_scan: true,
            last_report: HashMap::new(),
            pid_names: HashMap::new(),
            pid_cmdlines: HashMap::new(),
            probed_local_ports: HashMap::new(),
            last_tcp_by_pid: HashMap::new(),
            self_pid: std::process::id(),
        };
        (detector, dns_probe_enabled)
    }

    fn snapshot_rules(&self) -> DetectionRuleSet {
        self.monitor.rules().read().expect("rules lock poisoned").clone()
    }

    async fn refresh_host_ip_map(&mut self) {
        let rules = self.snapshot_rules();
        let target_hosts: Vec<HostRule> = rules.hosts.into_iter().filter(|host| host.ip_match).collect();
        let resolved = join_all(
            target_hosts
                .iter()
                .map(|ai_host| resolve_host_ips(self.resolver.as_ref(), &ai_host.host)),
        )
        .await;
        if self.ip_map.len() > 5000 {
            self.ip_map.clear();
        }
        for (ai_host, ips) in target_hosts.into_iter().zip(resolved) {
            for ip in ips {
                self.ip_map.insert(ip, (ai_host.tool.clone(), ai_host.host.clone()));
            }
        }
        self.resolved_rules_version = rules.version;
    }

    fn process_known_dns_hits(
        &mut self,
        known_hits: Vec<(HostRule, Vec<IpAddr>)>,
        next_cached: &mut HashSet<String>,
        now: Instant,
    ) -> bool {
        let mut reported_any = false;
        for (ai_host, ips) in known_hits {
            let host_key = ai_host.host.clone();
            next_cached.insert(host_key.clone());
            if ai_host.ip_match {
                if self.ip_map.len() > 5000 {
                    self.ip_map.clear();
                }
                for &ip in &ips {
                    self.ip_map.insert(ip, (ai_host.tool.clone(), ai_host.host.clone()));
                }
            }
            if self.cached_hosts.contains(&host_key) {
                continue;
            }
            if self.first_dns_scan {
                let detail = format!("开考时 DNS 缓存中已存在 AI/远控域名解析记录：{}（{}）", ai_host.host, ai_host.tool);
                reported_any |= self.monitor.record_ai_detection("ai_traffic", &detail, false);
            } else if should_report(&mut self.last_report, "dns", &ai_host.tool, now) {
                let ip_list = ips.iter().take(3).map(ToString::to_string).collect::<Vec<_>>().join(", ");
                let detail = format!("DNS 缓存出现 AI/远控域名解析：{}（{}），解析地址 {ip_list}", ai_host.host, ai_host.tool);
                reported_any |= self.monitor.record_ai_detection("ai_traffic", &detail, true);
            }
        }
        reported_any
    }

    fn process_relay_dns_hosts(
        &mut self,
        rules: &DetectionRuleSet,
        all_cache_hosts: Vec<String>,
        next_cached: &mut HashSet<String>,
        now: Instant,
    ) -> bool {
        let mut reported_any = false;
        for host in all_cache_hosts {
            if self.excluded_hosts.contains(&host) || next_cached.contains(&host) {
                continue;
            }
            let Some(label) = rules.match_domain(&host) else { continue };
            next_cached.insert(host.clone());
            if self.cached_hosts.contains(&host) {
                continue;
            }
            if self.first_dns_scan {
                let detail = format!("开考时 DNS 缓存中已存在疑似 AI/远控/中转站域名：{host}（{label}）");
                reported_any |= self.monitor.record_ai_detection("ai_traffic", &detail, false);
            } else if should_report(&mut self.last_report, "dns_relay", &host, now) {
                let detail = format!("DNS 缓存出现疑似 AI/远控/中转站域名解析：{host}（{label}）");
                reported_any |= self.monitor.record_ai_detection("ai_traffic", &detail, true);
            }
        }
        reported_any
    }

    async fn handle_dns_tick(&mut self) {
        let rules = self.snapshot_rules();
        let hosts_to_probe = rules.hosts.clone();
        let (known_hits, all_cache_hosts) = tokio::task::spawn_blocking(move || {
            let hits: Vec<(HostRule, Vec<IpAddr>)> = hosts_to_probe
                .into_iter()
                .filter_map(|ai_host| probe_dns_cache(&ai_host.host).map(|ips| (ai_host, ips)))
                .collect();
            (hits, enumerate_dns_cache_hosts())
        })
        .await
        .unwrap_or_default();

        let now = Instant::now();
        let mut next_cached = HashSet::new();
        let reported_known = self.process_known_dns_hits(known_hits, &mut next_cached, now);
        let reported_relay = self.process_relay_dns_hosts(&rules, all_cache_hosts, &mut next_cached, now);
        self.cached_hosts = next_cached;
        self.first_dns_scan = false;
        if reported_known || reported_relay {
            let _ = self.monitor.flush_events_now().await;
        }
    }

    fn check_connection_cmdline(
        &mut self,
        rules: &DetectionRuleSet,
        conn: &TcpConn,
        process_name: &str,
        now: Instant,
    ) -> bool {
        let cmdline_opt = self
            .pid_cmdlines
            .entry(conn.pid)
            .or_insert_with(|| crate::platform::process_cmdline_for_pid(conn.pid))
            .clone();
        let Some((category, sig)) = cmdline_opt.as_deref().and_then(|c| rules.match_cmdline(c)) else {
            return false;
        };
        let dedup_key = format!("{category}:{sig}");
        if !should_report(&mut self.last_report, "cmdline", &dedup_key, now) {
            return false;
        }
        let proc_disp = process_display_name(process_name);
        let detail = format!(
            "进程 {proc_disp}（PID {}）命令行命中 {category}（特征：{sig}），网络连接：{} {} → {}",
            conn.pid, state_label(conn.state), conn.local, conn.remote
        );
        self.monitor.record_ai_detection("ai_traffic", &detail, true)
    }

    fn check_connection_known_ip(&mut self, conn: &TcpConn, process_name: &str, now: Instant) -> bool {
        if conn.state != 5 || !is_public_ip(&conn.remote.ip()) {
            return false;
        }
        let canonical = conn.remote.ip().to_canonical();
        let Some((tool, host)) = self.ip_map.get(&canonical).cloned() else {
            return false;
        };
        if !should_report(&mut self.last_report, "tcp", &tool, now) {
            return false;
        }
        let proc_disp = process_display_name(process_name);
        let detail = format!(
            "检测到与 {tool} 服务器的 TCP 连接（疑似）：{host} → {canonical}:{}，发起进程 {proc_disp}（PID {}）",
            conn.remote.port(), conn.pid
        );
        self.monitor.record_ai_detection("ai_traffic", &detail, true)
    }

    fn check_remote_control_port(
        &mut self,
        rules: &DetectionRuleSet,
        conn: &TcpConn,
        process_name: &str,
        now: Instant,
    ) -> bool {
        let Some((port, tool)) = rules.match_remote_control_port(conn) else {
            return false;
        };
        if self.excluded_ports.contains(&port) {
            return false;
        }
        let key = format!("{port}:{tool}");
        if !should_report(&mut self.last_report, "rc_port", &key, now) {
            return false;
        }
        let proc_disp = process_display_name(process_name);
        let detail = format!(
            "检测到远程控制活跃连接（{tool}，端口 {port}）：{} → {}，进程 {proc_disp}（PID {}）",
            conn.local, conn.remote, conn.pid
        );
        self.monitor.record_ai_detection("ai_traffic", &detail, true)
    }

    fn inspect_remote_connection(
        &mut self,
        rules: &DetectionRuleSet,
        conn: &TcpConn,
        process_name: &str,
        now: Instant,
    ) -> bool {
        if let Some(tool) = rules.match_process(process_name) {
            if should_report(&mut self.last_report, "proc", &tool, now) {
                let detail = format!(
                    "AI/远控进程 {process_name}（{tool}，PID {}）存在网络活动：{} {} → {}",
                    conn.pid, state_label(conn.state), conn.local, conn.remote
                );
                return self.monitor.record_ai_detection("ai_traffic", &detail, true);
            }
            return false;
        }
        let reported_rc = self.check_remote_control_port(rules, conn, process_name, now);
        let reported_cmdline = self.check_connection_cmdline(rules, conn, process_name, now);
        let reported_ip = self.check_connection_known_ip(conn, process_name, now);
        reported_rc || reported_cmdline || reported_ip
    }

    fn inspect_local_port_activity(
        &mut self,
        conn: &TcpConn,
        process_name: &str,
        now: Instant,
        seen_probe_ports: &mut HashSet<u16>,
        ports_to_probe: &mut Vec<(u16, u32, String)>,
    ) -> bool {
        if conn.state == 2 {
            let port = conn.local.port();
            if !is_system_port(port) && !self.excluded_ports.contains(&port) && seen_probe_ports.insert(port) {
                let need_probe = match self.probed_local_ports.get(&port) {
                    None => true,
                    Some((prev_pid, prev_at, _)) => {
                        *prev_pid != conn.pid || now.duration_since(*prev_at) >= Duration::from_secs(300)
                    }
                };
                if need_probe && ports_to_probe.len() < 8 {
                    ports_to_probe.push((port, conn.pid, process_name.to_string()));
                }
            }
        }
        if conn.state == 5 && is_loopback_ip(&conn.remote.ip()) {
            let remote_port = conn.remote.port();
            if let Some((_, _, Some(local_service))) = self.probed_local_ports.get(&remote_port) {
                let key = format!("{remote_port}:{}", conn.pid);
                if should_report(&mut self.last_report, "local_ai_conn", &key, now) {
                    let proc_disp = process_display_name(process_name);
                    let detail = format!(
                        "进程 {proc_disp}（PID {}）正在调用{}（127.0.0.1:{remote_port}，接口特征 {}）",
                        conn.pid, local_service.service, local_service.endpoint
                    );
                    return self.monitor.record_ai_detection("ai_traffic", &detail, true);
                }
            }
        }
        false
    }

    async fn probe_discovered_local_ports(
        &mut self,
        ports_to_probe: Vec<(u16, u32, String)>,
        now: Instant,
    ) -> bool {
        if ports_to_probe.is_empty() {
            return false;
        }
        let probe_results = join_all(
            ports_to_probe
                .iter()
                .map(|(port, _, _)| probe_local_ai_service(&self.local_http, *port)),
        )
        .await;
        let mut reported_any = false;
        for ((port, pid, process_name), result) in ports_to_probe.into_iter().zip(probe_results) {
            if let Some(ref local_service) = result {
                let key = format!("{port}:{}", local_service.endpoint);
                if should_report(&mut self.last_report, "local_ai", &key, now) {
                    let proc_disp = process_display_name(&process_name);
                    let detail = format!(
                        "检测到{}监听于 127.0.0.1:{port}（命中接口 {}），进程 {proc_disp}（PID {pid}）",
                        local_service.service, local_service.endpoint
                    );
                    reported_any |= self.monitor.record_ai_detection("ai_traffic", &detail, true);
                }
            }
            self.probed_local_ports.insert(port, (pid, now, result));
        }
        reported_any
    }

    async fn handle_tcp_tick(&mut self) {
        let connections = tokio::task::spawn_blocking(snapshot_tcp_connections).await.unwrap_or_default();
        if self.pid_names.len() > 2048 { self.pid_names.clear(); }
        if self.pid_cmdlines.len() > 2048 { self.pid_cmdlines.clear(); }

        let now = Instant::now();
        let mut reported_any = false;
        let mut ports_to_probe = Vec::new();
        let mut seen_probe_ports = HashSet::new();

        self.last_tcp_by_pid.clear();
        for conn in &connections {
            if conn.state == 5 && conn.pid != 0 && conn.pid != 4 && conn.pid != self.self_pid {
                self.last_tcp_by_pid.entry(conn.pid).or_default().push(conn.remote);
            }
        }
        let rules = self.snapshot_rules();
        for conn in &connections {
            if conn.pid == 0 || conn.pid == 4 || conn.pid == self.self_pid {
                continue;
            }
            let process_name = self
                .pid_names
                .entry(conn.pid)
                .or_insert_with(|| crate::platform::process_name_for_pid(conn.pid))
                .clone();
            reported_any |= self.inspect_remote_connection(&rules, conn, &process_name, now);
            reported_any |= self.inspect_local_port_activity(
                conn, &process_name, now, &mut seen_probe_ports, &mut ports_to_probe,
            );
        }
        reported_any |= self.probe_discovered_local_ports(ports_to_probe, now).await;
        if reported_any {
            let _ = self.monitor.flush_events_now().await;
        }
    }

    fn process_stealth_window_hits(
        &mut self,
        stealth_hits: Vec<crate::platform::StealthWindowHit>,
        now: Instant,
    ) -> bool {
        let mut reported_any = false;
        for hit in stealth_hits {
            let key = format!("{}:{}", hit.pid, hit.process_name.to_ascii_lowercase());
            if !should_report(&mut self.last_report, "stealth_win", &key, now) {
                continue;
            }
            let proc_disp = process_display_name(&hit.process_name);
            let title_part = if hit.title.is_empty() { "无标题" } else { hit.title.as_str() };
            let net_note = match self.last_tcp_by_pid.get(&hit.pid) {
                Some(remotes) if !remotes.is_empty() => {
                    let sample = remotes.iter().take(2).map(ToString::to_string).collect::<Vec<_>>().join(", ");
                    format!("；关联活跃连接：{sample}")
                }
                _ => String::new(),
            };
            let detail = format!(
                "反制检出隐身/防截屏窗口：进程 {proc_disp}（PID {}，标题「{title_part}」，尺寸 {}x{}）— {}{net_note}",
                hit.pid, hit.width, hit.height, hit.reason
            );
            reported_any |= self.monitor.record_ai_detection("stealth_window", &detail, true);
        }
        reported_any
    }

    fn process_background_processes(
        &mut self,
        rules: &DetectionRuleSet,
        processes: Vec<(u32, String)>,
        now: Instant,
    ) -> bool {
        let mut reported_any = false;
        for (pid, process_name) in processes {
            if pid == 0 || pid == 4 || pid == self.self_pid {
                continue;
            }
            if let Some(tool) = rules.match_stealth_process(&process_name) {
                if should_report(&mut self.last_report, "stealth_proc", &tool, now) {
                    let detail = format!("后台进程扫描检出窗口隐藏/隐身作弊工具：{tool}（进程 {process_name}，PID {pid}）");
                    reported_any |= self.monitor.record_ai_detection("stealth_window", &detail, true);
                }
            } else if let Some(tool) = rules.match_process(&process_name)
                && should_report(&mut self.last_report, "bg_ai_proc", &tool, now)
            {
                let detail = format!("后台进程扫描检出运行中的 AI/远控工具：{tool}（进程 {process_name}，PID {pid}）");
                reported_any |= self.monitor.record_ai_detection("ai_traffic", &detail, true);
            }
        }
        reported_any
    }

    async fn handle_stealth_tick(&mut self) {
        let rules = self.snapshot_rules();
        let (stealth_hits, processes) = tokio::task::spawn_blocking(|| {
            (
                crate::platform::scan_stealth_windows(),
                crate::platform::snapshot_running_processes(),
            )
        })
        .await
        .unwrap_or_default();
        let now = Instant::now();
        let reported_stealth = self.process_stealth_window_hits(stealth_hits, now);
        let reported_procs = self.process_background_processes(&rules, processes, now);
        if reported_stealth || reported_procs {
            let _ = self.monitor.flush_events_now().await;
        }
    }

    async fn record_startup_event(&self, dns_probe_enabled: bool) {
        let rules = self.snapshot_rules();
        self.monitor.record_event(
            "ai_monitor",
            &format!(
                "AI/远控流量检测已启动（规则 v{}）：监测 {} 个域名、{} 个进程、{} 个远控端口与 {} 个 API 路径特征；DNS 缓存检测{}",
                rules.version,
                rules.hosts.len(),
                rules.processes.len(),
                rules.remote_control_ports.len(),
                rules.api_path_signatures.len(),
                if dns_probe_enabled { "已启用" } else { "已停用" }
            ),
        );
        let _ = self.monitor.flush_events_now().await;
    }
}

pub async fn run_ai_traffic_loop(monitor: ProctorMonitor, mut stop_rx: watch::Receiver<bool>) {
    let (mut detector, dns_probe_enabled) = AiTrafficDetector::new(monitor);
    let _ = detector.monitor.refresh_rules_if_needed(None).await;
    detector.record_startup_event(dns_probe_enabled).await;

    let mut resolve_tick = tokio::time::interval(Duration::from_secs(600));
    let mut rules_tick = tokio::time::interval(Duration::from_secs(60));
    let mut dns_tick = tokio::time::interval(Duration::from_secs(10));
    let mut tcp_tick = tokio::time::interval(Duration::from_secs(3));
    let mut stealth_tick = tokio::time::interval(Duration::from_secs(4));

    loop {
        if *stop_rx.borrow() || !detector.monitor.is_running() {
            break;
        }
        tokio::select! {
            _ = stop_rx.changed() => break,
            _ = resolve_tick.tick() => {
                if !detector.monitor.is_running() { break; }
                detector.refresh_host_ip_map().await;
            }
            _ = rules_tick.tick() => {
                if !detector.monitor.is_running() { break; }
                let updated = detector.monitor.refresh_rules_if_needed(None).await;
                if updated || detector.monitor.current_rules_version() != detector.resolved_rules_version {
                    detector.refresh_host_ip_map().await;
                }
            }
            _ = dns_tick.tick(), if dns_probe_enabled => {
                if !detector.monitor.is_running() { break; }
                detector.handle_dns_tick().await;
            }
            _ = tcp_tick.tick() => {
                if !detector.monitor.is_running() { break; }
                detector.handle_tcp_tick().await;
            }
            _ = stealth_tick.tick() => {
                if !detector.monitor.is_running() { break; }
                detector.handle_stealth_tick().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_tcp4_table_valid_and_truncated() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&1u32.to_ne_bytes());
        buf.extend_from_slice(&5u32.to_ne_bytes());
        buf.extend_from_slice(&[127, 0, 0, 1, 0x01, 0xbb, 0x00, 0x00, 1, 2, 3, 4, 0x20, 0xfb, 0x00, 0x00]);
        buf.extend_from_slice(&1234u32.to_ne_bytes());

        let parsed = parse_tcp4_table(&buf);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].state, 5);
        assert_eq!(parsed[0].local, "127.0.0.1:443".parse::<SocketAddr>().unwrap());
        assert_eq!(parsed[0].remote, "1.2.3.4:8443".parse::<SocketAddr>().unwrap());
        assert_eq!(parsed[0].pid, 1234);

        assert!(parse_tcp4_table(&[]).is_empty());
        assert!(parse_tcp4_table(&buf[..10]).is_empty());
        let mut bad_count = buf.clone();
        bad_count[0..4].copy_from_slice(&99u32.to_ne_bytes());
        assert_eq!(parse_tcp4_table(&bad_count).len(), 1);
    }

    #[test]
    fn test_parse_tcp6_table_valid_and_truncated() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&1u32.to_ne_bytes());
        buf.extend_from_slice(&"::1".parse::<Ipv6Addr>().unwrap().octets());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&[0x01, 0xbb, 0x00, 0x00]);
        buf.extend_from_slice(&"2606:4700::1".parse::<Ipv6Addr>().unwrap().octets());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&[0x20, 0xfb, 0x00, 0x00]);
        buf.extend_from_slice(&5u32.to_ne_bytes());
        buf.extend_from_slice(&4321u32.to_ne_bytes());

        let parsed = parse_tcp6_table(&buf);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].state, 5);
        assert_eq!(parsed[0].local, "[::1]:443".parse::<SocketAddr>().unwrap());
        assert_eq!(parsed[0].remote, "[2606:4700::1]:8443".parse::<SocketAddr>().unwrap());
        assert_eq!(parsed[0].pid, 4321);
        assert!(parse_tcp6_table(&[]).is_empty());
        assert!(parse_tcp6_table(&buf[..20]).is_empty());
    }

    #[test]
    fn test_match_ai_window_and_process_including_antigravity_and_google_agents() {
        assert_eq!(match_ai_window("chrome.exe", "DeepSeek - 探索未至之境 - Google Chrome"), Some("DeepSeek"));
        assert_eq!(match_ai_window("chrome.exe", "Google AI Studio - Chrome"), Some("Google AI Studio"));
        assert_eq!(match_ai_window("chrome.exe", "Firebase Studio - Workspace"), Some("Firebase Studio"));
        assert_eq!(match_ai_window("Antigravity.exe", "考试插件"), Some("Antigravity (反重力)"));
        assert_eq!(match_ai_process("agy.exe"), Some("Antigravity (反重力)"));
        assert_eq!(match_ai_process("dsh.exe"), Some("DeepSeek Harness"));
        assert_eq!(match_ai_process("deepseek-harness.exe"), Some("DeepSeek Harness"));
        assert_eq!(match_ai_process("pi.exe"), Some("Pi Agent"));
        assert_eq!(match_ai_process("pi-coding-agent.exe"), Some("Pi Agent"));
        assert_eq!(match_ai_window("WindowsTerminal.exe", "DeepSeek Harness - dsh"), Some("DeepSeek Harness"));
        assert_eq!(match_ai_window("WindowsTerminal.exe", "Pi Coding Agent - workspace"), Some("Pi Agent"));
        assert_eq!(match_ai_process("Ollama.exe"), Some("Ollama"));
        assert_eq!(match_ai_process("Antigravity"), Some("Antigravity (反重力)"));
        assert_eq!(match_ai_process("dsh"), Some("DeepSeek Harness"));
        assert_eq!(match_ai_process("pi"), Some("Pi Agent"));
        assert_eq!(match_stealth_process("Invisiwind.exe"), Some("Invisiwind 防截屏隐藏工具"));
        assert_eq!(match_stealth_process("Cluely"), Some("Cluely 隐身助手"));
        assert_eq!(match_stealth_title("Interview Coder - Overlay"), Some("Interview Coder 隐身助手"));
        assert_eq!(match_stealth_title("普通文档.docx"), None);
        assert_eq!(match_ai_process("llama-server.exe"), Some("llama.cpp"));
        assert_eq!(match_ai_process("codex.exe"), Some("Codex CLI"));
        assert_eq!(match_ai_window("notepad.exe", "作业.txt"), None);
        assert_eq!(match_ai_window("notepad.exe", "poem.txt"), None);
    }

    #[test]
    fn test_match_ai_api_path_and_cmdline() {
        assert_eq!(match_ai_api_path("https://relay.example.com/api/response"), Some("/api/response"));
        assert_eq!(match_ai_api_path("https://my-proxy.cn/v1/responses"), Some("/v1/responses"));
        assert_eq!(match_ai_api_path("http://127.0.0.1:8080/v1/chat/completions"), Some("/v1/chat/completions"));
        assert_eq!(
            match_ai_api_path("https://generativelanguage.googleapis.com/v1beta/models/gemini:streamGenerateContent"),
            Some(":streamgeneratecontent")
        );
        assert_eq!(match_ai_api_path("http://10.20.73.202/exam/submit"), None);
        assert_eq!(
            match_ai_cmdline("curl -X POST https://myrelay.xyz/api/response -d '{}'"),
            Some(("AI API 路径特征", "/api/response"))
        );
        assert_eq!(
            match_ai_cmdline("node.exe C:\\Users\\a\\AppData\\Roaming\\npm\\node_modules\\@google\\gemini-cli\\dist\\index.js"),
            Some(("Gemini CLI", "@google/gemini-cli"))
        );
        assert_eq!(
            match_ai_cmdline("node.exe C:\\Users\\a\\npm\\node_modules\\@deepseek-ai\\dsh\\bin\\dsh.js"),
            Some(("DeepSeek Harness", "@deepseek-ai/dsh"))
        );
        assert_eq!(
            match_ai_cmdline("node.exe C:\\Users\\a\\npm\\node_modules\\@earendil-works\\pi-coding-agent\\dist\\cli.js"),
            Some(("Pi Agent", "@earendil-works/pi-coding-agent"))
        );
        assert_eq!(
            match_ai_cmdline("node.exe C:\\Users\\a\\npm\\node_modules\\@mariozechner\\pi-coding-agent\\dist\\cli.js"),
            Some(("Pi Agent", "@mariozechner/pi-coding-agent"))
        );
        assert_eq!(
            match_ai_cmdline("python.exe -m vllm.entrypoints.openai.api_server --port 8000"),
            Some(("vLLM", "vllm.entrypoints"))
        );
        assert_eq!(match_ai_cmdline("python.exe C:\\exam\\solve.py"), None);
    }

    #[test]
    fn test_match_ai_relay_domain() {
        assert_eq!(match_ai_relay_domain("antigravity.google"), Some("Antigravity (反重力)"));
        assert_eq!(match_ai_relay_domain("jules.google.com"), Some("Google Jules"));
        assert_eq!(match_ai_relay_domain("harness.deepseek.com"), Some("DeepSeek Harness"));
        assert_eq!(match_ai_relay_domain("pi.dev"), Some("Pi Agent"));
        assert_eq!(match_ai_relay_domain("api.my-oneapi-relay.com"), Some("One-API 中转站"));
        assert_eq!(match_ai_relay_domain("openai-proxy.custom.cn"), Some("OpenAI 中转站"));
        assert_eq!(match_ai_relay_domain("exam.zjtie.edu.cn"), None);
        assert_eq!(match_ai_relay_domain("www.baidu.com"), None);
    }

    #[test]
    fn test_classify_local_ai_response() {
        let ollama = classify_local_ai_response(
            "/api/tags", 200, r#"{"models":[{"name":"qwen2.5:7b","model":"qwen2.5:7b","digest":"abc"}]}"#,
        );
        assert!(ollama.is_some());
        let oai = classify_local_ai_response(
            "/v1/models", 200, r#"{"object":"list","data":[{"id":"gpt-4o","owned_by":"openai"}]}"#,
        );
        assert!(oai.is_some());
        let llama = classify_local_ai_response(
            "/props", 200, r#"{"default_generation_settings":{},"total_slots":4}"#,
        );
        assert!(llama.is_some());
        let responses_err = classify_local_ai_response(
            "/v1/responses", 401, r#"{"error":{"type":"invalid_api_key","message":"Incorrect API key"}}"#,
        );
        assert!(responses_err.is_some());
        assert!(classify_local_ai_response("/v1/models", 200, "<html><body>Hello</body></html>").is_none());
    }

    #[test]
    fn test_is_public_ip() {
        assert!(!is_public_ip(&"10.0.0.1".parse().unwrap()));
        assert!(!is_public_ip(&"198.18.0.5".parse().unwrap()));
        assert!(!is_public_ip(&"::1".parse().unwrap()));
        assert!(is_public_ip(&"8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn test_detection_ruleset_remote_control_and_hot_reload_overlay() {
        let builtin = DetectionRuleSet::default_builtin();
        assert!(builtin.match_process("SunloginClient.exe").is_some());
        assert!(builtin.match_process("ToDesk.exe").is_some());
        assert!(builtin.match_process("AnyDesk.exe").is_some());
        assert!(builtin.match_process("rustdesk.exe").is_some());
        assert!(builtin.match_process("TeamViewer.exe").is_some());
        assert!(builtin.match_process("mstsc.exe").is_some());
        assert!(builtin.match_window("explorer.exe", "向日葵远程控制 - 主控端").is_some());
        assert!(builtin.match_domain("relay.todesk.com").is_some());

        let rdp_conn = TcpConn {
            local: "10.20.73.10:52000".parse().unwrap(),
            remote: "10.20.73.99:3389".parse().unwrap(),
            state: 5,
            pid: 42,
        };
        assert_eq!(builtin.match_remote_control_port(&rdp_conn).map(|(p, _)| p), Some(3389));

        let overlay = RemoteRulesOverlay {
            domains: vec!["secret-ai.internal.cn".to_string()],
            processes: vec!["custom-helper.exe".to_string()],
            cmdlines: vec!["--secret-llm-flag".to_string()],
            api_paths: vec!["/custom/llm/chat".to_string()],
            window_keywords: vec!["隐蔽代答器".to_string()],
            remote_ports: vec![29999],
        };
        let hot = DetectionRuleSet::from_overlay(2, &overlay);
        assert_eq!(hot.version, 2);
        assert!(hot.match_domain("api.secret-ai.internal.cn").is_some());
        assert!(hot.match_process("custom-helper.exe").is_some());
        assert!(hot.match_cmdline("python run.py --secret-llm-flag").is_some());
        assert!(hot.match_api_path("http://127.0.0.1/custom/llm/chat").is_some());
        assert!(hot.match_window("chrome.exe", "隐蔽代答器 v1").is_some());
        let custom_port_conn = TcpConn {
            local: "10.20.73.10:52001".parse().unwrap(),
            remote: "10.20.73.99:29999".parse().unwrap(),
            state: 5,
            pid: 43,
        };
        assert_eq!(hot.match_remote_control_port(&custom_port_conn).map(|(p, _)| p), Some(29999));
    }

    #[test]
    fn test_ai_hosts_lowercase_and_unique() {
        let mut seen = HashSet::new();
        for ai_host in AI_HOSTS {
            assert_eq!(ai_host.host, ai_host.host.to_ascii_lowercase());
            assert!(seen.insert(ai_host.host), "duplicate AI host: {}", ai_host.host);
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "sandbox network stack isolates TCP table"]
    fn test_windows_tcp_snapshot_non_empty() {
        let connections = snapshot_tcp_connections();
        assert!(!connections.is_empty());
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "reads live Windows DNS, process and window state"]
    fn test_windows_dns_cache_probe_and_self_cmdline() {
        assert!(probe_dns_cache("no-such-host-for-proctor-test.invalid").is_none());
        let _hosts = enumerate_dns_cache_hosts();
        assert!(crate::platform::process_cmdline_for_pid(std::process::id()).is_some());
        assert!(!crate::platform::snapshot_running_processes().is_empty());
        let _stealth = crate::platform::scan_stealth_windows();
    }
}
