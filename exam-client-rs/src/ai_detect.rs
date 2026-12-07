use crate::monitor::ProctorMonitor;
use futures_util::future::join_all;
use hickory_resolver::TokioAsyncResolver;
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

pub fn match_ai_process(exe: &str) -> Option<&'static str> {
    let lower = exe.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let bare = lower.strip_suffix(".exe").unwrap_or(&lower);
    AI_PROCESSES
        .iter()
        .find(|&&(proc_name, _)| {
            proc_name == lower || proc_name.strip_suffix(".exe").unwrap_or(proc_name) == bare
        })
        .map(|&(_, tool)| tool)
}

pub fn match_stealth_process(exe: &str) -> Option<&'static str> {
    let lower = exe.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let bare = lower.strip_suffix(".exe").unwrap_or(&lower);
    STEALTH_TOOL_PROCESSES
        .iter()
        .find(|&&(proc_name, _)| {
            proc_name == lower || proc_name.strip_suffix(".exe").unwrap_or(proc_name) == bare
        })
        .map(|&(_, tool)| tool)
}

pub fn match_stealth_title(title: &str) -> Option<&'static str> {
    if title.trim().is_empty() {
        return None;
    }
    let lower = title.to_lowercase();
    STEALTH_TOOL_KEYWORDS
        .iter()
        .find(|&&(kw, _)| lower.contains(kw))
        .map(|&(_, tool)| tool)
}

pub fn match_ai_api_path(text: &str) -> Option<&'static str> {
    if text.trim().is_empty() {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    AI_API_PATH_SIGNATURES
        .iter()
        .copied()
        .find(|&sig| lower.contains(sig))
}

pub fn match_ai_cmdline(cmdline: &str) -> Option<(&'static str, &'static str)> {
    if cmdline.trim().is_empty() {
        return None;
    }
    if let Some(path_sig) = match_ai_api_path(cmdline) {
        return Some(("AI API 路径特征", path_sig));
    }
    let normalized = cmdline.to_lowercase().replace('\\', "/");
    for &(kw, tool) in AI_CMDLINE_KEYWORDS {
        if normalized.contains(kw) {
            return Some((tool, kw));
        }
    }
    None
}

pub fn match_ai_window(process_name: &str, title: &str) -> Option<&'static str> {
    if let Some(tool) = match_ai_process(process_name) {
        return Some(tool);
    }
    if title.trim().is_empty() {
        return None;
    }
    if let Some(sig) = match_ai_api_path(title) {
        return Some(sig);
    }
    let lower_title = title.to_lowercase();
    AI_TITLE_KEYWORDS
        .iter()
        .find(|&&(kw, _)| lower_title.contains(kw))
        .map(|&(_, tool)| tool)
}

pub fn match_ai_relay_domain(host: &str) -> Option<&'static str> {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || !lower.contains('.') {
        return None;
    }
    // Skip local / internal / reverse DNS names
    if lower.ends_with(".local")
        || lower.ends_with(".lan")
        || lower.ends_with(".arpa")
        || lower.ends_with(".internal")
        || lower == "localhost"
    {
        return None;
    }
    // Check exact AI_HOSTS match first
    for h in AI_HOSTS {
        if lower == h.host || lower.ends_with(&format!(".{}", h.host)) {
            return Some(h.tool);
        }
    }
    // Check relay / proxy keyword heuristics
    for &(token, label) in AI_RELAY_DOMAIN_TOKENS {
        if lower.contains(token) {
            return Some(label);
        }
    }
    None
}

pub fn classify_local_ai_response(endpoint: &'static str, status: u16, body: &str) -> Option<LocalAiService> {
    let lower = body.to_ascii_lowercase();
    match endpoint {
        "/api/tags" => {
            if status == 200 && lower.contains("\"models\"") && (lower.contains("\"digest\"") || lower.contains("\"modified_at\"") || lower.contains("\"model\"")) {
                return Some(LocalAiService { service: "Ollama 本地大模型", endpoint });
            }
        }
        "/api/version" => {
            if status == 200 && lower.contains("\"version\"") && lower.contains("ollama") {
                return Some(LocalAiService { service: "Ollama 本地大模型", endpoint });
            }
        }
        "/v1/models" | "/api/v1/models" => {
            if status == 200
                && lower.contains("\"data\"")
                && (lower.contains("\"object\":\"list\"")
                    || lower.contains("\"object\": \"list\"")
                    || lower.contains("\"owned_by\""))
            {
                return Some(LocalAiService {
                    service: "本地 OpenAI 兼容 AI / 中转服务",
                    endpoint,
                });
            }
            if (status == 401 || status == 403)
                && (lower.contains("invalid_api_key")
                    || lower.contains("one-api")
                    || lower.contains("new-api")
                    || (lower.contains("authorization") && lower.contains("openai")))
            {
                return Some(LocalAiService {
                    service: "本地 AI API 中转站（需密钥）",
                    endpoint,
                });
            }
        }
        "/props" => {
            if status == 200
                && (lower.contains("default_generation_settings")
                    || lower.contains("\"total_slots\"")
                    || lower.contains("\"chat_template\""))
            {
                return Some(LocalAiService {
                    service: "llama.cpp 本地模型服务",
                    endpoint,
                });
            }
        }
        "/api/config" => {
            if status == 200
                && (lower.contains("\"default_models\"")
                    || (lower.contains("open webui") && lower.contains("\"features\"")))
            {
                return Some(LocalAiService {
                    service: "Open WebUI 本地界面",
                    endpoint,
                });
            }
        }
        "/v1/responses" | "/api/response" | "/api/responses" => {
            if (status == 400 || status == 401 || status == 405 || status == 422)
                && (lower.contains("invalid_api_key")
                    || lower.contains("invalid_request_error")
                    || lower.contains("missing required parameter")
                    || lower.contains("openai")
                    || lower.contains("one-api")
                    || lower.contains("new-api"))
            {
                return Some(LocalAiService {
                    service: "本地 AI Responses API / 中转服务",
                    endpoint,
                });
            }
        }
        _ => {}
    }
    None
}

async fn probe_local_ai_service(http: &reqwest::Client, port: u16) -> Option<LocalAiService> {
    const PROBE_ENDPOINTS: &[&str] = &[
        "/v1/models",
        "/api/tags",
        "/props",
        "/api/v1/models",
        "/api/config",
        "/v1/responses",
        "/api/response",
    ];

    for &ep in PROBE_ENDPOINTS {
        let url = format!("http://127.0.0.1:{port}{ep}");
        let resp = match tokio::time::timeout(Duration::from_millis(450), http.get(&url).send()).await {
            Ok(Ok(r)) => r,
            _ => continue,
        };
        let status = resp.status().as_u16();
        if status == 404 || status >= 500 {
            continue;
        }
        let body = match tokio::time::timeout(Duration::from_millis(450), resp.text()).await {
            Ok(Ok(t)) => t,
            _ => continue,
        };
        let clipped: String = body.chars().take(4096).collect();
        if let Some(found) = classify_local_ai_response(ep, status, &clipped) {
            return Some(found);
        }
    }
    None
}

pub fn is_public_ip(ip: &IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || o[0] == 0
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
            {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                return false;
            }
            let seg0 = v6.segments()[0];
            if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
                return false;
            }
            true
        }
    }
}

fn is_loopback_ip(ip: &IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

fn is_system_port(port: u16) -> bool {
    matches!(port, 0 | 135 | 139 | 445 | 5040 | 5357 | 7680 | 49152..=65535)
}

pub fn parse_tcp4_table(buf: &[u8]) -> Vec<TcpConn> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let num = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let max_rows = (buf.len() - 4) / 24;
    let count = num.min(max_rows);
    let mut out = Vec::with_capacity(count);

    for i in 0..count {
        let row = &buf[4 + i * 24..4 + (i + 1) * 24];
        let state = u32::from_ne_bytes([row[0], row[1], row[2], row[3]]);
        let local_ip = Ipv4Addr::new(row[4], row[5], row[6], row[7]);
        let local_port = u16::from_be_bytes([row[8], row[9]]);
        let remote_ip = Ipv4Addr::new(row[12], row[13], row[14], row[15]);
        let remote_port = u16::from_be_bytes([row[16], row[17]]);
        let pid = u32::from_ne_bytes([row[20], row[21], row[22], row[23]]);
        out.push(TcpConn {
            local: SocketAddr::V4(SocketAddrV4::new(local_ip, local_port)),
            remote: SocketAddr::V4(SocketAddrV4::new(remote_ip, remote_port)),
            state,
            pid,
        });
    }
    out
}

pub fn parse_tcp6_table(buf: &[u8]) -> Vec<TcpConn> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let num = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let max_rows = (buf.len() - 4) / 56;
    let count = num.min(max_rows);
    let mut out = Vec::with_capacity(count);

    for i in 0..count {
        let row = &buf[4 + i * 56..4 + (i + 1) * 56];
        let mut local_bytes = [0u8; 16];
        local_bytes.copy_from_slice(&row[0..16]);
        let local_ip = Ipv6Addr::from(local_bytes);
        let local_scope = u32::from_ne_bytes([row[16], row[17], row[18], row[19]]);
        let local_port = u16::from_be_bytes([row[20], row[21]]);

        let mut remote_bytes = [0u8; 16];
        remote_bytes.copy_from_slice(&row[24..40]);
        let remote_ip = Ipv6Addr::from(remote_bytes);
        let remote_scope = u32::from_ne_bytes([row[40], row[41], row[42], row[43]]);
        let remote_port = u16::from_be_bytes([row[44], row[45]]);

        let state = u32::from_ne_bytes([row[48], row[49], row[50], row[51]]);
        let pid = u32::from_ne_bytes([row[52], row[53], row[54], row[55]]);

        out.push(TcpConn {
            local: SocketAddr::V6(SocketAddrV6::new(local_ip, local_port, 0, local_scope)),
            remote: SocketAddr::V6(SocketAddrV6::new(remote_ip, remote_port, 0, remote_scope)),
            state,
            pid,
        });
    }
    out
}

fn state_label(state: u32) -> String {
    match state {
        2 => "LISTEN".to_string(),
        5 => "ESTABLISHED".to_string(),
        other => format!("STATE{other}"),
    }
}

#[cfg(windows)]
pub fn snapshot_tcp_connections() -> Vec<TcpConn> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, TCP_TABLE_OWNER_PID_ALL,
    };

    let mut all = Vec::new();
    for af in [2u32, 23u32] {
        let mut size: u32 = 0;
        let first = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if first != ERROR_INSUFFICIENT_BUFFER && first != 0 {
            continue;
        }
        if size == 0 {
            continue;
        }

        let mut buf = vec![0u64; (size as usize + 4096).div_ceil(8)];
        for _ in 0..4 {
            let mut req_size = (buf.len() * 8) as u32;
            let ret = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr() as *mut core::ffi::c_void,
                    &mut req_size,
                    0,
                    af,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if ret == 0 {
                let valid_len = (req_size as usize).min(buf.len() * 8);
                let bytes = unsafe {
                    std::slice::from_raw_parts(buf.as_ptr() as *const u8, valid_len)
                };
                if af == 2 {
                    all.extend(parse_tcp4_table(bytes));
                } else {
                    all.extend(parse_tcp6_table(bytes));
                }
                break;
            } else if ret == ERROR_INSUFFICIENT_BUFFER {
                let next_bytes = (req_size as usize).saturating_add(4096);
                buf.resize(next_bytes.div_ceil(8), 0);
            } else {
                break;
            }
        }
    }
    all
}

#[cfg(target_os = "macos")]
pub fn snapshot_tcp_connections() -> Vec<TcpConn> {
    let Ok(out) = std::process::Command::new("lsof")
        .args(["-nP", "-iTCP", "-F", "pnT"])
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut conns = Vec::new();
    let mut current_pid: u32 = 0;
    let mut pending_name: Option<String> = None;

    fn parse_host_port(raw: &str) -> Option<SocketAddr> {
        let s = raw.trim();
        if s == "*:*" || s.is_empty() {
            return None;
        }
        if let Some(rest) = s.strip_prefix("*:") {
            let port: u16 = rest.parse().ok()?;
            return Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)));
        }
        s.parse::<SocketAddr>().ok()
    }

    for line in text.lines() {
        if let Some(p) = line.strip_prefix('p') {
            current_pid = p.trim().parse().unwrap_or(0);
            pending_name = None;
        } else if let Some(n) = line.strip_prefix('n') {
            pending_name = Some(n.trim().to_string());
        } else if let Some(t) = line.strip_prefix("TST=") {
            if let Some(name) = pending_name.take() {
                let state = match t.trim() {
                    "LISTEN" => 2,
                    "ESTABLISHED" => 5,
                    _ => 0,
                };
                if state == 0 || current_pid == 0 {
                    continue;
                }
                if let Some((l_str, r_str)) = name.split_once("->") {
                    if let (Some(local), Some(remote)) =
                        (parse_host_port(l_str), parse_host_port(r_str))
                    {
                        conns.push(TcpConn {
                            local,
                            remote,
                            state,
                            pid: current_pid,
                        });
                    }
                } else if state == 2 {
                    if let Some(local) = parse_host_port(&name) {
                        conns.push(TcpConn {
                            local,
                            remote: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
                            state: 2,
                            pid: current_pid,
                        });
                    }
                }
            }
        }
    }
    conns
}

#[cfg(target_os = "linux")]
pub fn snapshot_tcp_connections() -> Vec<TcpConn> {
    // Map socket inode -> pid by scanning /proc/<pid>/fd/*
    let mut inode_to_pid: HashMap<u64, u32> = HashMap::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Ok(fname) = entry.file_name().into_string() else {
                continue;
            };
            let Ok(pid) = fname.parse::<u32>() else {
                continue;
            };
            if let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
                for fd in fds.flatten() {
                    if let Ok(target) = std::fs::read_link(fd.path()) {
                        if let Some(s) = target.to_str() {
                            if let Some(inner) = s.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')) {
                                if let Ok(inode) = inner.parse::<u64>() {
                                    inode_to_pid.insert(inode, pid);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn parse_proc_addr_v4(raw: &str) -> Option<SocketAddr> {
        let (ip_hex, port_hex) = raw.split_once(':')?;
        let ip_u32 = u32::from_str_radix(ip_hex, 16).ok()?;
        let port = u16::from_str_radix(port_hex, 16).ok()?;
        Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(ip_u32.to_le_bytes()),
            port,
        )))
    }

    fn parse_proc_addr_v6(raw: &str) -> Option<SocketAddr> {
        let (ip_hex, port_hex) = raw.split_once(':')?;
        if ip_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let chunk = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&chunk.to_le_bytes());
        }
        let port = u16::from_str_radix(port_hex, 16).ok()?;
        Some(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(bytes),
            port,
            0,
            0,
        )))
    }

    let mut out = Vec::new();
    for (path, is_v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let local = if is_v6 {
                parse_proc_addr_v6(cols[1])
            } else {
                parse_proc_addr_v4(cols[1])
            };
            let remote = if is_v6 {
                parse_proc_addr_v6(cols[2])
            } else {
                parse_proc_addr_v4(cols[2])
            };
            let state_hex = u8::from_str_radix(cols[3], 16).unwrap_or(0);
            let state = match state_hex {
                0x0A => 2, // LISTEN
                0x01 => 5, // ESTABLISHED
                _ => 0,
            };
            let inode = cols[9].parse::<u64>().unwrap_or(0);
            if state == 0 || inode == 0 {
                continue;
            }
            if let (Some(local), Some(remote), Some(&pid)) = (local, remote, inode_to_pid.get(&inode)) {
                out.push(TcpConn {
                    local,
                    remote,
                    state,
                    pid,
                });
            }
        }
    }
    out
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
pub fn snapshot_tcp_connections() -> Vec<TcpConn> {
    Vec::new()
}

#[cfg(windows)]
pub fn probe_dns_cache(host: &str) -> Option<Vec<IpAddr>> {
    use windows_sys::Win32::NetworkManagement::Dns::{
        DnsFree, DnsQuery_W, DnsFreeRecordList, DNS_QUERY_NO_HOSTS_FILE, DNS_QUERY_NO_WIRE_QUERY,
        DNS_RECORDA, DNS_TYPE_A, DNS_TYPE_AAAA,
    };

    let wide: Vec<u16> = host.encode_utf16().chain(Some(0)).collect();
    let options = DNS_QUERY_NO_WIRE_QUERY | DNS_QUERY_NO_HOSTS_FILE;
    let mut ips: Vec<IpAddr> = Vec::new();

    for qtype in [DNS_TYPE_A, DNS_TYPE_AAAA] {
        let mut rec: *mut DNS_RECORDA = std::ptr::null_mut();
        let ret = unsafe {
            DnsQuery_W(
                wide.as_ptr(),
                qtype,
                options,
                std::ptr::null_mut(),
                &mut rec,
                std::ptr::null_mut(),
            )
        };
        if ret == 0 && !rec.is_null() {
            unsafe {
                let mut cur = rec;
                while !cur.is_null() {
                    let record = &*cur;
                    let maybe_ip = match record.wType {
                        DNS_TYPE_A => {
                            let raw = record.Data.A.IpAddress.to_ne_bytes();
                            Some(IpAddr::V4(Ipv4Addr::from(raw)))
                        }
                        DNS_TYPE_AAAA => {
                            let raw = record.Data.AAAA.Ip6Address.IP6Byte;
                            Some(IpAddr::V6(Ipv6Addr::from(raw)))
                        }
                        _ => None,
                    };
                    if let Some(ip) = maybe_ip {
                        let canonical = ip.to_canonical();
                        if is_public_ip(&canonical) && !ips.contains(&canonical) {
                            ips.push(canonical);
                        }
                    }
                    cur = record.pNext;
                }
                DnsFree(rec as *const core::ffi::c_void, DnsFreeRecordList);
            }
        }
    }

    if ips.is_empty() {
        None
    } else {
        Some(ips)
    }
}

#[cfg(not(windows))]
pub fn probe_dns_cache(_host: &str) -> Option<Vec<IpAddr>> {
    None
}

/// Enumerate all hostnames currently present in the Windows local DNS resolver cache
/// via `dnsapi.dll!DnsGetCacheDataTable` (no admin privileges required).
#[cfg(windows)]
pub fn enumerate_dns_cache_hosts() -> Vec<String> {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::NetworkManagement::Dns::{DnsFree, DnsFreeFlat};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    #[repr(C)]
    struct DnsCacheEntry {
        p_next: *mut DnsCacheEntry,
        psz_name: *mut u16,
        w_type: u16,
        w_data_length: u16,
        dw_flags: u32,
    }

    type DnsGetCacheDataTableFn = unsafe extern "system" fn(*mut *mut DnsCacheEntry) -> i32;

    let dll_name: Vec<u16> = "dnsapi.dll\0".encode_utf16().collect();
    let mut hosts = Vec::new();
    let mut seen = HashSet::new();

    unsafe {
        let hmod = LoadLibraryW(dll_name.as_ptr());
        if hmod.is_null() {
            return hosts;
        }
        let proc = GetProcAddress(hmod, b"DnsGetCacheDataTable\0".as_ptr());
        if let Some(func_ptr) = proc {
            let func: DnsGetCacheDataTableFn = std::mem::transmute(func_ptr);
            let mut head: *mut DnsCacheEntry = std::ptr::null_mut();
            if func(&mut head) != 0 && !head.is_null() {
                let mut cur = head;
                while !cur.is_null() {
                    let next = (*cur).p_next;
                    let name_ptr = (*cur).psz_name;
                    if !name_ptr.is_null() {
                        let mut len = 0usize;
                        while len < 512 && *name_ptr.add(len) != 0 {
                            len += 1;
                        }
                        if len > 0 {
                            let s = String::from_utf16_lossy(std::slice::from_raw_parts(
                                name_ptr, len,
                            ))
                            .trim()
                            .trim_end_matches('.')
                            .to_ascii_lowercase();
                            if !s.is_empty() && seen.insert(s.clone()) {
                                hosts.push(s);
                            }
                        }
                        DnsFree(name_ptr as *const core::ffi::c_void, DnsFreeFlat);
                    }
                    DnsFree(cur as *const core::ffi::c_void, DnsFreeFlat);
                    cur = next;
                }
            }
        }
        FreeLibrary(hmod);
    }
    hosts
}

#[cfg(not(windows))]
pub fn enumerate_dns_cache_hosts() -> Vec<String> {
    Vec::new()
}

async fn resolve_host_ips(
    resolver: Option<&TokioAsyncResolver>,
    host: &'static str,
) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let fut = async {
        if let Some(res) = resolver {
            if let Ok(lookup) = res.lookup_ip(host).await {
                for ip in lookup.iter() {
                    let c = ip.to_canonical();
                    if is_public_ip(&c) && !out.contains(&c) {
                        out.push(c);
                    }
                }
            }
        } else if let Ok(addrs) = tokio::net::lookup_host((host, 443)).await {
            for sa in addrs {
                let c = sa.ip().to_canonical();
                if is_public_ip(&c) && !out.contains(&c) {
                    out.push(c);
                }
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(4), fut).await;
    out
}

fn should_report(
    last_report: &mut HashMap<String, Instant>,
    rule: &str,
    tool: &str,
    now: Instant,
) -> bool {
    let key = format!("{rule}|{tool}");
    if let Some(prev) = last_report.get(&key) {
        if now.duration_since(*prev) < Duration::from_secs(120) {
            return false;
        }
    }
    last_report.insert(key, now);
    true
}

fn excluded_local_ports(monitor: &ProctorMonitor) -> HashSet<u16> {
    let mut ports = HashSet::new();
    let dep = monitor.get_deployment();
    for raw in [&dep.server_url, &dep.websocket_url] {
        if let Ok(u) = Url::parse(raw) {
            if let Some(p) = u.port_or_known_default() {
                ports.insert(p);
            }
        }
    }
    if let Some(pol) = monitor.get_policy() {
        if let Ok(u) = Url::parse(&pol.exam_url) {
            if let Some(p) = u.port_or_known_default() {
                ports.insert(p);
            }
        }
    }
    ports
}

fn excluded_exam_hosts(monitor: &ProctorMonitor) -> HashSet<String> {
    let mut hosts = HashSet::new();
    let dep = monitor.get_deployment();
    for raw in [&dep.server_url, &dep.websocket_url] {
        if let Ok(u) = Url::parse(raw) {
            if let Some(h) = u.host_str() {
                hosts.insert(h.to_ascii_lowercase());
            }
        }
    }
    if let Some(pol) = monitor.get_policy() {
        if let Ok(u) = Url::parse(&pol.exam_url) {
            if let Some(h) = u.host_str() {
                hosts.insert(h.to_ascii_lowercase());
            }
        }
    }
    hosts
}

pub async fn run_ai_traffic_loop(monitor: ProctorMonitor, mut stop_rx: watch::Receiver<bool>) {
    let resolver = TokioAsyncResolver::tokio_from_system_conf().ok();
    let dns_probe_enabled = resolver.is_some();
    let local_http = reqwest::Client::builder()
        .timeout(Duration::from_millis(500))
        .no_proxy()
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    monitor.record_event(
        "ai_monitor",
        &format!(
            "AI 流量检测已启动：监测 {} 个 AI 域名、{} 个 AI 进程、{} 个 API 路径特征与本地 AI 端口探活；DNS 缓存检测{}",
            AI_HOSTS.len(),
            AI_PROCESSES.len(),
            AI_API_PATH_SIGNATURES.len(),
            if dns_probe_enabled { "已启用" } else { "已停用" }
        ),
    );
    let _ = monitor.flush_events_now().await;

    let excluded_ports = excluded_local_ports(&monitor);
    let excluded_hosts = excluded_exam_hosts(&monitor);

    let mut ip_map: HashMap<IpAddr, (&'static str, &'static str)> = HashMap::new();
    let mut cached_hosts: HashSet<String> = HashSet::new();
    let mut first_dns_scan = true;
    let mut last_report: HashMap<String, Instant> = HashMap::new();
    let mut pid_names: HashMap<u32, String> = HashMap::new();
    let mut pid_cmdlines: HashMap<u32, Option<String>> = HashMap::new();
    // port -> (listening_pid, last_probed_at, detected_service)
    let mut probed_local_ports: HashMap<u16, (u32, Instant, Option<LocalAiService>)> = HashMap::new();
    let self_pid = std::process::id();

    let mut resolve_tick = tokio::time::interval(Duration::from_secs(600));
    let mut dns_tick = tokio::time::interval(Duration::from_secs(10));
    let mut tcp_tick = tokio::time::interval(Duration::from_secs(3));
    let mut stealth_tick = tokio::time::interval(Duration::from_secs(4));
    let mut last_tcp_by_pid: HashMap<u32, Vec<SocketAddr>> = HashMap::new();

    loop {
        if *stop_rx.borrow() || !monitor.is_running() {
            break;
        }

        tokio::select! {
            _ = stop_rx.changed() => break,
            _ = resolve_tick.tick() => {
                if !monitor.is_running() {
                    break;
                }
                let hosts: Vec<&AiHost> = AI_HOSTS.iter().filter(|h| h.ip_match).collect();
                let resolved = join_all(
                    hosts.iter().map(|h| resolve_host_ips(resolver.as_ref(), h.host)),
                ).await;

                if ip_map.len() > 5000 {
                    ip_map.clear();
                }
                for (h, ips) in hosts.into_iter().zip(resolved.into_iter()) {
                    for ip in ips {
                        ip_map.insert(ip, (h.tool, h.host));
                    }
                }
            }
            _ = dns_tick.tick(), if dns_probe_enabled => {
                if !monitor.is_running() {
                    break;
                }
                let (known_hits, all_cache_hosts) = tokio::task::spawn_blocking(|| {
                    let mut list: Vec<(&'static AiHost, Vec<IpAddr>)> = Vec::new();
                    for h in AI_HOSTS {
                        if let Some(ips) = probe_dns_cache(h.host) {
                            list.push((h, ips));
                        }
                    }
                    let all_hosts = enumerate_dns_cache_hosts();
                    (list, all_hosts)
                }).await.unwrap_or_default();

                let now = Instant::now();
                let mut next_cached: HashSet<String> = HashSet::new();
                let mut reported_any = false;

                // 1. Fixed AI_HOSTS cache hits
                for (h, ips) in known_hits {
                    let host_key = h.host.to_string();
                    next_cached.insert(host_key.clone());
                    if h.ip_match {
                        if ip_map.len() > 5000 {
                            ip_map.clear();
                        }
                        for &ip in &ips {
                            ip_map.insert(ip, (h.tool, h.host));
                        }
                    }
                    if !cached_hosts.contains(&host_key) {
                        if first_dns_scan {
                            if monitor.record_ai_detection(
                                "ai_traffic",
                                &format!("开考时 DNS 缓存中已存在 AI 域名解析记录：{}（{}）", h.host, h.tool),
                                false,
                            ) {
                                reported_any = true;
                            }
                        } else if should_report(&mut last_report, "dns", h.tool, now) {
                            let ip_str = ips
                                .iter()
                                .take(3)
                                .map(|ip| ip.to_string())
                                .collect::<Vec<_>>()
                                .join(", ");
                            if monitor.record_ai_detection(
                                "ai_traffic",
                                &format!(
                                    "DNS 缓存出现 AI 域名解析：{}（{}），解析地址 {ip_str}",
                                    h.host, h.tool
                                ),
                                true,
                            ) {
                                reported_any = true;
                            }
                        }
                    }
                }

                // 2. Full DNS cache scan for unknown third-party AI relays
                for host in all_cache_hosts {
                    if excluded_hosts.contains(&host) || next_cached.contains(&host) {
                        continue;
                    }
                    if let Some(label) = match_ai_relay_domain(&host) {
                        next_cached.insert(host.clone());
                        if !cached_hosts.contains(&host) {
                            if first_dns_scan {
                                if monitor.record_ai_detection(
                                    "ai_traffic",
                                    &format!("开考时 DNS 缓存中已存在疑似 AI / 中转站域名：{host}（{label}）"),
                                    false,
                                ) {
                                    reported_any = true;
                                }
                            } else if should_report(&mut last_report, "dns_relay", &host, now) {
                                if monitor.record_ai_detection(
                                    "ai_traffic",
                                    &format!("DNS 缓存出现疑似 AI / 中转站域名解析：{host}（{label}）"),
                                    true,
                                ) {
                                    reported_any = true;
                                }
                            }
                        }
                    }
                }

                cached_hosts = next_cached;
                first_dns_scan = false;
                if reported_any {
                    let _ = monitor.flush_events_now().await;
                }
            }
            _ = tcp_tick.tick() => {
                if !monitor.is_running() {
                    break;
                }
                let conns = tokio::task::spawn_blocking(snapshot_tcp_connections)
                    .await
                    .unwrap_or_default();

                if pid_names.len() > 2048 {
                    pid_names.clear();
                }
                if pid_cmdlines.len() > 2048 {
                    pid_cmdlines.clear();
                }

                let now = Instant::now();
                let mut reported_any = false;
                let mut ports_to_probe: Vec<(u16, u32, String)> = Vec::new();
                let mut seen_probe_ports: HashSet<u16> = HashSet::new();

                last_tcp_by_pid.clear();
                for c in &conns {
                    if c.state == 5 && c.pid != 0 && c.pid != 4 && c.pid != self_pid {
                        last_tcp_by_pid.entry(c.pid).or_default().push(c.remote);
                    }
                }

                for conn in &conns {
                    if conn.pid == 0 || conn.pid == 4 || conn.pid == self_pid {
                        continue;
                    }
                    let proc_name = pid_names
                        .entry(conn.pid)
                        .or_insert_with(|| crate::win32_monitor::process_name_for_pid(conn.pid))
                        .clone();

                    // R2: Known AI client / Agent / local LLM server process
                    if let Some(tool) = match_ai_process(&proc_name) {
                        if should_report(&mut last_report, "proc", tool, now) {
                            let sl = state_label(conn.state);
                            if monitor.record_ai_detection(
                                "ai_traffic",
                                &format!(
                                    "AI 客户端/Agent 进程 {}（PID {}）存在网络活动：{} {} → {}",
                                    proc_name, conn.pid, sl, conn.local, conn.remote
                                ),
                                true,
                            ) {
                                reported_any = true;
                            }
                        }
                    } else {
                        // R4: Command-line inspection for AI API paths (/api/response, /v1/responses, /v1/chat/completions...) & CLI agents
                        let cmdline_opt = pid_cmdlines
                            .entry(conn.pid)
                            .or_insert_with(|| crate::win32_monitor::process_cmdline_for_pid(conn.pid))
                            .clone();
                        if let Some(cmdline) = cmdline_opt {
                            if let Some((category, sig)) = match_ai_cmdline(&cmdline) {
                                let dedup_key = format!("{category}:{sig}");
                                if should_report(&mut last_report, "cmdline", &dedup_key, now) {
                                    let proc_disp = if proc_name.is_empty() {
                                        "未知进程"
                                    } else {
                                        proc_name.as_str()
                                    };
                                    let sl = state_label(conn.state);
                                    if monitor.record_ai_detection(
                                        "ai_traffic",
                                        &format!(
                                            "进程 {proc_disp}（PID {}）命令行命中 {category}（特征：{sig}），网络连接：{sl} {} → {}",
                                            conn.pid, conn.local, conn.remote
                                        ),
                                        true,
                                    ) {
                                        reported_any = true;
                                    }
                                }
                            }
                        }

                        // R1: ESTABLISHED connection to known AI public IP
                        if conn.state == 5 && is_public_ip(&conn.remote.ip()) {
                            let canonical = conn.remote.ip().to_canonical();
                            if let Some(&(tool, host)) = ip_map.get(&canonical) {
                                if should_report(&mut last_report, "tcp", tool, now) {
                                    let proc_disp = if proc_name.is_empty() {
                                        "未知进程"
                                    } else {
                                        proc_name.as_str()
                                    };
                                    if monitor.record_ai_detection(
                                        "ai_traffic",
                                        &format!(
                                            "检测到与 {tool} 服务器的 TCP 连接（疑似）：{host} → {}:{}，发起进程 {proc_disp}（PID {}）",
                                            canonical,
                                            conn.remote.port(),
                                            conn.pid
                                        ),
                                        true,
                                    ) {
                                        reported_any = true;
                                    }
                                }
                            }
                        }
                    }

                    // Collect local LISTEN ports for HTTP API probing (R3: local AI / local API relay)
                    if conn.state == 2 {
                        let port = conn.local.port();
                        if !is_system_port(port)
                            && !excluded_ports.contains(&port)
                            && seen_probe_ports.insert(port)
                        {
                            let need_probe = match probed_local_ports.get(&port) {
                                None => true,
                                Some((prev_pid, prev_at, _)) => {
                                    *prev_pid != conn.pid
                                        || now.duration_since(*prev_at) >= Duration::from_secs(300)
                                }
                            };
                            if need_probe && ports_to_probe.len() < 8 {
                                ports_to_probe.push((port, conn.pid, proc_name.clone()));
                            }
                        }
                    }

                    // Also alert if a process connects over loopback to a previously confirmed local AI port
                    if conn.state == 5 && is_loopback_ip(&conn.remote.ip()) {
                        let rport = conn.remote.port();
                        if let Some((_, _, Some(svc))) = probed_local_ports.get(&rport) {
                            let key = format!("{rport}:{}", conn.pid);
                            if should_report(&mut last_report, "local_ai_conn", &key, now) {
                                let proc_disp = if proc_name.is_empty() {
                                    "未知进程"
                                } else {
                                    proc_name.as_str()
                                };
                                if monitor.record_ai_detection(
                                    "ai_traffic",
                                    &format!(
                                        "进程 {proc_disp}（PID {}）正在调用{}（127.0.0.1:{rport}，接口特征 {}）",
                                        conn.pid, svc.service, svc.endpoint
                                    ),
                                    true,
                                ) {
                                    reported_any = true;
                                }
                            }
                        }
                    }
                }

                // R3: Run bounded local HTTP probes for newly observed listening ports
                if !ports_to_probe.is_empty() {
                    let probe_results = join_all(
                        ports_to_probe
                            .iter()
                            .map(|(port, _, _)| probe_local_ai_service(&local_http, *port)),
                    )
                    .await;

                    for ((port, pid, proc_name), res) in
                        ports_to_probe.into_iter().zip(probe_results.into_iter())
                    {
                        if let Some(ref svc) = res {
                            let key = format!("{port}:{}", svc.endpoint);
                            if should_report(&mut last_report, "local_ai", &key, now) {
                                let proc_disp = if proc_name.is_empty() {
                                    "未知进程"
                                } else {
                                    proc_name.as_str()
                                };
                                if monitor.record_ai_detection(
                                    "ai_traffic",
                                    &format!(
                                        "检测到{}监听于 127.0.0.1:{port}（命中接口 {}），进程 {proc_disp}（PID {pid}）",
                                        svc.service, svc.endpoint
                                    ),
                                    true,
                                ) {
                                    reported_any = true;
                                }
                            }
                        }
                        probed_local_ports.insert(port, (pid, now, res));
                    }
                }

                if reported_any {
                    let _ = monitor.flush_events_now().await;
                }
            }
            _ = stealth_tick.tick() => {
                if !monitor.is_running() {
                    break;
                }
                let (stealth_hits, procs) = tokio::task::spawn_blocking(|| {
                    (
                        crate::win32_monitor::scan_stealth_windows(),
                        crate::win32_monitor::snapshot_running_processes(),
                    )
                })
                .await
                .unwrap_or_default();

                let now = Instant::now();
                let mut reported_any = false;

                // Countermeasure 1: WDA_EXCLUDEFROMCAPTURE / WDA_MONITOR / stealth translucent click-through overlay
                for hit in stealth_hits {
                    let key = format!("{}:{}", hit.pid, hit.process_name.to_ascii_lowercase());
                    if should_report(&mut last_report, "stealth_win", &key, now) {
                        let proc_disp = if hit.process_name.is_empty() {
                            "未知进程"
                        } else {
                            hit.process_name.as_str()
                        };
                        let title_part = if hit.title.is_empty() {
                            "无标题".to_string()
                        } else {
                            hit.title.clone()
                        };
                        let net_note = match last_tcp_by_pid.get(&hit.pid) {
                            Some(remotes) if !remotes.is_empty() => {
                                let sample = remotes
                                    .iter()
                                    .take(2)
                                    .map(|r| r.to_string())
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                format!("；关联活跃连接：{sample}")
                            }
                            _ => String::new(),
                        };
                        if monitor.record_ai_detection(
                            "stealth_window",
                            &format!(
                                "反制检出隐身/防截屏窗口：进程 {proc_disp}（PID {}，标题「{title_part}」，尺寸 {}x{}）— {}{net_note}",
                                hit.pid, hit.width, hit.height, hit.reason
                            ),
                            true,
                        ) {
                            reported_any = true;
                        }
                    }
                }

                // Countermeasure 2: Full process snapshot catches hidden (SW_HIDE) stealth tools & idle background AI apps
                for (pid, proc_name) in procs {
                    if pid == 0 || pid == 4 || pid == self_pid {
                        continue;
                    }
                    if let Some(tool) = match_stealth_process(&proc_name) {
                        if should_report(&mut last_report, "stealth_proc", tool, now) {
                            if monitor.record_ai_detection(
                                "stealth_window",
                                &format!("后台进程扫描检出窗口隐藏/隐身作弊工具：{tool}（进程 {proc_name}，PID {pid}）"),
                                true,
                            ) {
                                reported_any = true;
                            }
                        }
                    } else if let Some(tool) = match_ai_process(&proc_name) {
                        if should_report(&mut last_report, "bg_ai_proc", tool, now) {
                            if monitor.record_ai_detection(
                                "ai_traffic",
                                &format!("后台进程扫描检出运行中的 AI / Agent 工具：{tool}（进程 {proc_name}，PID {pid}）"),
                                true,
                            ) {
                                reported_any = true;
                            }
                        }
                    }
                }

                if reported_any {
                    let _ = monitor.flush_events_now().await;
                }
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
        buf.extend_from_slice(&[127, 0, 0, 1]);
        buf.extend_from_slice(&[0x01, 0xbb, 0x00, 0x00]);
        buf.extend_from_slice(&[1, 2, 3, 4]);
        buf.extend_from_slice(&[0x20, 0xfb, 0x00, 0x00]);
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
        let local_ip: Ipv6Addr = "::1".parse().unwrap();
        buf.extend_from_slice(&local_ip.octets());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&[0x01, 0xbb, 0x00, 0x00]);
        let remote_ip: Ipv6Addr = "2606:4700::1".parse().unwrap();
        buf.extend_from_slice(&remote_ip.octets());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&[0x20, 0xfb, 0x00, 0x00]);
        buf.extend_from_slice(&5u32.to_ne_bytes());
        buf.extend_from_slice(&4321u32.to_ne_bytes());

        let parsed = parse_tcp6_table(&buf);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].state, 5);
        assert_eq!(parsed[0].local, "[::1]:443".parse::<SocketAddr>().unwrap());
        assert_eq!(
            parsed[0].remote,
            "[2606:4700::1]:8443".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(parsed[0].pid, 4321);

        assert!(parse_tcp6_table(&[]).is_empty());
        assert!(parse_tcp6_table(&buf[..20]).is_empty());
    }

    #[test]
    fn test_match_ai_window_and_process_including_antigravity_and_google_agents() {
        assert_eq!(
            match_ai_window("chrome.exe", "DeepSeek - 探索未至之境 - Google Chrome"),
            Some("DeepSeek")
        );
        assert_eq!(
            match_ai_window("chrome.exe", "Google AI Studio - Chrome"),
            Some("Google AI Studio")
        );
        assert_eq!(
            match_ai_window("chrome.exe", "Firebase Studio - Workspace"),
            Some("Firebase Studio")
        );
        assert_eq!(
            match_ai_window("Antigravity.exe", "考试插件"),
            Some("Antigravity (反重力)")
        );
        assert_eq!(match_ai_process("agy.exe"), Some("Antigravity (反重力)"));
        assert_eq!(match_ai_process("dsh.exe"), Some("DeepSeek Harness"));
        assert_eq!(match_ai_process("deepseek-harness.exe"), Some("DeepSeek Harness"));
        assert_eq!(match_ai_process("pi.exe"), Some("Pi Agent"));
        assert_eq!(match_ai_process("pi-coding-agent.exe"), Some("Pi Agent"));
        assert_eq!(
            match_ai_window("WindowsTerminal.exe", "DeepSeek Harness - dsh"),
            Some("DeepSeek Harness")
        );
        assert_eq!(
            match_ai_window("WindowsTerminal.exe", "Pi Coding Agent - workspace"),
            Some("Pi Agent")
        );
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
        assert_eq!(
            match_ai_api_path("https://relay.example.com/api/response"),
            Some("/api/response")
        );
        assert_eq!(
            match_ai_api_path("https://my-proxy.cn/v1/responses"),
            Some("/v1/responses")
        );
        assert_eq!(
            match_ai_api_path("http://127.0.0.1:8080/v1/chat/completions"),
            Some("/v1/chat/completions")
        );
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
        assert_eq!(
            match_ai_relay_domain("antigravity.google"),
            Some("Antigravity (反重力)")
        );
        assert_eq!(
            match_ai_relay_domain("jules.google.com"),
            Some("Google Jules")
        );
        assert_eq!(
            match_ai_relay_domain("harness.deepseek.com"),
            Some("DeepSeek Harness")
        );
        assert_eq!(
            match_ai_relay_domain("pi.dev"),
            Some("Pi Agent")
        );
        assert_eq!(
            match_ai_relay_domain("api.my-oneapi-relay.com"),
            Some("One-API 中转站")
        );
        assert_eq!(
            match_ai_relay_domain("openai-proxy.custom.cn"),
            Some("OpenAI 中转站")
        );
        assert_eq!(match_ai_relay_domain("exam.zjtie.edu.cn"), None);
        assert_eq!(match_ai_relay_domain("www.baidu.com"), None);
    }

    #[test]
    fn test_classify_local_ai_response() {
        let ollama = classify_local_ai_response(
            "/api/tags",
            200,
            r#"{"models":[{"name":"qwen2.5:7b","model":"qwen2.5:7b","digest":"abc"}]}"#,
        );
        assert!(ollama.is_some());

        let oai = classify_local_ai_response(
            "/v1/models",
            200,
            r#"{"object":"list","data":[{"id":"gpt-4o","owned_by":"openai"}]}"#,
        );
        assert!(oai.is_some());

        let llama = classify_local_ai_response(
            "/props",
            200,
            r#"{"default_generation_settings":{},"total_slots":4}"#,
        );
        assert!(llama.is_some());

        let responses_err = classify_local_ai_response(
            "/v1/responses",
            401,
            r#"{"error":{"type":"invalid_api_key","message":"Incorrect API key"}}"#,
        );
        assert!(responses_err.is_some());

        let normal = classify_local_ai_response("/v1/models", 200, "<html><body>Hello</body></html>");
        assert!(normal.is_none());
    }

    #[test]
    fn test_is_public_ip() {
        assert!(!is_public_ip(&"10.0.0.1".parse().unwrap()));
        assert!(!is_public_ip(&"198.18.0.5".parse().unwrap()));
        assert!(!is_public_ip(&"::1".parse().unwrap()));
        assert!(is_public_ip(&"8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn test_ai_hosts_lowercase_and_unique() {
        let mut seen = HashSet::new();
        for h in AI_HOSTS {
            assert_eq!(h.host, h.host.to_ascii_lowercase());
            assert!(seen.insert(h.host), "duplicate AI host: {}", h.host);
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "sandbox network stack isolates TCP table"]
    fn test_windows_tcp_snapshot_non_empty() {
        let conns = snapshot_tcp_connections();
        assert!(!conns.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn test_windows_dns_cache_probe_and_self_cmdline() {
        assert!(probe_dns_cache("no-such-host-for-proctor-test.invalid").is_none());
        let _hosts = enumerate_dns_cache_hosts();
        let self_cmd = crate::win32_monitor::process_cmdline_for_pid(std::process::id());
        assert!(self_cmd.is_some());
        let procs = crate::win32_monitor::snapshot_running_processes();
        assert!(!procs.is_empty());
        let _stealth = crate::win32_monitor::scan_stealth_windows();
    }
}
