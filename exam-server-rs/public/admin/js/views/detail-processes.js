import { apiFetch, apiJson } from "../api.js";
import { createElement, formatTime, renderFilterPills, sendViolationWarningQuick, showToast } from "../ui.js";

export function createProcessListPanel(sessionId, getSession, onWarningSent, signal) {
  let snapshot = null;
  let filterMode = "all";
  let searchQuery = "";
  let loading = false;

  const metaEl = createElement("span", { class: "muted", style: "font-size:12.5px;", text: "点击右侧按钮实时获取考生端运行进程" });
  const refreshBtn = createElement("button", { type: "button", class: "btn btn-sm", text: "实时刷新进程" });
  const filterBar = createElement("div", { class: "filter-pills" });
  const searchInput = createElement("input", {
    type: "search",
    class: "search-input process-search-input",
    placeholder: "搜索进程名 / PID / 命令行…",
  });
  const bodyHost = createElement("div");

  const renderTable = () => {
    const session = getSession();
    refreshBtn.disabled = loading || !session.online;
    refreshBtn.textContent = loading ? "正在拉取进程…" : "实时刷新进程";

    const allProcs = Array.isArray(snapshot?.processes) ? snapshot.processes : [];
    const flaggedCount = allProcs.filter((p) => p.risk && p.risk !== "none").length;
    renderFilterPills(
      filterBar,
      [
        { key: "all", label: `全部进程 (${allProcs.length})` },
        { key: "flagged", label: `疑似风险 (${flaggedCount})` },
      ],
      filterMode,
      (nextKey) => {
        filterMode = nextKey;
        renderTable();
      }
    );

    if (!snapshot) {
      metaEl.textContent = session.online
        ? "尚未拉取进程列表，点击「实时刷新进程」获取考生端当前进程。"
        : "考生端当前离线，且暂无历史进程缓存。";
      bodyHost.replaceChildren(
        createElement("div", {
          class: "muted",
          style: "padding:14px 0;text-align:center;",
          text: session.online ? "等待拉取考生端进程列表…" : "考生端离线，暂无进程数据",
        })
      );
      return;
    }

    metaEl.textContent = `最近采集：${formatTime(snapshot.capturedAt)} · 总进程 ${snapshot.totalCount ?? allProcs.length} 个 · 风险命中 ${flaggedCount} 个`;

    const filtered = allProcs.filter((proc) => {
      if (filterMode === "flagged" && (!proc.risk || proc.risk === "none")) return false;
      if (searchQuery) {
        const hay = `${proc.pid} ${proc.name || ""} ${proc.cmdline || ""} ${proc.riskLabel || ""}`.toLowerCase();
        if (!hay.includes(searchQuery)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      bodyHost.replaceChildren(
        createElement("div", { class: "muted", style: "padding:12px 0;text-align:center;", text: "当前筛选条件下没有匹配的进程。" })
      );
      return;
    }

    const tbody = createElement(
      "tbody",
      {},
      filtered.map((proc) => {
        const isFlagged = proc.risk && proc.risk !== "none";
        const riskCell = isFlagged
          ? createElement("span", {
              class: "badge badge-high",
              text: proc.risk === "stealth" ? `隐身：${proc.riskLabel || "高危"}` : `AI/远控：${proc.riskLabel || "高危"}`,
            })
          : createElement("span", { class: "muted", text: "正常" });
        const warnProcBtn = createElement("button", {
          type: "button",
          class: `btn btn-sm ${isFlagged ? "btn-danger" : "btn-warn-outline"}`,
          text: "⚠ 警告",
          title: `针对进程 ${proc.name} (PID ${proc.pid}) 一键发出违规警告`,
          onclick: async () => {
            warnProcBtn.disabled = true;
            const curSession = getSession();
            await sendViolationWarningQuick(curSession.id, curSession.username, {
              reason: `检测到您的电脑正在运行违规进程「${proc.name}」(PID ${proc.pid})${proc.riskLabel ? ` [${proc.riskLabel}]` : ""}，请立即彻底关闭！`,
              severity: isFlagged ? "severe" : "warning",
              onSent: onWarningSent,
            });
            warnProcBtn.disabled = false;
          },
        });
        return createElement("tr", isFlagged ? { class: "row-ai" } : {}, [
          createElement("td", { class: "mono", text: String(proc.pid) }),
          createElement("td", {}, createElement("strong", { class: "mono", text: proc.name })),
          createElement("td", {}, riskCell),
          createElement("td", { class: "mono process-cmdline-cell", text: proc.cmdline || "-", title: proc.cmdline || "" }),
          createElement("td", {}, warnProcBtn),
        ]);
      })
    );

    bodyHost.replaceChildren(
      createElement("div", { class: "table-wrap process-table-wrap" }, [
        createElement("table", {}, [
          createElement("thead", {}, createElement("tr", {}, ["PID", "进程名称", "风险检测", "命令行", "操作"].map((t) => createElement("th", { text: t })))),
          tbody,
        ]),
      ])
    );
  };

  const endpoint = `/admin/api/sessions/${encodeURIComponent(sessionId)}/processes`;
  // Serialize the initial cache read with live refreshes. A late cache result
  // must never replace a newer snapshot or request data after navigation.
  async function load(initial = false) {
    if (loading || signal.aborted) return;
    loading = true;
    renderTable();
    try {
      if (initial) {
        const cached = await apiFetch(endpoint, { signal });
        if (signal.aborted) return;
        snapshot = cached.snapshot || null;
        if (snapshot || !cached.online) return;
      }
      const res = await apiJson(`${endpoint}/refresh`, "POST", { includeCmdline: true }, signal);
      if (signal.aborted) return;
      snapshot = res.snapshot || null;
      if (!initial) {
        showToast({
          kind: "success",
          message: `已获取考生端进程列表（共 ${snapshot?.totalCount ?? 0} 个进程，风险命中 ${snapshot?.flaggedCount ?? 0} 个）`,
        });
      }
    } catch (err) {
      if (!initial && !signal.aborted) showToast({ kind: "error", title: "获取进程列表失败", message: err.message });
    } finally {
      loading = false;
      if (!signal.aborted) renderTable();
    }
  }

  refreshBtn.addEventListener("click", () => load());
  searchInput.addEventListener("input", () => {
    searchQuery = searchInput.value.trim().toLowerCase();
    renderTable();
  });

  const cardEl = createElement("div", { class: "card" }, [
    createElement("div", { class: "section-bar" }, [
      createElement("div", {}, [
        createElement("h2", { class: "section-title", style: "margin-bottom:2px;", text: "考生端运行进程列表" }),
        metaEl,
      ]),
      createElement("div", { class: "section-actions" }, [filterBar, searchInput, refreshBtn]),
    ]),
    bodyHost,
  ]);
  return { cardEl, loadInitial: () => load(true), syncOnlineState: renderTable };
}
