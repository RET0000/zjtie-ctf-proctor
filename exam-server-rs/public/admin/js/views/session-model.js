import { countSessionAlerts, sortSessionsByPriority } from "../ui.js";

export const filters = [
  { key: "all", label: "全部", matches: () => true },
  { key: "online", label: "在线", matches: s => s.status === "online" },
  { key: "mine", label: "我负责的", matches: (s, id) => !!id && s.assignedProctor?.id === id },
  { key: "unassigned", label: "未认领", matches: s => s.status !== "ended" && !s.assignedProctor?.id },
  { key: "ai", label: "有预警", matches: s => countSessionAlerts(s) > 0 },
  { key: "checksum", label: "校验异常", matches: s => ["mismatch", "missing"].includes(s.checksumStatus) },
  { key: "risk", label: "有风险", matches: s => !!s.risks?.length },
  { key: "ended", label: "已结束", matches: s => s.status === "ended" },
];

export const modes = [
  { key: "grid", label: "卡片" },
  { key: "compact", label: "紧凑" },
  { key: "table", label: "分组" },
];
export const pageSizes = [24, 48, 96, 0];

export function readView(prefs) {
  return {
    currentFilter: filters.find(f => f.key === prefs.sessionFilter)?.key || "all",
    viewMode: modes.find(m => m.key === prefs.viewMode)?.key || "grid",
    searchQuery: typeof prefs.searchQuery === "string" ? prefs.searchQuery.trim().toLowerCase() : "",
    pageSize: pageSizes.includes(prefs.pageSize) ? prefs.pageSize : pageSizes[0],
    page: 0,
  };
}

// One sort per server snapshot. Pagination never rebuilds search strings or groups.
export function indexSessions(sessions) {
  const sorted = sortSessionsByPriority(sessions);
  const terms = new Map();
  let selection;
  return {
    total: sorted.length,
    select({ currentFilter, searchQuery, viewMode }, proctorId) {
      const grouped = viewMode === "table";
      if (selection && selection.filter === currentFilter && selection.query === searchQuery &&
          selection.grouped === grouped && selection.proctorId === proctorId) return selection;
      const { matches } = filters.find(f => f.key === currentFilter) || filters[0];
      const visible = sorted.filter(s => {
        if (!matches(s, proctorId)) return false;
        if (!searchQuery) return true;
        if (!terms.has(s.id)) {
          terms.set(s.id, [s.username, s.clientIp, s.id, s.clientSha256, s.assignedProctor?.name].join(" ").toLowerCase());
        }
        return terms.get(s.id).includes(searchQuery);
      });
      let items = visible;
      if (grouped) {
        const groups = new Map();
        for (const session of visible) {
          if (!groups.has(session.username)) groups.set(session.username, []);
          groups.get(session.username).push(session);
        }
        items = [...groups];
      }
      selection = { items, visible, grouped, proctorId, filter: currentFilter, query: searchQuery };
      return selection;
    },
  };
}
