import { subscribeGlobalSync } from "../alerts.js";
import { apiFetch, serialRefresh, setCurrentProctor } from "../api.js";
import {
  buildStatCard,
  createElement,
  formatRelativeTime,
  formatTime,
  showToast,
} from "../ui.js";
import { createAdminActions, formField, pageHeader, tableWrap } from "./admin-forms.js";

function renderProctorStats(statsWrap, proctors, onlineProctors, sessions) {
  const activeSessions = sessions.filter((s) => s.status !== "ended");
  const assignedCount = activeSessions.filter((s) => s.assignedProctor?.id).length;
  const unassignedCount = Math.max(0, activeSessions.length - assignedCount);
  const watchedCount = activeSessions.filter((s) => Array.isArray(s.watchers) && s.watchers.length > 0).length;
  statsWrap.replaceChildren(
    buildStatCard("当前在线监考员", String(onlineProctors.length), "实时保持在线协作", onlineProctors.length > 0 ? " stat-ok" : ""),
    buildStatCard("已配置监考账号", String(proctors.length + 1), "含内置主管理员 + 独立监考账号"),
    buildStatCard("正在看屏考生数", String(watchedCount), `当前活跃会话 ${activeSessions.length} 个`),
    buildStatCard("考生认领进度", `${assignedCount} / ${activeSessions.length}`, unassignedCount > 0 ? `还有 ${unassignedCount} 位考生未认领` : "所有活跃考生均已分配")
  );
}

function buildOnlineProctorsCard(onlineProctors, sessions, currentProctor) {
  const sessionById = new Map(sessions.map((s) => [s.id, s]));
  const assignedByProctor = new Map();
  for (const session of sessions) {
    if (session.status === "ended" || !session.assignedProctor?.id) continue;
    const pid = session.assignedProctor.id;
    if (!assignedByProctor.has(pid)) assignedByProctor.set(pid, []);
    assignedByProctor.get(pid).push(session);
  }

  const listWrap = createElement("div", { class: "proctor-online-grid" });
  if (onlineProctors.length === 0) {
    listWrap.appendChild(createElement("div", { class: "muted", text: "当前暂无在线监考员。" }));
  } else {
    for (const proc of onlineProctors) {
      const watchingIds = Array.isArray(proc.watchingSessionIds) ? proc.watchingSessionIds : [];
      const claimed = assignedByProctor.get(proc.id) || [];
      const watchChips = watchingIds.length > 0
        ? watchingIds.map((sid) => {
            const s = sessionById.get(sid);
            return createElement("a", {
              href: `#/session/${encodeURIComponent(sid)}`,
              class: "badge badge-watching",
              text: `👁 ${s ? s.username : sid.slice(0, 8)}`,
            });
          })
        : [createElement("span", { class: "muted", text: "总览巡考 / 待命中" })];

      const claimChips = claimed.length > 0
        ? claimed.slice(0, 6).map((s) =>
            createElement("a", {
              href: `#/session/${encodeURIComponent(s.id)}`,
              class: "badge badge-assigned",
              text: s.username,
            })
          )
        : [createElement("span", { class: "muted", text: "暂未认领考生" })];

      listWrap.appendChild(
        createElement("div", { class: "proctor-online-card" }, [
          createElement("div", { class: "proctor-online-head" }, [
            createElement("div", { style: "display:flex;align-items:center;gap:8px;flex-wrap:wrap;" }, [
              createElement("span", { class: "online-dot" }),
              createElement("strong", { text: proc.displayName }),
              createElement("span", { class: "muted mono", style: "font-size:12px;", text: `@${proc.username}` }),
              roleBadge(proc.role),
              currentProctor?.id === proc.id
                ? createElement("span", { class: "badge badge-online", text: "本人" })
                : null,
            ]),
            createElement("span", {
              class: "muted",
              style: "font-size:12px;",
              text: `上线于 ${formatRelativeTime(proc.connectedAt)}`,
              title: formatTime(proc.connectedAt),
            }),
          ]),
          createElement("div", { class: "proctor-online-row" }, [
            createElement("span", { class: "muted", text: "实时看屏：" }),
            createElement("div", { class: "risk-list" }, watchChips),
          ]),
          createElement("div", { class: "proctor-online-row" }, [
            createElement("span", { class: "muted", text: `负责考生 (${claimed.length})：` }),
            createElement("div", { class: "risk-list" }, claimChips),
          ]),
        ])
      );
    }
  }
  return createElement("div", { class: "card" }, [
    createElement("div", { class: "section-bar" }, [
      createElement("h2", { class: "section-title", text: "实时在线监考员与看屏协同" }),
      createElement("span", { class: "muted", text: "多人同时登录后台可分工认领考生、同步查看谁正在看屏" }),
    ]),
    listWrap,
  ]);
}

function roleBadge(role) {
  return createElement("span", {
    class: `badge ${role === "admin" ? "badge-info" : "badge-verified"}`,
    text: role === "admin" ? "管理员" : "监考员",
  });
}

function buildCreateProctorForm(write, reload) {
  const alertBox = createElement("div", { class: "alert", role: "alert", hidden: "" });
  const form = createElement("form", { class: "proctor-create-form" }, [
    alertBox,
    createElement("div", { class: "form-row" }, [
      formField("username", "登录账号 (username)", createElement("input", {
        type: "text", class: "form-control mono", placeholder: "登录账号，如 teacher01", required: "",
      })),
      formField("displayName", "监考员姓名 (displayName)", createElement("input", {
        type: "text", class: "form-control", placeholder: "显示姓名，如 张老师", required: "",
      })),
      formField("password", "登录密码", createElement("input", {
        type: "password", class: "form-control", placeholder: "至少 4 位登录密码", autocomplete: "new-password", required: "",
      })),
      formField("role", "角色权限", createElement("select", { class: "form-control" }, [
        createElement("option", { value: "proctor", text: "普通监考员（看屏 / 认领 / 查进程 / 发警告）" }),
        createElement("option", { value: "admin", text: "管理员（全部权限含策略配置与数据清理）" }),
      ])),
    ]),
    createElement("div", {}, createElement("button", { type: "submit", class: "btn", text: "添加监考员账号" })),
  ]);
  form.addEventListener("submit", event => {
    event.preventDefault();
    const { username, displayName, password, role } = form.elements;
    write("/admin/api/proctors", {
      alertBox, errorTitle: "添加失败",
      body: {
        username: username.value.trim(), displayName: displayName.value.trim(),
        password: password.value, role: role.value,
      },
      onSuccess: () => {
        form.reset();
        showToast({ kind: "success", message: "监考员账号已创建，可立即用于登录监考" });
        return reload();
      },
    });
  });
  return form;
}

function accountActions(proctor, write, reload) {
  const path = `/admin/api/proctors/${encodeURIComponent(proctor.id)}`;
  const toggle = proctor.enabled ? "停用" : "启用";
  const nextRole = proctor.role === "admin" ? "proctor" : "admin";
  const saved = message => () => {
    showToast({ kind: "success", message });
    return reload();
  };
  return [
    createElement("button", {
      type: "button", class: "btn btn-secondary btn-sm", text: toggle,
      onclick: () => write(path, {
        method: "PUT", body: { enabled: !proctor.enabled },
        onSuccess: saved(`已${toggle}「${proctor.displayName}」`),
      }),
    }),
    createElement("button", {
      type: "button", class: "btn btn-secondary btn-sm", text: nextRole === "admin" ? "设为管理员" : "设为监考员",
      onclick: () => write(path, {
        method: "PUT", body: { role: nextRole },
        onSuccess: saved(`已调整「${proctor.displayName}」为${nextRole === "admin" ? "管理员" : "普通监考员"}`),
      }),
    }),
    createElement("button", {
      type: "button", class: "btn btn-danger-outline btn-sm", text: "删除",
      onclick: () => write(path, {
        method: "DELETE", errorTitle: "删除失败",
        confirm: {
          title: "删除监考员账号",
          message: `确定删除监考员「${proctor.displayName}」(@${proctor.username}) 吗？该账号将被强制下线并释放已认领的考生。`,
          confirmText: "确认删除", danger: true,
        },
        onSuccess: saved(`已删除监考员「${proctor.displayName}」`),
      }),
    }),
  ];
}

function buildProctorAccountRow(proctor, isAdmin, write, reload) {
  const statusBadge = !proctor.enabled
    ? createElement("span", { class: "badge badge-high", text: "已停用" })
    : proctor.online
      ? createElement("span", { class: "badge badge-online", text: "● 在线" })
      : createElement("span", { class: "badge badge-offline", text: "离线" });
  const actionNodes = isAdmin
    ? accountActions(proctor, write, reload)
    : createElement("span", { class: "muted", text: "仅管理员可操作" });
  return createElement("tr", {}, [
    createElement("td", { class: "mono", text: proctor.username }),
    createElement("td", {}, createElement("strong", { text: proctor.displayName })),
    createElement("td", {}, roleBadge(proctor.role)),
    createElement("td", {}, statusBadge),
    createElement("td", { class: "muted", text: proctor.lastLoginAt ? formatTime(proctor.lastLoginAt) : "从未登录" }),
    createElement("td", {}, createElement("div", { style: "display:flex;gap:6px;flex-wrap:wrap;" }, actionNodes)),
  ]);
}

function buildProctorRosterCard(isAdmin, write, reload) {
  const headers = ["账号", "显示姓名", "角色", "状态", "最近登录", "操作"];
  const builtInAdminRow = createElement("tr", {}, [
    createElement("td", { class: "mono", text: "admin" }),
    createElement("td", {}, createElement("strong", { text: "主管理员（内置）" })),
    createElement("td", {}, createElement("span", { class: "badge badge-info", text: "主管理员" })),
    createElement("td", {}, createElement("span", { class: "badge badge-verified", text: "永久启用" })),
    createElement("td", { class: "muted", text: "使用主密码登录" }),
    createElement("td", { class: "muted", text: "系统内置账号" }),
  ]);
  return createElement("div", { class: "card" }, [
    createElement("div", { class: "section-bar" }, [
      createElement("h2", { class: "section-title", text: "监考员账号管理" }),
      isAdmin ? null : createElement("span", { class: "badge badge-medium", text: "当前为普通监考员（只读视图）" }),
    ]),
    isAdmin ? buildCreateProctorForm(write, reload) : null,
    tableWrap(headers, [builtInAdminRow], "margin-top:12px;"),
  ]);
}

export async function renderProctors({ appEl, registerCleanup, setPollTimer, signal }) {
  const statsWrap = createElement("div", { class: "stats-grid" });
  const onlineHost = createElement("div");
  const rosterHost = createElement("div");
  const { write, syncControls } = createAdminActions(rosterHost, signal);
  let previousRole;
  const loadData = serialRefresh(async () => {
    if (signal.aborted) return;
    try {
      const [proctorData, sessionsData] = await Promise.all([
        apiFetch("/admin/api/proctors", { signal }),
        apiFetch("/admin/api/sessions", { signal }),
      ]);
      if (signal.aborted) return;
      const { currentProctor, proctors = [], onlineProctors = [] } = proctorData;
      if (currentProctor) setCurrentProctor(currentProctor);
      const isAdmin = currentProctor?.role === "admin";
      const sessions = sessionsData.sessions || [];
      renderProctorStats(statsWrap, proctors, onlineProctors, sessions);
      onlineHost.replaceChildren(buildOnlineProctorsCard(onlineProctors, sessions, currentProctor));
      // Keep the account form mounted across polling and presence updates.
      if (previousRole !== isAdmin) {
        previousRole = isAdmin;
        rosterHost.replaceChildren(buildProctorRosterCard(isAdmin, write, loadData));
      }
      const body = rosterHost.querySelector("tbody");
      body.replaceChildren(body.firstElementChild, ...proctors.map(p => buildProctorAccountRow(p, isAdmin, write, loadData)));
      syncControls();
    } catch (err) {
      if (!signal.aborted && err.message !== "未登录") {
        onlineHost.replaceChildren(createElement("div", { class: "alert alert-error", text: err.message }));
      }
    }
  });

  appEl.append(
    pageHeader("多人监考协作中心", "创建独立监考员账号、实时查看多人看屏分布与考生认领情况",
      createElement("button", { type: "button", class: "btn btn-sm", text: "立即刷新", onclick: loadData })),
    statsWrap, onlineHost, rosterHost
  );

  let refreshTimer;
  const updates = new Set(["proctor_presence", "watchers_updated", "assignment_updated", "resync"]);
  const unsubscribe = subscribeGlobalSync(msg => {
    if (signal.aborted || refreshTimer || msg.type !== "update" || !updates.has(msg.payload?.kind)) return;
    refreshTimer = setTimeout(() => {
      refreshTimer = null;
      loadData();
    }, 300);
  });
  registerCleanup(() => {
    clearTimeout(refreshTimer);
    unsubscribe();
  });
  setPollTimer(setInterval(loadData, 10000));
  await loadData();
}
