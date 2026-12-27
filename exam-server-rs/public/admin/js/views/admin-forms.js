import { apiJson, isCurrentAdmin } from "../api.js";
import { createElement, openConfirmModal, showAlertBox, showToast } from "../ui.js";

export function pageHeader(title, subtitle, action) {
  return createElement("div", { class: "page-header" }, [
    createElement("div", {}, [
      createElement("h1", { class: "page-title", text: title }),
      createElement("div", { class: "muted", text: subtitle }),
    ]),
    action,
  ]);
}

export function formField(name, label, control, style) {
  control.name = name;
  control.id = `admin-${name}`;
  return createElement("div", { class: "form-group", style }, [
    createElement("label", { for: control.id, text: label }), control,
  ]);
}

export function checkboxRow(name, label, checked, style) {
  const input = createElement("input", { type: "checkbox", name });
  input.checked = Boolean(checked);
  return createElement("label", { class: "checkbox-row", style }, [input, createElement("span", { text: label })]);
}

export function tableWrap(headers, rows, style) {
  return createElement("div", { class: "table-wrap", style }, [
    createElement("table", {}, [
      createElement("thead", {}, createElement("tr", {}, headers.map(text => createElement("th", { text })))),
      createElement("tbody", {}, rows),
    ]),
  ]);
}

// Keep the lock on the card, so a roster refresh cannot re-enable an in-flight edit.
export function createAdminActions(root, signal) {
  let pending = false;
  function syncControls() {
    const locked = pending || !isCurrentAdmin();
    for (const control of root.querySelectorAll("input, select, textarea, button:not([data-read-only])")) {
      control.disabled = locked;
    }
  }

  async function write(path, { method = "POST", body, confirm, alertBox, errorTitle = "操作失败", onSuccess }) {
    if (pending || signal.aborted || !isCurrentAdmin()) return;
    pending = true;
    try {
      if (confirm && !await openConfirmModal(confirm)) return;
      if (signal.aborted || !isCurrentAdmin()) return;
      syncControls();
      if (alertBox) alertBox.hidden = true;
      const response = await apiJson(path, method, body, signal);
      if (!signal.aborted) await onSuccess(response);
    } catch (err) {
      if (signal.aborted) return;
      if (alertBox) showAlertBox(alertBox, "alert-error", err.message);
      showToast({ kind: "error", title: errorTitle, message: err.message });
    } finally {
      pending = false;
      if (!signal.aborted) syncControls();
    }
  }

  return { write, syncControls };
}
