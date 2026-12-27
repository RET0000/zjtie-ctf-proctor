import { apiJson, setCurrentProctor } from "../api.js";
import { createElement, icon } from "../ui.js";

export function renderLogin({ appEl, signal }) {
  const alertBox = createElement("div", { class: "alert alert-error", role: "alert", hidden: "" });
  const username = createElement("input", {
    id: "username", name: "username", type: "text", class: "form-control",
    placeholder: "主管理员可留空", autocomplete: "username",
  });
  const password = createElement("input", {
    id: "password", name: "password", type: "password", class: "form-control",
    placeholder: "请输入登录密码", autocomplete: "current-password", required: "",
  });
  const reveal = createElement("button", {
    type: "button", class: "btn btn-ghost reveal", "aria-label": "显示密码",
    onclick: () => {
      const visible = password.type === "password";
      password.type = visible ? "text" : "password";
      reveal.setAttribute("aria-label", visible ? "隐藏密码" : "显示密码");
      reveal.replaceChildren(icon(visible ? "hidden" : "eye", 18));
    },
  }, icon("eye", 18));
  const submit = createElement("button", { type: "submit", class: "btn login-submit" });
  const setBusy = (busy) => {
    submit.disabled = busy;
    submit.replaceChildren(busy ? "正在登录…" : "登录管理后台", icon("arrow", 18));
  };
  setBusy(false);
  const form = createElement("form", { class: "login-form" }, [
    createElement("h1", { text: "监考登录" }),
    createElement("p", { class: "muted", text: "请使用管理员或监考员账号登录" }),
    createElement("div", { class: "form-group" }, [
      createElement("label", { for: "username", text: "监考员账号" }),
      createElement("div", { class: "field-icon" }, [icon("user", 18), username]),
    ]),
    createElement("div", { class: "form-group" }, [
      createElement("label", { for: "password", text: "登录密码" }),
      createElement("div", { class: "field-icon" }, [icon("lock", 18), password, reveal]),
    ]),
    alertBox, submit,
  ]);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (submit.disabled) return;
    alertBox.hidden = true;
    setBusy(true);
    try {
      const res = await apiJson("/admin/api/login", "POST", {
        password: password.value, username: username.value.trim() || undefined,
      }, signal);
      if (signal.aborted) return;
      if (res?.proctor) setCurrentProctor(res.proctor);
      location.hash = "#/sessions";
    } catch (err) {
      alertBox.textContent = err.message;
      alertBox.hidden = false;
    } finally {
      setBusy(false);
    }
  });
  const brand = document.getElementById("login-brand").content.cloneNode(true);
  appEl.append(createElement("div", { class: "login-shell" }, [
    createElement("div", { class: "login-wrap" }, [brand, form]),
  ]));
  password.focus({ preventScroll: true });
}
