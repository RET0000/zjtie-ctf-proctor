import { stopGlobalSync } from "../alerts.js";
import { apiFetch } from "../api.js";
import { createElement } from "../ui.js";

async function handleLoginSubmit(submitEvent, passwordInput, alertBox, submitBtn) {
  submitEvent.preventDefault();
  alertBox.setAttribute("hidden", "");
  submitBtn.disabled = true;
  try {
    await apiFetch("/admin/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: passwordInput.value }),
    });
    location.hash = "#/sessions";
  } catch (err) {
    alertBox.textContent = err.message;
    alertBox.removeAttribute("hidden");
  } finally {
    submitBtn.disabled = false;
  }
}

export function renderLogin({ appEl, topbarEl }) {
  stopGlobalSync();
  topbarEl.hidden = true;
  appEl.replaceChildren();
  const brand = createElement("div", { class: "login-brand" }, [
    createElement("img", { src: "./logo.png", alt: "浙江经济职业技术学院校徽", class: "login-logo" }),
    createElement("h1", { class: "page-title", style: "font-size:19px;", text: "浙江经济职业技术学院" }),
    createElement("div", { class: "muted", style: "margin-top:4px;", text: "经院杯实时监考管理后台" }),
  ]);
  const alertBox = createElement("div", { class: "alert alert-error", hidden: "" });
  const passwordInput = createElement("input", {
    type: "password",
    class: "form-control",
    placeholder: "请输入管理密码",
    autocomplete: "current-password",
  });
  const submitBtn = createElement("button", {
    type: "submit",
    class: "btn",
    text: "登录管理后台",
    style: "width:100%;padding:10px;",
  });
  const form = createElement("form", {}, [
    createElement("div", { class: "form-group" }, [createElement("label", { text: "管理密码" }), passwordInput]),
    alertBox,
    submitBtn,
  ]);
  form.addEventListener("submit", (evt) => handleLoginSubmit(evt, passwordInput, alertBox, submitBtn));
  appEl.appendChild(createElement("div", { class: "login-shell" }, createElement("div", { class: "card login-wrap" }, [brand, form])));
  passwordInput.focus();
}
