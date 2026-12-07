"use strict";

const { ExamStyles } = require("./styles");
const { ExamTools } = require("./tools");

function mountExamToolbox(shadowRoot) {
  const styleEl = document.createElement("style");
  styleEl.textContent = ExamStyles.toolbox;

  const root = document.createElement("div");
  root.className = "toolbox";
  root.innerHTML = `
    <button class="orb" type="button" title="考试工具箱（可拖动）" aria-label="考试工具箱，可拖动"
      aria-controls="exam-tool-list" aria-expanded="false"><span class="tool-icon" aria-hidden="true"></span>考试工具箱</button>
    <section class="tool-editor" hidden role="region" aria-labelledby="exam-tool-title" tabindex="-1">
      <div class="editor-head">
        <h3 id="exam-tool-title">考试工具</h3>
        <button class="back" type="button" aria-label="返回工具列表">← 返回</button>
      </div>
      <p class="hint"></p>
      <label>输入<textarea class="input" spellcheck="false"></textarea></label>
      <label class="md5-case-wrap" hidden>输出大小写<select class="md5-case">
        <option value="lower">小写</option>
        <option value="upper">大写</option>
      </select></label>
      <label class="key-wrap">密钥<input class="key" autocomplete="off" spellcheck="false"></label>
      <label class="iv-wrap">IV（HEX）<input class="iv" autocomplete="off" spellcheck="false"><button class="random" type="button">生成随机 IV</button></label>
      <button class="encode" type="button">编码</button>
      <button class="decode" type="button">解码</button>
      <label>结果<textarea class="output" readonly spellcheck="false"></textarea></label>
      <button class="reuse" type="button">结果作为输入</button>
      <button class="close" type="button">返回工具列表</button>
      <p class="error" role="status"></p>
      <p>仅在本机计算，工具不会上传输入内容。</p>
    </section>`;

  shadowRoot.append(styleEl, root);
  const q = (sel) => root.querySelector(sel);

  const orb = q(".orb");
  const editor = q(".tool-editor");
  const titleEl = q("#exam-tool-title");
  const md5CaseEl = q(".md5-case");
  const outputEl = q(".output");

  const panel = document.createElement("section");
  panel.className = "tools";
  panel.id = "exam-tool-list";
  panel.hidden = true;
  panel.setAttribute("aria-label", "考试工具箱");

  const listHeader = document.createElement("h3");
  listHeader.textContent = "考试工具箱";
  const toolListEl = document.createElement("div");
  toolListEl.className = "tool-list";
  const listWrap = document.createElement("div");
  listWrap.append(listHeader, toolListEl);
  panel.append(listWrap, editor);
  root.append(panel);

  let lastEntryBtn = null;
  let currentTool = "HEX";
  let runSeq = 0;

  const toolItems = [
    ["HEX", "十六进制转换"],
    ["MD5", "文本摘要"],
    ["Base32", "编码 / 解码"],
    ["URL", "编码 / 解码"],
    ["Base64", "编码 / 解码"],
    ["XOR", "循环异或加解密"],
    ["AES", "GCM 加解密"],
  ];

  function positionPanel() {
    const rect = orb.getBoundingClientRect();
    const spaceAbove = Math.max(0, rect.top - 24);
    const spaceBelow = Math.max(0, window.innerHeight - rect.bottom - 24);
    const showAbove = spaceBelow <= spaceAbove;
    panel.style.maxHeight = Math.max(0, showAbove ? spaceAbove : spaceBelow) + "px";
    panel.style.left =
      Math.max(12, Math.min(window.innerWidth - panel.offsetWidth - 12, rect.right - panel.offsetWidth)) + "px";
    panel.style.top = (showAbove ? Math.max(12, rect.top - 12 - panel.offsetHeight) : rect.bottom + 12) + "px";
  }

  function setPanelVisible(visible) {
    panel.hidden = !visible;
    orb.setAttribute("aria-expanded", String(visible));
    if (visible) positionPanel();
  }

  function syncEditorFields() {
    runSeq += 1;
    outputEl.value = "";
    q(".error").textContent = "";
    const t = currentTool;
    q(".md5-case-wrap").hidden = t !== "MD5";
    q(".key-wrap").hidden = !["XOR", "AES"].includes(t);
    q(".iv-wrap").hidden = t !== "AES";
    q(".decode").hidden = t === "MD5";
    q(".encode").textContent = t === "MD5" ? "计算摘要" : ["AES", "XOR"].includes(t) ? "加密" : "编码";
    q(".decode").textContent = ["AES", "XOR"].includes(t) ? "解密" : "解码";
    q(".hint").textContent =
      t === "AES"
        ? "AES-GCM · 密钥 HEX · IV 12 字节 HEX · 密文 Base64（含 128 位标签）。同一密钥每次加密请生成新 IV。"
        : t === "XOR"
          ? "循环 XOR · 密钥 UTF-8 · 密文 HEX"
          : t === "MD5"
            ? "UTF-8 文本 → 32 字符 MD5 摘要（不可逆）"
            : "UTF-8 文本转换；解码结果须为有效 UTF-8。";
    if (!panel.hidden) positionPanel();
  }

  for (const [name, desc] of toolItems) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "tool-entry";
    const strong = document.createElement("strong");
    strong.textContent = name;
    const small = document.createElement("small");
    small.textContent = desc;
    btn.append(strong, small);
    btn.onclick = () => {
      lastEntryBtn = btn;
      currentTool = name;
      listWrap.hidden = true;
      editor.hidden = false;
      syncEditorFields();
      titleEl.textContent = `${name} · ${desc}`;
      panel.scrollTop = 0;
      positionPanel();
      q(".input").focus({ preventScroll: true });
    };
    toolListEl.append(btn);
  }

  function backToList() {
    runSeq += 1;
    editor.hidden = true;
    listWrap.hidden = false;
    panel.scrollTop = 0;
    setPanelVisible(true);
    lastEntryBtn?.focus({ preventScroll: true });
  }

  q(".back").onclick = backToList;
  q(".close").onclick = backToList;

  panel.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      ev.stopPropagation();
      if (editor.hidden) {
        setPanelVisible(false);
        orb.focus();
      } else {
        backToList();
      }
    }
  });

  let dragState = null;
  let dragged = false;

  orb.addEventListener("click", () => {
    if (!dragged) setPanelVisible(panel.hidden);
    dragged = false;
  });

  orb.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    const rect = orb.getBoundingClientRect();
    dragState = {
      x: ev.clientX,
      y: ev.clientY,
      left: rect.left,
      top: rect.top,
      width: rect.width,
      height: rect.height,
    };
    dragged = false;
    orb.setPointerCapture(ev.pointerId);
  });

  orb.addEventListener("pointermove", (ev) => {
    if (!dragState) return;
    const dx = ev.clientX - dragState.x;
    const dy = ev.clientY - dragState.y;
    if (Math.hypot(dx, dy) > 5) dragged = true;
    if (!dragged) return;
    root.style.right = "auto";
    root.style.bottom = "auto";
    root.style.left = Math.max(0, Math.min(window.innerWidth - dragState.width, dragState.left + dx)) + "px";
    root.style.top = Math.max(0, Math.min(window.innerHeight - dragState.height, dragState.top + dy)) + "px";
    if (!panel.hidden) positionPanel();
  });

  for (const evName of ["pointerup", "pointercancel"]) {
    orb.addEventListener(evName, () => {
      dragState = null;
    });
  }

  function applyMd5Case(val) {
    return md5CaseEl.value === "upper" ? val.toUpperCase() : val.toLowerCase();
  }

  async function executeTool(isDecode) {
    const mySeq = ++runSeq;
    q(".error").textContent = "";
    outputEl.value = "";
    try {
      const result = await ExamTools.run(
        currentTool,
        isDecode,
        q(".input").value,
        q(".key").value,
        q(".iv").value
      );
      if (mySeq === runSeq) {
        outputEl.value = currentTool === "MD5" ? applyMd5Case(result) : result;
      }
    } catch (err) {
      if (mySeq === runSeq) {
        q(".error").textContent = err.message;
      }
    }
  }

  md5CaseEl.onchange = () => {
    outputEl.value = applyMd5Case(outputEl.value);
  };
  q(".random").onclick = () => {
    q(".iv").value = ExamTools.randomIvHex();
  };
  q(".reuse").onclick = () => {
    q(".input").value = outputEl.value;
  };
  q(".encode").onclick = () => executeTool(false);
  q(".decode").onclick = () => executeTool(true);

  syncEditorFields();
  return root;
}

module.exports = { mountExamToolbox };
