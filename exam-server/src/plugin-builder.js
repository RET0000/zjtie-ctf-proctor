import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import AdmZip from "adm-zip";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_TEMPLATE_DIR = path.resolve(__dirname, "..", "plugin-template");

function collectFiles(rootDir, currentDir = rootDir, files = new Map()) {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      collectFiles(rootDir, fullPath, files);
    } else if (entry.isFile()) {
      const rel = path.relative(rootDir, fullPath).split(path.sep).join("/");
      files.set(rel, fs.readFileSync(fullPath));
    }
  }
  return files;
}

export function buildPluginFiles({
  templateDir = DEFAULT_TEMPLATE_DIR,
  host,
  httpPort,
  wsPort,
  enrollmentToken = "",
}) {
  if (!fs.existsSync(templateDir)) {
    throw new Error(`插件模板目录不存在：${templateDir}`);
  }

  const rawHost = String(host ?? "").trim();
  if (!rawHost) {
    throw new Error("服务端地址 host 不能为空");
  }
  const formattedHost = rawHost.includes(":") && !rawHost.startsWith("[") ? `[${rawHost}]` : rawHost;

  const serverUrl = `http://${formattedHost}:${httpPort}`;
  const websocketUrl = `ws://${formattedHost}:${wsPort}`;

  const files = collectFiles(templateDir);
  if (!files.has("manifest.json")) {
    throw new Error("插件模板缺少 manifest.json");
  }

  const configContent = `var e=Object.freeze({serverUrl:${JSON.stringify(serverUrl)},websocketUrl:${JSON.stringify(websocketUrl)},enrollmentToken:${JSON.stringify(String(enrollmentToken || ""))}});export{e as DEPLOYMENT};\n`;
  files.set("config.js", Buffer.from(configContent, "utf8"));

  const manifest = JSON.parse(files.get("manifest.json").toString("utf8"));
  manifest.host_permissions = [`${serverUrl}/*`];
  files.set("manifest.json", Buffer.from(JSON.stringify(manifest, null, 2) + "\n", "utf8"));

  if (files.has("src/shared/core.js")) {
    const coreText = files.get("src/shared/core.js").toString("utf8");
    const patchedCore = coreText.replace(
      'if("https:"===s.protocol||["localhost","[::1]"].includes(s.hostname))',
      'if(["https:","http:"].includes(s.protocol))'
    );
    files.set("src/shared/core.js", Buffer.from(patchedCore, "utf8"));
  }

  if (files.has("src/content/index.js")) {
    const contentText = files.get("src/content/index.js").toString("utf8");
    const oldReturn =
      'return{username:t?"":n?M(e):(e=O(L,e=>e.closest(U)?e.getAttribute("data-account-name")||e.textContent.replace(/\\s+/g," "):"")).size?M(e):M(O(N,e=>e.getAttribute("title")?.trim()||[...e.parentElement?.childNodes||[]].filter(e=>e.nodeType===Node.TEXT_NODE).map(e=>e.textContent).join(" ").replace(/\\s+/g," "))),signedOut:t}';
    const newReturn =
      'let __u=t?"":n?M(e):(e=O(L,e=>e.closest(U)?e.getAttribute("data-account-name")||e.textContent.replace(/\\s+/g," "):"")).size?M(e):M(O(N,e=>e.getAttribute("title")?.trim()||[...e.parentElement?.childNodes||[]].filter(e=>e.nodeType===Node.TEXT_NODE).map(e=>e.textContent).join(" ").replace(/\\s+/g," ")));if(t)__gzUser="";else if(!__u&&__gzUser)__u=__gzUser;return{username:__u,signedOut:t}';
    let patchedContent = contentText
      .replace(
        "function H(){",
        'let __gzUser="",__gzAt=0,__gzBusy=!1;function H(){'
      )
      .replace(oldReturn, newReturn)
      .replace(
        "var{username:e,signedOut:t}=H();",
        'var{username:e,signedOut:t}=H();if(!t&&!e&&!__gzBusy&&3e3<Date.now()-__gzAt){__gzBusy=!0,__gzAt=Date.now();fetch("/api/account/profile",{credentials:"include"}).then(r=>r.ok?r.json():null).then(j=>{var u=z(j?.userName??j?.username??j?.name??"");u&&u!==__gzUser&&(__gzUser=u,I())}).catch(()=>{}).finally(()=>{__gzBusy=!1})}'
      );
    files.set("src/content/index.js", Buffer.from(patchedContent, "utf8"));
  }

  return { files, serverUrl, websocketUrl };
}

export function writePluginDir(files, outDir) {
  fs.rmSync(outDir, { recursive: true, force: true });
  for (const [relPath, buf] of files.entries()) {
    const dest = path.join(outDir, ...relPath.split("/"));
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, buf);
  }
}

export function pluginZipBuffer(files) {
  const zip = new AdmZip();
  for (const [relPath, buf] of files.entries()) {
    zip.addFile(relPath, buf);
  }
  return zip.toBuffer();
}
