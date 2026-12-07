const fs = require("node:fs");
const path = require("node:path");

/**
 * Packs existing PNG icons (16, 32, 48, 128) into a standard multi-size Windows .ico file
 * using PNG-encoded ICO entries (supported on Windows Vista/7/10/11 and rcedit/electron-builder).
 */
const root = path.resolve(__dirname, "..");
const srcIconDir = path.resolve(root, "..", "exam-server", "plugin-template", "assets", "icons");
const dstIconDir = path.join(root, "assets", "icons");
const buildDir = path.join(root, "build");

fs.mkdirSync(dstIconDir, { recursive: true });
fs.mkdirSync(buildDir, { recursive: true });

const sizes = [16, 32, 48, 128, 256];
const entries = [];

for (const size of sizes) {
  const fileName = `icon${size}.png`;
  const srcPath = path.join(srcIconDir, fileName);
  const dstPath = path.join(dstIconDir, fileName);
  if (fs.existsSync(srcPath)) {
    fs.copyFileSync(srcPath, dstPath);
  }
  if (!fs.existsSync(dstPath)) {
    throw new Error(`Missing icon file: ${dstPath}`);
  }
  const png = fs.readFileSync(dstPath);
  entries.push({ size, png });
}

// ICO header: 6 bytes + 16 bytes per directory entry
const headerSize = 6;
const dirEntrySize = 16;
let offset = headerSize + entries.length * dirEntrySize;

const header = Buffer.alloc(headerSize);
header.writeUInt16LE(0, 0); // reserved
header.writeUInt16LE(1, 2); // type = 1 (ICO)
header.writeUInt16LE(entries.length, 4);

const dirBuffers = [];
const dataBuffers = [];

for (const { size, png } of entries) {
  const dir = Buffer.alloc(dirEntrySize);
  dir.writeUInt8(size >= 256 ? 0 : size, 0); // width
  dir.writeUInt8(size >= 256 ? 0 : size, 1); // height
  dir.writeUInt8(0, 2); // color count
  dir.writeUInt8(0, 3); // reserved
  dir.writeUInt16LE(1, 4); // planes
  dir.writeUInt16LE(32, 6); // bit count
  dir.writeUInt32LE(png.length, 8); // bytes in resource
  dir.writeUInt32LE(offset, 12); // image offset
  dirBuffers.push(dir);
  dataBuffers.push(png);
  offset += png.length;
}

const icoBuffer = Buffer.concat([header, ...dirBuffers, ...dataBuffers]);
const icoPath = path.join(buildDir, "icon.ico");
fs.writeFileSync(icoPath, icoBuffer);
console.log(`Generated ${icoPath} (${icoBuffer.length} bytes, ${entries.length} sizes)`);
