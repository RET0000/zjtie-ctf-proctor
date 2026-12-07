"use strict";

const nodeCrypto = require("node:crypto");

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(str) {
  const clean = String(str || "").replace(/\s/g, "");
  if (!/^(?:[a-f\d]{2})*$/i.test(clean)) {
    throw new Error("HEX 必须为成对的十六进制字符");
  }
  return Uint8Array.from(clean.match(/../g) || [], (pair) => parseInt(pair, 16));
}

function toBase64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

function fromBase64(str) {
  const clean = String(str || "").replace(/\s/g, "");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 !== 0) {
    throw new Error("Base64 格式错误");
  }
  return new Uint8Array(Buffer.from(clean, "base64"));
}

function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHABET[(value >>> bits) & 31];
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out.padEnd(8 * Math.ceil(out.length / 8), "=");
}

function base32Decode(str) {
  let clean = String(str || "").replace(/\s/g, "").toUpperCase();
  if (!/^[A-Z2-7]*={0,6}$/.test(clean)) {
    throw new Error("Base32 格式错误");
  }
  clean = clean.replace(/=+$/, "");
  if ([1, 3, 6].includes(clean.length % 8)) {
    throw new Error("Base32 长度错误");
  }
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    value = (value << 5) | BASE32_ALPHABET.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 255);
    }
  }
  if (bits && value & ((1 << bits) - 1)) {
    throw new Error("Base32 尾部位无效");
  }
  return new Uint8Array(out);
}

const ExamTools = {
  hex: toHex,
  randomIvHex() {
    return toHex(nodeCrypto.randomBytes(12));
  },
  async run(tool, isDecode, input, key = "", iv = "") {
    const text = String(input ?? "");
    if (text.length > 1_000_000) {
      throw new Error("输入最多 100 万字符");
    }
    const bytes = encoder.encode(text);

    switch (tool) {
      case "HEX":
        return isDecode ? decoder.decode(fromHex(text)) : toHex(bytes);

      case "MD5":
        return nodeCrypto.createHash("md5").update(bytes).digest("hex");

      case "Base32":
        return isDecode ? decoder.decode(base32Decode(text)) : base32Encode(bytes);

      case "URL":
        return (isDecode ? decodeURIComponent : encodeURIComponent)(text);

      case "Base64":
        return isDecode ? decoder.decode(fromBase64(text)) : toBase64(bytes);

      case "XOR": {
        const keyBytes = encoder.encode(String(key ?? ""));
        if (!keyBytes.length) {
          throw new Error("请输入 UTF-8 密钥");
        }
        const src = isDecode ? fromHex(text) : bytes;
        const out = src.map((b, i) => b ^ keyBytes[i % keyBytes.length]);
        return isDecode ? decoder.decode(out) : toHex(out);
      }

      case "AES": {
        const keyBytes = fromHex(key);
        const ivBytes = fromHex(iv);
        if (![16, 24, 32].includes(keyBytes.length)) {
          throw new Error("AES 密钥为 16/24/32 字节 HEX");
        }
        if (ivBytes.length !== 12) {
          throw new Error("AES-GCM IV 为 12 字节 HEX");
        }
        const algo = `aes-${keyBytes.length * 8}-gcm`;
        try {
          if (!isDecode) {
            const cipher = nodeCrypto.createCipheriv(algo, Buffer.from(keyBytes), Buffer.from(ivBytes));
            const enc = Buffer.concat([cipher.update(Buffer.from(bytes)), cipher.final()]);
            const tag = cipher.getAuthTag();
            return Buffer.concat([enc, tag]).toString("base64");
          } else {
            const raw = Buffer.from(fromBase64(text));
            if (raw.length < 16) throw new Error("密文过短");
            const data = raw.subarray(0, raw.length - 16);
            const tag = raw.subarray(raw.length - 16);
            const decipher = nodeCrypto.createDecipheriv(algo, Buffer.from(keyBytes), Buffer.from(ivBytes));
            decipher.setAuthTag(tag);
            const dec = Buffer.concat([decipher.update(data), decipher.final()]);
            return decoder.decode(dec);
          }
        } catch {
          throw new Error("AES 操作失败：请检查密钥、IV 和密文（含认证标签）");
        }
      }

      default:
        throw new Error("不支持的工具：" + tool);
    }
  },
};

module.exports = { ExamTools };
