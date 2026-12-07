import os from "node:os";

const VIRTUAL_IFACE_RE =
  /vEthernet|VMware|VirtualBox|Hyper-V|WSL|Docker|vmnet|veth|virbr|br-|docker|Meta|Clash|Mihomo|TAP|TUN|wintun|utun|Loopback|ZeroTier|Tailscale|VPN|WireGuard|Npcap/i;

const ETHERNET_RE = /^(以太网|ethernet|本地连接|eth\d|en[opsx]|eno|enp|ens|en\d)/i;
const WLAN_RE = /^(WLAN|Wi-?Fi|无线|wlan|wl)/i;

function isIpv4(family) {
  return family === "IPv4" || family === 4;
}

function isExcludedAddress(address) {
  if (!address) return true;
  if (address.startsWith("169.254.")) return true;
  if (address.startsWith("198.18.") || address.startsWith("198.19.")) return true;
  return false;
}

function classifyInterface(ifaceName) {
  if (ETHERNET_RE.test(ifaceName)) return "ethernet";
  if (WLAN_RE.test(ifaceName)) return "wlan";
  return "other";
}

export function pickPublicHost({ override = "", interfaces = os.networkInterfaces() } = {}) {
  const trimmed = String(override ?? "").trim();
  if (trimmed) {
    return { address: trimmed, iface: null, kind: "override" };
  }

  const candidates = {
    ethernet: [],
    wlan: [],
    other: [],
  };

  for (const [ifaceName, list] of Object.entries(interfaces || {})) {
    if (!Array.isArray(list) || VIRTUAL_IFACE_RE.test(ifaceName)) continue;
    const kind = classifyInterface(ifaceName);

    for (const item of list) {
      if (!item || item.internal) continue;
      if (!isIpv4(item.family)) continue;
      if (item.mac === "00:00:00:00:00:00") continue;
      if (isExcludedAddress(item.address)) continue;
      candidates[kind].push({ address: item.address, iface: ifaceName, kind });
    }
  }

  if (candidates.ethernet.length > 0) return candidates.ethernet[0];
  if (candidates.wlan.length > 0) return candidates.wlan[0];
  if (candidates.other.length > 0) return candidates.other[0];
  return { address: "127.0.0.1", iface: null, kind: "loopback" };
}
