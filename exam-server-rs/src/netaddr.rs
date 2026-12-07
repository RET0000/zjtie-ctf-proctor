use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
use regex::Regex;
use std::net::Ipv4Addr;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicHost {
    pub address: String,
    pub iface: Option<String>,
    pub kind: String,
}

#[derive(Debug, Clone)]
pub struct IfaceCandidate {
    pub name: String,
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
    pub internal: bool,
}

fn virtual_iface_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)vEthernet|VMware|VirtualBox|Hyper-V|WSL|Docker|vmnet|veth|virbr|br-|docker|Meta|Clash|Mihomo|TAP|TUN|wintun|utun|Loopback|ZeroTier|Tailscale|VPN|WireGuard|Npcap").unwrap()
    })
}

fn ethernet_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^(以太网|ethernet|本地连接|eth\d|en[opsx]|eno|enp|ens|en\d)").unwrap()
    })
}

fn wlan_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(WLAN|Wi-?Fi|无线|wlan|wl)").unwrap())
}

fn is_excluded_address(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    if ip.is_loopback() {
        return true;
    }
    if octets[0] == 169 && octets[1] == 254 {
        return true;
    }
    if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
        return true;
    }
    false
}

fn classify_interface(name: &str) -> &'static str {
    if ethernet_re().is_match(name) {
        "ethernet"
    } else if wlan_re().is_match(name) {
        "wlan"
    } else {
        "other"
    }
}

pub fn pick_public_host_from_list(override_host: &str, candidates: &[IfaceCandidate]) -> PublicHost {
    let trimmed = override_host.trim();
    if !trimmed.is_empty() {
        return PublicHost {
            address: trimmed.to_string(),
            iface: None,
            kind: "override".to_string(),
        };
    }

    let mut ethernet = Vec::new();
    let mut wlan = Vec::new();
    let mut other = Vec::new();

    for c in candidates {
        if c.internal {
            continue;
        }
        if virtual_iface_re().is_match(&c.name) {
            continue;
        }
        if let Some(mac) = &c.mac {
            let norm = mac.replace('-', ":").to_ascii_lowercase();
            if norm == "00:00:00:00:00:00" {
                continue;
            }
        }
        if is_excluded_address(c.ip) {
            continue;
        }
        let kind = classify_interface(&c.name);
        let item = PublicHost {
            address: c.ip.to_string(),
            iface: Some(c.name.clone()),
            kind: kind.to_string(),
        };
        match kind {
            "ethernet" => ethernet.push(item),
            "wlan" => wlan.push(item),
            _ => other.push(item),
        }
    }

    if let Some(first) = ethernet.into_iter().next() {
        return first;
    }
    if let Some(first) = wlan.into_iter().next() {
        return first;
    }
    if let Some(first) = other.into_iter().next() {
        return first;
    }
    PublicHost {
        address: "127.0.0.1".to_string(),
        iface: None,
        kind: "loopback".to_string(),
    }
}

pub fn pick_public_host(override_host: &str) -> PublicHost {
    let trimmed = override_host.trim();
    if !trimmed.is_empty() {
        return PublicHost {
            address: trimmed.to_string(),
            iface: None,
            kind: "override".to_string(),
        };
    }

    let mut list = Vec::new();
    if let Ok(ifaces) = NetworkInterface::show() {
        for iface in ifaces {
            for addr in iface.addr {
                if let Addr::V4(v4) = addr {
                    list.push(IfaceCandidate {
                        name: iface.name.clone(),
                        ip: v4.ip,
                        mac: iface.mac_addr.clone(),
                        internal: v4.ip.is_loopback(),
                    });
                }
            }
        }
    }

    pick_public_host_from_list("", &list)
}
