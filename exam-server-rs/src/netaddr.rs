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

fn is_candidate_usable(candidate: &IfaceCandidate) -> bool {
    if candidate.internal || virtual_iface_re().is_match(&candidate.name) {
        return false;
    }
    if let Some(mac) = &candidate.mac {
        let normalized_mac = mac.replace('-', ":").to_ascii_lowercase();
        if normalized_mac == "00:00:00:00:00:00" {
            return false;
        }
    }
    !is_excluded_address(candidate.ip)
}

fn override_public_host(override_host: &str) -> Option<PublicHost> {
    let trimmed = override_host.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(PublicHost {
        address: trimmed.to_string(),
        iface: None,
        kind: "override".to_string(),
    })
}

pub fn pick_public_host_from_list(override_host: &str, candidates: &[IfaceCandidate]) -> PublicHost {
    if let Some(overridden) = override_public_host(override_host) {
        return overridden;
    }

    let mut ethernet_hosts = Vec::new();
    let mut wlan_hosts = Vec::new();
    let mut other_hosts = Vec::new();

    for candidate in candidates.iter().filter(|entry| is_candidate_usable(entry)) {
        let interface_kind = classify_interface(&candidate.name);
        let public_host = PublicHost {
            address: candidate.ip.to_string(),
            iface: Some(candidate.name.clone()),
            kind: interface_kind.to_string(),
        };
        match interface_kind {
            "ethernet" => ethernet_hosts.push(public_host),
            "wlan" => wlan_hosts.push(public_host),
            _ => other_hosts.push(public_host),
        }
    }

    ethernet_hosts
        .into_iter()
        .chain(wlan_hosts)
        .chain(other_hosts)
        .next()
        .unwrap_or_else(|| PublicHost {
            address: "127.0.0.1".to_string(),
            iface: None,
            kind: "loopback".to_string(),
        })
}

pub fn pick_public_host(override_host: &str) -> PublicHost {
    if let Some(overridden) = override_public_host(override_host) {
        return overridden;
    }

    let mut candidates = Vec::new();
    if let Ok(interfaces) = NetworkInterface::show() {
        for interface in interfaces {
            for addr in interface.addr {
                if let Addr::V4(ipv4_addr) = addr {
                    candidates.push(IfaceCandidate {
                        name: interface.name.clone(),
                        ip: ipv4_addr.ip,
                        mac: interface.mac_addr.clone(),
                        internal: ipv4_addr.ip.is_loopback(),
                    });
                }
            }
        }
    }

    pick_public_host_from_list("", &candidates)
}
