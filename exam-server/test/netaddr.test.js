import test from "node:test";
import assert from "node:assert/strict";
import { pickPublicHost } from "../src/netaddr.js";

const SAMPLE_INTERFACES = {
  Meta: [
    {
      address: "198.18.0.1",
      netmask: "255.255.255.252",
      family: "IPv4",
      mac: "00:00:00:00:00:00",
      internal: false,
    },
  ],
  "vEthernet (WSL (Hyper-V firewall))": [
    {
      address: "172.22.224.1",
      netmask: "255.255.240.0",
      family: "IPv4",
      mac: "00:15:5d:34:be:0f",
      internal: false,
    },
  ],
  "以太网": [
    {
      address: "fe80::d857:338f:7b6a:35ad",
      family: "IPv6",
      mac: "34:5a:60:88:54:cd",
      internal: false,
    },
    {
      address: "10.20.73.109",
      netmask: "255.0.0.0",
      family: "IPv4",
      mac: "34:5a:60:88:54:cd",
      internal: false,
    },
  ],
  WLAN: [
    {
      address: "10.20.73.153",
      netmask: "255.0.0.0",
      family: "IPv4",
      mac: "2c:9c:58:5f:d3:ad",
      internal: false,
    },
  ],
  "VMware Network Adapter VMnet1": [
    {
      address: "192.168.151.1",
      netmask: "255.255.255.0",
      family: "IPv4",
      mac: "00:50:56:c0:00:01",
      internal: false,
    },
  ],
  "VMware Network Adapter VMnet8": [
    {
      address: "192.168.144.1",
      netmask: "255.255.255.0",
      family: "IPv4",
      mac: "00:50:56:c0:00:08",
      internal: false,
    },
  ],
  "Loopback Pseudo-Interface 1": [
    {
      address: "127.0.0.1",
      netmask: "255.0.0.0",
      family: "IPv4",
      mac: "00:00:00:00:00:00",
      internal: true,
    },
  ],
};

test("优先选择物理以太网网口 IPv4 并排除代理 TUN 和虚拟网卡", () => {
  const picked = pickPublicHost({ interfaces: SAMPLE_INTERFACES });
  assert.deepEqual(picked, {
    address: "10.20.73.109",
    iface: "以太网",
    kind: "ethernet",
  });
});

test("无以太网网口时回退到 WLAN 无线网卡", () => {
  const { ["以太网"]: _removed, ...rest } = SAMPLE_INTERFACES;
  const picked = pickPublicHost({ interfaces: rest });
  assert.deepEqual(picked, {
    address: "10.20.73.153",
    iface: "WLAN",
    kind: "wlan",
  });
});

test("仅剩虚拟网卡和回环网卡时回退到 127.0.0.1", () => {
  const { ["以太网"]: _e, WLAN: _w, ...onlyVirtual } = SAMPLE_INTERFACES;
  const picked = pickPublicHost({ interfaces: onlyVirtual });
  assert.deepEqual(picked, {
    address: "127.0.0.1",
    iface: null,
    kind: "loopback",
  });
});

test("传入 override 时直接使用指定地址", () => {
  const picked = pickPublicHost({
    override: " 192.168.20.66 ",
    interfaces: SAMPLE_INTERFACES,
  });
  assert.deepEqual(picked, {
    address: "192.168.20.66",
    iface: null,
    kind: "override",
  });
});

test("Linux 风格 eth0 识别为 ethernet 且排除 docker0", () => {
  const picked = pickPublicHost({
    interfaces: {
      docker0: [
        { address: "172.17.0.1", family: 4, mac: "02:42:ac:11:00:01", internal: false },
      ],
      eth0: [
        { address: "192.168.10.25", family: 4, mac: "aa:bb:cc:dd:ee:ff", internal: false },
      ],
    },
  });
  assert.deepEqual(picked, {
    address: "192.168.10.25",
    iface: "eth0",
    kind: "ethernet",
  });
});
