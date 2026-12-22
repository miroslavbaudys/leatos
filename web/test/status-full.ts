// A whole /api/status, with values as the router gives them (src/types/status.ts).
const q = (shaped_kbit: number | null) => ({
  shaped_kbit, limit_bytes: 225000, sent: 1000, dropped: 0, aqm_drops: 0, blue_drops: 0, overflow_drops: 0, ecn_marked: 0,
  ack_drops: 0, backlog_packets: 0, delay: { pkts: 1, us: 100, echo_pkts: 0, echo_us: 0 },
});
const iface = (name: string, shaped: number | null, more = {}) => ({
  name, model: "igb", mac: "52:54:00:00:00:01", vlan: null, link: { up: true, mbps: 1000, full_duplex: true },
  addrs: [], rx_moderation_us: 0, tx_moderation_us: null, rx_packets: 10, rx_bytes: 1000, rx_no_buf: 0, rx_missed: 0,
  tx_packets: 10, tx_bytes: 1000, qdisc: q(shaped), ...more,
});
const op = { count: 1, avg_ns: 100, max_ns: 200 };
export const fullStatus = (uptime_s = 100, more: Record<string, any> = {}): any => ({
  version: "0.1.0", build: "abc1234", page: "p1", image: { source: "store slot A", trial: null }, arch: "aarch64", cmdline: "",
  config: "store", overrides: {}, store: true, disks: [], data: null, trial: null, uptime_s,
  forwarded: 1234, dropped: 5, tx_failed: 0, nic_lock_waits: { rx: 0, tx: 0, rx_us: 0, tx_us: 0 }, vlan_drops: 0, conntrack: 42,
  early_drops: 0, conntrack_pass_us: { last: 1, max: 2 }, housekeeping_us: { last: 1, max: 2 }, revoked: 0, rejected: 0,
  icmp_errors: 0, unreachable6: 0, neigh_probes: 0,
  lan_nd: { arp_replies: 0, na_sent: 0, conflicts: 0, local_no_route: 0, local_queued: 0, local_dropped: 0 },
  wan_nd: { medium: "eth", arp_replies: 0, na_sent: 0 },
  wan_dhcp: { state: "bound", sent: 2, received: 2, naks: 0, ignored: 0, send_failed: 0 },
  local: { udp_dropped: 0, udp_unbound: 0, echo_replies: 0, other_dropped: 0, tcp: { listeners: [] } },
  pool: { free: 4000, capacity: 4096, alloc_failures: 0 },
  heap: { used: 1000000, free: 9000000, allocator: "talc", fragments: 3, live: 100, alloc: op, dealloc: op, lock_wait: op },
  cpu: { interval_s: 1, seq: 2, since: null, cores: [[[10, 5, 5], [20, 10, 10]]], mhz: [null], clock: null, tasks: [],
    dp_block_max_us: {}, dp_block_by: {}, dev_irqs: [0] },
  temp: null, connection: null, fan: null, disk_health: [], microcode: null,
  memory: { ram: 1 << 30, kernel: 5 << 20, staging: 0, heap: 1 << 28, history_used_kib: [1000, 1010] },
  wan_lease: { addr: "203.0.113.50/24", gateway: "203.0.113.1", dns: ["9.9.9.9"], mtu: 1500, via: null },
  pppoe: null, pppoe_drops: 0, fragments: { forwarded: 0, parked: 0, park_drops: 0, split: 0, split_drops: 0 }, drop_reasons: { firewall: 5 },
  entropy: "rng",
  mgmt: { on_wan: false, auth: true, password: "config", upgrade: true, persist: true, origin_check: true,
    refused: { host: 0, cross_site: 0 }, throttle: { sources: 0, throttled: 0, hash_busy: 0, evicted: 0 } },
  port_names: ["wan0", "lan0", "lan1", "lan2"],
  interfaces: [iface("wan0", 18000, { rate_history_kbit: [[1, 1], [2, 2]], rate_seq: 2, rate_since: null }), iface("lan0", null)],
  ingress: { ...q(90000), charged_bytes: 0, failsafe_releases: 0 }, dhcp_leases: [],
  networks: [
    { name: "lan", port: "lan0", vlan: 0, ipv4: "10.10.0.1/24", ipv6: null, ipv6_global: null, ra: null, zone: "lan", dhcp: true, dhcp_stats: null, mgmt: true, leases: 3 },
    { name: "guest", port: "lan0", vlan: 20, ipv4: "10.20.0.1/24", ipv6: null, ipv6_global: null, ra: null, zone: "guest", dhcp: true, dhcp_stats: null, mgmt: false, leases: 2 },
  ],
  wan_ipv6: null, routes: [], routes6: [], rules: [], forwards: [], redirects: [], mdns: [],
  time: { utc: "2026-12-22T10:11:12Z", unix_s: 1, servers: ["pool.ntp.org"], server: "192.0.2.1", offset_from_boot_ms: 1, delay_ms: 5,
    stratum: 2, poll_s: 1024, rate_ppm: 1, skipped: 0, serve: true, served: 0, ignored: 0, rtc_hold: false },
  wg: null, watchdog: null, ...more,
});
