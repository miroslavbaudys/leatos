// GET /api/status, as kernel/src/net/mgmt.rs `status_json` writes it (with the parts other
// modules write: wan4, wan6, pppoe, dot, wg, disk_health, datapart). Written by hand from that
// source and a live answer: what the page reads is typed; when the router renames or drops a
// field, change it here and the type check names every use (docs/web-ui.md §6 step 3).
// `| null`: the router writes null (feature off, nothing known yet).

export interface Status {
  version: string;
  build: string;
  /** FNV-1a of the page the router serves: an open tab reloads when it changes. */
  page: string;
  image: { source: string; trial: Trial | null };
  arch: "x86_64" | "aarch64";
  cmdline: string;
  /** Where the config came from. */
  config: string;
  /** Another one after each save. */
  config_rev?: string;
  /** Boot arguments that override a config path: path → "key=value". */
  overrides: Record<string, string>;
  store: boolean;
  /** Disks the store probe looked at. */
  disks: string[];
  data: DataPartition | null;
  trial: Trial | null;
  uptime_s: number;
  forwarded: number;
  dropped: number;
  tx_failed: number;
  nic_lock_waits: { rx: number; tx: number; rx_us: number; tx_us: number };
  vlan_drops: number;
  conntrack: number;
  early_drops: number;
  conntrack_pass_us: LastMax;
  housekeeping_us: LastMax;
  revoked: number;
  rejected: number;
  icmp_errors: number;
  unreachable6: number;
  neigh_probes: number;
  lan_nd: {
    arp_replies: number; na_sent: number; conflicts: number;
    local_no_route: number; local_queued: number; local_dropped: number;
  };
  wan_nd: { medium: "ppp" | "ip" | "eth"; arp_replies: number; na_sent: number };
  wan_dhcp: { state: string; sent: number; received: number; naks: number; ignored: number; send_failed: number };
  local: {
    udp_dropped: number; udp_unbound: number; echo_replies: number; other_dropped: number;
    tcp: Record<string, number | unknown[]>;
  };
  pool: { free: number; capacity: number; alloc_failures: number };
  heap: {
    used: number; free: number; allocator: string; fragments: number | null; live: number;
    alloc: OpTimes; dealloc: OpTimes; lock_wait: OpTimes;
  };
  cpu: Cpu;
  temp: Temp | null;
  /** Null: no fan controller on this machine. */
  fan: Fan | null;
  disk_health: DiskHealth[];
  /** null: off. */
  connection?: ConnectionQuality | null;
  /** Left out by a router from before it. */
  traffic?: { on: boolean; disk?: boolean; rows: number; hours: number; report_max_us: number };
  memory: Memory | null;
  microcode: { cpu: string; levels: (string | null)[] } | null;
  wan_lease: WanLease | null;
  pppoe: Pppoe | null;
  pppoe_drops: number;
  fragments: { forwarded: number; parked: number; park_drops: number; split: number; split_drops: number };
  /** Forwarder drop reasons (fwd::forwarder::DropReason names) → packets. */
  drop_reasons: Record<string, number>;
  entropy: string;
  mgmt: {
    on_wan: boolean; auth: boolean; password: string; upgrade: boolean; persist: boolean;
    origin_check: boolean;
    refused: { host: number; cross_site: number };
    throttle: { sources: number; throttled: number; hash_busy: number; evicted: number };
  };
  /** Every port name the config may use (wan0, lan0, …), present or not. */
  port_names: string[];
  /** One per port, wan0 first. */
  interfaces: Interface[];
  /** The WAN ingress shaper; null when it is off. */
  ingress: Queue & { charged_bytes: number; failsafe_releases: number } | null;
  /** null when asked with `?leases=0` (statusmerge keeps the last list). */
  dhcp_leases: Lease[] | null;
  networks: Network[];
  wan_ipv6: WanIpv6 | null;
  routes: Route[];
  routes6: { name: string; dst: string; via: string; active: boolean }[];
  rules: Hits[];
  forwards: Hits[];
  redirects: Hits[];
  mdns: MdnsStats[];
  /** UniFi devices seen; null: off, missing: a router from before it. */
  unifi?: { networks: string[];
    /** The daily look for newer firmware; null: off. checked_s null: not every model was answered yet. */
    firmware?: { checked_s: number | null; error: string | null } | null;
    can_adopt?: boolean; ssh?: boolean; devices?: UnifiDevice[]; problems?: UnifiProblem[]; reports: number; announcements: number; waiting: UnifiWaiting[] } | null;
  /** Only with the DNS-SD proxy on. */
  mdns_proxy?: {
    queries: number; answered: number; no_data: number; held: number; mdns_queries: number;
    purged: number; truncated: number; foreign_addresses: number; records: number;
    /** Missing: a router from before 2026-12-29. */
    rate_limited?: number;
  };
  /** Missing while the LAN services are not up. */
  dns?: Dns;
  time: Time;
  wg: Wg | null;
  watchdog: { enabled: boolean; hardware: string | null; hw_secs: number; last_reset_by_watchdog: boolean } | null;
}

/** A UniFi device of ours; empty texts until it has reported since the start. */
export interface UnifiDevice {
  /** Taken over: it still runs the settings of its controller before. */
  foreign?: boolean;
  mac: string; state: "adopting" | "adopted" | "reset" | "leaving"; support?: UnifiSupport;
  /** Its configuration ([[unifi.device]]); none: not configured from here; problem: why it is refused. */
  config?: "none" | "refused" | "waiting" | "sent" | "first" | "lost" | "checking" | "applied" | "failed"; problem?: string | null;
  /** The network that is untagged for it; not the one it is in after a move to a tagged one. */
  base?: string | null;
  /** What a switch reports of its spanning tree; null: it has none. root: a MAC address; priority: the root's, not its own. */
  stp?: { priority: number | null; root: string | null } | null;
  /** Of a switch whose ports can be set; hosts: devices seen on it. */
  ports?: UnifiPort[];
  /** It blinks, to be found. cycling: the port whose power is off for a moment. */
  locating?: boolean; cycling?: number | null;
  /** An access point without a cable; joined: the `bssid` of the mesh link it hangs on. */
  by_radio?: boolean; joined?: string | null;
  /** Of an access point. */
  radios?: UnifiRadio[]; wifis?: UnifiWifi[];
  model: string; version: string; hostname: string; ip: string | null; network: string;
  /** Percent in use; null: not said. memory_mib: how much it has, 0: not said. */
  cpu?: number | null; memory?: number | null; memory_mib?: number;
  uptime_s: number; seen_s: number | null;
  /** The newest firmware for its model; null: not known. support: of the device with it. */
  release?: { version: string; date: string; newer: boolean; support: UnifiSupport } | null;
}
/** Seconds ago; to_s null: now. port 0: the device. a, b: what the text needs (`problemText`). */
export interface UnifiProblem { what: string; device: string; port: number; from_s: number; to_s: number | null; a: number; b: number }
/** What a radio hears (`GET /api/unifi/channels`). measured: [channel, width, percent in use], so long ago; some models only. */
export interface UnifiHeard { mac: string; band: string; measured: [number, number, number][]; measured_s: number;
  heard: { ssid: string; bssid: string; channel: number; width: number; signal: number; age_s: number }[] }
/** How busy a radio's channel was (`GET /api/unifi/air`): [seconds ago, channel, width, in use, by others], averages over an hour from then on, percent. */
export interface UnifiAir { mac: string; band: string; hours: [number, number, number, number, number][] }
/** What the router thinks of a radio's channel, while it may choose one; to: the next one; with: an access point; hours: known of the last day. */
export interface UnifiWhy { mac: string; band: string; why: "mesh" | "set" | "trying" | "few" | "fine" | "shares" | "none" | "next"; to?: number; with?: string; hours?: number }
/** A channel changed by the router; before, after: used by others in the busiest hours of a day, percent. */
export interface UnifiChange { mac: string; band: string; ago_s: number; from: number; to: number; before: number; after: number | null; outcome: "open" | "better" | "undone" | "dropped" }
/** band: ng (2.4 GHz), na (5 GHz), 6e; busy: its channel, by anyone, percent; others: not by it or its clients. */
export interface UnifiRadio { band: string; busy: number; others?: number }
/** One Wi-Fi network on one radio; mesh: for access points that hang on this one by radio. width MHz, power dBm. */
export interface UnifiWifi { ssid: string; band: string; up: boolean; channel: number; width: number; power: number; mesh: boolean; bssid?: string; bps?: UnifiBps; clients: UnifiClient[] }
/** One stay of a client at an access point (`GET /api/unifi/clients`): seconds ago, dBm; on: it is there now;
 * again: how often it connected again; signals: [seconds ago, average over 5 minutes]. */
export interface UnifiStay { ap: string; ssid: string; band: string; from_s: number; to_s: number; on: boolean; again: number;
  signal: number | null; worst: number; signals?: [number, number][] }
/** Its last stay, and how often it changed the access point in the last 24 hours. */
/** A client disconnected by itself, and what came of it (`to`, `to_signal`: where it is then). */
export interface UnifiTry { ago_s: number; from: string; signal: number;
  /** null: never seen at another one. away: kept away from there for 3 minutes. */
  hope: string | null; hoped: number; away?: boolean; outcome: "open" | "better" | "no better" | "same" | "gone"; to: string | null; to_signal: number }
export interface UnifiSeen extends UnifiStay { mac: string; moves: number }
/** What goes through now, [down, up] in bit/s, an average between two reports; down: away from the router. null: not known (yet). */
export type UnifiBps = [number, number] | null;
/** Seconds ago it began, seconds measured, then bit/s down, up: average, highest. */
export type UnifiStep = [number, number, number, number, number, number];
/** A client at a switch's port (`GET /api/unifi/hosts`), by cable; at: the switch; vlan 1: the switch's untagged network. */
export interface UnifiHost { at: string; port: number; mac: string; ip: string; vlan: number; age_s: number }
/** What went through a device (`GET /api/unifi/traffic`): what is known of it, and the steps of one: 5 minutes or an hour each. */
export interface UnifiTraffic { saved: boolean; of: string[]; steps: UnifiStep[] }
/** signal dBm; rate kbit/s: how fast the link to the client could be. */
export interface UnifiClient { mac: string; hostname: string; ip: string; signal: number; rate: number; idle_s: number; bps?: UnifiBps }
export interface UnifiPort { port: number; up: boolean;
  /** By the spanning tree. */
  blocked?: boolean; speed: number; uplink: boolean; hosts: number;
  /** VLANs its devices were heard in within 30 s; 1: the switch's own network. */
  vlans?: number[];
  /** MAC addresses of the devices plugged into it: by LLDP, else UniFi devices heard there. */
  connected?: string[];
  bps?: UnifiBps;
  /** Milliwatts it feeds a device; null: it cannot. */
  poe?: number | null }
/** Can leatos configure it: tried, same family but never tried, or null: only watched. */
export type UnifiSupport = "tested" | "untested" | null;
/** A UniFi device that is not ours (kernel/src/net/unifi.rs); its texts come from the device. */
export interface UnifiWaiting {
  mac: string; support?: UnifiSupport; model: string; version: string; hostname: string; ip: string; network: string;
  /** In factory state. */
  factory: boolean;
  /** It reports to this router. */
  reports: boolean;
  /** One given to take it over with: not tried yet, or it did not fit. */
  key?: "checking" | "wrong" | null;
  seen_s: number;
}
export interface Trial { seq: number; remaining_s: number }
export interface LastMax { last: number; max: number }
export interface OpTimes { count: number; avg_ns: number; max_ns: number }

export interface Cpu {
  interval_s: number;
  /** The newest sample's number (`cpuload` tick); the next poll's `?since=`. */
  seq: number;
  /** The histories (cpu, temp, memory) hold only the samples after this one; null: all kept. */
  since: number | null;
  /** Per core, oldest first: [busy, datapath, service] in permille. */
  cores: [number, number, number][][];
  /** Each core's clock while it works; null: not known (virtual machines). */
  mhz: (number | null)[];
  /** The clock the router can set, MHz (`system.cpu_mhz`); null: not on this machine. */
  clock: { min: number; max: number; set: number } | null;
  tasks: { name: string; core: number; ms: number; max_poll_us: number }[];
  dp_block_max_us: Record<string, number>;
  dp_block_by: Record<string, string>;
  dev_irqs: number[];
}

/** The fan: rpm null while no turn is seen; failed: the controller does not answer, the rest is old. */
export interface Fan { rpm: number | null; percent: number; stopped: boolean; failed: boolean }

/** One address family in a connection problem; worst_us 0: every reply lost. */
export interface ConnectionPing { usual_us: number; worst_us: number; lost: number }
/** A time an internet ping was slow (kernel/src/net/connection_quality.rs); at_s: uptime; v4, v6 null: not affected. */
export interface ConnectionEvent {
  id: number; at_s: number; secs: number; v4: ConnectionPing | null; v6: ConnectionPing | null;
  cause: "cpu" | "queue" | "line-full" | "isp" | "beyond" | "outside" | "wan-down";
}
/** [gateway, internet over IPv4, over IPv6]. */
type Triple<T> = [T | null, T | null, T | null];
/** Connection quality; µs, null: not asked (IPv6: the WAN has none) or not known, -1: lost. */
export interface ConnectionQuality {
  targets: Triple<string>;
  usual_us: Triple<number>;
  current: ConnectionEvent | null;
  /** Newest first. */
  events: ConnectionEvent[];
  history_us: Triple<number>[];
}

/** `GET /api/traffic` (kernel/src/net/traffic.rs): traffic per step and device. */
export interface TrafficReport {
  on: boolean; hours_per_step: number; steps: number;
  /** When step 0 began, seconds since 1970; null: the router has no time yet. */
  start: number | null;
  /** [name, network, MAC address if known]; network "" = devices that share one line. */
  devices: [string, string, (string | null)?][];
  /** [step, index into devices, bytes down, bytes up]. */
  cells: [number, number, number, number][];
}

/** Milli-°C. */
export interface Temp { cpu_mc: number; htc_mc: number | null; history_mc: number[] }

export interface Memory { ram: number; kernel: number; staging: number; heap: number; history_used_kib: number[] }

/** A disk that reports health (docs/disk-health.md §2.4); verdict null: no reading yet. */
export interface DiskHealth {
  name: string;
  desc: string;
  /** The disk the store is on. */
  store: boolean;
  problem: string | null;
  verdict: "passed" | "warning" | "failing" | null;
  findings?: string[];
  read_s_ago?: number;
  temperature_c?: number | null;
  temperature_max_c?: number | null;
  temperature_warn_c?: number | null;
  percentage_used?: number | null;
  used_estimated?: boolean;
  spare_pct?: number | null;
  spare_threshold_pct?: number | null;
  media_errors?: number | null;
  link_errors?: number | null;
  unsafe_shutdowns?: number | null;
  power_cycles?: number | null;
  power_on_hours?: number | null;
  bytes_written?: number | null;
  bytes_read?: number | null;
  written_per_day?: number | null;
  last_self_test?: { result: string; at_hours: number | null } | null;
}

/** The data partition (kernel/src/datapart.rs): in use (used), or what Create / Format would
 * make. One type: the page tests `used` in ways the checker does not narrow without strict mode. */
export interface DataPartition {
  used: boolean;
  disk_mib: number;
  /** The disk's MBR entries; kind as "0x0c", "0xda", … */
  partitions: { n: number; kind: string; from_mib: number; mib: number }[];
  /** The store's areas, with their newest record's size. */
  store: { name: string; slot_bytes: number; used_bytes: number }[];
  // used: true
  partition?: number;
  mib?: number;
  copy?: number;
  generation?: number;
  free_mib?: number;
  areas?: DataArea[];
  // used: false
  note?: string;
  /** What Create would make; null with create_refused saying why. */
  create?: { partition: number; mib: number; from_mib: number; areas: string } | null;
  create_refused?: string | null;
  /** Format could start one again. */
  format?: boolean;
}
export type DataArea =
  | { name: string; kind: "blob"; mib: number; slot_bytes: number; used_bytes: number; a: string; b: string }
  | { name: string; kind: "ring"; mib: number; blocks: number; in_use: number; next_seq: number; newest: unknown };

export interface WanLease {
  addr: string;
  gateway: string | null;
  dns: string[];
  mtu: number;
  /** The link under the address (PPPoE), null for DHCP. */
  via: string | null;
}

export interface Pppoe {
  state: string;
  sessions: number;
  last_error: string | null;
  /** IPv6CP requests seen while IPv6 is off. */
  ipv6cp_offered: number;
  [field: string]: unknown;
}

export interface Queue {
  shaped_kbit: number | null;
  limit_bytes: number;
  sent: number;
  dropped: number;
  aqm_drops: number;
  blue_drops: number;
  overflow_drops: number;
  ecn_marked: number;
  backlog_packets: number;
  delay: { pkts: number; us: number; echo_pkts: number; echo_us: number };
}

export interface Interface {
  name: string;
  model: string;
  mac: string;
  vlan: { id: number; pcp: number } | null;
  link: { up: boolean; mbps: number; full_duplex: boolean } | null;
  addrs: string[];
  /** wan0 only: [rx, tx] kbit/s, oldest first. */
  rate_history_kbit?: [number, number][];
  /** wan0 only: samples written since boot; the next poll's `?rate_since=`. */
  rate_seq?: number;
  /** wan0 only: the history holds only the samples after this one; null: all kept. */
  rate_since?: number | null;
  rx_moderation_us: number | null;
  tx_moderation_us: number | null;
  rx_packets: number;
  rx_bytes: number;
  rx_no_buf: number;
  rx_missed: number;
  tx_packets: number;
  tx_bytes: number;
  qdisc: Queue & { ack_drops: number };
}

export interface Lease {
  network: string;
  mac: string;
  ip: string;
  ipv6: string[];
  hostname: string | null;
  bound: boolean;
  /** Read back from the store at boot, not yet renewed. */
  restored: boolean;
  expires_in_s: number;
}

export interface Network {
  name: string;
  port: string;
  vlan: number;
  ipv4: string;
  ipv6: string | null;
  ipv6_global: string | null;
  ra: { sent: number; solicits: number } | null;
  zone: string;
  dhcp: boolean;
  dhcp_stats: { pool_full: number; offers_reclaimed: number; declines_refused: number } | null;
  mgmt: boolean;
  leases: number;
}

export type WanIpv6 =
  | {
      source: "dhcpv6-pd" | string;
      state: string;
      gateway: string | null;
      router_from: string | null;
      prefix: string | null;
      preferred: number;
      valid: number;
      addr: string | null;
      dns: string[];
    }
  | { source: "static"; addr: string | null; gateway: string; state?: undefined; prefix?: undefined; valid?: undefined };

export interface Route {
  dst: string;
  via: string | null;
  dev: string;
  kind: string;
  /** Set for a configured [[route]]. */
  name: string | null;
  active: boolean;
}

export interface Hits { name: string; hits: number }

export interface MdnsStats {
  network: string;
  received: number; sent: number; filtered: number; duplicate: number; rate_limited: number;
  malformed: number; foreign: number; oversize: number; foreign_addresses: number;
}

export interface Dns {
  /** Where the upstreams came from ("WAN lease", "config", …). */
  source: string;
  upstreams: string[];
  /** DNS over TLS, one per server; null without dns.tls. */
  tls: DotServer[] | null;
  cached: number;
  queries: number;
  local: number;
  hidden: number;
  cache_hits: number;
  forwarded: number;
  merged: number;
  timeouts: number;
  servfails: number;
  rebind_blocked: number;
  prefetches: number;
  prefetch_failed: number;
  stale_answers: number;
  special: number;
  cached_failures: number;
  unpadded: number;
  /** Questions a second server was asked because the first was slow / had failed. */
  hedged: number;
  failovers: number;
  /** Queries copied to another server to compare the speed; changes of the preferred server. */
  copies: number;
  switches: number;
  servers: DnsServer[];
  cache: { live: number; stale: number; expired: number; limit: number; bytes: number; evictions: number; live_evictions: number };
  tcp: { queries: number; accepted: number; open: number; evicted: number } | null;
  upstream_tcp: { retries: number; answers: number; fallbacks: number; connections: number; failures: number; busy: number } | null;
  block: Block | null;
  hosts: { name: string; ip: string; hits: number }[];
}

/** An upstream server as the resolver sees it (docs/dns-upstreams.md), in the order configured. */
export interface DnsServer {
  ip: string;
  /** Asked first now. */
  preferred: boolean;
  /** Skipped for this long yet; null = up. */
  down_ms: number | null;
  rtt_ms: number | null;
  asked: number;
  answered: number;
  /** Times it went down. */
  failures: number;
}

export interface DotServer {
  server: string;
  port: number;
  state: string;
  tls: string | null;
  queries: number;
  answers: number;
  dropped: number;
  connects: number;
  failures: number;
  error: string | null;
}

export interface Block {
  reply: "nxdomain" | "null";
  names: number;
  allow_names: number;
  bytes: number;
  blocked: number;
  /** Of these, for a CNAME target in the answer. */
  blocked_cname: number;
  allowed: number;
  longest_step_us: number;
  longest_fetch_us: number;
  longest_build_us: number;
  build: { ms: number; steps: number } | null;
  stored: string | null;
  /** The config's own list first ("config"), then each [[dns.blocklist]] by URL. */
  sources: BlockSource[];
  by_network: { name: string; blocked: number }[];
}

export interface BlockSource {
  name: string;
  hits: number;
  state?: "waiting" | "fetching" | "loaded" | "not_modified" | "failed" | "stored";
  error?: string | null;
  entries?: number;
  blocks?: number;
  allows?: number;
  ignored?: number;
  lines?: number;
  bytes?: number;
  downloads?: number;
  not_modified?: number;
  failed?: number;
  last_ok_secs_ago?: number | null;
  next_in_secs?: number | null;
}

export interface Time {
  utc: string | null;
  unix_s: number | null;
  servers: string[];
  server: string | null;
  offset_from_boot_ms: number | null;
  delay_ms: number | null;
  stratum: number | null;
  poll_s: number;
  rate_ppm: number | null;
  skipped: number;
  serve: boolean;
  served: number;
  ignored: number;
  /** The RTC is holding the time (no NTP yet). */
  rtc_hold: boolean;
}

export interface Wg {
  on: boolean;
  port: number;
  public_key: string | null;
  address: string | null;
  mtu: number;
  peers: WgPeer[];
  handshakes: number;
  cookies: number;
  /** Dropped: malformed, from outside a peer's allowed IPs, replayed, undecryptable, unknown session. */
  bad: number;
  src: number;
  replay: number;
  decrypt: number;
  unknown: number;
  hs_dropped: number;
  hs_limited: number;
  fragments: number;
  no_peer: number;
  no_key: number;
  no_endpoint: number;
  tunnel_drops: number;
}

export interface WgPeer {
  name: string;
  endpoint: string | null;
  endpoint_name: string | null;
  handshake_s: number | null;
  rx_bytes: number;
  tx_bytes: number;
  session: boolean;
  uplink: boolean;
}
