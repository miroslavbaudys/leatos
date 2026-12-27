// The config as GET /api/config.json gives it and POST /api/config takes it: crates/config's
// schema v2 (src/lib.rs, docs/config-v2.md) through serde_json. Field names are the TOML names
// (`network`, `zone`, `firewall.rule`, …). Optional everywhere: the router leaves out fields
// that hold their default, and the page edits a working copy. Addresses, prefixes, MACs, keys
// and port ranges are strings as in the TOML ("10.10.0.1/24", "8000-8100").

export interface Config {
  version?: number;
  wan?: Wan;
  /** The first is the main network (the boot argument lan= applies to it; cannot be removed). */
  network?: Network[];
  zone?: Zone[];
  firewall?: Firewall;
  route?: Route[];
  dns?: Dns;
  mdns?: Mdns;
  wireguard?: Wireguard;
  ipv6?: Ipv6;
  shaping?: Shaping;
  /** Per physical port by name (`[port.lan0]`). */
  port?: Record<string, Port>;
  mgmt?: Mgmt;
  time?: Time;
  /** Left out while it holds the defaults (off, Cloudflare's addresses). */
  connection_quality?: { enabled?: boolean; target?: string; target6?: string };
  /** Left out while it holds the defaults (off, 30 days, every network). */
  traffic?: { enabled?: boolean; keep_days?: number; exclude?: string[] };
  /** Left out while off. */
  unifi?: { enabled?: boolean; ssh_password?: string; device?: UnifiDeviceCfg[];
    /** Two letters; decides channels and power. */
    country?: string; wifi?: UnifiWifiCfg[]; mesh?: { ssid: string; password?: string };
    /** 0: a day, in memory only; left out: 30. */
    history_days?: number;
    /** dBm; left out: off. */
    reconnect_below?: number;
    /** Left out: off. */
    choose_channels?: "automatic" | "all";
    /** Left out: true. */
    firmware_check?: boolean };
  /** cpu_mhz 0 or left out: the board's full rate; fan_percent: by temperature. */
  system?: { cpu_mhz?: number; fan_percent?: number };
}

/** A UniFi switch configured from here; ports left out hold the defaults. */
export interface UnifiDeviceCfg { mac: string; name?: string;
  /** The network of its own address; left out: the untagged one. */
  management?: string;
  /** Configure it though its model was never tried. */
  untested?: boolean; mesh_parent?: boolean; mesh_connect?: boolean;
  /** Wi-Fi clients an access point does not take. */
  /** Left out: on. */
  leds?: boolean; spanning_tree?: boolean;
  /** A multiple of 4096; left out: 32768. */
  spanning_tree_priority?: number;
  refuse?: string[]; port?: UnifiPortCfg[];
  /** Of an access point; a band left out is automatic. */
  radio?: UnifiRadioCfg[] }
export type WifiBand = "2.4" | "5";
export interface UnifiRadioCfg { band: WifiBand; channel?: number; width?: number; power?: "low" | "medium" | "high" }
/** A Wi-Fi network; network left out: the access point's untagged one; bands, devices left out: all. */
export interface UnifiWifiCfg { ssid: string; enabled?: boolean;
  /** A secret: never sent by the router; left out = keep the stored one, by the name. */
  password?: string;
  network?: string; bands?: WifiBand[]; devices?: string[]; hidden?: boolean; isolated?: boolean; iot?: boolean }
/** network left out: the switch's untagged one; tagged left out: all others. */
export interface UnifiPortCfg { port: number; name?: string; enabled?: boolean; network?: string; tagged?: string[];
  /** false: feeds no device; only on a port with PoE. */
  poe?: boolean }

export interface Wan {
  port?: string;
  vlan?: number;
  vlan_pcp?: number;
  mode?: "dhcp" | "pppoe" | "static";
  pppoe?: {
    username?: string;
    /** A secret: never sent by the router; left out = keep the stored one. */
    password?: string;
    service?: string;
    ac_name?: string;
    mtu?: number;
    lcp_echo_interval?: number;
    lcp_echo_failure?: number;
  };
  static?: { ipv4: string; gateway: string; dns?: string[] };
}

export interface Network {
  name: string;
  ports?: string[];
  vlan?: number;
  ipv4?: string;
  ipv6?: boolean;
  zone?: string;
  domain?: string;
  dhcp?: Dhcp;
}

export interface Dhcp {
  enabled?: boolean;
  range?: [string, string];
  lease_secs?: number;
  static?: StaticLease[];
}

export interface StaticLease { mac: string; ip: string; hostname?: string }

export type Service = "dhcp" | "dns" | "ntp" | "ping" | "mgmt" | "mdns" | "unifi";
export type Proto = "tcp" | "udp" | "tcp+udp" | "icmp" | "any";
export type Action = "accept" | "drop" | "reject";

export interface Zone {
  name: string;
  input?: Action;
  allow?: Service[];
  forward_to?: string[];
}

export interface Firewall {
  rule?: Rule[];
  forward?: Forward[];
  redirect?: Redirect[];
  /** Seconds, per conntrack state. */
  timeouts?: Record<string, number>;
}

export interface Rule {
  name: string;
  enabled?: boolean;
  from: string;
  to: string;
  proto?: Proto;
  src?: string;
  dst?: string;
  dst_iid?: string;
  dst_port?: number | string;
  action: Action;
}

export interface Forward {
  name: string;
  enabled?: boolean;
  proto?: Proto;
  wan_port: number | string;
  /** "ip" or "ip:port". */
  to: string;
  src?: string;
  hairpin?: boolean;
}

export interface Redirect {
  name: string;
  enabled?: boolean;
  from: string;
  proto?: Proto;
  dst_port: number | string;
  /** "router", "ip" or "ip:port". */
  to: string;
}

export interface Route {
  name: string;
  enabled?: boolean;
  dst: string;
  via: string;
}

export interface Mdns { reflect?: MdnsReflect[]; proxy?: MdnsProxy[] }

export interface MdnsReflect {
  name: string;
  enabled?: boolean;
  from: string;
  to: string[];
  services: string[];
}

export interface MdnsProxy extends MdnsReflect { domain?: string }

export interface Dns {
  cache_entries?: number;
  rebind_protection?: boolean;
  prefetch?: boolean;
  stale_secs?: number;
  strict_order?: boolean;
  domain?: string;
  views?: "all" | "firewall";
  host?: DnsHost[];
  upstreams?: string[];
  tls?: boolean;
  tls_ca?: string;
  block?: DnsBlock;
  blocklist?: DnsBlocklist[];
}

export interface DnsHost { name: string; ip: string; networks?: string[] }
export interface DnsBlock { reply?: "null" | "nxdomain"; refresh_hours?: number; allow?: string[]; deny?: string[] }
export interface DnsBlocklist { url: string; networks?: string[] }

export interface Wireguard {
  listen_port?: number;
  /** A secret: never sent by the router; empty = generate one. */
  private_key?: string;
  address?: string;
  address6?: string;
  zone?: string;
  mtu?: number;
  peer?: WgPeer[];
}

export interface WgPeer {
  name: string;
  public_key: string;
  preshared_key?: string;
  allowed_ips?: string[];
  endpoint?: string;
  keepalive?: number;
  zone?: string;
  address?: string;
  uplink?: boolean;
  uplink_networks?: string[];
}

export interface Ipv6 { enabled?: boolean; ula_prefix?: string; dhcpv6_pd?: boolean; prefix_hint?: number }

export interface Shaping {
  up_kbit?: number;
  down_kbit?: number;
  overhead?: number;
  ecn_up?: boolean;
  ecn_down?: boolean;
  qdisc?: "cake" | "fq_codel" | "codel";
  isolation?: "triple-isolate" | "dual-srchost" | "dual-dsthost" | "flows";
  queue_ms?: number;
  ack_filter?: boolean;
}

export interface Port { rx_moderation_us?: number; tx_moderation_us?: number; mac?: string }

export interface Mgmt {
  on_wan?: boolean;
  password_hash?: string;
  /** A new password in clear: the router hashes it on save. */
  password?: string;
}

export interface Time { ntp_servers?: string[]; serve?: boolean }
