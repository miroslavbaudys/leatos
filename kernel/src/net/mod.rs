//! Networking: packet buffers, network interfaces, the router's own IP
//! stack for local services (`local` for UDP / ICMP, `proto_tcp` for TCP).

pub mod backup;
pub mod datapath;
pub mod device;
pub mod dns_tcp;
pub mod dns_up_tcp;
pub mod blocklist;
pub mod dot;
pub mod groups;
pub mod https;
pub mod connection_quality;
pub mod traffic;
pub mod unifi;
pub mod unifi_firmware;
pub mod local;
pub mod mdns;
pub mod mgmt;
pub mod ntp;
pub mod packet;
pub mod pppoe;
pub mod qga;
pub mod services;
pub mod shared;
pub mod stack;
pub mod svc;
pub mod wan4;
pub mod wan6;
pub mod wg;
