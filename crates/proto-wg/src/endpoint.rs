//! Which of a host name's addresses a peer's endpoint is.

use core::net::Ipv4Addr;

/// After a lookup: `current` = the address taken from the last one,
/// `connected` = there is a usable session. DNS servers change the order
/// from answer to answer, so while connected the address stays as long as
/// the name still has it. Without a session the one after it is tried (by
/// value, so the order does not matter): the current server may be the one
/// that is down. `None`: the name has no address.
pub fn pick(current: Option<Ipv4Addr>, answers: &[Ipv4Addr], connected: bool) -> Option<Ipv4Addr> {
    let Some(cur) = current else { return answers.first().copied() };
    if connected && answers.contains(&cur) {
        return Some(cur);
    }
    let next = answers.iter().filter(|&&a| a > cur).min();
    next.or_else(|| answers.iter().min()).copied()
}
