//! Name and address of the real host when the agent runs inside a container.
//!
//! A container only sees its own name (its ID) and its own address (172.x). Two optional read-only mounts reveal the
//! host's: `/etc/hostname:/host/hostname:ro` and `/proc/1/net:/host/net:ro`. Without them nothing changes.
use std::net::Ipv4Addr;
use std::path::Path;

/// First line of the mounted hostname file, if it is a plausible name.
pub fn host_name(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let name = text.lines().next()?.trim();
    let ok = !name.is_empty()
        && name.len() <= 253
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    ok.then(|| name.to_owned())
}

/// IPv4 address of the interface that holds the default route.
pub fn host_address(net: &Path) -> Option<String> {
    let route = std::fs::read_to_string(net.join("route")).ok()?;
    let trie = std::fs::read_to_string(net.join("fib_trie")).ok()?;
    primary_address(&route, &trie).map(|a| a.to_string())
}

/// `route` lists the networks per interface but not the interface's own address; `fib_trie` lists the own addresses but
/// not the interfaces. The address wanted is the local one inside a directly connected network of the default interface.
fn primary_address(route: &str, trie: &str) -> Option<Ipv4Addr> {
    struct Route<'a> {
        iface: &'a str,
        dest: u32,
        gateway: u32,
        metric: u32,
        mask: u32,
    }
    // The kernel prints the raw memory of the address in hex, so the byte order is the machine's own.
    let addr = |s: &str| {
        Some(u32::from_be_bytes(
            u32::from_str_radix(s, 16).ok()?.to_ne_bytes(),
        ))
    };
    let routes: Vec<Route> = route
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            Some(Route {
                iface: f.first()?,
                dest: addr(f.get(1)?)?,
                gateway: addr(f.get(2)?)?,
                metric: f.get(6)?.parse().ok()?,
                mask: addr(f.get(7)?)?,
            })
        })
        .collect();
    let default = routes
        .iter()
        .filter(|r| r.dest == 0 && r.mask == 0)
        .min_by_key(|r| r.metric)?;

    let mut last = None;
    let mut own = Vec::new();
    for l in trie.lines().map(str::trim) {
        if let Some(a) = l.strip_prefix("|-- ") {
            last = a.parse::<Ipv4Addr>().ok();
        } else if l == "/32 host LOCAL" {
            own.extend(last);
        }
    }
    routes
        .iter()
        .filter(|r| r.iface == default.iface && r.mask != 0 && r.gateway == 0)
        .find_map(|r| {
            own.iter()
                .find(|a| u32::from(**a) & r.mask == r.dest)
                .copied()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";
    const TRIE: &str = include_str!("../../tests/fixtures/fib_trie.docker-host");

    fn routes(lines: &[&str]) -> String {
        format!("{HEAD}{}\n", lines.join("\n"))
    }

    #[test]
    fn the_address_belongs_to_the_interface_of_the_default_route() {
        let r = routes(&[
            "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0",
            "ens18\t00000000\t010AA8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0",
            "ens18\t000AA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0",
        ]);
        assert_eq!(
            primary_address(&r, TRIE),
            Some(Ipv4Addr::new(192, 168, 10, 20))
        );
    }

    #[test]
    fn the_default_route_with_the_lowest_metric_wins() {
        let r = routes(&[
            "docker0\t00000000\t010011AC\t0003\t0\t0\t600\t00000000\t0\t0\t0",
            "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0",
            "ens18\t00000000\t010AA8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0",
            "ens18\t000AA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0",
        ]);
        assert_eq!(
            primary_address(&r, TRIE),
            Some(Ipv4Addr::new(192, 168, 10, 20))
        );
    }

    #[test]
    fn no_default_route_or_garbage_gives_nothing() {
        let r = routes(&["ens18\t000AA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0"]);
        assert_eq!(primary_address(&r, TRIE), None);
        assert_eq!(primary_address("", TRIE), None);
        assert_eq!(
            primary_address("a\tb\tc\n\0\n", "|-- x\n /32 host LOCAL"),
            None
        );
    }

    #[test]
    fn a_mounted_hostname_is_read_and_checked() {
        let d = std::env::temp_dir().join(format!("pw-agent-{}-hostnet", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("hostname");
        assert_eq!(host_name(&f), None, "no mount");
        std::fs::write(&f, "pve1.lan\n").unwrap();
        assert_eq!(host_name(&f).as_deref(), Some("pve1.lan"));
        std::fs::write(&f, "<b>x</b>\n").unwrap();
        assert_eq!(host_name(&f), None);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
