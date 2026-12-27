//! Destinations the agent may dial. The edge asks for the target of each
//! connection, so without this a compromised edge could reach anything the
//! agent can.

/// `host:port` entries, `host:*` for every port of a host, or `*` alone to
/// allow anything.
#[derive(Debug, Clone)]
pub struct AllowedTargets {
    entries: Vec<(String, Option<u16>)>,
    any: bool,
}

impl AllowedTargets {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut entries = Vec::new();
        let mut any = false;
        for item in spec
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
        {
            if item == "*" {
                any = true;
                continue;
            }
            let invalid = || format!("invalid target {item:?}: use host:port, host:* or *");
            let (host, port) = item.rsplit_once(':').ok_or_else(invalid)?;
            nexo_proto::validate_host(host).map_err(|_| invalid())?;
            let port = match port {
                "*" => None,
                port => Some(
                    port.parse::<u16>()
                        .ok()
                        .filter(|port| *port != 0)
                        .ok_or_else(invalid)?,
                ),
            };
            entries.push((host.to_ascii_lowercase(), port));
        }
        if entries.is_empty() && !any {
            return Err("no targets listed".to_string());
        }
        Ok(Self { entries, any })
    }

    pub fn allows(&self, host: &str, port: u16) -> bool {
        self.any
            || self.entries.iter().any(|(allowed, allowed_port)| {
                allowed.eq_ignore_ascii_case(host) && allowed_port.is_none_or(|value| value == port)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_only_listed_targets() {
        let targets = AllowedTargets::parse("router:8883, Web:*").unwrap();
        assert!(targets.allows("router", 8883));
        assert!(targets.allows("web", 80));
        assert!(!targets.allows("router", 22));
        assert!(!targets.allows("10.0.0.1", 8883));
        assert!(AllowedTargets::parse("*").unwrap().allows("anything", 1));
    }

    #[test]
    fn rejects_empty_or_malformed_lists() {
        for spec in ["", " , ", "router", "router:0", "router:x", ":80", "a b:80"] {
            assert!(AllowedTargets::parse(spec).is_err(), "{spec:?}");
        }
    }
}
