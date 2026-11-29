use std::collections::HashMap;
use std::path::Path;

use thiserror::Error;

use crate::config::{
    DaemonConfig, DnsConfig, DnsMode, ProfileConfig, ProxyAuthConfig, ProxyChainConfig,
    ProxyChainMember, ProxyChainType, ProxyProtocol, ProxyServerConfig, RuleAction, RuleConfig,
};

#[derive(Debug, Error)]
pub enum PpxError {
    #[error("failed to read .ppx file: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid .ppx XML: {0}")]
    Parse(String),
    #[error("imported profile failed validation: {0}")]
    Validation(#[from] crate::config::ConfigError),
}

#[derive(Debug, Clone)]
pub struct PpxImportReport {
    pub profile: ProfileConfig,
    pub warnings: Vec<String>,
}

/// Imports a Proxifier 3/4 `.ppx` (XML) profile from a file path.
pub fn import_ppx_file(path: impl AsRef<Path>) -> Result<PpxImportReport, PpxError> {
    let content = std::fs::read_to_string(&path)?;
    let default_name = path
        .as_ref()
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Imported PPX")
        .to_string();
    import_ppx_str(&content, Some(&default_name))
}

/// Imports a Proxifier 3/4 `.ppx` (XML) profile from an XML string.
pub fn import_ppx_str(xml: &str, profile_name: Option<&str>) -> Result<PpxImportReport, PpxError> {
    let root = parse_xml_document(xml)?;
    if !root.tag.eq_ignore_ascii_case("ProxifierProfile") {
        return Err(PpxError::Parse(format!(
            "expected root <ProxifierProfile>, found <{}>",
            root.tag
        )));
    }

    let mut warnings = Vec::new();
    let mut dns = DnsConfig::default();

    // 1. Parse <Options><Resolve>...</Resolve></Options>
    if let Some(options) = root.child("Options")
        && let Some(resolve) = options.child("Resolve")
    {
        let auto_mode = resolve
            .child("AutoModeDetection")
            .and_then(|n| n.attr("enabled"))
            .is_some_and(parse_bool);
        let via_proxy = resolve
            .child("ViaProxy")
            .and_then(|n| n.attr("enabled"))
            .is_some_and(parse_bool);
        dns.mode = if auto_mode {
            DnsMode::Auto
        } else if via_proxy {
            DnsMode::Proxy
        } else {
            DnsMode::Local
        };

        if let Some(excl) = resolve.child("ExclusionList") {
            let mut list = Vec::new();
            for item in excl.text.split([';', ',', '\n', '\r']) {
                let t = item.trim();
                if t.is_empty() || t.eq_ignore_ascii_case("%SimpleHostnames%") {
                    continue;
                }
                if t.eq_ignore_ascii_case("%ComputerName%") {
                    warnings.push("Skipped Windows %ComputerName% macro in DNS ExclusionList".into());
                    continue;
                }
                list.push(t.to_string());
            }
            if !list.is_empty() {
                dns.exclusion_list = list;
            }
            dns.exclude_simple_hostnames = excl.text.contains("%SimpleHostnames%");
        }
    }

    // 2. Parse <ProxyList><Proxy id="..." type="...">
    let mut proxies = Vec::new();
    let mut proxy_id_map: HashMap<String, String> = HashMap::new();
    if let Some(proxy_list) = root.child("ProxyList") {
        for pnode in proxy_list.children_named("Proxy") {
            let raw_id = pnode
                .attr("id")
                .ok_or_else(|| PpxError::Parse("Proxy element missing id attribute".into()))?;
            let raw_type = pnode.attr("type").unwrap_or("SOCKS5");
            let protocol = match raw_type.to_ascii_uppercase().as_str() {
                "SOCKS5" => ProxyProtocol::Socks5,
                "SOCKS4" => ProxyProtocol::Socks4,
                "SOCKS4A" => ProxyProtocol::Socks4a,
                "HTTPS" | "HTTP" => ProxyProtocol::HttpConnect,
                other => {
                    warnings.push(format!(
                        "Proxy id={raw_id} uses unsupported type '{other}'; defaulting to SOCKS5"
                    ));
                    ProxyProtocol::Socks5
                }
            };

            let address = pnode
                .child_text("Address")
                .unwrap_or_default()
                .trim()
                .to_string();
            let port: u16 = pnode
                .child_text("Port")
                .and_then(|s| s.trim().parse().ok())
                .ok_or_else(|| {
                    PpxError::Parse(format!("Proxy id={raw_id} has missing or invalid <Port>"))
                })?;

            let label = pnode
                .child_text("Label")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            let mapped_id = make_slug_id("proxy", raw_id, label.as_deref(), &proxy_id_map);
            proxy_id_map.insert(raw_id.to_string(), mapped_id.clone());

            let auth = if let Some(auth_node) = pnode.child("Authentication")
                && auth_node.attr("enabled").is_none_or(parse_bool)
            {
                let username = auth_node
                    .child_text("Username")
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let password = auth_node
                    .child_text("Password")
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                if password.starts_with("AAA") && password.len() > 24 {
                    warnings.push(format!(
                        "Proxy '{mapped_id}' appears to contain an encrypted Proxifier password; please update it via credential store or TOML"
                    ));
                }
                if !username.is_empty() || !password.is_empty() {
                    Some(ProxyAuthConfig {
                        username,
                        password,
                        credential_ref: None,
                    })
                } else {
                    None
                }
            } else {
                None
            };

            proxies.push(ProxyServerConfig {
                id: mapped_id,
                protocol,
                address,
                port,
                auth,
                label,
                interface: None,
            });
        }
    }

    // 3. Parse <ChainList><Chain id="..." type="...">
    let mut chains = Vec::new();
    let mut chain_id_map: HashMap<String, String> = HashMap::new();
    if let Some(chain_list) = root.child("ChainList") {
        for cnode in chain_list.children_named("Chain") {
            let raw_id = cnode
                .attr("id")
                .ok_or_else(|| PpxError::Parse("Chain element missing id attribute".into()))?;
            let raw_type = cnode.attr("type").unwrap_or("simple");
            let chain_type = match raw_type.to_ascii_lowercase().as_str() {
                "simple" => ProxyChainType::Simple,
                "redundancy" => ProxyChainType::Redundancy,
                "load_balancing" | "loadbalancing" => ProxyChainType::LoadBalancing,
                other => {
                    warnings.push(format!(
                        "Chain id={raw_id} has unknown type '{other}'; defaulting to Simple"
                    ));
                    ProxyChainType::Simple
                }
            };

            let label = cnode
                .child_text("Name")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            let mapped_id = make_slug_id("chain", raw_id, label.as_deref(), &chain_id_map);
            chain_id_map.insert(raw_id.to_string(), mapped_id.clone());

            let mut members = Vec::new();
            for mnode in cnode.children_named("Proxy") {
                let enabled = mnode.attr("enabled").is_none_or(parse_bool);
                let ref_raw = mnode.text.trim();
                if let Some(pid) = proxy_id_map.get(ref_raw) {
                    members.push(ProxyChainMember {
                        proxy_id: pid.clone(),
                        enabled,
                        weight: 1,
                    });
                } else {
                    warnings.push(format!(
                        "Chain '{mapped_id}' references unknown proxy id '{ref_raw}'; skipped"
                    ));
                }
            }

            if members.is_empty() {
                warnings.push(format!("Chain '{mapped_id}' has no valid members; skipped"));
                continue;
            }

            let connect_timeout_secs = cnode
                .child_text("RedundancyTimeout")
                .and_then(|s| s.trim().parse::<u64>().ok());
            let fallback_direct = cnode
                .child_text("RedundancyTryDirect")
                .is_some_and(|s| parse_bool(s.trim()));
            let recheck_interval_secs = cnode
                .child("RedundancyRecheck")
                .and_then(|n| {
                    if n.attr("enabled").is_some_and(|v| !parse_bool(v)) {
                        Some(0)
                    } else {
                        n.text.trim().parse::<u64>().ok()
                    }
                })
                .unwrap_or(30);

            chains.push(ProxyChainConfig {
                id: mapped_id,
                label,
                chain_type,
                members,
                connect_timeout_secs,
                recheck_interval_secs,
                fallback_direct,
            });
        }
    }

    // 4. Parse <RuleList><Rule enabled="...">
    let mut rules = Vec::new();
    let mut default_action = RuleAction::Direct;
    if let Some(rule_list) = root.child("RuleList") {
        for rnode in rule_list.children_named("Rule") {
            let enabled = rnode.attr("enabled").is_none_or(parse_bool);
            let name = rnode
                .child_text("Name")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Unnamed Rule".into());

            let applications = rnode
                .child_text("Applications")
                .map(|s| {
                    split_ppx_list(s)
                        .into_iter()
                        .map(|app| normalize_ppx_app(&app))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let target_hosts = rnode
                .child_text("Targets")
                .map(split_ppx_list)
                .unwrap_or_default();
            let target_ports = rnode
                .child_text("Ports")
                .map(split_ppx_list)
                .unwrap_or_default();

            let action_node = rnode.child("Action");
            let action = match action_node {
                Some(an) => {
                    let atype = an.attr("type").unwrap_or("Direct");
                    match atype.to_ascii_lowercase().as_str() {
                        "direct" => RuleAction::Direct,
                        "block" => RuleAction::Block,
                        "proxy" => {
                            let raw_pid = an.text.trim();
                            if let Some(pid) = proxy_id_map.get(raw_pid) {
                                RuleAction::Proxy {
                                    proxy_id: pid.clone(),
                                }
                            } else {
                                warnings.push(format!(
                                    "Rule '{name}' references unknown proxy id '{raw_pid}'; converted to Direct"
                                ));
                                RuleAction::Direct
                            }
                        }
                        "chain" => {
                            let raw_cid = an.text.trim();
                            if let Some(cid) = chain_id_map.get(raw_cid) {
                                RuleAction::Chain {
                                    chain_id: cid.clone(),
                                }
                            } else {
                                warnings.push(format!(
                                    "Rule '{name}' references unknown chain id '{raw_cid}'; converted to Direct"
                                ));
                                RuleAction::Direct
                            }
                        }
                        other => {
                            warnings.push(format!(
                                "Rule '{name}' has unsupported action '{other}'; converted to Direct"
                            ));
                            RuleAction::Direct
                        }
                    }
                }
                None => RuleAction::Direct,
            };

            let is_default_rule = name.eq_ignore_ascii_case("Default")
                && applications.is_empty()
                && target_hosts.is_empty()
                && target_ports.is_empty();

            if is_default_rule {
                default_action = action;
            } else {
                rules.push(RuleConfig {
                    name,
                    enabled,
                    applications,
                    target_hosts,
                    target_ports,
                    protocols: Vec::new(),
                    uids: Vec::new(),
                    cgroups: Vec::new(),
                    container_ids: Vec::new(),
                    interface: None,
                    interface_unavailable: Default::default(),
                    action,
                });
            }
        }
    }

    let profile = ProfileConfig {
        name: profile_name.unwrap_or("Imported Proxifier Profile").to_string(),
        daemon: DaemonConfig::default(),
        dns,
        proxies,
        chains,
        rules,
        default_action,
    };
    profile.validate()?;

    Ok(PpxImportReport { profile, warnings })
}

fn parse_bool(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "on"
    )
}

fn split_ppx_list(raw: &str) -> Vec<String> {
    raw.split([';', '\n', '\r'])
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("Any"))
        .map(str::to_string)
        .collect()
}

/// Normalizes Windows `.exe` filenames from `.ppx` profiles for Linux (e.g. `curl.exe` -> `curl`)
/// while preserving Linux paths and wildcards.
fn normalize_ppx_app(app: &str) -> String {
    let trimmed = app.trim().trim_matches('"');
    let no_win_dir = trimmed
        .rsplit('\\')
        .next()
        .unwrap_or(trimmed);
    if let Some(stem) = no_win_dir.strip_suffix(".exe") {
        stem.to_string()
    } else if let Some(stem) = no_win_dir.strip_suffix(".EXE") {
        stem.to_string()
    } else {
        no_win_dir.to_string()
    }
}

fn make_slug_id(
    prefix: &str,
    raw_id: &str,
    label: Option<&str>,
    existing: &HashMap<String, String>,
) -> String {
    let candidate = if let Some(lbl) = label {
        let slug: String = lbl
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let compact = slug
            .split('-')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("-");
        if compact.is_empty() {
            format!("{prefix}-{raw_id}")
        } else {
            compact
        }
    } else {
        format!("{prefix}-{raw_id}")
    };

    if !existing.values().any(|v| v == &candidate) {
        candidate
    } else {
        format!("{candidate}-{raw_id}")
    }
}

// ============================================================================
// Lightweight zero-dependency XML DOM parser tailored for Proxifier `.ppx`
// ============================================================================

#[derive(Debug, Clone)]
struct XmlNode {
    tag: String,
    attrs: HashMap<String, String>,
    text: String,
    children: Vec<XmlNode>,
}

impl XmlNode {
    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs.get(key).map(String::as_str)
    }

    fn child(&self, name: &str) -> Option<&XmlNode> {
        self.children
            .iter()
            .find(|c| c.tag.eq_ignore_ascii_case(name))
    }

    fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a XmlNode> {
        self.children
            .iter()
            .filter(move |c| c.tag.eq_ignore_ascii_case(name))
    }

    fn child_text(&self, name: &str) -> Option<&str> {
        self.child(name).map(|n| n.text.as_str())
    }
}

fn parse_xml_document(input: &str) -> Result<XmlNode, PpxError> {
    let mut pos = 0usize;
    let bytes = input.as_bytes();
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut root: Option<XmlNode> = None;

    while pos < bytes.len() {
        let Some(lt_rel) = input[pos..].find('<') else {
            // Trailing text
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&unescape_xml(&input[pos..]));
            }
            break;
        };

        if lt_rel > 0 {
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&unescape_xml(&input[pos..pos + lt_rel]));
            }
            pos += lt_rel;
        }

        // Now input[pos..] starts with '<'
        if input[pos..].starts_with("<!--") {
            let Some(end) = input[pos + 4..].find("-->") else {
                return Err(PpxError::Parse("unterminated XML comment".into()));
            };
            pos += 4 + end + 3;
            continue;
        }
        if input[pos..].starts_with("<?") {
            let Some(end) = input[pos + 2..].find("?>") else {
                return Err(PpxError::Parse(
                    "unterminated XML processing instruction".into(),
                ));
            };
            pos += 2 + end + 2;
            continue;
        }
        if input[pos..].starts_with("<![CDATA[") {
            let Some(end) = input[pos + 9..].find("]]>") else {
                return Err(PpxError::Parse("unterminated CDATA section".into()));
            };
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&input[pos + 9..pos + 9 + end]);
            }
            pos += 9 + end + 3;
            continue;
        }

        let Some(gt_rel) = input[pos + 1..].find('>') else {
            return Err(PpxError::Parse("unterminated XML tag".into()));
        };
        let inner = input[pos + 1..pos + 1 + gt_rel].trim();
        pos += 1 + gt_rel + 1;

        if let Some(close_name) = inner.strip_prefix('/') {
            let close_tag = close_name.trim();
            let node = stack.pop().ok_or_else(|| {
                PpxError::Parse(format!("unexpected closing tag </{close_tag}>"))
            })?;
            if !node.tag.eq_ignore_ascii_case(close_tag) {
                return Err(PpxError::Parse(format!(
                    "mismatched closing tag </{close_tag}> for <{}>",
                    node.tag
                )));
            }
            if let Some(parent) = stack.last_mut() {
                parent.children.push(node);
            } else {
                root = Some(node);
            }
        } else {
            let self_closing = inner.ends_with('/');
            let header = inner.trim_end_matches('/').trim();
            let (tag, attrs) = parse_tag_and_attrs(header)?;
            let node = XmlNode {
                tag,
                attrs,
                text: String::new(),
                children: Vec::new(),
            };
            if self_closing {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else {
                    root = Some(node);
                }
            } else {
                stack.push(node);
            }
        }
    }

    if !stack.is_empty() {
        return Err(PpxError::Parse(format!(
            "unclosed XML tag <{}>",
            stack.last().unwrap().tag
        )));
    }
    root.ok_or_else(|| PpxError::Parse("empty XML document".into()))
}

fn parse_tag_and_attrs(header: &str) -> Result<(String, HashMap<String, String>), PpxError> {
    let mut chars = header.char_indices().peekable();
    let tag_end = header
        .find(char::is_whitespace)
        .unwrap_or(header.len());
    let tag = header[..tag_end].to_string();
    if tag.is_empty() {
        return Err(PpxError::Parse("empty XML tag name".into()));
    }

    let mut attrs = HashMap::new();
    let rest = &header[tag_end..];
    let mut i = 0usize;
    let b = rest.as_bytes();
    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let key_start = i;
        while i < b.len() && b[i] != b'=' && !b[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = rest[key_start..i].trim().to_string();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() || b[i] != b'=' {
            continue;
        }
        i += 1; // skip '='
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let quote = b[i];
        if quote == b'"' || quote == b'\'' {
            i += 1;
            let val_start = i;
            while i < b.len() && b[i] != quote {
                i += 1;
            }
            let val = unescape_xml(&rest[val_start..i]);
            if i < b.len() {
                i += 1;
            }
            attrs.insert(key, val);
        } else {
            let val_start = i;
            while i < b.len() && !b[i].is_ascii_whitespace() {
                i += 1;
            }
            attrs.insert(key, unescape_xml(&rest[val_start..i]));
        }
    }
    let _ = chars.next();
    Ok((tag, attrs))
}

fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_proxifier_4_ppx_profile() {
        let ppx = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<ProxifierProfile version="102" platform="Windows" product_id="0" product_minver="400">
  <Options>
    <Resolve>
      <AutoModeDetection enabled="false" />
      <ViaProxy enabled="true" />
      <ExclusionList>%ComputerName%; localhost; *.local; %SimpleHostnames%</ExclusionList>
    </Resolve>
  </Options>
  <ProxyList>
    <Proxy id="100" type="SOCKS5">
      <Address>127.0.0.1</Address>
      <Port>1080</Port>
      <Label>Local SOCKS5</Label>
      <Authentication enabled="true">
        <Username>alice</Username>
        <Password>secret</Password>
      </Authentication>
    </Proxy>
    <Proxy id="101" type="HTTPS">
      <Address>10.0.0.2</Address>
      <Port>8080</Port>
      <Label>Corp HTTP</Label>
    </Proxy>
  </ProxyList>
  <ChainList>
    <Chain id="200" type="redundancy">
      <Name>Main Failover</Name>
      <Proxy enabled="true">100</Proxy>
      <Proxy enabled="true">101</Proxy>
      <RedundancyTimeout>7</RedundancyTimeout>
      <RedundancyTryDirect>true</RedundancyTryDirect>
      <RedundancyRecheck enabled="true">45</RedundancyRecheck>
    </Chain>
  </ChainList>
  <RuleList>
    <Rule enabled="true">
      <Name>Localhost</Name>
      <Targets>localhost; 127.0.0.1</Targets>
      <Action type="Direct" />
    </Rule>
    <Rule enabled="true">
      <Name>Dev Tools</Name>
      <Applications>curl.exe; C:\Tools\git.exe; firefox</Applications>
      <Targets>*.github.com; api.example.com</Targets>
      <Ports>80; 443</Ports>
      <Action type="Chain">200</Action>
    </Rule>
    <Rule enabled="true">
      <Name>Default</Name>
      <Action type="Proxy">100</Action>
    </Rule>
  </RuleList>
</ProxifierProfile>
"#;

        let report = import_ppx_str(ppx, Some("Imported Work")).unwrap();
        let prof = &report.profile;
        assert_eq!(prof.name, "Imported Work");
        assert_eq!(prof.dns.mode, DnsMode::Proxy);
        assert!(prof.dns.exclude_simple_hostnames);
        assert_eq!(prof.dns.exclusion_list, vec!["localhost", "*.local"]);

        assert_eq!(prof.proxies.len(), 2);
        assert_eq!(prof.proxies[0].id, "local-socks5");
        assert_eq!(prof.proxies[0].protocol, ProxyProtocol::Socks5);
        assert_eq!(prof.proxies[0].auth.as_ref().unwrap().username, "alice");
        assert_eq!(prof.proxies[1].id, "corp-http");
        assert_eq!(prof.proxies[1].protocol, ProxyProtocol::HttpConnect);

        assert_eq!(prof.chains.len(), 1);
        assert_eq!(prof.chains[0].id, "main-failover");
        assert_eq!(prof.chains[0].chain_type, ProxyChainType::Redundancy);
        assert_eq!(prof.chains[0].connect_timeout_secs, Some(7));
        assert!(prof.chains[0].fallback_direct);
        assert_eq!(prof.chains[0].recheck_interval_secs, 45);

        assert_eq!(prof.rules.len(), 2);
        assert_eq!(prof.rules[1].applications, vec!["curl", "git", "firefox"]);
        assert_eq!(
            prof.rules[1].action,
            RuleAction::Chain {
                chain_id: "main-failover".into()
            }
        );
        assert_eq!(
            prof.default_action,
            RuleAction::Proxy {
                proxy_id: "local-socks5".into()
            }
        );
    }
}
