//! `notes-identity v1` trust-root file. The digest is over the parsed content, not the raw text.

use crate::hash::{decode_hex32, hex, CanonicalHasher, Hash};

pub const MANIFEST_VERSION: &str = "notes-identity v1";

#[derive(Clone, Debug)]
pub struct Manifest {
    pub actors: Vec<(String, [u8; 32])>,
    pub vouchers: Vec<(String, String, String)>,
    pub epoch: u64,
    pub revoked: Vec<(String, [u8; 32], u64)>,
    pub nodes: Vec<(u64, String)>,
    /// `(agent, from epoch, sponsor)`, sorted.
    pub sponsors: Vec<(String, u64, String)>,
}

impl Manifest {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut lines = text.lines().enumerate().map(|(i, l)| (i + 1, l.trim()));
        let version = lines
            .by_ref()
            .find(|(_, l)| !l.is_empty() && !l.starts_with('#'))
            .ok_or_else(|| "manifest: empty (no version line)".to_string())?;
        if version.1 != MANIFEST_VERSION {
            return Err(format!(
                "manifest line {}: unsupported version {:?}",
                version.0, version.1
            ));
        }
        let mut actors: Vec<(String, [u8; 32])> = Vec::new();
        let mut vouchers = Vec::new();
        let mut epoch: Option<u64> = None;
        let mut revoked: Vec<(String, [u8; 32], u64, usize)> = Vec::new();
        let mut nodes: Vec<(u64, String, usize)> = Vec::new();
        let mut agent_lines: Vec<(String, String, u64, usize)> = Vec::new();
        for (n, line) in lines {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let tokens: Vec<&str> = line.split_whitespace().collect();
            match tokens.as_slice() {
                ["actor", aid, pk_hex] => {
                    if !valid_aid(aid) {
                        return Err(format!("manifest line {n}: malformed aid {aid:?}"));
                    }
                    let pk = decode_hex32(pk_hex)
                        .ok_or_else(|| format!("manifest line {n}: pubkey must be 64 hex chars"))?;
                    if actors.iter().any(|(a, _)| a == aid) {
                        return Err(format!("manifest line {n}: duplicate actor {aid:?}"));
                    }
                    if actors.iter().any(|(_, p)| p == &pk) {
                        return Err(format!(
                            "manifest line {n}: pubkey already bound to another actor"
                        ));
                    }
                    actors.push((aid.to_string(), pk));
                }
                ["voucher", from, to, tier] => {
                    if tier_rank(tier).is_none() {
                        return Err(format!("manifest line {n}: unexpressible tier {tier:?}"));
                    }
                    vouchers.push((from.to_string(), to.to_string(), tier.to_string()));
                }
                ["epoch", n_str] => {
                    let e = parse_positive(n_str)
                        .ok_or_else(|| format!("manifest line {n}: epoch must be a positive integer"))?;
                    if epoch.replace(e).is_some() {
                        return Err(format!("manifest line {n}: duplicate epoch line"));
                    }
                }
                ["node", id_str, aid] => {
                    let id = parse_positive(id_str)
                        .ok_or_else(|| format!("manifest line {n}: node id must be a positive integer"))?;
                    if nodes.iter().any(|(i, a, _)| *i == id || a == aid) {
                        return Err(format!("manifest line {n}: node {id} or actor {aid:?} is bound twice"));
                    }
                    nodes.push((id, aid.to_string(), n));
                }
                ["revoke", aid, pk_hex, e_str] => {
                    let pk = decode_hex32(pk_hex)
                        .ok_or_else(|| format!("manifest line {n}: pubkey must be 64 hex chars"))?;
                    let e = parse_positive(e_str)
                        .ok_or_else(|| format!("manifest line {n}: revoke epoch must be a positive integer"))?;
                    revoked.push((aid.to_string(), pk, e, n));
                }
                ["agent", aid, "sponsor", sponsor] => {
                    agent_lines.push((aid.to_string(), sponsor.to_string(), 1, n));
                }
                ["agent", aid, "sponsor", sponsor, "from", e_str] => {
                    let e = parse_positive(e_str).ok_or_else(|| {
                        format!("manifest line {n}: sponsor epoch must be a positive integer")
                    })?;
                    agent_lines.push((aid.to_string(), sponsor.to_string(), e, n));
                }
                _ => return Err(format!("manifest line {n}: unknown line {line:?}")),
            }
        }
        if actors.is_empty() {
            return Err("manifest: no actor lines".into());
        }
        for (from, to, _) in &vouchers {
            for end in [from, to] {
                if !actors.iter().any(|(a, _)| a == end) {
                    return Err(format!("manifest: voucher references undeclared actor {end:?}"));
                }
            }
        }
        let epoch = epoch.unwrap_or(1);
        let mut seen = std::collections::BTreeSet::new();
        for (aid, pk, e, n) in &revoked {
            if !actors.iter().any(|(a, p)| a == aid && p == pk) {
                return Err(format!(
                    "manifest line {n}: revoke names {aid:?} with a key that is not its actor line"
                ));
            }
            if !(2..=epoch).contains(e) {
                return Err(format!(
                    "manifest line {n}: revoke epoch {e} must be in 2..={epoch}"
                ));
            }
            if !seen.insert(aid.clone()) {
                return Err(format!("manifest line {n}: {aid:?} is revoked twice"));
            }
        }
        if revoked.iter().any(|(a, ..)| a == &actors[0].0) {
            return Err("manifest: the deployment root cannot be revoked".into());
        }
        for (id, aid, n) in &nodes {
            if !actors.iter().any(|(a, _)| a == aid) {
                return Err(format!("manifest line {n}: node {id} names undeclared {aid:?}"));
            }
            if &actors[0].0 == aid {
                return Err(format!("manifest line {n}: node {id} cannot be the root"));
            }
            if vouchers.iter().any(|(from, to, _)| from == aid || to == aid) {
                return Err(format!("manifest line {n}: node actor {aid:?} appears in a voucher"));
            }
        }
        let revoked = revoked.into_iter().map(|(a, p, e, _)| (a, p, e)).collect();
        let mut nodes: Vec<(u64, String)> = nodes.into_iter().map(|(i, a, _)| (i, a)).collect();
        nodes.sort();
        let sponsors = sponsor_table(&actors, &vouchers, &nodes, epoch, agent_lines)?;
        Ok(Self {
            actors,
            vouchers,
            epoch,
            revoked,
            nodes,
            sponsors,
        })
    }

    pub fn digest(&self) -> Hash {
        let mut h = CanonicalHasher::new("identity-manifest");
        h.u64(self.actors.len() as u64);
        for (aid, pk) in &self.actors {
            h.str(aid);
            h.bytes(pk);
        }
        h.u64(self.vouchers.len() as u64);
        for (from, to, tier) in &self.vouchers {
            h.str(from);
            h.str(to);
            h.str(tier);
        }
        if !self.nodes.is_empty() {
            h.str("nodes").u64(self.nodes.len() as u64);
            for (id, aid) in &self.nodes {
                h.u64(*id).str(aid);
            }
        }
        if self.epoch != 1 || !self.revoked.is_empty() {
            h.str("epoch").u64(self.epoch).u64(self.revoked.len() as u64);
            for (aid, pk, e) in &self.revoked {
                h.str(aid).bytes(pk).u64(*e);
            }
        }
        if !self.sponsors.is_empty() {
            h.str("sponsors").u64(self.sponsors.len() as u64);
            for (agent, from, sponsor) in &self.sponsors {
                h.str(agent).u64(*from).str(sponsor);
            }
        }
        h.finish()
    }

    pub fn digest_hex(&self) -> String {
        hex(&self.digest())
    }

    pub fn pubkey_of(&self, aid: &str) -> Option<[u8; 32]> {
        self.actors.iter().find(|(a, _)| a == aid).map(|(_, p)| *p)
    }

    pub fn is_revoked(&self, aid: &str, pk: &[u8; 32]) -> bool {
        self.revoked
            .iter()
            .any(|(a, p, e)| a == aid && p == pk && *e <= self.epoch)
    }

    pub fn is_agent(&self, aid: &str) -> bool {
        self.sponsors.iter().any(|(a, _, _)| a == aid)
    }

    pub fn sponsor_at(&self, aid: &str, epoch: u64) -> Option<&str> {
        self.sponsors
            .iter()
            .filter(|(a, from, _)| a == aid && *from <= epoch)
            .map(|(_, _, s)| s.as_str())
            .next_back()
    }

    /// `{aid}` plus the sponsor in force at `epoch`, when the aid is an agent.
    pub fn chain(&self, aid: &str, epoch: u64) -> Vec<String> {
        let mut c = vec![aid.to_string()];
        if let Some(s) = self.sponsor_at(aid, epoch) {
            c.push(s.to_string());
        }
        c
    }

    pub fn root_aid(&self) -> Option<&str> {
        self.actors.first().map(|(aid, _)| aid.as_str())
    }

    pub fn is_node(&self, aid: &str) -> bool {
        self.nodes.iter().any(|(_, actor)| actor == aid)
    }

    /// Root is tier `root`. Any other actor holds the highest voucher tier naming it.
    pub fn tier_rank_of(&self, aid: &str) -> Option<u8> {
        if self.root_aid() == Some(aid) {
            return tier_rank("root");
        }
        self.vouchers
            .iter()
            .filter(|(_, to, _)| to == aid)
            .filter_map(|(_, _, tier)| tier_rank(tier))
            .max()
    }

    /// Fold one verified live admission into this trust root.
    /// `sponsor` is set for an agent admission and absent for a human admission.
    pub fn admit(
        &mut self,
        aid: &str,
        pubkey: [u8; 32],
        voucher_from: &str,
        tier: &str,
        sponsor: Option<&str>,
    ) -> Result<(), String> {
        if !valid_aid(aid) {
            return Err(format!("admitted aid {aid:?} is malformed"));
        }
        if tier_rank(tier).is_none() || tier == "root" {
            return Err(format!("admitted tier {tier:?} is not anonymous, bonded, or attested"));
        }
        if self.pubkey_of(aid).is_some() {
            return Err(format!("admitted aid {aid} is already in the trust root"));
        }
        if self.actors.iter().any(|(_, pk)| pk == &pubkey) {
            return Err("admitted pubkey is already bound to another actor".into());
        }
        if self.pubkey_of(voucher_from).is_none() {
            return Err(format!("admission voucher source {voucher_from} is not in the trust root"));
        }
        self.actors.push((aid.to_string(), pubkey));
        self.vouchers
            .push((voucher_from.to_string(), aid.to_string(), tier.to_string()));
        if let Some(sponsor) = sponsor {
            self.sponsors.push((aid.to_string(), self.epoch, sponsor.to_string()));
            self.sponsors.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        }
        Ok(())
    }
}

fn sponsor_table(
    actors: &[(String, [u8; 32])],
    vouchers: &[(String, String, String)],
    nodes: &[(u64, String)],
    epoch: u64,
    lines: Vec<(String, String, u64, usize)>,
) -> Result<Vec<(String, u64, String)>, String> {
    let declared = |a: &str| actors.iter().any(|(x, _)| x == a);
    let is_node = |a: &str| nodes.iter().any(|(_, x)| x == a);
    let agents: std::collections::BTreeSet<&str> = lines.iter().map(|(a, ..)| a.as_str()).collect();
    let mut table = Vec::new();
    for (agent, sponsor, from, n) in &lines {
        for who in [agent, sponsor] {
            if !declared(who) {
                return Err(format!("manifest line {n}: {who:?} has no actor line"));
            }
        }
        if agent == sponsor {
            return Err(format!("manifest line {n}: {agent:?} cannot sponsor itself"));
        }
        if agents.contains(sponsor.as_str()) {
            return Err(format!("manifest line {n}: sponsor {sponsor:?} is an agent"));
        }
        if is_node(agent) || is_node(sponsor) {
            return Err(format!("manifest line {n}: node actors are neither agents nor sponsors"));
        }
        if actors.first().is_some_and(|(root, _)| root == agent) {
            return Err("manifest: the deployment root is not an agent".into());
        }
        if *from > epoch {
            return Err(format!("manifest line {n}: sponsor epoch {from} is after {epoch}"));
        }
        if table.iter().any(|(a, f, _)| a == agent && f == from) {
            return Err(format!("manifest line {n}: {agent:?} has two sponsors from epoch {from}"));
        }
        table.push((agent.clone(), *from, sponsor.clone()));
    }
    table.sort();
    for agent in &agents {
        if !table.iter().any(|(a, f, _)| a == agent && *f == 1) {
            return Err(format!("manifest: {agent:?} has no sponsor from epoch 1"));
        }
    }
    if let Some((from, ..)) = vouchers.iter().find(|(from, ..)| agents.contains(from.as_str())) {
        return Err(format!("manifest: agent {from:?} may not author a voucher"));
    }
    Ok(table)
}

fn valid_aid(aid: &str) -> bool {
    !aid.is_empty()
        && aid.len() <= 64
        && aid
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

fn parse_positive(s: &str) -> Option<u64> {
    if s.is_empty() || s.as_bytes()[0] == b'0' {
        return None;
    }
    s.parse().ok().filter(|n| *n >= 1)
}

fn tier_rank(tier: &str) -> Option<u8> {
    match tier {
        "anonymous" => Some(0),
        "bonded" => Some(1),
        "attested" => Some(2),
        "root" => Some(3),
        _ => None,
    }
}
