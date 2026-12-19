use crate::{
    config::{P2pDisguiseMode, normalized_p2p_protocol, p2p_protocol_rank},
    peers::PeerConnectionOrigin,
    proto::common::Flags,
};

const FEATURE_FAMILY: &str = "p2p-cleanup-";
// v1 ranks raw transports first when disguise is not initiated. v2 settles
// manual connections by connection ID only. v3 adds the dialer's manual tier,
// so peers on different versions never mix their cleanup decisions.
const FEATURE_PREFIX: &str = "p2p-cleanup-v3:";

/// Manual connection tiers, best first. Only the dialer knows the URL it
/// requested (a listener sees a source address, and a WSS entry behind a CDN
/// looks like `ws`), so the dialer advertises the tier and the listener
/// reports it as unknown. Data path selection, cleanup and the fallback
/// probe all use this single function.
pub(crate) const MANUAL_TIER_OTHER: u8 = 5;
/// Ranks after every advertised tier.
pub(crate) const MANUAL_TIER_UNKNOWN: u8 = 6;

pub(crate) fn manual_tier(url: &url::Url) -> u8 {
    match url.scheme() {
        "http3" => 0,
        "udp" => 1,
        "wss" => match url.host() {
            Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => 2,
            _ => 4,
        },
        "tcp" => 3,
        _ => MANUAL_TIER_OTHER,
    }
}

/// The ordering inputs advertised for one connection, independent of whether
/// this endpoint has enabled cleanup. Keeping this immutable lets a live config
/// change cancel cleanup until both endpoints have handshaken the new policy.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CleanupPolicySnapshot {
    protocol: String,
    disguise: P2pDisguiseMode,
}

impl CleanupPolicySnapshot {
    fn from_flags(flags: &Flags) -> Self {
        Self {
            protocol: normalized_p2p_protocol(&flags.default_protocol),
            disguise: flags.p2p_disguise(),
        }
    }

    fn valid_protocol(protocol: &str) -> bool {
        let mut bytes = protocol.bytes();
        bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
            && bytes.all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+.-".contains(&byte)
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CleanupOffer {
    policy: CleanupPolicySnapshot,
    enabled: bool,
    origin: PeerConnectionOrigin,
    conn_id: uuid::Uuid,
    /// The manual tier this endpoint dialed; `None` when it did not dial.
    tier: Option<u8>,
}

impl CleanupOffer {
    fn feature(&self) -> Option<String> {
        CleanupPolicySnapshot::valid_protocol(&self.policy.protocol).then(|| {
            let origin = match self.origin {
                PeerConnectionOrigin::Manual => "manual",
                PeerConnectionOrigin::Direct => "direct",
                PeerConnectionOrigin::Listener => "listener",
                PeerConnectionOrigin::TcpHolePunch => "tcp-punch",
                PeerConnectionOrigin::UdpHolePunch => "udp-punch",
                PeerConnectionOrigin::Attached => "attached",
            };
            let tier = self
                .tier
                .map_or_else(|| "u".to_owned(), |tier| tier.to_string());
            format!(
                "{FEATURE_PREFIX}{}:{}:{}:{}:{}:{origin}:{}:{tier}",
                self.policy.protocol,
                u8::from(self.policy.disguise.prefers()),
                u8::from(self.policy.disguise.requires()),
                u8::from(self.policy.disguise.forbids()),
                u8::from(self.enabled),
                self.conn_id,
            )
        })
    }

    fn from_features(features: &[String]) -> Option<Self> {
        let mut policy = None;
        for feature in features {
            if !feature.starts_with(FEATURE_FAMILY) {
                continue;
            }
            // Unknown versions, malformed tokens and even identical duplicate
            // offers cannot establish a single shared ordering. They do not
            // reject the peer handshake; only cleanup is disabled.
            if policy.is_some() {
                return None;
            }
            let mut fields = feature.strip_prefix(FEATURE_PREFIX)?.split(':');
            let protocol = fields.next()?;
            if !CleanupPolicySnapshot::valid_protocol(protocol) {
                return None;
            }
            let mut flag = || match fields.next()? {
                "0" => Some(false),
                "1" => Some(true),
                _ => None,
            };
            let prefer = flag()?;
            let only = flag()?;
            let disabled = flag()?;
            let enabled = flag()?;
            let origin = match fields.next()? {
                "manual" => PeerConnectionOrigin::Manual,
                "direct" => PeerConnectionOrigin::Direct,
                "listener" => PeerConnectionOrigin::Listener,
                "tcp-punch" => PeerConnectionOrigin::TcpHolePunch,
                "udp-punch" => PeerConnectionOrigin::UdpHolePunch,
                "attached" => PeerConnectionOrigin::Attached,
                _ => return None,
            };
            let conn_id = fields.next()?.parse::<uuid::Uuid>().ok()?;
            if conn_id.is_nil() {
                return None;
            }
            // Only the dialer of a manual connection knows its tier. A tier
            // from any other origin, or a manual offer without one, is
            // malformed: it must not be able to outrank a real dialed path.
            let tier = match fields.next()? {
                "u" if origin != PeerConnectionOrigin::Manual => None,
                "u" => return None,
                _ if origin != PeerConnectionOrigin::Manual => return None,
                tier => {
                    // One canonical digit: no signs, padding or out-of-range tiers.
                    let [digit] = tier.as_bytes() else {
                        return None;
                    };
                    let tier = digit.checked_sub(b'0')?;
                    if tier > MANUAL_TIER_OTHER {
                        return None;
                    }
                    Some(tier)
                }
            };
            if fields.next().is_some() {
                return None;
            }
            policy = Some(Self {
                policy: CleanupPolicySnapshot {
                    protocol: protocol.to_owned(),
                    disguise: P2pDisguiseMode::from_wire(prefer, disabled, only),
                },
                enabled,
                origin,
                conn_id,
                tier,
            });
        }
        policy
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CleanupPolicyPair {
    local: CleanupOffer,
    remote: Option<CleanupOffer>,
}

impl CleanupPolicyPair {
    #[cfg(test)]
    pub(crate) fn new(flags: &Flags, origin: PeerConnectionOrigin, conn_id: uuid::Uuid) -> Self {
        Self::new_with_dialed_url(flags, origin, conn_id, None)
    }

    /// `dialed_url` is the manual URL this endpoint requested; it is ignored
    /// unless the connection originates from a manual dial here.
    pub(crate) fn new_with_dialed_url(
        flags: &Flags,
        origin: PeerConnectionOrigin,
        conn_id: uuid::Uuid,
        dialed_url: Option<&url::Url>,
    ) -> Self {
        let tier = (origin == PeerConnectionOrigin::Manual)
            .then(|| dialed_url.map_or(MANUAL_TIER_OTHER, manual_tier));
        Self {
            local: CleanupOffer {
                policy: CleanupPolicySnapshot::from_flags(flags),
                enabled: flags.close_redundant_conns_when_disguised,
                origin,
                conn_id,
                tier,
            },
            remote: None,
        }
    }

    /// The connection's manual tier, identical at both endpoints once the
    /// handshake has exchanged offers: only the dialer advertises one. The
    /// dialer trusts its own URL, never a tier the remote end reports.
    pub(crate) fn manual_tier(&self) -> u8 {
        self.local
            .tier
            .or_else(|| self.remote.as_ref().and_then(|offer| offer.tier))
            .unwrap_or(MANUAL_TIER_UNKNOWN)
    }

    /// Shared total order of manual connections: tier, then connection IDs.
    pub(crate) fn manual_order_key(&self) -> Option<(u8, (uuid::Uuid, uuid::Uuid))> {
        Some((self.manual_tier(), self.shared_connection_key()?))
    }

    /// Data-path order of manual connections. Unlike [`Self::manual_order_key`]
    /// it never gives up: without a remote offer (an older peer during a
    /// rolling upgrade, or a malformed offer) the connection still ranks by
    /// the tier this endpoint knows, after the same-tier connections that
    /// have a shared key. Remaining ties fall through to latency.
    pub(crate) fn data_path_order_key(&self) -> (u8, bool, Option<(uuid::Uuid, uuid::Uuid)>) {
        let key = self.shared_connection_key();
        (self.manual_tier(), key.is_none(), key)
    }

    pub(crate) fn feature(&self) -> Option<String> {
        self.local.feature()
    }

    pub(crate) fn set_remote_features(&mut self, features: &[String]) {
        self.remote = CleanupOffer::from_features(features);
    }

    pub(crate) fn matches_current_flags(&self, flags: &Flags) -> bool {
        self.remote.is_some() && self.local.policy == CleanupPolicySnapshot::from_flags(flags)
    }

    /// Connection IDs and origins differ across paths; only the immutable
    /// ordering inputs must match before one path can replace another.
    pub(crate) fn same_ordering_as(&self, other: &Self) -> bool {
        self.local.policy == other.local.policy
            && self.remote.as_ref().map(|offer| &offer.policy)
                == other.remote.as_ref().map(|offer| &offer.policy)
            && self.remote.is_some()
    }

    pub(crate) fn is_manual(&self) -> bool {
        self.local.origin == PeerConnectionOrigin::Manual
            || self
                .remote
                .as_ref()
                .is_some_and(|offer| offer.origin == PeerConnectionOrigin::Manual)
    }

    pub(crate) fn remote_cleanup_enabled(&self) -> Option<bool> {
        self.remote.as_ref().map(|offer| offer.enabled)
    }

    pub(crate) fn shared_connection_key(&self) -> Option<(uuid::Uuid, uuid::Uuid)> {
        let remote = self.remote.as_ref()?.conn_id;
        Some((
            self.local.conn_id.min(remote),
            self.local.conn_id.max(remote),
        ))
    }

    /// Both ends rank the same transport. Preference conflicts are settled by
    /// the smaller peer ID after applying both endpoints' disguise policy.
    pub(crate) fn parallel_transport_rank(
        &self,
        tunnel: &str,
        my_peer: u32,
        remote_peer: u32,
    ) -> Option<u8> {
        let remote = self.remote.as_ref()?;
        let preferred = if my_peer < remote_peer {
            &self.local.policy
        } else {
            &remote.policy
        };
        let (local_mode, remote_mode) = (self.local.policy.disguise, remote.policy.disguise);
        let disguise = !local_mode.forbids()
            && !remote_mode.forbids()
            && (local_mode.initiates() || remote_mode.initiates());
        Some(p2p_protocol_rank(&preferred.protocol, disguise, tunnel))
    }

    pub(crate) fn parallel_default_protocol(
        &self,
        my_peer: u32,
        remote_peer: u32,
    ) -> Option<String> {
        let remote = self.remote.as_ref()?;
        Some(if my_peer < remote_peer {
            self.local.policy.protocol.clone()
        } else {
            remote.policy.protocol.clone()
        })
    }

    pub(crate) fn can_retire_automatic(&self) -> bool {
        let Some(remote) = self.remote.as_ref() else {
            return false;
        };
        !self.is_manual()
            && ![self.local.origin, remote.origin].contains(&PeerConnectionOrigin::Attached)
            && [self.local.origin, remote.origin]
                .into_iter()
                .any(|origin| {
                    matches!(
                        origin,
                        PeerConnectionOrigin::Direct
                            | PeerConnectionOrigin::TcpHolePunch
                            | PeerConnectionOrigin::UdpHolePunch
                    )
                })
    }

    /// Peers may choose different TCP/UDP preferences. Retire an automatic
    /// path only when both orderings rank its replacement strictly higher.
    pub(crate) fn both_prefer_transport(&self, replacement: &str, candidate: &str) -> bool {
        let Some(remote) = self.remote.as_ref() else {
            return false;
        };
        [&self.local.policy, &remote.policy]
            .into_iter()
            .all(|policy| {
                let disguise = !policy.disguise.forbids();
                p2p_protocol_rank(&policy.protocol, disguise, replacement)
                    < p2p_protocol_rank(&policy.protocol, disguise, candidate)
            })
    }

    pub(crate) fn agreed_disguise(&self, current_flags: &Flags) -> Option<bool> {
        let remote = self.remote.as_ref()?;
        if !self.matches_current_flags(current_flags) {
            return None;
        }
        Some(
            self.local
                .policy
                .disguise
                .disguises_with(remote.policy.disguise),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(flags: &Flags) -> CleanupPolicyPair {
        CleanupPolicyPair::new(flags, PeerConnectionOrigin::Direct, uuid::Uuid::new_v4())
    }

    #[test]
    fn cleanup_offer_requires_one_complete_known_version() {
        for features in [
            vec![],
            vec!["liveness-echo-v1"],
            vec!["p2p-cleanup-v1:tcp:0:0:0"],
            vec!["p2p-cleanup-v4:tcp:0:0:0"],
            vec!["p2p-cleanup-v1:TCP:0:0:0"],
            vec!["p2p-cleanup-v1::0:0:0"],
            vec!["p2p-cleanup-v1:tcp:2:0:0"],
            vec!["p2p-cleanup-v1:tcp:0:0"],
            vec!["p2p-cleanup-v1:tcp:0:0:0:extra"],
            vec!["p2p-cleanup-v1:tcp:0:0:0", "p2p-cleanup-v1:tcp:0:0:0"],
            vec!["p2p-cleanup-v1:tcp:0:0:0", "p2p-cleanup-v1:udp:0:0:0"],
            vec!["p2p-cleanup-v1:tcp:0:0:0", "p2p-cleanup-v2:tcp:0:0:0"],
        ] {
            let features = features.into_iter().map(str::to_owned).collect::<Vec<_>>();
            assert!(
                CleanupOffer::from_features(&features).is_none(),
                "{features:?}"
            );
        }
        let feature = policy(&Flags {
            default_protocol: "tcp".to_owned(),
            ..Default::default()
        })
        .feature()
        .unwrap();
        for invalid in [
            feature.replace(":tcp:", ":TCP:"),
            feature.replace(":tcp:", "::"),
            feature.replace(":0:0:0:", ":2:0:0:"),
            feature.replace(":direct:", ":unknown:"),
            format!("{feature}:extra"),
            "p2p-cleanup-v3:tcp:0:0:0:0:direct:not-a-uuid:u".to_owned(),
            "p2p-cleanup-v3:tcp:0:0:0:0:direct:00000000-0000-0000-0000-000000000000:u".to_owned(),
        ] {
            assert!(
                CleanupOffer::from_features(std::slice::from_ref(&invalid)).is_none(),
                "{invalid}"
            );
        }
        assert!(CleanupOffer::from_features(&[feature.clone(), feature.clone()]).is_none());
        assert!(
            CleanupOffer::from_features(&[feature.clone(), "p2p-cleanup-v1:tcp:0:0:0".to_owned()])
                .is_none()
        );
        let features = vec!["future-other-feature".to_owned(), feature];
        assert_eq!(
            CleanupOffer::from_features(&features).unwrap().feature(),
            Some(features[1].clone())
        );
    }

    #[test]
    fn dialer_advertises_the_manual_tier_and_both_ends_agree() {
        let flags = Flags::default();
        for (url, tier) in [
            ("http3://192.0.2.1:28110", 0),
            ("udp://192.0.2.1:28110", 1),
            ("wss://192.0.2.1:28112", 2),
            ("tcp://192.0.2.1:28110", 3),
            ("wss://et.example.com/", 4),
            ("ws://192.0.2.1:28111", MANUAL_TIER_OTHER),
        ] {
            let url: url::Url = url.parse().unwrap();
            let mut dialer = CleanupPolicyPair::new_with_dialed_url(
                &flags,
                PeerConnectionOrigin::Manual,
                uuid::Uuid::new_v4(),
                Some(&url),
            );
            // The listener sees only a source address, never the dialed URL.
            let source: url::Url = "ws6://[2400:cb00::1]:443".parse().unwrap();
            let mut listener = CleanupPolicyPair::new_with_dialed_url(
                &flags,
                PeerConnectionOrigin::Listener,
                uuid::Uuid::new_v4(),
                Some(&source),
            );
            let feature = dialer.feature().unwrap();
            assert!(feature.starts_with("p2p-cleanup-v3:"), "{feature}");
            assert!(feature.ends_with(&format!(":{tier}")), "{feature}");
            assert!(listener.feature().unwrap().ends_with(":u"));
            dialer.set_remote_features(&[listener.feature().unwrap()]);
            listener.set_remote_features(&[dialer.feature().unwrap()]);
            assert_eq!(dialer.manual_tier(), tier, "{url}");
            assert_eq!(listener.manual_tier(), tier, "{url}");
            assert_eq!(dialer.manual_order_key(), listener.manual_order_key());
        }
        let mut automatic = policy(&flags);
        automatic.set_remote_features(&[policy(&flags).feature().unwrap()]);
        assert_eq!(automatic.manual_tier(), MANUAL_TIER_UNKNOWN);
    }

    #[test]
    fn malformed_tiers_and_older_versions_disable_cleanup() {
        let feature = CleanupPolicyPair::new_with_dialed_url(
            &Flags::default(),
            PeerConnectionOrigin::Manual,
            uuid::Uuid::new_v4(),
            Some(&"udp://192.0.2.1:28110".parse().unwrap()),
        )
        .feature()
        .unwrap();
        let (head, _) = feature.rsplit_once(':').unwrap();
        for invalid in [
            head.to_owned(),
            format!("{head}:"),
            format!("{head}:6"),
            format!("{head}:01"),
            format!("{head}:+1"),
            format!("{head}:x"),
            format!("{feature}:extra"),
            feature.replace("p2p-cleanup-v3:", "p2p-cleanup-v2:"),
        ] {
            assert!(
                CleanupOffer::from_features(std::slice::from_ref(&invalid)).is_none(),
                "{invalid}"
            );
        }
        // A v2 offer (no tier field) is an unknown version to v3.
        let v2 = head.replace("p2p-cleanup-v3:", "p2p-cleanup-v2:");
        assert!(CleanupOffer::from_features(&[v2]).is_none());
        // A dialer must state its tier.
        assert!(CleanupOffer::from_features(&[format!("{head}:u")]).is_none());
    }

    #[test]
    fn only_the_dialer_can_set_a_tier_and_it_trusts_its_own_url() {
        let flags = Flags::default();
        let dial = |url: &str| {
            CleanupPolicyPair::new_with_dialed_url(
                &flags,
                PeerConnectionOrigin::Manual,
                uuid::Uuid::new_v4(),
                Some(&url.parse().unwrap()),
            )
        };
        // A listener offer carrying a tier is malformed, so a remote listener
        // cannot promote the connection it accepted.
        let listener =
            CleanupPolicyPair::new(&flags, PeerConnectionOrigin::Listener, uuid::Uuid::new_v4())
                .feature()
                .unwrap();
        let (head, tail) = listener.rsplit_once(':').unwrap();
        assert_eq!(tail, "u");
        assert!(CleanupOffer::from_features(std::slice::from_ref(&listener)).is_some());
        for tier in ["0", "3", "5"] {
            let forged = format!("{head}:{tier}");
            assert!(CleanupOffer::from_features(&[forged]).is_none());
        }
        // Even a remote offer that claims to have dialed tier 0 does not
        // change the tier this endpoint dialed.
        let mut tcp = dial("tcp://192.0.2.1:28110");
        tcp.set_remote_features(&[dial("http3://192.0.2.1:28110").feature().unwrap()]);
        assert_eq!(tcp.manual_tier(), 3);
    }

    #[test]
    fn data_path_order_keeps_the_tier_without_a_remote_offer() {
        let flags = Flags::default();
        let dial = |url: &str| {
            CleanupPolicyPair::new_with_dialed_url(
                &flags,
                PeerConnectionOrigin::Manual,
                uuid::Uuid::new_v4(),
                Some(&url.parse().unwrap()),
            )
        };
        // An older or malformed remote offer: no shared key, cleanup is off,
        // but the dialed tier still orders the data path.
        let http3 = dial("http3://192.0.2.1:28110");
        let tcp = dial("tcp://192.0.2.1:28110");
        let wss_domain = dial("wss://et.example.com/");
        assert_eq!(http3.manual_order_key(), None);
        assert!(http3.data_path_order_key() < tcp.data_path_order_key());
        assert!(tcp.data_path_order_key() < wss_domain.data_path_order_key());
        // Within a tier, a path with the shared key ranks first.
        let mut keyed = dial("tcp://192.0.2.2:28110");
        keyed.set_remote_features(&[CleanupPolicyPair::new(
            &flags,
            PeerConnectionOrigin::Listener,
            uuid::Uuid::new_v4(),
        )
        .feature()
        .unwrap()]);
        assert!(keyed.manual_order_key().is_some());
        assert!(keyed.data_path_order_key() < tcp.data_path_order_key());
        assert!(http3.data_path_order_key() < keyed.data_path_order_key());
    }

    #[test]
    fn cleanup_order_is_symmetric_and_respects_both_protocol_preferences() {
        for protocol in ["", " tcp ", "UDP"] {
            for a_mode in ["off", "prefer", "only", "disabled"] {
                for b_mode in ["off", "prefer", "only", "disabled"] {
                    let a_flags = Flags {
                        default_protocol: protocol.to_owned(),
                        p2p_disguise_mode: a_mode.into(),
                        ..Default::default()
                    };
                    let b_flags = Flags {
                        default_protocol: normalized_p2p_protocol(protocol),
                        p2p_disguise_mode: b_mode.into(),
                        ..Default::default()
                    };
                    let mut a = policy(&a_flags);
                    let mut b = policy(&b_flags);
                    a.set_remote_features(&[b.feature().unwrap()]);
                    b.set_remote_features(&[a.feature().unwrap()]);
                    assert_eq!(a.agreed_disguise(&a_flags), b.agreed_disguise(&b_flags));
                    assert!(a.agreed_disguise(&a_flags).is_some());
                }
            }
        }
        let flags = Flags {
            default_protocol: "tcp".to_owned(),
            ..Default::default()
        };
        let mut paired = policy(&flags);
        let remote = policy(&Flags {
            default_protocol: "udp".to_owned(),
            ..flags.clone()
        });
        paired.set_remote_features(&[remote.feature().unwrap()]);
        assert_eq!(paired.agreed_disguise(&flags), Some(false));
        assert!(paired.both_prefer_transport("wss", "tcp"));
        assert!(paired.both_prefer_transport("http3", "udp"));
        for (replacement, candidate) in [
            ("tcp", "udp"),
            ("udp", "tcp"),
            ("wss", "http3"),
            ("http3", "wss"),
        ] {
            assert!(!paired.both_prefer_transport(replacement, candidate));
        }
        let changed = Flags {
            p2p_disguise_mode: "prefer".into(),
            ..flags.clone()
        };
        assert_eq!(paired.agreed_disguise(&changed), None);
    }

    #[test]
    fn manual_origin_and_connection_order_are_shared_without_matching_protocol_preferences() {
        let flags = Flags {
            default_protocol: "tcp".to_owned(),
            ..Default::default()
        };
        let mut a =
            CleanupPolicyPair::new(&flags, PeerConnectionOrigin::Manual, uuid::Uuid::new_v4());
        let remote_flags = Flags {
            default_protocol: "udp".to_owned(),
            close_redundant_conns_when_disguised: true,
            ..flags.clone()
        };
        let mut b = CleanupPolicyPair::new(
            &remote_flags,
            PeerConnectionOrigin::Listener,
            uuid::Uuid::new_v4(),
        );
        a.set_remote_features(&[b.feature().unwrap()]);
        b.set_remote_features(&[a.feature().unwrap()]);
        assert!(a.is_manual() && b.is_manual());
        assert!(!a.can_retire_automatic() && !b.can_retire_automatic());
        assert_eq!(a.shared_connection_key(), b.shared_connection_key());
        assert_eq!(a.remote_cleanup_enabled(), Some(true));
        assert_eq!(b.remote_cleanup_enabled(), Some(false));
        let mut another =
            CleanupPolicyPair::new(&flags, PeerConnectionOrigin::Direct, uuid::Uuid::new_v4());
        another.set_remote_features(&[b.feature().unwrap()]);
        assert!(a.same_ordering_as(&another));
        assert_ne!(a, another);
    }

    #[test]
    fn parallel_protocol_conflicts_follow_the_smaller_peer_at_both_ends() {
        let tcp_flags = Flags {
            default_protocol: "tcp".into(),
            p2p_disguise_mode: "prefer".into(),
            ..Default::default()
        };
        let udp_flags = Flags {
            default_protocol: "udp".into(),
            ..tcp_flags.clone()
        };
        let mut tcp = policy(&tcp_flags);
        let mut udp = policy(&udp_flags);
        tcp.set_remote_features(&[udp.feature().unwrap()]);
        udp.set_remote_features(&[tcp.feature().unwrap()]);
        for (tcp_id, udp_id, preferred) in [(1, 2, "wss"), (7, 3, "http3")] {
            for scheme in ["tcp", "udp", "wss", "http3", "quic"] {
                assert_eq!(
                    tcp.parallel_transport_rank(scheme, tcp_id, udp_id),
                    udp.parallel_transport_rank(scheme, udp_id, tcp_id),
                    "both endpoints must agree on {scheme}"
                );
            }
            let other = if preferred == "wss" { "http3" } else { "wss" };
            assert!(
                tcp.parallel_transport_rank(preferred, tcp_id, udp_id)
                    < tcp.parallel_transport_rank(other, tcp_id, udp_id)
            );
            assert_eq!(
                tcp.parallel_default_protocol(tcp_id, udp_id),
                udp.parallel_default_protocol(udp_id, tcp_id)
            );
        }
    }

    #[test]
    fn explicit_disguise_ban_keeps_its_ordering_and_conflicts_do_not_retire_either_path() {
        let allowed = Flags::default();
        let banned = Flags {
            p2p_disguise_mode: "disabled".into(),
            ..allowed.clone()
        };
        let mut local = policy(&banned);
        local.set_remote_features(&[policy(&allowed).feature().unwrap()]);
        assert!(!local.both_prefer_transport("tcp", "wss"));
        assert!(!local.both_prefer_transport("wss", "tcp"));
        local.set_remote_features(&[policy(&banned).feature().unwrap()]);
        assert!(local.both_prefer_transport("tcp", "wss"));
        assert!(!local.both_prefer_transport("wss", "tcp"));
    }
}
