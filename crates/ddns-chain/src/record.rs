// DNS record types stored on-chain.
// Author: Maifee Ul Asad <maifeeulasad@gmail.com>
//
// RFC-1035 record kinds the chain is able to carry today. The enum is
// deliberately open-ended: adding a new variant at the END is a V1-safe,
// bincode-additive change — historic signed bytes still verify, state
// stores stamped with the old enum still decode (new variants simply
// won't be present). A shape change to an existing variant is what
// forces a V2 envelope (that machinery is in place from the previous
// session; this module uses V1).
//
// `RecordKind` is the discriminator used in state keys (one byte in
// `rec:` / `ridx:` key layouts). The explicit numeric assignment pins
// kind → byte so adding a new kind can never collide with an existing
// key, even if the enum declaration order changes.

use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum RecordKind {
    A = 1,
    Aaaa = 2,
    Cname = 3,
    Txt = 4,
}

impl RecordKind {
    pub const ALL: &'static [RecordKind] = &[
        RecordKind::A,
        RecordKind::Aaaa,
        RecordKind::Cname,
        RecordKind::Txt,
    ];

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(RecordKind::A),
            2 => Some(RecordKind::Aaaa),
            3 => Some(RecordKind::Cname),
            4 => Some(RecordKind::Txt),
            _ => None,
        }
    }

    /// Short DNS-style name, used in log lines and error messages.
    pub fn as_str(self) -> &'static str {
        match self {
            RecordKind::A => "A",
            RecordKind::Aaaa => "AAAA",
            RecordKind::Cname => "CNAME",
            RecordKind::Txt => "TXT",
        }
    }
}

/// On-chain DNS record. The string payloads are kept in the textual
/// form the user supplied (IPs, CNAME target, TXT value) so the
/// canonical bytes are stable and audit-friendly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsRecord {
    /// IPv4 address, e.g. "192.0.2.1".
    A(String),
    /// IPv6 address, e.g. "2001:db8::1".
    Aaaa(String),
    /// Canonical-name target — an FQDN without trailing dot, same ASCII
    /// subset we require for owned domain names.
    Cname(String),
    /// Free-form TXT value. The DNS server splits it into 255-byte
    /// character strings at encode time per RFC-1035 §3.3.14.
    Txt(String),
}

impl DnsRecord {
    pub fn kind(&self) -> RecordKind {
        match self {
            DnsRecord::A(_) => RecordKind::A,
            DnsRecord::Aaaa(_) => RecordKind::Aaaa,
            DnsRecord::Cname(_) => RecordKind::Cname,
            DnsRecord::Txt(_) => RecordKind::Txt,
        }
    }

    /// Validate the payload against its kind. Returns the tx-level
    /// reason string if invalid.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            DnsRecord::A(s) => s
                .parse::<Ipv4Addr>()
                .map(|_| ())
                .map_err(|e| format!("invalid IPv4 {s:?}: {e}")),
            DnsRecord::Aaaa(s) => s
                .parse::<Ipv6Addr>()
                .map(|_| ())
                .map_err(|e| format!("invalid IPv6 {s:?}: {e}")),
            DnsRecord::Cname(s) => {
                if s.is_empty() || s.len() > 253 {
                    return Err(format!("CNAME target length {} out of range", s.len()));
                }
                if !s
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
                {
                    return Err(format!("CNAME target has illegal characters: {s:?}"));
                }
                Ok(())
            }
            DnsRecord::Txt(s) => {
                // RFC caps a single <character-string> at 255 bytes; multi-
                // string TXT is fine. We cap the total at 4KiB so one TXT
                // record can't push a gossip frame past its 8MiB envelope.
                if s.len() > 4096 {
                    return Err(format!("TXT value too long: {} bytes (max 4096)", s.len()));
                }
                Ok(())
            }
        }
    }
}
