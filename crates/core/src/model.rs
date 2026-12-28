//! The case data model.
//!
//! The unit of work is the finding: a [`Case`] holds [`Question`]s, each with
//! [`Hypothesis`]es that [`Claim`]s support or weaken. Claims rest on
//! [`Evidence`], which comes from [`Source`]s. [`Entity`]s and
//! [`Relationship`]s sit underneath, and every one of them carries its full
//! [`Provenance`].
//!
//! Every struct uses `#[serde(default)]` on optional and later-phase fields so
//! that files written by this version stay readable when later phases add
//! fields, and files from later versions keep loading here (unknown enum
//! variants fall back to an `Other` value where that is safe).

use std::cmp::Ordering;
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::util::{add_decimals, compare_decimals};

pub type Id = Uuid;

pub fn new_id() -> Id {
    Uuid::new_v4()
}

// ---------------------------------------------------------------------------
// Entities
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Person,
    Organisation,
    Domain,
    IpAddress,
    Network,
    /// An open port and the service on it (e.g. 22/tcp ssh on a host).
    Service,
    Url,
    Email,
    PhoneNumber,
    Iban,
    BankAccount,
    /// A crypto address on a chain without its own type ("Other crypto
    /// address"). Cases made before the per-chain types stored every crypto
    /// address under this one (`crypto_address`).
    CryptoAddress,
    BitcoinAddress,
    /// An Ethereum (or other EVM chain) address, 0x and 40 hex digits.
    EthereumAddress,
    /// A Tether (USDT) holding address. USDT runs on Ethereum, Tron, Solana
    /// and other chains, so the format cannot tell it apart: chosen by hand.
    TetherAddress,
    SolanaAddress,
    TronAddress,
    MoneroAddress,
    OnlineAccount,
    FacebookAccount,
    InstagramAccount,
    TiktokAccount,
    YoutubeAccount,
    GoogleAccount,
    /// X, formerly Twitter.
    XAccount,
    WechatAccount,
    /// A handle or user name, before it is tied to a site.
    Username,
    /// A blockchain or bank transaction.
    Transaction,
    SwiftBic,
    BankCode,
    PaymentCard,
    PaymentAccount,
    ExchangeAccount,
    SmartContract,
    Security,
    CompanyNumber,
    Lei,
    TaxId,
    RealEstate,
    Vessel,
    Aircraft,
    Vehicle,
    ReferenceNumber,
    Hash,
    Cve,
    Certificate,
    Document,
    Location,
    Event,
    #[serde(other)]
    Other,
}

impl EntityKind {
    pub const ALL: [EntityKind; 50] = [
        EntityKind::Person,
        EntityKind::Organisation,
        EntityKind::CompanyNumber,
        EntityKind::Lei,
        EntityKind::TaxId,
        EntityKind::Location,
        EntityKind::RealEstate,
        EntityKind::Email,
        EntityKind::PhoneNumber,
        EntityKind::OnlineAccount,
        EntityKind::FacebookAccount,
        EntityKind::InstagramAccount,
        EntityKind::TiktokAccount,
        EntityKind::YoutubeAccount,
        EntityKind::GoogleAccount,
        EntityKind::XAccount,
        EntityKind::WechatAccount,
        EntityKind::Username,
        EntityKind::Domain,
        EntityKind::Url,
        EntityKind::IpAddress,
        EntityKind::Network,
        EntityKind::Service,
        EntityKind::Certificate,
        EntityKind::Iban,
        EntityKind::BankAccount,
        EntityKind::SwiftBic,
        EntityKind::BankCode,
        EntityKind::PaymentCard,
        EntityKind::PaymentAccount,
        EntityKind::BitcoinAddress,
        EntityKind::EthereumAddress,
        EntityKind::TetherAddress,
        EntityKind::SolanaAddress,
        EntityKind::TronAddress,
        EntityKind::MoneroAddress,
        EntityKind::CryptoAddress,
        EntityKind::ExchangeAccount,
        EntityKind::SmartContract,
        EntityKind::Transaction,
        EntityKind::Security,
        EntityKind::Hash,
        EntityKind::Cve,
        EntityKind::Document,
        EntityKind::ReferenceNumber,
        EntityKind::Event,
        EntityKind::Vessel,
        EntityKind::Aircraft,
        EntityKind::Vehicle,
        EntityKind::Other,
    ];

    pub fn label(self) -> &'static str {
        match self {
            EntityKind::Person => "Person",
            EntityKind::Organisation => "Organisation",
            EntityKind::Domain => "Domain",
            EntityKind::IpAddress => "IP address",
            EntityKind::Network => "Network",
            EntityKind::Service => "Service (open port)",
            EntityKind::Url => "URL",
            EntityKind::Email => "Email address",
            EntityKind::PhoneNumber => "Phone number",
            EntityKind::Iban => "IBAN",
            EntityKind::BankAccount => "Bank account",
            EntityKind::CryptoAddress => "Other crypto address",
            EntityKind::BitcoinAddress => "Bitcoin address",
            EntityKind::TetherAddress => "Tether (USDT) address",
            EntityKind::SolanaAddress => "Solana address",
            EntityKind::TronAddress => "Tron address",
            EntityKind::MoneroAddress => "Monero address",
            EntityKind::EthereumAddress => "Ethereum address",
            EntityKind::OnlineAccount => "Online account",
            EntityKind::FacebookAccount => "Facebook account",
            EntityKind::InstagramAccount => "Instagram account",
            EntityKind::TiktokAccount => "TikTok account",
            EntityKind::YoutubeAccount => "YouTube account",
            EntityKind::GoogleAccount => "Google account",
            EntityKind::XAccount => "X (Twitter) account",
            EntityKind::WechatAccount => "WeChat account",
            EntityKind::Username => "Username",
            EntityKind::Transaction => "Transaction",
            EntityKind::SwiftBic => "SWIFT/BIC code",
            EntityKind::BankCode => "Bank routing code",
            EntityKind::PaymentCard => "Payment card",
            EntityKind::PaymentAccount => "Payment app account",
            EntityKind::ExchangeAccount => "Exchange account",
            EntityKind::SmartContract => "Smart contract / token",
            EntityKind::Security => "Security (ISIN)",
            EntityKind::CompanyNumber => "Company registration number",
            EntityKind::Lei => "LEI",
            EntityKind::TaxId => "Tax ID / VAT number",
            EntityKind::RealEstate => "Property",
            EntityKind::Vessel => "Vessel",
            EntityKind::Aircraft => "Aircraft",
            EntityKind::Vehicle => "Vehicle",
            EntityKind::ReferenceNumber => "Reference number",
            EntityKind::Hash => "File hash",
            EntityKind::Cve => "CVE",
            EntityKind::Certificate => "Certificate",
            EntityKind::Document => "Document",
            EntityKind::Location => "Location",
            EntityKind::Event => "Event",
            EntityKind::Other => "Other",
        }
    }

    /// Stable machine name, as used in files and the plugin protocol.
    pub fn code(self) -> &'static str {
        match self {
            EntityKind::Person => "person",
            EntityKind::Organisation => "organisation",
            EntityKind::Domain => "domain",
            EntityKind::IpAddress => "ip_address",
            EntityKind::Network => "network",
            EntityKind::Service => "service",
            EntityKind::Url => "url",
            EntityKind::Email => "email",
            EntityKind::PhoneNumber => "phone_number",
            EntityKind::Iban => "iban",
            EntityKind::BankAccount => "bank_account",
            EntityKind::CryptoAddress => "crypto_address",
            EntityKind::BitcoinAddress => "bitcoin_address",
            EntityKind::TetherAddress => "tether_address",
            EntityKind::SolanaAddress => "solana_address",
            EntityKind::TronAddress => "tron_address",
            EntityKind::MoneroAddress => "monero_address",
            EntityKind::EthereumAddress => "ethereum_address",
            EntityKind::OnlineAccount => "online_account",
            EntityKind::FacebookAccount => "facebook_account",
            EntityKind::InstagramAccount => "instagram_account",
            EntityKind::TiktokAccount => "tiktok_account",
            EntityKind::YoutubeAccount => "youtube_account",
            EntityKind::GoogleAccount => "google_account",
            EntityKind::XAccount => "x_account",
            EntityKind::WechatAccount => "wechat_account",
            EntityKind::Username => "username",
            EntityKind::Transaction => "transaction",
            EntityKind::SwiftBic => "swift_bic",
            EntityKind::BankCode => "bank_code",
            EntityKind::PaymentCard => "payment_card",
            EntityKind::PaymentAccount => "payment_account",
            EntityKind::ExchangeAccount => "exchange_account",
            EntityKind::SmartContract => "smart_contract",
            EntityKind::Security => "security",
            EntityKind::CompanyNumber => "company_number",
            EntityKind::Lei => "lei",
            EntityKind::TaxId => "tax_id",
            EntityKind::RealEstate => "real_estate",
            EntityKind::Vessel => "vessel",
            EntityKind::Aircraft => "aircraft",
            EntityKind::Vehicle => "vehicle",
            EntityKind::ReferenceNumber => "reference_number",
            EntityKind::Hash => "hash",
            EntityKind::Cve => "cve",
            EntityKind::Certificate => "certificate",
            EntityKind::Document => "document",
            EntityKind::Location => "location",
            EntityKind::Event => "event",
            EntityKind::Other => "other",
        }
    }

    pub fn from_code(code: &str) -> Option<EntityKind> {
        EntityKind::ALL.iter().copied().find(|k| k.code() == code)
    }

    /// Plural label, e.g. "IP addresses".
    pub fn plural(self) -> String {
        match self {
            EntityKind::IpAddress => "IP addresses".into(),
            EntityKind::Email => "Email addresses".into(),
            EntityKind::Iban => "IBANs".into(),
            EntityKind::Cve => "CVEs".into(),
            EntityKind::Url => "URLs".into(),
            EntityKind::Person => "People".into(),
            EntityKind::Hash => "File hashes".into(),
            EntityKind::Service => "Services".into(),
            EntityKind::Security => "Securities (ISIN)".into(),
            EntityKind::Lei => "LEIs".into(),
            EntityKind::TaxId => "Tax IDs / VAT numbers".into(),
            EntityKind::SwiftBic => "SWIFT/BIC codes".into(),
            EntityKind::SmartContract => "Smart contracts / tokens".into(),
            EntityKind::RealEstate => "Properties".into(),
            EntityKind::Aircraft => "Aircraft".into(),
            k if k.label().ends_with('s') => format!("{}es", k.label()),
            k => format!("{}s", k.label()),
        }
    }

    /// The group the kind is listed under in the Types sidebar.
    pub fn group(self) -> &'static str {
        match self {
            EntityKind::Person | EntityKind::Organisation | EntityKind::Location | EntityKind::CompanyNumber | EntityKind::Lei | EntityKind::TaxId | EntityKind::RealEstate => "People and places",
            EntityKind::Email
            | EntityKind::PhoneNumber
            | EntityKind::Username
            | EntityKind::OnlineAccount
            | EntityKind::FacebookAccount
            | EntityKind::InstagramAccount
            | EntityKind::TiktokAccount
            | EntityKind::YoutubeAccount
            | EntityKind::GoogleAccount
            | EntityKind::XAccount
            | EntityKind::WechatAccount => "Identity and contact",
            EntityKind::Domain | EntityKind::Url | EntityKind::IpAddress | EntityKind::Network | EntityKind::Service | EntityKind::Certificate => "Infrastructure",
            EntityKind::Iban
            | EntityKind::BankAccount
            | EntityKind::CryptoAddress
            | EntityKind::BitcoinAddress
            | EntityKind::EthereumAddress
            | EntityKind::TetherAddress
            | EntityKind::SolanaAddress
            | EntityKind::TronAddress
            | EntityKind::MoneroAddress
            | EntityKind::SwiftBic
            | EntityKind::BankCode
            | EntityKind::PaymentCard
            | EntityKind::PaymentAccount
            | EntityKind::ExchangeAccount
            | EntityKind::SmartContract
            | EntityKind::Security
            | EntityKind::Transaction => "Money",
            EntityKind::Hash | EntityKind::Cve => "Threats",
            EntityKind::Document | EntityKind::Event | EntityKind::Other | EntityKind::Vessel | EntityKind::Aircraft | EntityKind::Vehicle | EntityKind::ReferenceNumber => "Other",
        }
    }

    /// The most specific type for a value: a crypto address that is an
    /// Ethereum hex address becomes an Ethereum address; a URL or online
    /// account on a profile page of a known platform becomes that platform's
    /// account. Everything else keeps its type.
    pub fn refined(self, value: &str) -> EntityKind {
        match self {
            EntityKind::CryptoAddress => crypto_chain(value).unwrap_or(self),
            EntityKind::OnlineAccount | EntityKind::Url => platform_account(value).or_else(|| payment_service(value).map(|_| EntityKind::PaymentAccount)).unwrap_or(self),
            k => k,
        }
    }

    /// Types under which the same value is the same item: the refined type,
    /// the type itself, and the general types earlier versions stored it as
    /// (crypto address for Ethereum; online account and URL for platform
    /// profiles). Used to match items and watch-list entries, so cases made
    /// before these types existed keep matching.
    pub fn equivalents(self, value: &str) -> Vec<EntityKind> {
        let refined = self.refined(value);
        let mut v = vec![refined];
        let mut add = |k: EntityKind| {
            if !v.contains(&k) {
                v.push(k);
            }
        };
        add(self);
        match refined {
            // Every per-chain address may have been stored as a crypto address.
            EntityKind::BitcoinAddress | EntityKind::EthereumAddress | EntityKind::SolanaAddress | EntityKind::TronAddress | EntityKind::MoneroAddress => {
                add(EntityKind::CryptoAddress)
            }
            // A profile URL may have been stored as an online account or a URL.
            k if (k.is_platform_account() && platform_account(value).is_some()) || (k == EntityKind::PaymentAccount && value.contains("://")) => {
                add(EntityKind::OnlineAccount);
                add(EntityKind::Url);
            }
            _ => {}
        }
        v
    }

    /// A crypto address of any chain (including "Other crypto address").
    pub fn is_crypto(self) -> bool {
        matches!(
            self,
            EntityKind::CryptoAddress
                | EntityKind::BitcoinAddress
                | EntityKind::EthereumAddress
                | EntityKind::TetherAddress
                | EntityKind::SolanaAddress
                | EntityKind::TronAddress
                | EntityKind::MoneroAddress
        )
    }

    /// One of the named-platform account types.
    pub fn is_platform_account(self) -> bool {
        matches!(
            self,
            EntityKind::FacebookAccount
                | EntityKind::InstagramAccount
                | EntityKind::TiktokAccount
                | EntityKind::YoutubeAccount
                | EntityKind::GoogleAccount
                | EntityKind::XAccount
                | EntityKind::WechatAccount
        )
    }

    /// One plain-language line about the type, for tooltips in the Types list.
    pub fn description(self) -> &'static str {
        match self {
            EntityKind::Person => "A real person, by name or alias",
            EntityKind::Organisation => "A company, charity, agency or other body",
            EntityKind::Domain => "An internet domain or host name (example.com)",
            EntityKind::IpAddress => "An IPv4 or IPv6 address",
            EntityKind::Network => "A block of IP addresses (CIDR) or an autonomous system",
            EntityKind::Service => "An open port and the software answering on it",
            EntityKind::Url => "A web address, page or file link",
            EntityKind::Email => "An email address",
            EntityKind::PhoneNumber => "A phone number, stored in international form",
            EntityKind::Iban => "An international bank account number (IBAN)",
            EntityKind::BankAccount => "A bank account that is not an IBAN",
            EntityKind::CryptoAddress => "A crypto address on another chain (Litecoin, Dogecoin, …)",
            EntityKind::BitcoinAddress => "A Bitcoin address (legacy 1…/3… or bc1…)",
            EntityKind::TetherAddress => "An address holding Tether (USDT), on Ethereum, Tron, Solana or another chain",
            EntityKind::SolanaAddress => "A Solana address (Base58, 32 bytes)",
            EntityKind::TronAddress => "A Tron address (T…, 34 characters)",
            EntityKind::MoneroAddress => "A Monero address (4…/8…, 95 or 106 characters)",
            EntityKind::EthereumAddress => "An Ethereum or other EVM-chain address (0x and 40 hex digits)",
            EntityKind::OnlineAccount => "A profile on a named site or platform",
            EntityKind::FacebookAccount => "A Facebook profile or page, by URL or user name",
            EntityKind::InstagramAccount => "An Instagram profile, by URL or handle",
            EntityKind::TiktokAccount => "A TikTok profile, by URL or @handle",
            EntityKind::YoutubeAccount => "A YouTube channel, by URL, @handle or channel ID",
            EntityKind::GoogleAccount => "A Google account, by Gmail address or Google ID",
            EntityKind::XAccount => "An X (formerly Twitter) profile, by URL or @handle",
            EntityKind::WechatAccount => "A WeChat account, by WeChat ID",
            EntityKind::Username => "A handle or user name not yet tied to a site",
            EntityKind::Transaction => "A blockchain or bank transaction",
            EntityKind::SwiftBic => "A bank's SWIFT/BIC code (8 or 11 characters)",
            EntityKind::BankCode => "A national bank code: US routing (ABA), UK sort code, AU BSB or IN IFSC",
            EntityKind::PaymentCard => "A payment card number (reports can show only the first 6 and last 4 digits)",
            EntityKind::PaymentAccount => "An account on PayPal, Venmo, Cash App, Zelle, Wise, Revolut, M-Pesa or a similar service",
            EntityKind::ExchangeAccount => "An account at a crypto exchange or other virtual-asset service provider",
            EntityKind::SmartContract => "A smart contract or token contract address",
            EntityKind::Security => "A listed security, by ISIN",
            EntityKind::CompanyNumber => "A company's number in a company register",
            EntityKind::Lei => "A Legal Entity Identifier (ISO 17442, 20 characters)",
            EntityKind::TaxId => "A tax identification or VAT number",
            EntityKind::RealEstate => "Land or a building, by parcel, title or address",
            EntityKind::Vessel => "A ship, by IMO number, MMSI or name",
            EntityKind::Aircraft => "An aircraft, by registration (tail number)",
            EntityKind::Vehicle => "A road vehicle, by VIN or plate",
            EntityKind::ReferenceNumber => "An invoice, contract or court case number",
            EntityKind::Hash => "A file or data hash (MD5, SHA-1, SHA-256 and others)",
            EntityKind::Cve => "A published vulnerability (CVE identifier)",
            EntityKind::Certificate => "A TLS certificate, by fingerprint or serial",
            EntityKind::Document => "A document, report, filing or other file",
            EntityKind::Location => "A place or street address",
            EntityKind::Event => "Something that happened at a time",
            EntityKind::Other => "Anything that fits no other type",
        }
    }

    pub const GROUPS: [&'static str; 6] = ["People and places", "Identity and contact", "Infrastructure", "Money", "Threats", "Other"];

    /// Normalise a value into the key used to de-duplicate entities.
    pub fn normalise(self, value: &str) -> String {
        let v = value.trim();
        match self {
            EntityKind::Domain => v.trim_end_matches('.').to_ascii_lowercase(),
            EntityKind::Username => v.trim_start_matches('@').to_string(),
            EntityKind::Email | EntityKind::Cve | EntityKind::Hash => match self {
                EntityKind::Cve => v.to_ascii_uppercase(),
                _ => v.to_ascii_lowercase(),
            },
            EntityKind::IpAddress => v
                .parse::<std::net::IpAddr>()
                .map(|ip| ip.to_string())
                .unwrap_or_else(|_| v.to_string()),
            EntityKind::Iban => v.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase(),
            EntityKind::PhoneNumber => {
                let digits: String = v.chars().filter(|c| c.is_ascii_digit()).collect();
                if v.starts_with('+') {
                    format!("+{digits}")
                } else {
                    digits
                }
            }
            EntityKind::EthereumAddress => v.to_ascii_lowercase(),
            // Identifiers written with spaces, dots or dashes in many ways.
            EntityKind::SwiftBic | EntityKind::Lei | EntityKind::Security | EntityKind::Vehicle | EntityKind::CompanyNumber => {
                v.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase()
            }
            EntityKind::TaxId => v.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase(),
            EntityKind::PaymentCard => v.chars().filter(|c| c.is_ascii_digit()).collect(),
            // ABA, sort code, BSB: digits only. IFSC: letters and digits, upper case.
            EntityKind::BankCode => v.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase(),
            EntityKind::Aircraft => v.to_ascii_uppercase(),
            EntityKind::Vessel => {
                let up = v.to_ascii_uppercase();
                match up.strip_prefix("IMO") {
                    Some(rest) => format!("IMO {}", rest.trim_start_matches([' ', ':', '-'])),
                    None => v.to_string(),
                }
            }
            EntityKind::SmartContract if v.starts_with("0x") || v.starts_with("0X") => v.to_ascii_lowercase(),
            // Bech32 is case-insensitive; Base58 addresses are kept as typed.
            EntityKind::BitcoinAddress if v.to_ascii_lowercase().starts_with("bc1") => v.to_ascii_lowercase(),
            EntityKind::TetherAddress if v.starts_with("0x") || v.starts_with("0X") => v.to_ascii_lowercase(),
            EntityKind::CryptoAddress => {
                // Ethereum hex addresses and bech32 are case-insensitive;
                // base58 addresses are case-sensitive and kept as typed.
                if v.starts_with("0x") || v.starts_with("0X") || v.to_ascii_lowercase().starts_with("bc1") {
                    v.to_ascii_lowercase()
                } else {
                    v.to_string()
                }
            }
            _ => v.to_string(),
        }
    }
}

/// One property value on an entity or relationship. `from` points at the
/// provenance record that produced it, so each value is traceable.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Property {
    pub key: String,
    pub value: String,
    #[serde(default)]
    pub from: Option<Id>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Entity {
    pub id: Id,
    pub kind: EntityKind,
    /// Canonical identifier (see [`EntityKind::normalise`]).
    pub value: String,
    pub label: String,
    #[serde(default)]
    pub properties: Vec<Property>,
    /// Every way this entity was obtained; the first record is its origin.
    pub provenance: Vec<Provenance>,
    #[serde(default)]
    pub review: Review,
    #[serde(default)]
    pub grading: Grading,
    /// A grade the source suggests (e.g. B2 for a registry). Unconfirmed: it
    /// only becomes the grade when an analyst sets it.
    #[serde(default)]
    pub suggested_grading: Option<Grading>,
    /// Who set the grade, and when (None while it is the F6 default).
    #[serde(default)]
    pub graded_by: Option<String>,
    #[serde(default)]
    pub graded_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Bookmarked by the analyst (a flag shown on the canvas).
    #[serde(default)]
    pub bookmark: bool,
    /// Where the node sits on the canvas (view state, not audit-logged).
    #[serde(default)]
    pub canvas: Option<CanvasPos>,
    pub created_at: DateTime<Utc>,
}

/// A node's position on the canvas. `pinned` nodes stay where the analyst
/// put them when a layout runs.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
pub struct CanvasPos {
    pub x: f32,
    pub y: f32,
    #[serde(default)]
    pub pinned: bool,
}

impl Entity {
    pub fn new(kind: EntityKind, value: &str, label: Option<&str>, provenance: Provenance) -> Entity {
        let value = kind.normalise(value);
        Entity {
            id: new_id(),
            kind,
            label: label.map(str::to_string).unwrap_or_else(|| value.clone()),
            value,
            properties: Vec::new(),
            provenance: vec![provenance],
            review: Review::default(),
            grading: Grading::default(),
            suggested_grading: None,
            graded_by: None,
            graded_at: None,
            notes: String::new(),
            tags: Vec::new(),
            bookmark: false,
            canvas: None,
            created_at: Utc::now(),
        }
    }

    pub fn ai_generated(&self) -> bool {
        self.provenance.first().map(Provenance::is_ai).unwrap_or(false)
    }

    pub fn property(&self, key: &str) -> Option<&str> {
        self.properties.iter().rev().find(|p| p.key == key).map(|p| p.value.as_str())
    }

    /// Set a property, keeping earlier values from other sources. A value
    /// already recorded under the same key is not duplicated.
    pub fn set_property(&mut self, key: &str, value: &str, from: Option<Id>) {
        if self.properties.iter().any(|p| p.key == key && p.value == value) {
            return;
        }
        self.properties.push(Property { key: key.into(), value: value.into(), from });
    }
}

// ---------------------------------------------------------------------------
// Relationships
// ---------------------------------------------------------------------------

/// Well-known relationship kinds. Relationship kinds are open strings so that
/// plugins and later phases can add their own without a format change.
pub mod rel {
    pub const RESOLVES_TO: &str = "resolves_to";
    pub const REVERSE_DNS: &str = "reverse_dns";
    pub const ALIAS_OF: &str = "alias_of";
    pub const HAS_MAIL_SERVER: &str = "has_mail_server";
    pub const HAS_NAME_SERVER: &str = "has_name_server";
    pub const SUBDOMAIN_OF: &str = "subdomain_of";
    pub const ARCHIVED_AS: &str = "archived_as";
    pub const WITHIN_NETWORK: &str = "within_network";
    pub const CONTACT_EMAIL: &str = "contact_email";
    pub const CONTACT_PHONE: &str = "contact_phone";
    pub const MENTIONS: &str = "mentions";
    pub const HOSTED_ON: &str = "hosted_on";
    pub const DIRECTOR_OF: &str = "director_of";
    pub const CONTROLS: &str = "controls";
    pub const OWNS: &str = "owns";
    pub const SENT_FUNDS: &str = "sent_funds";
    /// A payment in a transaction that failed: no money moved.
    pub const ATTEMPTED_PAYMENT: &str = "attempted_payment";
    /// A transfer of nothing, as fraudsters send to get a look-alike address
    /// into somebody's history.
    pub const ZERO_VALUE_TRANSFER: &str = "zero_value_transfer";
    pub const CONTRACT_CALL: &str = "contract_call";

    /// Plain-language label for a relationship kind.
    pub fn label(kind: &str) -> String {
        match kind {
            RESOLVES_TO => "resolves to".into(),
            REVERSE_DNS => "reverse DNS name".into(),
            ALIAS_OF => "alias of".into(),
            HAS_MAIL_SERVER => "mail server".into(),
            HAS_NAME_SERVER => "name server".into(),
            SUBDOMAIN_OF => "subdomain of".into(),
            ARCHIVED_AS => "archived as".into(),
            WITHIN_NETWORK => "within network".into(),
            CONTACT_EMAIL => "contact email".into(),
            CONTACT_PHONE => "contact phone".into(),
            SENT_FUNDS => "sent funds to".into(),
            ATTEMPTED_PAYMENT => "attempted payment to".into(),
            ZERO_VALUE_TRANSFER => "zero-value transfer to".into(),
            CONTRACT_CALL => "called contract".into(),
            other => other.replace('_', " "),
        }
    }
}

/// An amount of money or crypto-asset, kept as a decimal string so that no
/// precision is lost (used by the Money Flow view in a later phase).
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Amount {
    pub value: String,
    pub asset: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Relationship {
    pub id: Id,
    pub kind: String,
    pub from: Id,
    pub to: Id,
    #[serde(default)]
    pub properties: Vec<Property>,
    pub provenance: Vec<Provenance>,
    #[serde(default)]
    pub review: Review,
    #[serde(default)]
    pub grading: Grading,
    /// A grade the source suggests (e.g. B2 for a registry). Unconfirmed: it
    /// only becomes the grade when an analyst sets it.
    #[serde(default)]
    pub suggested_grading: Option<Grading>,
    /// Who set the grade, and when (None while it is the F6 default).
    #[serde(default)]
    pub graded_by: Option<String>,
    #[serde(default)]
    pub graded_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub notes: String,
    /// When the relationship happened (transactions, events) for the Timeline.
    #[serde(default)]
    pub occurred_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub valid_from: Option<DateTime<Utc>>,
    #[serde(default)]
    pub valid_until: Option<DateTime<Utc>>,
    /// Funds moved, for the Money Flow view.
    #[serde(default)]
    pub amount: Option<Amount>,
    /// Weight set by the analyst (drawn as line thickness).
    #[serde(default)]
    pub weight: Option<f64>,
    pub created_at: DateTime<Utc>,
}

/// The property of a link between an address and a transaction that names one
/// part of its amount, and the party on the other side: "500 USDC to <address>".
pub const AMOUNT_PART: &str = "amount.part";

/// The property of a link that says when, as a year or month, for sources that
/// know no day: "2018".
pub const PERIOD: &str = "period";

/// The number in such a part, and the rest of it: the asset and the other party.
fn amount_part(p: &Property) -> Option<(&str, &str)> {
    let part = p.value.split_once(' ').filter(|_| p.key == AMOUNT_PART);
    part.filter(|(number, _)| compare_decimals(number, "0").is_some())
}

impl Relationship {
    pub fn new(kind: &str, from: Id, to: Id, provenance: Provenance) -> Relationship {
        Relationship {
            id: new_id(),
            kind: kind.to_string(),
            from,
            to,
            properties: Vec::new(),
            provenance: vec![provenance],
            review: Review::default(),
            grading: Grading::default(),
            suggested_grading: None,
            graded_by: None,
            graded_at: None,
            notes: String::new(),
            occurred_at: None,
            valid_from: None,
            valid_until: None,
            amount: None,
            weight: None,
            created_at: Utc::now(),
        }
    }

    pub fn ai_generated(&self) -> bool {
        self.provenance.first().map(Provenance::is_ai).unwrap_or(false)
    }

    /// Whether this link states the same fact as another one of its kind
    /// between the same two items. Money paid on another day, or another sum,
    /// is another payment. One transaction happens at one time, and when an
    /// amount names its parts, another list may show other parts of it.
    pub fn same_fact(&self, other: &Relationship, in_transaction: bool) -> bool {
        let in_parts = |r: &Relationship| r.properties.iter().any(|p| amount_part(p).is_some());
        let period = |r: &Relationship| r.properties.iter().find(|p| p.key == PERIOD).map(|p| p.value.clone());
        match (&self.amount, &other.amount) {
            (Some(a), Some(b)) if in_transaction => a == b || (a.asset == b.asset && (in_parts(self) || in_parts(other))),
            (a, b) => a == b && self.occurred_at == other.occurred_at && period(self) == period(other),
        }
    }

    /// Take over what another account of the same fact says. What moved in a
    /// transaction is the sum of its parts, and a part that two accounts show
    /// counts once.
    pub fn learn(&mut self, amount: Option<Amount>, at: Option<DateTime<Utc>>, properties: Vec<Property>) {
        if at.is_some() && (self.occurred_at.is_none() || self.amount.is_none()) {
            self.occurred_at = at;
        }
        for new in properties {
            let known = self.properties.iter_mut().find(|p| match (amount_part(p), amount_part(&new)) {
                (Some((_, what)), Some((_, other))) => what == other,
                _ => p.key == new.key && p.value == new.value,
            });
            match known {
                Some(p) => {
                    if let (Some((old, _)), Some((more, _))) = (amount_part(p), amount_part(&new)) {
                        if compare_decimals(more, old) == Some(Ordering::Greater) {
                            *p = new;
                        }
                    }
                }
                None => self.properties.push(new),
            }
        }
        if let Some(mut amount) = amount {
            let parts = self.properties.iter().filter_map(amount_part).map(|(n, _)| n.to_string());
            if let Some(sum) = parts.reduce(|a, b| add_decimals(&a, &b).unwrap_or(a)) {
                amount.value = sum;
            }
            self.amount = Some(amount);
        }
    }

    /// Take over everything that another link holds that states the same fact.
    pub fn absorb(&mut self, other: Relationship) {
        self.learn(other.amount, other.occurred_at, other.properties);
        for p in other.provenance {
            if !self.provenance.iter().any(|x| x.id == p.id) {
                self.provenance.push(p);
            }
        }
        let notes = other.notes.trim();
        if !notes.is_empty() && !self.notes.contains(notes) {
            if !self.notes.trim().is_empty() {
                self.notes.push_str("\n\n");
            }
            self.notes.push_str(notes);
        }
        if self.review.status == ReviewStatus::Unreviewed {
            self.review = other.review;
        }
        if self.graded_by.is_none() && other.graded_by.is_some() {
            (self.grading, self.graded_by, self.graded_at) = (other.grading, other.graded_by, other.graded_at);
        }
        if self.graded_by.is_none() {
            self.suggested_grading = self.suggested_grading.or(other.suggested_grading);
        }
        self.valid_from = self.valid_from.or(other.valid_from);
        self.valid_until = self.valid_until.or(other.valid_until);
        self.weight = self.weight.or(other.weight);
    }
}

// ---------------------------------------------------------------------------
// Provenance, review and grading
// ---------------------------------------------------------------------------

/// How something was obtained.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Method {
    /// A built-in lookup run.
    Lookup {
        lookup_id: String,
        lookup_version: String,
        run_id: Id,
        inputs: Vec<String>,
        contacted_target: bool,
    },
    /// An external plugin run (same shape as a lookup, separate so the
    /// plugin's own version and manifest hash are kept).
    Plugin {
        plugin_id: String,
        plugin_version: String,
        manifest_sha256: String,
        run_id: Id,
        inputs: Vec<String>,
        contacted_target: bool,
    },
    /// Entered or edited by a person.
    Human { analyst: String },
    /// Pulled out of a piece of evidence (pasted text, captured page).
    Extraction {
        extractor: String,
        extractor_version: String,
        evidence_id: Id,
        /// Byte offsets into the evidence text the value came from.
        span: (usize, usize),
        quote: String,
    },
    /// Produced by an AI model (later phase). Must cite a quote or evidence.
    Ai {
        provider: String,
        model: String,
        prompt_sha256: String,
        citations: Vec<Citation>,
    },
    /// Imported from a file.
    Import { file_name: String, sha256: String },
}

/// A supporting quote or evidence item.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Citation {
    pub evidence_id: Option<Id>,
    pub quote: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Provenance {
    pub id: Id,
    pub method: Method,
    pub obtained_at: DateTime<Utc>,
    /// The analyst who ran the lookup or made the entry.
    pub obtained_by: String,
    /// SHA-256 of the raw response or captured file this came from.
    #[serde(default)]
    pub raw_sha256: Option<String>,
    #[serde(default)]
    pub evidence_ids: Vec<Id>,
}

impl Provenance {
    pub fn new(method: Method, by: &str) -> Provenance {
        Provenance {
            id: new_id(),
            method,
            obtained_at: Utc::now(),
            obtained_by: by.to_string(),
            raw_sha256: None,
            evidence_ids: Vec::new(),
        }
    }

    pub fn human(analyst: &str) -> Provenance {
        Provenance::new(Method::Human { analyst: analyst.to_string() }, analyst)
    }

    pub fn is_ai(&self) -> bool {
        matches!(self.method, Method::Ai { .. })
    }

    pub fn contacted_target(&self) -> bool {
        match &self.method {
            Method::Lookup { contacted_target, .. } | Method::Plugin { contacted_target, .. } => *contacted_target,
            _ => false,
        }
    }

    /// One-line plain-language description.
    pub fn describe(&self) -> String {
        match &self.method {
            Method::Lookup { lookup_id, inputs, .. } => format!("Lookup {lookup_id} on {}", inputs.join(", ")),
            Method::Plugin { plugin_id, inputs, .. } => format!("Plugin {plugin_id} on {}", inputs.join(", ")),
            Method::Human { analyst } => format!("Entered by {analyst}"),
            Method::Extraction { extractor, quote, .. } => format!("Extracted by {extractor} from \u{201c}{quote}\u{201d}"),
            Method::Ai { provider, model, .. } => format!("AI-generated ({provider} {model})"),
            Method::Import { file_name, .. } => format!("Imported from {file_name}"),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStatus {
    #[default]
    Unreviewed,
    Confirmed,
    Rejected,
    /// Confirmed, and then confirmed again by a different person.
    SecondReviewConfirmed,
}

impl ReviewStatus {
    pub fn label(self) -> &'static str {
        match self {
            ReviewStatus::Unreviewed => "Unreviewed",
            ReviewStatus::Confirmed => "Confirmed",
            ReviewStatus::Rejected => "Rejected",
            ReviewStatus::SecondReviewConfirmed => "Confirmed by a second reviewer",
        }
    }
    /// Confirmed by at least one person.
    pub fn is_confirmed(self) -> bool {
        matches!(self, ReviewStatus::Confirmed | ReviewStatus::SecondReviewConfirmed)
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct Review {
    pub status: ReviewStatus,
    #[serde(default)]
    pub by: Option<String>,
    #[serde(default)]
    pub at: Option<DateTime<Utc>>,
    /// For a second-reviewer confirmation: the first confirmation.
    #[serde(default)]
    pub first_by: Option<String>,
    #[serde(default)]
    pub first_at: Option<DateTime<Utc>>,
}

/// Source reliability, A–F (Admiralty / NATO system).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default, Hash, PartialOrd, Ord)]
pub enum Reliability {
    A,
    B,
    C,
    D,
    E,
    #[default]
    F,
}

impl Reliability {
    pub const ALL: [Reliability; 6] = [Reliability::A, Reliability::B, Reliability::C, Reliability::D, Reliability::E, Reliability::F];
    pub fn letter(self) -> &'static str {
        ["A", "B", "C", "D", "E", "F"][self as usize]
    }
    pub fn label(self) -> &'static str {
        match self {
            Reliability::A => "completely reliable",
            Reliability::B => "usually reliable",
            Reliability::C => "fairly reliable",
            Reliability::D => "not usually reliable",
            Reliability::E => "unreliable",
            Reliability::F => "reliability cannot be judged",
        }
    }
}

/// Information credibility, 1–6 (Admiralty / NATO system).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default, Hash, PartialOrd, Ord)]
pub enum Credibility {
    #[serde(rename = "1")]
    Confirmed,
    #[serde(rename = "2")]
    ProbablyTrue,
    #[serde(rename = "3")]
    PossiblyTrue,
    #[serde(rename = "4")]
    Doubtful,
    #[serde(rename = "5")]
    Improbable,
    #[default]
    #[serde(rename = "6")]
    CannotBeJudged,
}

impl Credibility {
    pub const ALL: [Credibility; 6] = [
        Credibility::Confirmed,
        Credibility::ProbablyTrue,
        Credibility::PossiblyTrue,
        Credibility::Doubtful,
        Credibility::Improbable,
        Credibility::CannotBeJudged,
    ];
    pub fn digit(self) -> u8 {
        self as u8 + 1
    }
    pub fn label(self) -> &'static str {
        match self {
            Credibility::Confirmed => "confirmed by other sources",
            Credibility::ProbablyTrue => "probably true",
            Credibility::PossiblyTrue => "possibly true",
            Credibility::Doubtful => "doubtful",
            Credibility::Improbable => "improbable",
            Credibility::CannotBeJudged => "truth cannot be judged",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default, Hash)]
pub struct Grading {
    pub reliability: Reliability,
    pub credibility: Credibility,
}

impl Grading {
    pub fn new(reliability: Reliability, credibility: Credibility) -> Grading {
        Grading { reliability, credibility }
    }
    /// e.g. "B2".
    pub fn code(&self) -> String {
        format!("{}{}", self.reliability.letter(), self.credibility.digit())
    }
    /// Parse a code such as "B2".
    pub fn parse(code: &str) -> Option<Grading> {
        let c = code.trim().to_ascii_uppercase();
        let mut ch = c.chars();
        let r = match ch.next()? {
            'A' => Reliability::A,
            'B' => Reliability::B,
            'C' => Reliability::C,
            'D' => Reliability::D,
            'E' => Reliability::E,
            'F' => Reliability::F,
            _ => return None,
        };
        let d = ch.next()?.to_digit(10)?;
        if ch.next().is_some() || !(1..=6).contains(&d) {
            return None;
        }
        Some(Grading { reliability: r, credibility: Credibility::ALL[(d - 1) as usize] })
    }
    /// e.g. "B2 (usually reliable / probably true)".
    pub fn describe(&self) -> String {
        format!("{} ({} / {})", self.code(), self.reliability.label(), self.credibility.label())
    }
}

// ---------------------------------------------------------------------------
// Sources and evidence
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Lookup,
    Plugin,
    Website,
    File,
    PastedText,
    Person,
    Ai,
    #[serde(other)]
    Other,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Source {
    pub id: Id,
    pub kind: SourceKind,
    pub name: String,
    /// Lookup id, plugin id, site origin or file name.
    pub reference: String,
    #[serde(default)]
    pub default_grading: Grading,
    /// The grade this source suggests for what it returns (unconfirmed).
    #[serde(default)]
    pub suggested_grade: Option<Grading>,
    #[serde(default)]
    pub notes: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// Raw response of a lookup.
    LookupResponse,
    /// A web page or remote file fetched by Capture.
    WebCapture,
    /// A local file captured into the case.
    FileCapture,
    /// Text pasted by the analyst.
    PastedText,
    /// First-hand observation or sworn/dated statement recorded by the analyst.
    Attestation,
    /// Output of a plugin.
    PluginOutput,
    /// Output of an AI model (later phase).
    AiOutput,
    #[serde(other)]
    Other,
}

impl EvidenceKind {
    pub fn label(self) -> &'static str {
        match self {
            EvidenceKind::LookupResponse => "Lookup response",
            EvidenceKind::WebCapture => "Web capture",
            EvidenceKind::FileCapture => "File capture",
            EvidenceKind::PastedText => "Pasted text",
            EvidenceKind::Attestation => "Analyst attestation",
            EvidenceKind::PluginOutput => "Plugin output",
            EvidenceKind::AiOutput => "AI output",
            EvidenceKind::Other => "Other",
        }
    }
}

/// An RFC 3161 time-stamp token obtained for a piece of evidence.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct TimestampToken {
    pub tsa_url: String,
    /// SHA-256 of the DER `TimeStampResp`; the bytes are stored as a blob.
    pub response_sha256: String,
    pub hashed_sha256: String,
    #[serde(default)]
    pub gen_time: Option<String>,
    #[serde(default)]
    pub serial_hex: Option<String>,
    pub requested_at: DateTime<Utc>,
}

/// Inbound C2PA Content Credentials parsed from captured media or documents.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct C2paInfo {
    pub manifest_sha256: String,
    pub claim_generator: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub signer: Option<String>,
    #[serde(default)]
    pub signed_at: Option<String>,
    /// `"valid"`, `"untrusted_signer"`, `"invalid"`, or `"unknown"`.
    #[serde(default)]
    pub validation_status: String,
    #[serde(default)]
    pub validation_notes: Vec<String>,
    #[serde(default)]
    pub actions: Vec<String>,
    /// True when C2PA assertions declare algorithmic/AI generation (IPTC digitalSourceType).
    #[serde(default)]
    pub ai_generated: bool,
    #[serde(default)]
    pub digital_source_type: Option<String>,
    #[serde(default)]
    pub ingredients_count: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Evidence {
    pub id: Id,
    pub kind: EvidenceKind,
    pub title: String,
    pub source_id: Option<Id>,
    /// SHA-256 of the stored bytes, lowercase hex. The bytes live in the
    /// case's blob store under this hash.
    pub sha256: String,
    pub size: u64,
    #[serde(default)]
    pub media_type: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub final_url: Option<String>,
    pub retrieved_at: DateTime<Utc>,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub http_headers: Vec<(String, String)>,
    #[serde(default)]
    pub request: Option<String>,
    #[serde(default)]
    pub timestamp: Option<TimestampToken>,
    #[serde(default)]
    pub c2pa: Option<C2paInfo>,
    pub provenance: Provenance,
    #[serde(default)]
    pub grading: Grading,
    /// A grade the source suggests (e.g. B2 for a registry). Unconfirmed: it
    /// only becomes the grade when an analyst sets it.
    #[serde(default)]
    pub suggested_grading: Option<Grading>,
    /// Who set the grade, and when (None while it is the F6 default).
    #[serde(default)]
    pub graded_by: Option<String>,
    #[serde(default)]
    pub graded_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub notes: String,
    /// True if this response was served from the case's lookup cache.
    #[serde(default)]
    pub from_cache: bool,
}

// ---------------------------------------------------------------------------
// Findings: questions, hypotheses, claims
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Question {
    pub id: Id,
    pub text: String,
    #[serde(default)]
    pub notes: String,
    pub created_at: DateTime<Utc>,
    pub created_by: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Hypothesis {
    pub id: Id,
    pub question_id: Id,
    pub text: String,
    #[serde(default)]
    pub notes: String,
    pub created_at: DateTime<Utc>,
    pub created_by: String,
}

/// Standard estimative language (after US ICD 203), with the numeric range
/// each phrase stands for.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    AlmostNoChance,
    VeryUnlikely,
    Unlikely,
    #[default]
    RoughlyEvenChance,
    Likely,
    VeryLikely,
    AlmostCertainly,
}

impl Confidence {
    pub const ALL: [Confidence; 7] = [
        Confidence::AlmostNoChance,
        Confidence::VeryUnlikely,
        Confidence::Unlikely,
        Confidence::RoughlyEvenChance,
        Confidence::Likely,
        Confidence::VeryLikely,
        Confidence::AlmostCertainly,
    ];
    pub fn phrase(self) -> &'static str {
        match self {
            Confidence::AlmostNoChance => "almost no chance",
            Confidence::VeryUnlikely => "very unlikely",
            Confidence::Unlikely => "unlikely",
            Confidence::RoughlyEvenChance => "roughly even chance",
            Confidence::Likely => "likely",
            Confidence::VeryLikely => "very likely",
            Confidence::AlmostCertainly => "almost certainly",
        }
    }
    /// Probability range in percent.
    pub fn range(self) -> (u8, u8) {
        match self {
            Confidence::AlmostNoChance => (1, 5),
            Confidence::VeryUnlikely => (5, 20),
            Confidence::Unlikely => (20, 45),
            Confidence::RoughlyEvenChance => (45, 55),
            Confidence::Likely => (55, 80),
            Confidence::VeryLikely => (80, 95),
            Confidence::AlmostCertainly => (95, 99),
        }
    }
    /// e.g. "likely (55–80%)".
    pub fn describe(self) -> String {
        let (lo, hi) = self.range();
        format!("{} ({lo}\u{2013}{hi}%)", self.phrase())
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Stance {
    Supports,
    Weakens,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct ClaimLink {
    pub hypothesis_id: Id,
    pub stance: Stance,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Claim {
    pub id: Id,
    pub text: String,
    #[serde(default)]
    pub links: Vec<ClaimLink>,
    #[serde(default)]
    pub confidence: Confidence,
    #[serde(default)]
    pub evidence_ids: Vec<Id>,
    #[serde(default)]
    pub entity_ids: Vec<Id>,
    #[serde(default)]
    pub relationship_ids: Vec<Id>,
    #[serde(default)]
    pub quotes: Vec<Citation>,
    pub provenance: Provenance,
    #[serde(default)]
    pub review: Review,
    #[serde(default)]
    pub notes: String,
    /// Where the claim card sits on the canvas (view state, not audit-logged).
    #[serde(default)]
    pub canvas: Option<CanvasPos>,
    pub created_at: DateTime<Utc>,
}

impl Claim {
    pub fn ai_generated(&self) -> bool {
        self.provenance.is_ai()
    }
}

// ---------------------------------------------------------------------------
// Review Queue: lookup runs and their proposed results
// ---------------------------------------------------------------------------

/// Points at an entity either by id or by kind + value (for entities that a
/// lookup proposes in the same run).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Hash)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum EntityRef {
    Id { id: Id },
    Key { kind: EntityKind, value: String },
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// From the proposed entity to the other one.
    Outgoing,
    /// From the other entity to the proposed one.
    Incoming,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct ProposedLink {
    pub kind: String,
    pub direction: Direction,
    pub other: EntityRef,
    #[serde(default)]
    pub properties: Vec<(String, String)>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProposedItem {
    /// A new (or already known) entity, with links to other entities.
    Entity {
        kind: EntityKind,
        value: String,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        properties: Vec<(String, String)>,
        #[serde(default)]
        links: Vec<ProposedLink>,
    },
    /// New properties for an existing entity.
    Properties { target: EntityRef, properties: Vec<(String, String)> },
}

impl ProposedItem {
    pub fn summary(&self) -> String {
        match self {
            ProposedItem::Entity { kind, value, label, links, .. } => {
                let name = label.clone().unwrap_or_else(|| value.clone());
                match links.first() {
                    Some(l) => format!("{name} ({}, {})", kind.label(), rel::label(&l.kind)),
                    None => format!("{name} ({})", kind.label()),
                }
            }
            ProposedItem::Properties { properties, .. } => {
                let keys: Vec<String> =
                    properties.iter().take(4).map(|(k, v)| format!("{k}: {}", crate::util::shorten(v, 40))).collect();
                format!("Properties: {}", keys.join("; "))
            }
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    #[default]
    Pending,
    Accepted,
    Rejected,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct ProposedResult {
    pub id: Id,
    pub item: ProposedItem,
    #[serde(default)]
    pub decision: Decision,
    #[serde(default)]
    pub decided_by: Option<String>,
    #[serde(default)]
    pub decided_at: Option<DateTime<Utc>>,
    /// The raw evidence this result was read from.
    #[serde(default)]
    pub evidence_ids: Vec<Id>,
    /// The fragment of the response or text it came from.
    #[serde(default)]
    pub quote: Option<String>,
    /// Extraction span, for results pulled from text.
    #[serde(default)]
    pub span: Option<(usize, usize)>,
    /// Existing entities this proposed name probably refers to (see
    /// [`crate::matching`]). Only a suggestion: the analyst confirms it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub possible_matches: Vec<PossibleMatch>,
    /// True when this result was added by Bananalyst's deterministic pattern
    /// checks during an AI run rather than proposed by the LLM itself.
    #[serde(default, skip_serializing_if = "is_false")]
    pub detected_by_pattern: bool,
    /// Entity this result resolved to when accepted or matched (used to wire
    /// links across out-of-order Review Queue decisions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_entity_id: Option<Id>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// An existing case entity that a proposed one probably is, and why.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct PossibleMatch {
    pub entity_id: Id,
    pub label: String,
    pub reason: String,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RunStatus {
    Running,
    Finished,
    Failed { message: String },
    Blocked { reason: String },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RunInput {
    pub entity_id: Option<Id>,
    pub kind: EntityKind,
    pub value: String,
    /// A local file for tools that read files (e.g. a real file on disk).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// In-memory evidence bytes staged ephemerally inside a tool's private
    /// working directory (0600 on Unix) and deleted immediately on exit.
    /// Never serialized into case files.
    #[serde(skip)]
    pub file_blob: Option<(String, std::sync::Arc<Vec<u8>>)>,
}

impl RunInput {
    pub fn new(entity_id: Option<Id>, kind: EntityKind, value: impl Into<String>) -> RunInput {
        RunInput { entity_id, kind, value: value.into(), file: None, file_blob: None }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LookupRun {
    pub id: Id,
    pub lookup_id: String,
    pub lookup_name: String,
    pub lookup_version: String,
    pub contacts_target: bool,
    /// Grade the lookup's source suggests for its results (unconfirmed).
    #[serde(default)]
    pub suggested_grade: Option<Grading>,
    pub inputs: Vec<RunInput>,
    pub started_at: DateTime<Utc>,
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
    pub run_by: String,
    pub status: RunStatus,
    #[serde(default)]
    pub evidence_ids: Vec<Id>,
    #[serde(default)]
    pub results: Vec<ProposedResult>,
    #[serde(default)]
    pub notes: Vec<String>,
}

impl LookupRun {
    pub fn pending(&self) -> usize {
        self.results.iter().filter(|r| r.decision == Decision::Pending).count()
    }
    pub fn title(&self) -> String {
        let inputs: Vec<&str> = self.inputs.iter().map(|i| i.value.as_str()).collect();
        let shown = if inputs.len() > 2 {
            format!("{} and {} more", inputs[..2].join(", "), inputs.len() - 2)
        } else {
            inputs.join(", ")
        };
        format!("{} on {}", self.lookup_name, shown)
    }
}

// ---------------------------------------------------------------------------
// Watch-lists (later phase; matches are highlighted everywhere)
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WatchEntry {
    pub kind: EntityKind,
    pub value: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Watchlist {
    pub id: Id,
    pub name: String,
    pub entries: Vec<WatchEntry>,
    pub provenance: Provenance,
}

// ---------------------------------------------------------------------------
// Case settings
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CaseSettings {
    /// Blocks every lookup and capture that contacts the target directly.
    #[serde(default)]
    pub quiet_mode: bool,
    /// AI assistant may only use local models (127.0.0.1 / localhost). Off by
    /// default; investigators turn it on for cases that must not leave the
    /// computer. Cases saved with it on keep it on.
    #[serde(default)]
    pub local_models_only: bool,
    /// AI assistant enabled (later phase). Off by default.
    #[serde(default)]
    pub ai_enabled: bool,
    /// RFC 3161 time-stamp authority URL, if one is configured.
    #[serde(default)]
    pub tsa_url: Option<String>,
    /// How long cached lookup responses are reused, in hours.
    #[serde(default = "default_cache_hours")]
    pub cache_hours: u32,
    /// Opt-in: offer "DNS via DNS-over-HTTPS resolver", which Quiet mode
    /// allows (the plain DNS lookup stays blocked).
    #[serde(default)]
    pub dns_over_https: bool,
    /// The RFC 8484 resolver used when `dns_over_https` is on.
    #[serde(default = "default_doh")]
    pub doh_resolver: String,
    /// Largest total size of raw responses from rejected results put in an
    /// Evidence Bundle's rejected/ folder, in megabytes.
    #[serde(default = "default_rejected_cap")]
    pub rejected_bundle_cap_mb: u32,
    /// ISO 3166 two-letter country for reading national-format phone
    /// numbers in pasted text (results are marked unconfirmed).
    #[serde(default)]
    pub default_country: Option<String>,
    /// Where new lookup results go: straight onto the canvas (default) or
    /// to the Review Queue first.
    #[serde(default)]
    pub results_mode: ResultsMode,
    /// Most entities one lookup run adds (the raw response is always kept).
    #[serde(default = "default_results_per_lookup")]
    pub results_per_lookup: u32,
    /// Optional per-case outbound proxy URL (`http://`, `https://`, `socks5://`,
    /// or `socks5h://` e.g. `socks5h://127.0.0.1:9050` for Tor with remote DNS).
    #[serde(default)]
    pub proxy_url: Option<String>,
    /// Largest single local file attachment accepted into this case, in megabytes.
    /// Defaults to 50 MB to keep single-file `.bcase` archives fast and portable;
    /// analysts can raise it up to 2048 MB in Settings with a size warning.
    #[serde(default = "default_max_file_capture_mb")]
    pub max_file_capture_mb: u32,
    /// Outbound HTTP User-Agent profile for lookups and captures in this case.
    #[serde(default)]
    pub user_agent: UserAgentProfile,
    /// Optional OPSEC split: separate hash-only Gravatar from plaintext-query
    /// PGP keyserver lookups (off by default, keeping both combined).
    #[serde(default)]
    pub split_email_lookups: bool,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UserAgentProfile {
    /// Identify as Bananalyst (default, honest for public APIs).
    #[default]
    Bananalyst,
    /// Standard desktop browser User-Agent string.
    DesktopBrowser,
    /// Analyst-specified User-Agent string.
    Custom { value: String },
}

impl UserAgentProfile {
    pub fn header_value(&self) -> String {
        match self {
            UserAgentProfile::Bananalyst => crate::net::USER_AGENT.to_string(),
            UserAgentProfile::DesktopBrowser => crate::net::DESKTOP_USER_AGENT.to_string(),
            UserAgentProfile::Custom { value } => {
                let t = value.trim();
                if t.is_empty() {
                    crate::net::USER_AGENT.to_string()
                } else {
                    t.to_string()
                }
            }
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            UserAgentProfile::Bananalyst => "Bananalyst (default)",
            UserAgentProfile::DesktopBrowser => "Desktop browser (Firefox ESR)",
            UserAgentProfile::Custom { .. } => "Custom",
        }
    }
}

/// Default Tor SOCKS5h endpoint (remote DNS resolution via Tor).
pub const TOR_PROXY_URL: &str = "socks5h://127.0.0.1:9050";

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum ResultsMode {
    #[default]
    Canvas,
    ReviewQueue,
}

pub const MAX_RESULTS_PER_LOOKUP: u32 = 10_000;

fn default_results_per_lookup() -> u32 {
    50
}

/// Items folded into one node on the canvas (for example 300 subdomains
/// from one lookup). Double-click opens it; members keep their own
/// provenance. Watch-list hits are never folded.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct CanvasGroup {
    pub id: Id,
    pub label: String,
    pub kind: EntityKind,
    pub members: Vec<Id>,
    /// The item the members hang off (the lookup's input), if any.
    #[serde(default)]
    pub anchor: Option<Id>,
    /// Opened groups show their members.
    #[serde(default)]
    pub open: bool,
    #[serde(default)]
    pub run_id: Option<Id>,
}

pub const DEFAULT_MAX_FILE_CAPTURE_MB: u32 = 50;
pub const HARD_MAX_FILE_CAPTURE_MB: u32 = 2048;

fn default_max_file_capture_mb() -> u32 {
    DEFAULT_MAX_FILE_CAPTURE_MB
}

fn default_doh() -> String {
    crate::lookup::doh::DEFAULT_RESOLVER.to_string()
}
fn default_rejected_cap() -> u32 {
    100
}

fn default_cache_hours() -> u32 {
    24
}

impl Default for CaseSettings {
    fn default() -> Self {
        CaseSettings {
            quiet_mode: false,
            local_models_only: false,
            ai_enabled: false,
            tsa_url: None,
            cache_hours: 24,
            dns_over_https: false,
            doh_resolver: default_doh(),
            rejected_bundle_cap_mb: default_rejected_cap(),
            default_country: None,
            results_mode: ResultsMode::Canvas,
            results_per_lookup: default_results_per_lookup(),
            proxy_url: None,
            max_file_capture_mb: default_max_file_capture_mb(),
            user_agent: UserAgentProfile::Bananalyst,
            split_email_lookups: false,
        }
    }
}

/// Free-form extension data for later phases and plugins.
pub type Extensions = BTreeMap<String, serde_json::Value>;

/// `0x` followed by exactly 40 hex digits.
pub fn is_ethereum_hex(value: &str) -> bool {
    let v = value.trim();
    let Some(hex) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) else { return false };
    hex.len() == 40 && hex.chars().all(|c| c.is_ascii_hexdigit())
}

/// The platform account a profile URL points to, if it is one: a single
/// profile path on Facebook, Instagram, TikTok (`/@handle`), YouTube
/// (`/@handle`, `/channel/…`, `/c/…`, `/user/…`) or X / Twitter. Posts,
/// searches, groups and other pages are not accounts and return `None`.
pub fn platform_account(value: &str) -> Option<EntityKind> {
    let v = value.trim();
    let rest = v.split_once("://").map(|(_, r)| r)?;
    let (host, path) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let host = host.rsplit('@').next().unwrap_or(host).to_ascii_lowercase();
    let host = host.trim_start_matches("www.").trim_start_matches("m.").trim_start_matches("mobile.");
    let path = path.split(['?', '#']).next().unwrap_or("");
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    const NOT_PROFILES: &[&str] = &[
        "share", "sharer", "sharer.php", "login", "login.php", "home", "home.php", "watch", "explore", "reel", "reels", "p", "tv", "stories", "status",
        "i", "search", "hashtag", "intent", "events", "groups", "marketplace", "help", "settings", "about", "privacy", "policies", "legal", "photo.php",
        "story.php", "permalink.php", "messages", "notifications", "feed", "results", "shorts", "playlist", "embed", "tag", "music", "discover",
    ];
    let one = |segs: &[&str]| segs.len() == 1 && !NOT_PROFILES.contains(&segs[0].to_ascii_lowercase().as_str());
    match host {
        "facebook.com" | "fb.com" => {
            // profile.php?id=… is a profile too.
            if segs == ["profile.php"] && v.contains("id=") {
                return Some(EntityKind::FacebookAccount);
            }
            one(&segs).then_some(EntityKind::FacebookAccount)
        }
        "instagram.com" => one(&segs).then_some(EntityKind::InstagramAccount),
        "tiktok.com" => (segs.len() == 1 && segs[0].starts_with('@') && segs[0].len() > 1).then_some(EntityKind::TiktokAccount),
        "youtube.com" => match segs.as_slice() {
            [h] if h.starts_with('@') && h.len() > 1 => Some(EntityKind::YoutubeAccount),
            ["channel" | "c" | "user", _] => Some(EntityKind::YoutubeAccount),
            _ => None,
        },
        "x.com" | "twitter.com" => one(&segs).then_some(EntityKind::XAccount),
        _ => None,
    }
}

/// The chain a crypto address belongs to, from its format and checksum:
/// Bitcoin (Base58Check / Bech32), Ethereum (0x + 40 hex), Tron (Base58Check,
/// version 0x41), Monero (Keccak checksum) and Solana (Base58 of 32 bytes; no
/// checksum, so checked last). Tether is never inferred: it is a token on
/// these chains, not a format.
pub fn crypto_chain(value: &str) -> Option<EntityKind> {
    let v = value.trim();
    if is_ethereum_hex(v) {
        Some(EntityKind::EthereumAddress)
    } else if crate::extract::btc_bech32_valid(v) || crate::extract::btc_base58_valid(v) {
        Some(EntityKind::BitcoinAddress)
    } else if crate::extract::tron_valid(v) {
        Some(EntityKind::TronAddress)
    } else if crate::extract::monero_valid(v) {
        Some(EntityKind::MoneroAddress)
    } else if crate::extract::solana_shaped(v) {
        Some(EntityKind::SolanaAddress)
    } else {
        None
    }
}

/// Whether a lookup or tool that accepts `accepts` takes this item. It does
/// if it accepts the item's type or an equivalent one (an old "crypto
/// address" holding a Bitcoin address is a Bitcoin address; a profile URL is
/// also a URL), and a tool that accepts "crypto address" takes an address on
/// any chain (that is what the type meant in tool descriptions).
pub fn accepts_item(accepts: &[EntityKind], kind: EntityKind, value: &str) -> bool {
    if kind == EntityKind::TetherAddress {
        if accepts.contains(&EntityKind::CryptoAddress) {
            return true;
        }
        let has_chain_type = accepts.iter().any(|k| {
            matches!(
                k,
                EntityKind::BitcoinAddress
                    | EntityKind::EthereumAddress
                    | EntityKind::TronAddress
                    | EntityKind::SolanaAddress
                    | EntityKind::MoneroAddress
                    | EntityKind::SmartContract
            )
        });
        if !has_chain_type {
            return accepts.contains(&EntityKind::TetherAddress);
        }
        return match crypto_chain(value) {
            Some(EntityKind::EthereumAddress) => {
                accepts.contains(&EntityKind::EthereumAddress) || accepts.contains(&EntityKind::SmartContract)
            }
            Some(chain) => accepts.contains(&chain),
            None => false,
        };
    }
    kind.equivalents(value).iter().any(|k| accepts.contains(k)) || accepts_kind(accepts, kind)
}

/// [`accepts_item`] when only the type is known (menus that summarise kinds).
pub fn accepts_kind(accepts: &[EntityKind], kind: EntityKind) -> bool {
    accepts.contains(&kind) || (kind.is_crypto() && accepts.contains(&EntityKind::CryptoAddress))
}

/// The payment service a profile link points to: PayPal (paypal.me,
/// paypal.com/paypalme), Venmo, Cash App (cash.app/$tag), Wise and Revolut.
pub fn payment_service(value: &str) -> Option<&'static str> {
    let v = value.trim();
    let rest = v.split_once("://").map(|(_, r)| r)?;
    let (host, path) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let host = host.to_ascii_lowercase();
    let host = host.trim_start_matches("www.");
    let segs: Vec<&str> = path.split(['?', '#']).next().unwrap_or("").split('/').filter(|s| !s.is_empty()).collect();
    match (host, segs.as_slice()) {
        ("paypal.me", [_, ..]) | ("paypal.com", ["paypalme", _, ..]) => Some("PayPal"),
        ("venmo.com", ["u", _]) | ("venmo.com", [_]) | ("account.venmo.com", ["u", _]) => Some("Venmo"),
        ("cash.app", [t]) if t.starts_with('$') => Some("Cash App"),
        ("wise.com", ["pay", "me", _]) => Some("Wise"),
        ("revolut.me", [_]) => Some("Revolut"),
        _ => None,
    }
}
