# References

The public documentation Bananalyst relies on. `BUILD_LOG.md` cites these entries by their
key (for example **[RFC 9083]**) instead of repeating links. Only public specifications,
standards and library documentation are listed; no commercial product was studied.

## Requested core references

| Key | What it is | Used for | Link |
| --- | --- | --- | --- |
| RFC 9082 | Registration Data Access Protocol (RDAP) query format | RDAP lookup: `domain/<name>` and `ip/<address>` queries | <https://www.rfc-editor.org/info/rfc9082/> |
| RFC 9083 | JSON responses for RDAP | RDAP lookup: reading handles, status, events, nameservers, entities, `publicIds` | <https://www.rfc-editor.org/info/rfc9083/> |
| Wayback API | Internet Archive Wayback Availability API | Wayback lookup: closest and earliest copies | <https://archive.org/help/wayback_api.php> |
| RFC 3161 | Internet X.509 PKI Time-Stamp Protocol (TSP) | Time-stamp requests and tokens for captures | <https://www.rfc-editor.org/info/rfc3161/> |
| c2pa-rs | Content Authenticity Initiative's Rust SDK for C2PA | Planned C2PA phase; `Evidence.c2pa` is reserved for it | <https://github.com/contentauth/c2pa-rs> and <https://docs.rs/c2pa/latest/c2pa/> |
| integrity-v2 | Starling Lab for Data Integrity (Stanford/USC) — `integrity-v2` | Evidence Bundle layout, IPFS CIDv1 & asset attribute naming (`docs/attributes.md`; independent Rust implementation) | <https://github.com/starlinglab/integrity-v2> |
| WCAG 2.1 AA | W3C Web Content Accessibility Guidelines 2.1, level AA | Contrast (SC 1.4.3, 1.4.11), use of colour (SC 1.4.1), keyboard access | <https://www.w3.org/TR/WCAG21/> |
| Berkeley Protocol | Berkeley Protocol on Digital Open Source Investigations (OHCHR and UC Berkeley Human Rights Center, 2022) | Provenance, preservation and verification practice | <https://www.ohchr.org/en/publications/policy-and-methodological-publications/berkeley-protocol-digital-open-source> |
| Admiralty code | Source reliability A–F and information credibility 1–6 (NATO / Admiralty system) | Grading; F6 = "cannot be judged" is the default | Public summary: <https://en.wikipedia.org/wiki/Admiralty_code> |

## Other standards cited in the build log

| Key | What it is | Link |
| --- | --- | --- |
| RFC 9224 | Finding the authoritative RDAP service (IANA bootstrap) | <https://www.rfc-editor.org/info/rfc9224/> |
| RFC 7095 | jCard: the JSON format for vCard (RDAP contacts) | <https://www.rfc-editor.org/info/rfc7095/> |
| RFC 1035 | Domain names: implementation and specification | <https://www.rfc-editor.org/info/rfc1035/> |
| RFC 7505 | A "Null MX" no service resource record | <https://www.rfc-editor.org/info/rfc7505/> |
| RFC 8484 | DNS queries over HTTPS (DoH) | <https://www.rfc-editor.org/info/rfc8484/> |
| Quad9 | Quad9 public DNS-over-HTTPS resolver, the default for the opt-in DoH lookup (endpoint `https://dns.quad9.net/dns-query`) | <https://www.quad9.net/> |
| RFC 6962 | Certificate Transparency | <https://www.rfc-editor.org/info/rfc6962/> |
| crt.sh | Certificate transparency search, JSON output | <https://crt.sh/> |
| RFC 8439 | ChaCha20 and Poly1305 for IETF protocols | <https://www.rfc-editor.org/info/rfc8439/> |
| XChaCha20 | draft-irtf-cfrg-xchacha (extended-nonce ChaCha) | <https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/> |
| RFC 9106 | Argon2 memory-hard function | <https://www.rfc-editor.org/info/rfc9106/> |
| RFC 8785 | JSON Canonicalization Scheme | <https://www.rfc-editor.org/info/rfc8785/> |
| Crockford base32 | Douglas Crockford's base32 encoding (recovery keys) | <https://www.crockford.com/base32.html> |
| ICD 203 | US Intelligence Community Directive 203, Analytic Standards (estimative language) | <https://www.dni.gov/files/documents/ICD/ICD-203.pdf> |
| E.164 | ITU-T E.164 numbering plan and country calling codes | <https://www.itu.int/rec/T-REC-E.164/> |
| ISO 13616 | IBAN structure and mod-97 check (SWIFT IBAN registry) | <https://www.swift.com/standards/data-standards/iban-international-bank-account-number> |
| BIP 173 / BIP 350 | Bech32 and Bech32m Bitcoin address formats | <https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki>, <https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki> |
| EIP-55 | Mixed-case checksum for Ethereum addresses | <https://eips.ethereum.org/EIPS/eip-55> |
| CVE ID syntax | CVE identifier format | <https://www.cve.org/> |
| JSON Lines | One JSON value per line (plugin protocol) | <https://jsonlines.org/> |
| Fruchterman–Reingold | "Graph drawing by force-directed placement", *Software: Practice and Experience* 21(11), 1991 | (paper; no link) |
| AGPL-3.0 | GNU Affero General Public License v3 (licence text) | <https://www.gnu.org/licenses/agpl-3.0.txt> |
| Atkinson Hyperlegible | Braille Institute font, SIL Open Font License 1.1 | <https://github.com/google/fonts/tree/main/ofl/atkinsonhyperlegible> |

## Phase 2: command-line tools (manifests and parsers were written from these)

| Key | Tool | Documentation |
| --- | --- | --- |
| Sherlock | sherlock-project | <https://github.com/sherlock-project/sherlock> (and `sherlock --help`, version installed here) |
| Maigret | soxoj/maigret | <https://github.com/soxoj/maigret> |
| holehe | megadose/holehe | <https://github.com/megadose/holehe> |
| theHarvester | laramies/theHarvester | <https://github.com/laramies/theHarvester> |
| subfinder | ProjectDiscovery | <https://github.com/projectdiscovery/subfinder> |
| Amass | OWASP Amass | <https://github.com/owasp-amass/amass> |
| httpx | ProjectDiscovery | <https://github.com/projectdiscovery/httpx> |
| dnstwist | elceef/dnstwist | <https://github.com/elceef/dnstwist> |
| ExifTool | Phil Harvey | <https://exiftool.org/> (and `exiftool -json` output, version 13.36 installed here) |
| whois | WHOIS protocol, RFC 3912 | <https://www.rfc-editor.org/info/rfc3912/> (and the system `whois`) |
| dig | ISC BIND 9 manual | <https://bind9.readthedocs.io/en/latest/manpages.html> (and the system `dig`) |
| Nmap | Nmap reference guide, grepable output | <https://nmap.org/book/man.html>, <https://nmap.org/book/output-formats-grepable-output.html> |

## Phase 2: data sources and formats

| Key | What it is | Link |
| --- | --- | --- |
| GLEIF API | Global LEI Foundation API v1 (JSON:API) | <https://www.gleif.org/en/lei-data/gleif-api> |
| ISO 17442 | Legal Entity Identifier and its check digits | <https://www.iso.org/standard/78829.html> |
| OpenSanctions API | Matching and search API | <https://www.opensanctions.org/docs/api/> |
| InternetDB | Shodan InternetDB | <https://internetdb.shodan.io/docs> |
| ThreatFox API | abuse.ch ThreatFox | <https://threatfox.abuse.ch/api/> |
| mempool.space API | Bitcoin REST API | <https://mempool.space/docs/api/rest> |
| Blockscout API | Explorer REST API v2 (eth.blockscout.com) | <https://docs.blockscout.com/devs/apis/rest> |
| USDT contracts | Token contracts published by Tether | <https://tether.to/en/supported-protocols/> |
| USDC contracts | Token contracts published by Circle | <https://developers.circle.com/stablecoins/usdc-contract-addresses> |
| Common-input heuristic | S. Nakamoto, "Bitcoin: A Peer-to-Peer Electronic Cash System", 2008, section 10 (Privacy) | <https://bitcoin.org/bitcoin.pdf> |
| RFC 4180 | CSV format | <https://www.rfc-editor.org/info/rfc4180/> |
| PDF 1.4 | Adobe PDF Reference, third edition (file structure, Type 1 standard fonts) | <https://opensource.adobe.com/dc-acrobat-sdk-docs/pdfstandards/pdfreference1.4.pdf> |
| OFAC SDN | US Treasury sanctions lists (an example watch-list source) | <https://ofac.treasury.gov/specially-designated-nationals-and-blocked-persons-list-sdn-human-readable-lists> |

## Phase 2.1: installing tools

| Key | What it is | Link |
| --- | --- | --- |
| pip | pip user guide (requirements, VCS installs) | <https://pip.pypa.io/en/stable/user_guide/> |
| venv | Python `venv`: virtual environments | <https://docs.python.org/3/library/venv.html> |
| Homebrew | Homebrew documentation (`brew install`) | <https://docs.brew.sh/> |
| Go install | `go install` and `go build` reference | <https://go.dev/ref/mod#go-install> |
| cargo install | Cargo book, `cargo install` | <https://doc.rust-lang.org/cargo/commands/cargo-install.html> |
| git clone | Git documentation, `git clone --depth` | <https://git-scm.com/docs/git-clone> |
| PEP 508 | Dependency specifiers, including `extra == "..."` markers | <https://peps.python.org/pep-0508/> |
| importlib.metadata | Python standard library: a package's requirements (`requires()`) | <https://docs.python.org/3/library/importlib.metadata.html> |
| Consensus-OSINT | The analyst's own tool, installed from GitHub; its `--help` lists `user`, `email` and `phone` | <https://github.com/OSINT-Experts-Society/Consensus-OSINT> |
| shodan-python | The Shodan command line, installed by the analyst from GitHub; read from its own `--help`, each command's help, README and `cli/host.py` output labels | <https://github.com/achillean/shodan-python> |
| SpiderFoot | smicallef/spiderfoot: `sf.py --help` (`-s TARGET`, `-u passive`, `-o json`), the README's list of target types, and its JSON event output (`type`, `data`, `module`, `source`) | <https://github.com/smicallef/spiderfoot> |
| PEP 610 | Recording the direct URL origin of installed distributions (`direct_url.json`), used to find a package's own programs | <https://peps.python.org/pep-0610/> |
| setuptools pkg_resources | `pkg_resources` is no longer shipped with setuptools 81 and later; older tools need `setuptools<81` | <https://setuptools.pypa.io/en/latest/pkg_resources.html> |

Library documentation (egui/eframe, ureq, hickory, rayon, keyring, chacha20poly1305, argon2 and the
rest of `Cargo.lock`) was read from each crate's own source and doc comments.

## Milestone 5 — Wave 1: Free OSINT Integration Expansion

| Key | What it is | Link |
| --- | --- | --- |
| ISO 3779 | Road vehicles — Vehicle Identification Number (VIN) content and structure | <https://www.iso.org/standard/52200.html> |
| ITU-R M.585 | Assignment and use of identities in the maritime mobile service (MMSI & MID table) | <https://www.itu.int/en/ITU-R/terrestrial/fmd/Pages/mid.aspx> |
| ISO 9362 | Business Identifier Code (SWIFT/BIC) | <https://www.iso.org/standard/81090.html> |
| ISO 6166 | International Securities Identification Number (ISIN) | <https://www.iso.org/standard/78502.html> |
| ISO/IEC 7812 | Identification cards — Identification of issuers (IIN/BIN & Luhn) | <https://www.iso.org/standard/70484.html> |
| NHTSA vPIC API | US DOT NHTSA Vehicle Product Information Catalog REST API | <https://vpic.nhtsa.dot.gov/api/> |
| ADSBdb API | Free public aircraft registration and Mode-S REST API | <https://www.adsbdb.com/> |
| OSM Nominatim | OpenStreetMap Nominatim forward & reverse geocoding API (Usage Policy: ≤1 req/s) | <https://nominatim.org/release-docs/latest/api/Overview/> |
| SEC EDGAR API | US Securities and Exchange Commission EDGAR JSON submissions & EFTS search API | <https://www.sec.gov/search-filings/edgar-application-programming-interfaces> |
| EU VIES REST | European Commission VAT Information Exchange System public REST endpoint | <https://ec.europa.eu/taxation_customs/vies/> |
| OpenFIGI v3 API | Open Financial Instrument Global Identifier mapping API | <https://www.openfigi.com/api> |
| NIST NVD API v2 | National Vulnerability Database CVE 2.0 REST API | <https://nvd.nist.gov/developers/vulnerabilities> |
| FIRST EPSS API | Exploit Prediction Scoring System public data API | <https://www.first.org/epss/api> |
| CISA KEV | CISA Known Exploited Vulnerabilities JSON catalog | <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> |
| CIRCL Hashlookup | Computer Incident Response Center Luxembourg NSRL/software hash lookup API | <https://hashlookup.circl.lu/> |
| RIPEstat Data API | RIPE NCC public BGP, ASN, prefix and abuse-contact data API | <https://stat.ripe.net/docs/02.data-api/> |
| Sourcify API v2 | Open-source Ethereum smart contract verification repository API | <https://docs.sourcify.dev/> |
| Solana JSON-RPC | Official Solana Foundation public mainnet HTTP JSON-RPC specification | <https://solana.com/docs/rpc/http> |
| GitHub REST API | GitHub public user profile REST API | <https://docs.github.com/en/rest/users> |
| Bluesky ATProto API | Bluesky public `app.bsky.actor.getProfile` XRPC endpoint | <https://docs.bsky.app/docs/api/app-bsky-actor-get-profile> |
| Gravatar Profiles API | Gravatar v3 public JSON profile API (SHA-256 email hash) | <https://docs.gravatar.com/api/profiles/json/> |
| OpenPGP HKP | HTTP Keyserver Protocol machine-readable index (`keyserver.ubuntu.com`) | <https://datatracker.ietf.org/doc/html/draft-shaw-openpgp-hkp-00> |

## Milestone 5 — Wave 2: European Corporate Registries, Malware/Maritime & CLI Tools

| Key | What it is | Link |
| --- | --- | --- |
| API Recherche d'Entreprises | France DINUM / INSEE / RNE open public company & directors API (`recherche-entreprises.api.gouv.fr`) | <https://recherche-entreprises.api.gouv.fr/docs/> |
| Brønnøysundregistrene API | Norway Enhetsregisteret open public company & `/roller` API (`data.brreg.no`) | <https://data.brreg.no/enhetsregisteret/api/docs/index.html> |
| UK Companies House API | Official UK Companies House REST API (profiles, officers & PSC beneficial owners; free Basic Auth key) | <https://developer-specs.company-information.service.gov.uk/> |
| Global Fishing Watch API v3 | Public vessel identity search API (`/v3/vessels/search`; free Bearer token) | <https://globalfishingwatch.org/our-apis/documentation#vessels-api> |
| abuse.ch MalwareBazaar API | Malware sample metadata API v1 (`mb-api.abuse.ch`, shared abuse.ch `Auth-Key`) | <https://bazaar.abuse.ch/api/> |
| abuse.ch URLhaus API | Malicious URL, host & payload API v1 (`urlhaus-api.abuse.ch`, shared abuse.ch `Auth-Key`) | <https://urlhaus-api.abuse.ch/> |
| VirusTotal API v3 | VirusTotal v3 passive `GET` reputation reports for files, URLs, domains & IPs (free `x-apikey`, 4 req/min) | <https://docs.virustotal.com/reference/overview> |
| yt-dlp | Public media & channel metadata extractor (`--dump-single-json --skip-download`) | <https://github.com/yt-dlp/yt-dlp> |
| GHunt | Google account OSINT CLI (`ghunt email` / `ghunt gaia`) | <https://github.com/mxrch/GHunt> |
| PhoneInfoga | Phone number OSINT CLI (`phoneinfoga scan -n`) | <https://github.com/sundowndev/phoneinfoga> |

## Milestone 5 — Wave 3: Open & Community Free OSINT Sweep

| Key | What it is | Link |
| --- | --- | --- |
| LittleSis API | Open power-mapping database of people, boards, donations & corporate ties (CC BY-SA 4.0, zero-key) | <https://littlesis.org/api> |
| PeeringDB API | Global internet interconnection, ASN, IXP & facility registry (zero-key guest API) | <https://www.peeringdb.com/apidocs/> |
| urlscan.io Search API | Historical public website scan search API (`/api/v1/search/`, zero-key passive search) | <https://urlscan.io/docs/api/> |
| XposedOrNot API | Open-source public email data-breach lookup API (zero-key) | <https://xposedornot.com/api_doc> |
| OCCRP Aleph API v2 | Investigative journalism corpus of leaks, court filings & corporate registries (free account `ApiKey`) | <https://docs.aleph.occrp.org/developers/api/> |
| AbuseIPDB API v2 | Crowdsourced IP abuse reputation API (free tier: 1,000 req/day) | <https://docs.abuseipdb.com/> |
| GreyNoise Community API v3 | Internet background noise & RIOT benign-service classification API (free Community key) | <https://docs.greynoise.io/reference/get_v3-community-ip> |
| AlienVault OTX API v1 | Open Threat Exchange community Pulses & indicator intelligence API (free community key) | <https://otx.alienvault.com/api> |
