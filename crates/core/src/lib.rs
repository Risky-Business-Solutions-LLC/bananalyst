//! Bananalyst core: the evidence-first case model and everything that does
//! not need a screen. The desktop app (`crates/app`) is a thin layer on top.
//!
//! * [`model`] – entities, relationships, evidence, sources, questions,
//!   hypotheses, claims, provenance, grading and the Review Queue types
//! * [`case`] – a case and every change to it (each one audit-logged)
//! * [`audit`] – the append-only, hash-chained audit log
//! * [`casefile`] – the encrypted `.bcase` file format
//! * [`extract`] – offline indicator extraction from text
//! * [`lookup`] – lookups (DNS, RDAP, crt.sh, Wayback) and the background engine
//! * [`capture`] / [`tsp`] – evidence capture and RFC 3161 time-stamps
//! * [`bundle`] / [`report`] – Evidence Bundle export and the draft report
//! * [`plugin`] – external plugins over the JSON Lines protocol
//! * [`tools`] – command-line OSINT tools: manifests, sandboxed runs and output parsers
//! * [`import`] – CSV, list, tool-output and watch-list imports
//! * [`canvas`] – canvas operations: adding, linking, grouping, deleting,
//!   copying and pasting items, and selection helpers
//! * [`detect`] – what a pasted or typed value is
//! * [`history`] – undo and redo
//! * [`graph`] – canvas layouts, label placement and clustering
//! * [`theme`] – colour tokens and WCAG contrast checks

pub mod ai;
pub mod audit;
pub mod bundle;
pub mod c2pa_check;
pub mod canvas;
pub mod capture;
pub mod case;
pub mod casefile;
pub mod cid;
pub mod detect;
pub mod export;
pub mod extract;
pub mod graph;
pub mod history;
pub mod import;
pub mod inspect;
pub mod install;
pub mod lookup;
pub mod matching;
pub mod model;
pub mod net;
pub mod pdf;
pub mod plugin;
pub mod report;
pub mod route;
pub mod sample;
pub mod signing;
pub mod theme;
pub mod tools;
pub mod tsp;
pub mod update;
pub mod util;
pub mod wacz;
pub mod web_capture;
pub mod websearch;

pub use case::{Case, CaseError, ItemRef};
pub use model::*;
