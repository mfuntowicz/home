//! Shared LAN discovery module: backend abstraction, mDNS/SSDP codecs,
//! normalization, destination validation, candidate/locator engine and scan
//! semantics. The runtime wires this module to the generated registry and the
//! local UI; this module performs no network I/O during parsing or tests.
pub const normalize = @import("normalize.zig");
pub const mdns = @import("mdns.zig");
pub const ssdp = @import("ssdp.zig");
pub const validate = @import("validate.zig");
pub const backend = @import("backend.zig");
pub const engine = @import("engine.zig");

pub const Engine = engine.Engine;
pub const Config = engine.Config;
pub const Hooks = engine.Hooks;
pub const IdentifyFn = engine.IdentifyFn;
pub const DiscoverFn = engine.DiscoverFn;
pub const Limits = engine.Limits;
pub const ServiceIndex = engine.ServiceIndex;
pub const OwnedIndex = engine.OwnedIndex;
pub const MatchIndexEntry = engine.MatchIndexEntry;
pub const BleIndexEntry = engine.BleIndexEntry;
pub const IntegrationPolicy = engine.IntegrationPolicy;
pub const indexFromGenerated = engine.indexFromGenerated;
pub const bleEntryMatches = engine.bleEntryMatches;

pub const IngestStatus = engine.IngestStatus;
pub const IngestResult = engine.IngestResult;
pub const EventKind = engine.EventKind;
pub const Event = engine.Event;
pub const EventFn = engine.EventFn;
pub const EventCallback = engine.EventCallback;
pub const ScanId = engine.ScanId;
pub const ScanState = engine.ScanState;
pub const ScanStatus = engine.ScanStatus;
pub const ScanStartResult = engine.ScanStartResult;
pub const Stats = engine.Stats;
pub const CandidateView = engine.CandidateView;
pub const Snapshot = engine.Snapshot;

pub const Backend = backend.Backend;
pub const BackendKind = backend.BackendKind;
pub const BackendEvent = backend.BackendEvent;
pub const BackendEventSink = backend.BackendEventSink;
pub const StartRequest = backend.StartRequest;
pub const RefreshRequest = backend.RefreshRequest;
pub const Withdrawal = backend.Withdrawal;
pub const FakeBackend = backend.FakeBackend;
pub const CodecBackend = backend.CodecBackend;
pub const QuerySendFn = backend.QuerySendFn;
pub const SystemDnssdProbe = backend.SystemDnssdProbe;

pub const Protocol = validate.Protocol;
pub const PortRange = validate.PortRange;
pub const LegacyOptIn = validate.LegacyOptIn;
pub const Policy = validate.Policy;
pub const Destination = validate.Destination;
pub const ResolvedPeer = validate.ResolvedPeer;
pub const SsdpLocation = validate.SsdpLocation;
pub const validateDestination = validate.validateDestination;
pub const validateResolvedPeer = validate.validateResolvedPeer;
pub const validateNoRedirect = validate.validateNoRedirect;
pub const validateSsdpLocation = validate.validateSsdpLocation;
pub const validateHttpUrl = validate.validateHttpUrl;
pub const validateManualHost = validate.validateManualHost;
pub const validateCredentialForward = validate.validateCredentialForward;

pub const default_scan_duration_ms = engine.default_scan_duration_ms;
pub const default_scan_cooldown_ms = engine.default_scan_cooldown_ms;

test {
    _ = normalize;
    _ = mdns;
    _ = ssdp;
    _ = validate;
    _ = backend;
    _ = engine;
}
