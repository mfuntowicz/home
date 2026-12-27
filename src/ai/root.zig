//! Native local inference foundation for `home`.
//!
//! Inference uses a loopback-only GenieX-style adapter, deterministic fake
//! or direct worker port, with bounded admission and independent restart.
//! Rule-decision explanations, typed proposals and rule drafts are inert. It imports
//! only `home` and `std`; all storage, device resolution and rule validation
//! are injected ports so automation remains usable with every model unloaded.

pub const types = @import("types.zig");
pub const clock = @import("clock.zig");
pub const json = @import("json.zig");
pub const http = @import("http.zig");
pub const ports = @import("ports.zig");
pub const adapter = @import("adapter.zig");
pub const fake = @import("fake.zig");
pub const explain = @import("explain.zig");
pub const propose = @import("propose.zig");
pub const voice = @import("voice.zig");
pub const measurement = @import("measurement.zig");

pub const Error = types.Error;
pub const AdapterConfig = types.AdapterConfig;
pub const Backend = types.Backend;
pub const FallbackReason = types.FallbackReason;
pub const AcceleratorPlacement = types.AcceleratorPlacement;
pub const MeasurementEvidence = types.MeasurementEvidence;
pub const HardwareGate = types.HardwareGate;
pub const WorkerState = types.WorkerState;
pub const WorkerStatus = types.WorkerStatus;
pub const QueueStats = types.QueueStats;
pub const Measurement = types.Measurement;
pub const Endpoint = types.Endpoint;

pub const ClockPort = clock.ClockPort;
pub const FakeClock = clock.FakeClock;
pub const ExecutionState = propose.ExecutionState;

pub const HttpRequest = http.HttpRequest;
pub const HttpResponse = http.HttpResponse;
pub const HttpTransport = http.HttpTransport;

pub const CompletionRequest = adapter.CompletionRequest;
pub const Completion = adapter.Completion;
pub const Native = adapter.Native;
pub const InitOptions = adapter.InitOptions;
pub const Inference = adapter.Inference;

pub const FakeAdapter = fake.FakeAdapter;
pub const FakeMode = fake.Mode;

pub const DecisionQuery = ports.DecisionQuery;
pub const StoredDecision = ports.StoredDecision;
pub const TriggerRecord = ports.TriggerRecord;
pub const ConditionRecord = ports.ConditionRecord;
pub const ActionRecord = ports.ActionRecord;
pub const DecisionReadPort = ports.DecisionReadPort;
pub const DeviceResolver = ports.DeviceResolver;
pub const ResolvedDevice = ports.ResolvedDevice;
pub const ResolvedCapability = ports.ResolvedCapability;
pub const RuleValidator = ports.RuleValidator;

pub const ClaimKind = explain.ClaimKind;
pub const Claim = explain.Claim;
pub const Explanation = explain.Explanation;
pub const ExplanationRequest = explain.ExplanationRequest;
pub const explainDecision = explain.explainDecision;

pub const ProposalAction = propose.ProposalAction;
pub const ProposalValue = propose.ProposalValue;
pub const ActionProposal = propose.ActionProposal;
pub const ProposalSet = propose.ProposalSet;
pub const RuleDraft = propose.RuleDraft;
pub const ProposalRequest = propose.ProposalRequest;
pub const DraftRuleRequest = propose.DraftRuleRequest;
pub const proposeActions = propose.proposeActions;
pub const draftRule = propose.draftRule;
pub const validateProposal = propose.validateProposal;
pub const parseProposalSet = propose.parseProposalSet;

pub const LatencySummary = measurement.LatencySummary;
pub const MeasurementReport = measurement.MeasurementReport;
pub const MeasurementHarness = measurement.MeasurementHarness;

test {
    _ = @import("tests.zig");
}
