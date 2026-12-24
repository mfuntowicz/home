const std = @import("std");

pub const checker_identity = "tools/ai/gate_receipts.zig";
pub const Verdict = enum { PASS, FAIL, BLOCKED };

pub const Receipt = struct {
    gate: []const u8,
    round: u32,
    reviewer: []const u8,
    invocation: []const u8,
    revision: []const u8,
    /// Exactly 64 lowercase hex characters, over the unmodified packet bytes.
    packet_sha256: []const u8,
    verdict: Verdict,
    checked: []const []const u8,
    rerun: []const []const u8,
    counterexample: []const u8,
    blockers: []const []const u8,
    required_changes: []const []const u8,
};

/// The orchestrator binds the original response to its routed reviewer and run.
/// A checker result is never an authenticated invocation, even if its IDs match.
pub const InvocationRecord = struct {
    source: enum { authenticated_log, checker_output },
    receipt_id: []const u8,
    response: Receipt,
};

pub const Dependency = struct {
    gate: []const u8,
    revision: []const u8,
    receipt_ids: [2][]const u8,
};

pub const TestRecord = struct {
    name: []const u8,
    status: enum { passed, failed, skipped },
};

/// Supplied by the orchestrator outside the candidate tree. Test results are
/// scoped to this packet; current approvals exclude revoked dependencies.
pub const Context = struct {
    gate: []const u8,
    round: u32,
    revision: []const u8,
    packet_sha256: []const u8,
    authorized_reviewers: [2][]const u8,
    invocations: []const InvocationRecord,
    required_dependencies: []const Dependency,
    current_approvals: []const Dependency,
    mandatory_tests: []const []const u8,
    test_records: []const TestRecord,
};

pub const Approval = struct {
    /// Borrowed from authenticated records in authorized_reviewers order.
    receipt_ids: [2][]const u8,
};

pub const VerifyError = error{
    Unsupported,
    MissingVote,
    DuplicateReviewer,
    UnauthorizedReviewer,
    UnverifiedInvocation,
    GateMismatch,
    RoundMismatch,
    RevisionMismatch,
    PacketDigestMismatch,
    RejectedVerdict,
    BlockedVerdict,
    QualifiedPass,
    MissingEvidence,
    MissingTest,
    SkippedTest,
    FailedTest,
    StaleDependency,
};

/// Bind both votes to the exact packet and the orchestrator's independent log.
pub fn verify(context: *const Context, packet: []const u8, receipts: []const Receipt) VerifyError!Approval {
    if (receipts.len < 2) return error.MissingVote;
    if (!validPair(&context.authorized_reviewers)) return error.UnauthorizedReviewer;
    for (context.authorized_reviewers) |reviewer| {
        if (std.mem.eql(u8, reviewer, checker_identity)) return error.UnauthorizedReviewer;
    }

    const Sha256 = std.crypto.hash.sha2.Sha256;
    var digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(packet, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    if (!std.mem.eql(u8, context.packet_sha256, &hex)) return error.PacketDigestMismatch;

    // Authenticated IDs are nonempty, so each slot also tracks whether its reviewer voted.
    var approval = Approval{ .receipt_ids = .{ "", "" } };
    for (receipts) |*receipt| {
        const index = for (context.authorized_reviewers, 0..) |reviewer, i| {
            if (std.mem.eql(u8, reviewer, receipt.reviewer)) break i;
        } else return error.UnauthorizedReviewer;
        if (approval.receipt_ids[index].len != 0) return error.DuplicateReviewer;
        if (!std.mem.eql(u8, receipt.gate, context.gate)) return error.GateMismatch;
        if (receipt.round != context.round) return error.RoundMismatch;
        if (!std.mem.eql(u8, receipt.revision, context.revision)) return error.RevisionMismatch;
        if (!std.mem.eql(u8, receipt.packet_sha256, &hex)) return error.PacketDigestMismatch;

        approval.receipt_ids[index] = try authenticatedId(context.invocations, receipt);
        switch (receipt.verdict) {
            .FAIL => return error.RejectedVerdict,
            .BLOCKED => return error.BlockedVerdict,
            .PASS => if (receipt.blockers.len != 0 or receipt.required_changes.len != 0) return error.QualifiedPass,
        }
        if (!hasEvidence(receipt.checked) or !hasEvidence(receipt.rerun) or
            receipt.counterexample.len == 0) return error.MissingEvidence;
    }
    if (std.mem.eql(u8, approval.receipt_ids[0], approval.receipt_ids[1])) return error.UnverifiedInvocation;

    try verifyTests(context);
    try verifyDependencies(context);
    return approval;
}

fn validPair(ids: *const [2][]const u8) bool {
    return ids[0].len != 0 and ids[1].len != 0 and !std.mem.eql(u8, ids[0], ids[1]);
}

fn hasEvidence(entries: []const []const u8) bool {
    if (entries.len == 0) return false;
    for (entries) |entry| {
        if (entry.len == 0) return false;
    }
    return true;
}

fn sameStrings(a: []const []const u8, b: []const []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |left, right| {
        if (!std.mem.eql(u8, left, right)) return false;
    }
    return true;
}

fn authenticatedId(invocations: []const InvocationRecord, receipt: *const Receipt) VerifyError![]const u8 {
    if (receipt.invocation.len == 0) return error.UnverifiedInvocation;
    var id: ?[]const u8 = null;
    for (invocations) |*record| {
        const response = &record.response;
        if (!std.mem.eql(u8, response.reviewer, receipt.reviewer) or
            !std.mem.eql(u8, response.invocation, receipt.invocation)) continue;

        // Uniqueness is by routed run, not by payload: a conflicting reply must not be skipped.
        if (id != null or record.source != .authenticated_log or record.receipt_id.len == 0)
            return error.UnverifiedInvocation;
        if (!std.mem.eql(u8, response.gate, receipt.gate) or
            response.round != receipt.round or
            !std.mem.eql(u8, response.revision, receipt.revision) or
            !std.mem.eql(u8, response.packet_sha256, receipt.packet_sha256) or
            response.verdict != receipt.verdict or
            !sameStrings(response.checked, receipt.checked) or
            !sameStrings(response.rerun, receipt.rerun) or
            !std.mem.eql(u8, response.counterexample, receipt.counterexample) or
            !sameStrings(response.blockers, receipt.blockers) or
            !sameStrings(response.required_changes, receipt.required_changes))
            return error.UnverifiedInvocation;
        id = record.receipt_id;
    }
    return id orelse error.UnverifiedInvocation;
}

fn verifyTests(context: *const Context) VerifyError!void {
    for (context.mandatory_tests) |name| {
        var passed = false;
        for (context.test_records) |record| {
            if (!std.mem.eql(u8, record.name, name)) continue;
            switch (record.status) {
                .passed => passed = true,
                .skipped => return error.SkippedTest,
                .failed => return error.FailedTest,
            }
        }
        if (!passed) return error.MissingTest;
    }
}

fn verifyDependencies(context: *const Context) VerifyError!void {
    for (context.required_dependencies) |*required| {
        if (!validPair(&required.receipt_ids)) return error.StaleDependency;
        for (context.current_approvals) |*current| {
            if (std.mem.eql(u8, current.gate, required.gate) and
                std.mem.eql(u8, current.revision, required.revision) and
                sameStrings(&current.receipt_ids, &required.receipt_ids)) break;
        } else return error.StaleDependency;
    }
}

const expectError = std.testing.expectError;

// Synthetic test-only routing log and evidence. Digests pinned with sha256sum,
// independently of the checker, with and without the manifest's final LF.
const Fixture = struct {
    const packet = "{\"gate\":\"fixture.GREEN\",\"revision\":\"candidate-7\",\"tests\":[\"bounds\",\"replay\"]}\n";
    const digest = "f6e52f1c5ac4661e101bae84a5fa31c38ff6fc4d2f9f9d62de149c7172799e15";
    const without_lf = "6c3bbc3250e4ddb98041b618738717e1e5ac250ae8fe0829cfae52a7a03ff549";

    fn vote(reviewer: []const u8, invocation: []const u8) Receipt {
        return .{
            .gate = "fixture.GREEN",
            .round = 2,
            .reviewer = reviewer,
            .invocation = invocation,
            .revision = "candidate-7",
            .packet_sha256 = digest,
            .verdict = .PASS,
            .checked = &.{"bounds.log: rejected past-end access"},
            .rerun = &.{"replay: passed"},
            .counterexample = "Repeated sequence rejected before dispatch",
            .blockers = &.{},
            .required_changes = &.{},
        };
    }

    const records = [2]InvocationRecord{
        .{ .source = .authenticated_log, .receipt_id = "receipt-31", .response = vote("route-a", "run-17") },
        .{ .source = .authenticated_log, .receipt_id = "receipt-42", .response = vote("route-b", "run-28") },
    };
    const votes = [2]Receipt{ records[0].response, records[1].response };
    const dependencies = [_]Dependency{.{
        .gate = "prerequisite.GREEN",
        .revision = "prerequisite-3",
        .receipt_ids = .{ "prior-11", "prior-12" },
    }};
    const results = [_]TestRecord{
        .{ .name = "bounds", .status = .passed },
        .{ .name = "replay", .status = .passed },
    };
    const trusted = Context{
        .gate = "fixture.GREEN",
        .round = 2,
        .revision = "candidate-7",
        .packet_sha256 = digest,
        .authorized_reviewers = .{ "route-a", "route-b" },
        .invocations = &records,
        .required_dependencies = &dependencies,
        .current_approvals = &dependencies,
        .mandatory_tests = &.{ "bounds", "replay" },
        .test_records = &results,
    };

    // Exercise an authentic but unacceptable reply, not a forged submission.
    fn loggedPair(log: *const [2]InvocationRecord) VerifyError!Approval {
        var context = trusted;
        context.invocations = log;
        return verify(&context, packet, &.{ log[0].response, log[1].response });
    }

    fn originalPair(context: *const Context) VerifyError!Approval {
        return verify(context, packet, &votes);
    }
};

test "missing vote" {
    try expectError(error.MissingVote, verify(&Fixture.trusted, Fixture.packet, Fixture.votes[0..1]));
}

test "duplicate vote" {
    const first = Fixture.votes[0];
    try expectError(error.DuplicateReviewer, verify(&Fixture.trusted, Fixture.packet, &.{ first, first }));
}

test "same reviewer on distinct runs" {
    var log = Fixture.records;
    log[1].response.reviewer = "route-a";
    try expectError(error.DuplicateReviewer, Fixture.loggedPair(&log));
}

test "wrong gate" {
    var log = Fixture.records;
    log[1].response.gate = "fixture.RED";
    try expectError(error.GateMismatch, Fixture.loggedPair(&log));
}

test "mixed rounds" {
    var log = Fixture.records;
    log[1].response.round = 1;
    try expectError(error.RoundMismatch, Fixture.loggedPair(&log));
}

test "mixed revisions" {
    var log = Fixture.records;
    log[1].response.revision = "candidate-6";
    try expectError(error.RevisionMismatch, Fixture.loggedPair(&log));
}

test "matching votes outside the trusted gate round or revision" {
    var context = Fixture.trusted;
    context.gate = "fixture.RED";
    try expectError(error.GateMismatch, Fixture.originalPair(&context));
    context = Fixture.trusted;
    context.round = 3;
    try expectError(error.RoundMismatch, Fixture.originalPair(&context));
    context = Fixture.trusted;
    context.revision = "candidate-8";
    try expectError(error.RevisionMismatch, Fixture.originalPair(&context));
}

test "wrong receipt digest" {
    var log = Fixture.records;
    log[1].response.packet_sha256 = Fixture.without_lf;
    try expectError(error.PacketDigestMismatch, Fixture.loggedPair(&log));
}

test "changed raw packet bytes" {
    const no_lf = Fixture.packet[0 .. Fixture.packet.len - 1];
    try expectError(error.PacketDigestMismatch, verify(&Fixture.trusted, no_lf, &Fixture.votes));
}

test "wrong trusted digest" {
    var context = Fixture.trusted;
    context.packet_sha256 = Fixture.without_lf;
    try expectError(error.PacketDigestMismatch, Fixture.originalPair(&context));
}

test "noncanonical receipt digest" {
    var log = Fixture.records;
    var uppercase = Fixture.digest.*;
    uppercase[0] = 'F';
    log[1].response.packet_sha256 = &uppercase;
    try expectError(error.PacketDigestMismatch, Fixture.loggedPair(&log));
    log[1].response.packet_sha256 = Fixture.digest[0..63];
    try expectError(error.PacketDigestMismatch, Fixture.loggedPair(&log));
}

test "FAIL verdict" {
    var log = Fixture.records;
    log[1].response.verdict = .FAIL;
    try expectError(error.RejectedVerdict, Fixture.loggedPair(&log));
}

test "BLOCKED verdict" {
    var log = Fixture.records;
    log[1].response.verdict = .BLOCKED;
    try expectError(error.BlockedVerdict, Fixture.loggedPair(&log));
}

test "PASS with blockers" {
    var log = Fixture.records;
    log[0].response.blockers = &.{"Missing replay evidence"};
    try expectError(error.QualifiedPass, Fixture.loggedPair(&log));
}

test "PASS with required changes" {
    var log = Fixture.records;
    log[1].response.required_changes = &.{"Correct the replay assertion"};
    try expectError(error.QualifiedPass, Fixture.loggedPair(&log));
}

test "PASS without review evidence" {
    var log = Fixture.records;
    log[1].response.checked = &.{};
    try expectError(error.MissingEvidence, Fixture.loggedPair(&log));
    log = Fixture.records;
    log[1].response.rerun = &.{};
    try expectError(error.MissingEvidence, Fixture.loggedPair(&log));
    log = Fixture.records;
    log[1].response.counterexample = "";
    try expectError(error.MissingEvidence, Fixture.loggedPair(&log));
}

test "skipped mandatory test" {
    var results = Fixture.results;
    results[1].status = .skipped;
    var context = Fixture.trusted;
    context.test_records = &results;
    try expectError(error.SkippedTest, Fixture.originalPair(&context));
}

test "failed mandatory test" {
    var results = Fixture.results;
    results[1].status = .failed;
    var context = Fixture.trusted;
    context.test_records = &results;
    try expectError(error.FailedTest, Fixture.originalPair(&context));
}

test "missing mandatory test" {
    var context = Fixture.trusted;
    context.test_records = Fixture.results[0..1];
    try expectError(error.MissingTest, Fixture.originalPair(&context));
}

test "stale dependency revision" {
    var approvals = Fixture.dependencies;
    approvals[0].revision = "prerequisite-4";
    var context = Fixture.trusted;
    context.current_approvals = &approvals;
    try expectError(error.StaleDependency, Fixture.originalPair(&context));
}

test "replaced dependency receipt" {
    var approvals = Fixture.dependencies;
    approvals[0].receipt_ids[1] = "prior-13";
    var context = Fixture.trusted;
    context.current_approvals = &approvals;
    try expectError(error.StaleDependency, Fixture.originalPair(&context));
}

test "missing dependency approval" {
    var context = Fixture.trusted;
    context.current_approvals = &.{};
    try expectError(error.StaleDependency, Fixture.originalPair(&context));
}

test "fabricated invocation" {
    var votes = Fixture.votes;
    votes[1].invocation = "invented-run";
    try expectError(error.UnverifiedInvocation, verify(&Fixture.trusted, Fixture.packet, &votes));
}

test "swapped reviewer invocations" {
    var votes = Fixture.votes;
    votes[0].invocation = "run-28";
    votes[1].invocation = "run-17";
    try expectError(error.UnverifiedInvocation, verify(&Fixture.trusted, Fixture.packet, &votes));
}

test "missing trusted invocation records" {
    var context = Fixture.trusted;
    context.invocations = &.{};
    try expectError(error.UnverifiedInvocation, Fixture.originalPair(&context));
}

test "invocation from another round or revision" {
    var log = Fixture.records;
    var context = Fixture.trusted;
    context.invocations = &log;
    log[1].response.round = 1;
    try expectError(error.UnverifiedInvocation, Fixture.originalPair(&context));
    log = Fixture.records;
    log[1].response.revision = "candidate-6";
    try expectError(error.UnverifiedInvocation, Fixture.originalPair(&context));
}

test "forged PASS on a logged FAIL" {
    var log = Fixture.records;
    log[1].response.verdict = .FAIL;
    var context = Fixture.trusted;
    context.invocations = &log;
    try expectError(error.UnverifiedInvocation, Fixture.originalPair(&context));
}

test "contradictory logged verdicts" {
    var conflict = Fixture.records[1];
    conflict.response.verdict = .FAIL;
    var context = Fixture.trusted;
    context.invocations = &.{ Fixture.records[0], Fixture.records[1], conflict };
    try expectError(error.UnverifiedInvocation, Fixture.originalPair(&context));
}

test "checker output as invocation" {
    var log = Fixture.records;
    log[1].source = .checker_output;
    try expectError(error.UnverifiedInvocation, Fixture.loggedPair(&log));
}

test "checker as authorized reviewer" {
    var log = Fixture.records;
    log[1].response.reviewer = checker_identity;
    var context = Fixture.trusted;
    context.authorized_reviewers[1] = checker_identity;
    context.invocations = &log;
    try expectError(error.UnauthorizedReviewer, verify(&context, Fixture.packet, &.{ log[0].response, log[1].response }));
}

test "unknown reviewer" {
    var log = Fixture.records;
    log[1].response.reviewer = "route-c";
    try expectError(error.UnauthorizedReviewer, Fixture.loggedPair(&log));
}

test "clean PASS pair returns both trusted receipt IDs" {
    const approval = try verify(&Fixture.trusted, Fixture.packet, &.{ Fixture.votes[1], Fixture.votes[0] });
    try std.testing.expectEqualStrings("receipt-31", approval.receipt_ids[0]);
    try std.testing.expectEqualStrings("receipt-42", approval.receipt_ids[1]);
}
