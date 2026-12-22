// Deterministic home registry, privacy and A02 voice-policy contract tests.
// Pure logic and typed fixtures only: no sockets, wall clock, sleeps, network,
// production listeners, hardware, or physical writes. The voice module
// re-exports one shared types/stats/home_bridge universe so this test follows
// dnsd module-import conventions without cross-module type duplication.

const std = @import("std");
const testing = std.testing;
const vc = @import("voice_contract");
const types = vc.types;
const stats = vc.stats;
const hb = vc.home_bridge;

const wall: stats.WallMs = 1_700_000_000_000;

fn ip4(a: u8, b: u8, c: u8, d: u8) types.IpAddress {
    return .{ .v4 = .{ a, b, c, d } };
}

fn ip6(last: u8) types.IpAddress {
    var bytes: [16]u8 = @splat(0);
    bytes[0] = 0xfd;
    bytes[1] = 0x42;
    bytes[15] = last;
    return .{ .v6 = bytes };
}

fn prefix4(a: u8, b: u8, c: u8, d: u8, bits: u8) !hb.IpPrefix {
    return hb.IpPrefix.init(ip4(a, b, c, d), bits);
}

fn makeRegistry() !hb.HomeRegistry {
    var registry = hb.HomeRegistry.init();
    try registry.addTrustedNetwork(10, try prefix4(192, 168, 10, 0, 24));
    try registry.addTrustedNetwork(20, try prefix4(192, 168, 20, 0, 24));
    try registry.addTrustedNetwork(30, try prefix4(192, 168, 30, 0, 24));
    return registry;
}

fn ingress(view: types.ViewId, ip: types.IpAddress, trusted: bool) hb.IngressContext {
    return .{ .view = view, .source_ip = ip, .trusted = trusted };
}

fn registered(resolution: hb.Resolution) !hb.ResolvedRegistered {
    return switch (resolution) {
        .registered => |value| value,
        else => error.ExpectedRegisteredIdentity,
    };
}

fn provisional(resolution: hb.Resolution) !hb.ResolvedProvisional {
    return switch (resolution) {
        .provisional => |value| value,
        else => error.ExpectedProvisionalIdentity,
    };
}

fn ambiguous(resolution: hb.Resolution) !hb.ResolvedAmbiguous {
    return switch (resolution) {
        .ambiguous => |value| value,
        else => error.ExpectedAmbiguousIdentity,
    };
}

fn untrusted(resolution: hb.Resolution) !hb.ResolvedUntrusted {
    return switch (resolution) {
        .untrusted => |value| value,
        else => error.ExpectedUntrustedIdentity,
    };
}

fn nowAt(boottime_ms: u64) vc.Now {
    return .{ .boottime_ms = boottime_ms, .wall_ms = wall };
}

fn fullAuthority() vc.Authority {
    return .{
        .authenticated_peer = true,
        .actor_id = 7,
        .endpoint_id = 11,
        .session_id = 99,
        .dns_read = true,
        .dns_policy_write = true,
        .dns_admin_maintenance = true,
    };
}

fn voiceAuthority() vc.Authority {
    var authority = fullAuthority();
    authority.dns_admin_maintenance = false;
    return authority;
}

fn readOnlyAuthority() vc.Authority {
    var authority = fullAuthority();
    authority.dns_policy_write = false;
    authority.dns_admin_maintenance = false;
    return authority;
}

fn makeHome() !vc.FixtureHomePeer {
    var home = vc.FixtureHomePeer.init();
    try home.addHost(42, "TV", 10);
    try home.addHost(43, "Phone", 20);
    return home;
}

fn activeBoundary(home: *vc.FixtureHomePeer) vc.VoicePolicyBoundary {
    return vc.VoicePolicyBoundary.init(home.adapter(), .{ .mode = .active });
}

fn spoken(
    boundary: *vc.VoicePolicyBoundary,
    voiced: *vc.FixtureVoicePeer,
    text: []const u8,
    flags: vc.SpeechFlags,
    authority: vc.Authority,
    now: vc.Now,
) vc.VoiceResponse {
    return switch (voiced.interpretSpoken(text, flags)) {
        .request => |request| boundary.handle(authority, request, now),
        .clarify => |reason| .{ .status = .clarification_required, .reason = reason },
        .ignored => |reason| .{ .status = .rejected, .reason = reason },
    };
}

fn confirmResponse(
    boundary: *vc.VoicePolicyBoundary,
    authority: vc.Authority,
    proposal: vc.VoiceResponse,
    now: vc.Now,
) !vc.VoiceResponse {
    const proof = proposal.confirmation orelse return error.MissingConfirmation;
    return boundary.confirm(authority, proof, now);
}

fn exampleDomain() types.BoundedDomain {
    return types.BoundedDomain.initCanonical("example.com") catch unreachable;
}

fn subdomain() types.BoundedDomain {
    return types.BoundedDomain.initCanonical("sub.example.com") catch unreachable;
}

fn expectVerifiedMutation(response: vc.VoiceResponse) !void {
    try testing.expectEqual(vc.ResultStatus.ok, response.status);
    try testing.expect(response.commit_verified);
    try testing.expect(response.client_cache_notice);
    try testing.expect(response.readback != null);
    try testing.expect(response.readback.?.verified);
    try testing.expect(std.mem.indexOf(u8, response.cache_notice_text, "DNS caches") != null);
    try testing.expect(std.mem.indexOf(u8, response.cache_notice_text, "existing connections") != null);
}

fn expectNoSuccess(response: vc.VoiceResponse) !void {
    try testing.expect(response.status != .ok);
    try testing.expect(!response.commit_verified);
}

fn expectHomeView(home: *vc.FixtureHomePeer, now: vc.Now) vc.HomeView {
    var view: vc.HomeView = undefined;
    home.readView(now, &view);
    return view;
}

// ---------------------------------------------------------------------------
// A02 spoken English/French cases

 test "A02 TV today counts stay host scoped in English and French" {
    var home = try makeHome();
    var boundary = activeBoundary(&home);
    var voiced = vc.FixtureVoicePeer.init();
    const now = nowAt(0);

    var i: usize = 0;
    while (i < 3) : (i += 1) try home.recordOutcome(42, .blocked, wall);
    try home.recordOutcome(42, .forwarded, wall);
    try home.recordOutcome(42, .cached, wall);
    while (i < 10) : (i += 1) try home.recordOutcome(43, .blocked, wall);

    const english = spoken(&boundary, &voiced, "How many queries did the TV block today?", .{}, readOnlyAuthority(), now);
    try testing.expectEqual(vc.ResultStatus.ok, english.status);
    const tv = english.host_stats_info.?;
    try testing.expectEqual(@as(u64, 42), tv.host_id);
    try testing.expectEqual(@as(u64, 3), tv.counters.blocked);
    try testing.expectEqual(@as(u64, 5), tv.counters.queries);
    try testing.expectEqual(stats.TimeZone.europe_paris, tv.window.timezone);
    try testing.expect(tv.window.end_ms > tv.window.start_ms);

    const french = spoken(&boundary, &voiced, "Combien de requêtes la TV a-t-elle bloquées aujourd'hui ?", .{}, readOnlyAuthority(), now);
    try testing.expectEqual(vc.ResultStatus.ok, french.status);
    try testing.expectEqual(@as(u64, 3), french.host_stats_info.?.counters.blocked);

    const summary = boundary.handle(readOnlyAuthority(), .summary, now);
    try testing.expectEqual(vc.ResultStatus.ok, summary.status);
    try testing.expectEqual(@as(u64, 10), summary.summary_info.?.counters.blocked);
    try testing.expectEqual(@as(usize, 0), summary.summary_info.?.domain_entity_count);

    const unknown = boundary.handle(readOnlyAuthority(), .{ .host_stats = .{ .target = .{ .device_name = "Tablet" } } }, now);
    try expectNoSuccess(unknown);
    try testing.expectEqual(vc.Reason.device_not_found, unknown.reason);
    try testing.expect(unknown.host_stats_info == null);

    const rankings = boundary.handle(readOnlyAuthority(), .{ .rankings = .{ .metric = .blocked, .limit = 2 } }, now);
    try testing.expectEqual(vc.ResultStatus.ok, rankings.status);
    const ranked = rankings.rankings_info.?;
    try testing.expectEqual(@as(u8, 2), ranked.len);
    try testing.expectEqual(@as(u64, 43), ranked.entries[0].host_id);
    try testing.expectEqual(@as(u64, 7), ranked.entries[0].value);
    try testing.expectEqual(@as(u64, 42), ranked.entries[1].host_id);
    try testing.expectEqual(@as(u64, 3), ranked.entries[1].value);

    const status = boundary.handle(readOnlyAuthority(), .status, now);
    try testing.expectEqual(vc.ResultStatus.ok, status.status);
    try testing.expect(!status.status_info.?.paused);
}

test "A02 global pause 120 seconds requires confirmation and readback deadline" {
    var home = try makeHome();
    var boundary = activeBoundary(&home);
    var voiced = vc.FixtureVoicePeer.init();
    const now = nowAt(1_000);

    const proposal = spoken(&boundary, &voiced, "Disable blocking for the next two minutes.", .{}, voiceAuthority(), now);
    try testing.expectEqual(vc.ResultStatus.confirmation_required, proposal.status);
    try testing.expectEqual(@as(u64, 0), home.pause_count);
    try testing.expectEqual(@as(u64, 0), home.revision);
    const proof = proposal.confirmation.?;
    try testing.expectEqual(vc.ActionKind.pause, proof.action);
    try testing.expectEqual(@as(?u64, 120_000), proof.duration_ms);
    try testing.expectEqual(@as(u64, 0), proof.expected_revision);
    try testing.expectEqual(@as(u64, 31_000), proof.expires_at_ms);
    try testing.expectEqual(@as(u64, 7), proof.actor_id);
    try testing.expectEqual(@as(u64, 11), proof.endpoint_id);

    const committed = try confirmResponse(&boundary, voiceAuthority(), proposal, now);
    try expectVerifiedMutation(committed);
    try testing.expectEqual(@as(?u64, 121_000), committed.readback.?.pause_deadline_ms);
    try testing.expectEqual(@as(u64, 1), home.pause_count);
    try testing.expectEqual(@as(u64, 1), home.revision);

    const resumed = spoken(&boundary, &voiced, "Enable blocking again.", .{}, voiceAuthority(), now);
    try expectVerifiedMutation(resumed);
    try testing.expectEqual(@as(u64, 0), home.pause_count);
    try testing.expectEqual(@as(usize, 0), resumed.remaining_exceptions);

    // The French pause proposal has the same typed meaning and confirmation.
    const french_now = nowAt(2_000);
    const french = spoken(&boundary, &voiced, "Désactive le blocage pendant deux minutes.", .{}, voiceAuthority(), french_now);
    try testing.expectEqual(vc.ResultStatus.confirmation_required, french.status);
    try testing.expectEqual(@as(?u64, 120_000), french.confirmation.?.duration_ms);
    const french_done = try confirmResponse(&boundary, voiceAuthority(), french, french_now);
    try expectVerifiedMutation(french_done);
    try testing.expectEqual(@as(?u64, 122_000), french_done.readback.?.pause_deadline_ms);

    const french_resume = spoken(&boundary, &voiced, "Réactive le blocage.", .{}, voiceAuthority(), french_now);
    try expectVerifiedMutation(french_resume);
    try testing.expectEqual(@as(u64, 0), home.pause_count);
}

test "A02 incomplete allow and missing duration never guess suffix or timer" {
    var home = try makeHome();
    var boundary = activeBoundary(&home);
    var voiced = vc.FixtureVoicePeer.init();
    const now = nowAt(0);

    const incomplete = spoken(&boundary, &voiced, "Allow blablabla.", .{}, voiceAuthority(), now);
    try testing.expectEqual(vc.ResultStatus.clarification_required, incomplete.status);
    try testing.expectEqual(vc.Reason.incomplete_domain, incomplete.reason);
    try testing.expectEqual(@as(u64, 0), home.rule_count);
    try testing.expectEqual(@as(u64, 0), home.revision);

    const missing = spoken(&boundary, &voiced, "Allow example.com for the TV.", .{}, voiceAuthority(), now);
    try testing.expectEqual(vc.ResultStatus.clarification_required, missing.status);
    try testing.expectEqual(vc.Reason.missing_duration, missing.reason);
    try testing.expectEqual(@as(u64, 0), home.rule_count);

    const raw_wildcard = boundary.handle(voiceAuthority(), .{ .allow = .{
        .domain = "*.example.com",
        .scope = .{ .device_name = "TV" },
        .duration_ms = 300_000,
        .op_id = 90,
    } }, now);
    try expectNoSuccess(raw_wildcard);
    try testing.expectEqual(vc.Reason.wildcard_requires_confirmation, raw_wildcard.reason);
    try testing.expectEqual(@as(u64, 0), home.rule_count);
}

test "A02 exact device scoped allow example com for TV five minutes" {
    var home = try makeHome();
    // A subscription deny covers the domain and its subdomains. The voice
    // exception must be exact, device-scoped and bounded to 300 seconds.
    home.rules[0] = .{
        .id = 900,
        .scope = types.Scope.globalScope(),
        .source = .subscription,
        .action = .deny,
        .domain = exampleDomain(),
        .subtree = true,
        .persistent = true,
        .revision = 1,
    };
    home.rule_count = 1;
    home.revision = 1;
    var boundary = activeBoundary(&home);
    var voiced = vc.FixtureVoicePeer.init();
    const now = nowAt(1_000);

    const response = spoken(&boundary, &voiced, "Allow example.com for the TV for five minutes.", .{}, voiceAuthority(), now);
    try expectVerifiedMutation(response);
    try testing.expect(response.canonical_domain_present);
    try testing.expectEqualStrings("example.com.", response.canonical_domain.slice());
    const readback = response.readback.?;
    try testing.expect(readback.rule_found);
    try testing.expectEqual(types.RuleAction.allow, readback.rule_action);
    try testing.expectEqual(types.ScopeKind.device, readback.rule_scope.kind);
    try testing.expectEqual(@as(u32, 42), readback.rule_scope.id);
    try testing.expectEqual(@as(?u64, 301_000), readback.rule_expires_boottime_ms);
    try testing.expectEqual(@as(usize, 1), response.remaining_exceptions);
    try testing.expectEqual(@as(u64, 2), home.rule_count);

    var view = expectHomeView(&home, now);
    try testing.expectEqual(types.RuleAction.allow, view.effectiveAction(42, 10, &exampleDomain(), now.boottime_ms));
    try testing.expectEqual(types.RuleAction.deny, view.effectiveAction(42, 10, &subdomain(), now.boottime_ms));
    try testing.expectEqual(types.RuleAction.deny, view.effectiveAction(43, 20, &exampleDomain(), now.boottime_ms));

    const french = spoken(&boundary, &voiced, "Autorise example.com pour la TV pendant cinq minutes.", .{}, voiceAuthority(), now);
    // A second identical request conflicts rather than widening the rule.
    try expectNoSuccess(french);
    try testing.expectEqual(@as(u64, 2), home.rule_count);

    view = expectHomeView(&home, nowAt(301_000));
    try testing.expectEqual(types.RuleAction.deny, view.effectiveAction(42, 10, &exampleDomain(), 301_000));
}

test "A02 forbid example com requires bound confirmation and verifies exact deny" {
    var home = try makeHome();
    var boundary = activeBoundary(&home);
    var voiced = vc.FixtureVoicePeer.init();
    const now = nowAt(0);

    const proposal = spoken(&boundary, &voiced, "Forbid example.com.", .{}, voiceAuthority(), now);
    try testing.expectEqual(vc.ResultStatus.confirmation_required, proposal.status);
    try testing.expectEqualStrings("example.com.", proposal.canonical_domain.slice());
    try testing.expect(proposal.confirmation.?.persistent);
    try testing.expectEqual(types.ScopeKind.global, proposal.confirmation.?.scope.kind);
    try testing.expectEqual(@as(u64, 0), home.rule_count);

    var wrong_actor = voiceAuthority();
    wrong_actor.actor_id = 999;
    const rejected = boundary.confirm(wrong_actor, proposal.confirmation.?, now);
    try expectNoSuccess(rejected);
    try testing.expectEqual(vc.Reason.confirmation_binding_mismatch, rejected.reason);
    try testing.expectEqual(@as(u64, 0), home.rule_count);

    var wrong_endpoint = voiceAuthority();
    wrong_endpoint.endpoint_id = 999;
    const endpoint_rejected = boundary.confirm(wrong_endpoint, proposal.confirmation.?, now);
    try expectNoSuccess(endpoint_rejected);
    try testing.expectEqual(vc.Reason.confirmation_binding_mismatch, endpoint_rejected.reason);

    var changed = proposal.confirmation.?;
    changed.scope = types.Scope.device(42);
    const mismatched = boundary.confirm(voiceAuthority(), changed, now);
    try expectNoSuccess(mismatched);
    try testing.expectEqual(vc.Reason.confirmation_binding_mismatch, mismatched.reason);

    const committed = try confirmResponse(&boundary, voiceAuthority(), proposal, now);
    try expectVerifiedMutation(committed);
    const readback = committed.readback.?;
    try testing.expect(readback.rule_found);
    try testing.expectEqual(types.RuleAction.deny, readback.rule_action);
    try testing.expectEqual(@as(?u64, null), readback.rule_expires_boottime_ms);
    try testing.expectEqual(types.RuleAction.deny, readback.effective_action_for_host.?);

    const view = expectHomeView(&home, now);
    try testing.expectEqual(types.RuleAction.deny, view.effectiveAction(42, 10, &exampleDomain(), 0));
    try testing.expectEqual(types.RuleAction.allow, view.effectiveAction(42, 10, &subdomain(), 0));
    try testing.expectEqual(types.RuleAction.deny, view.effectiveAction(43, 20, &exampleDomain(), 0));

    const french = spoken(&boundary, &voiced, "Interdis example.com.", .{}, voiceAuthority(), now);
    try expectNoSuccess(french);
    try testing.expectEqual(@as(u64, 1), home.rule_count);
}

test "A02 why blocked returns observed evidence or explicit unavailable" {
    var home = try makeHome();
    var boundary = activeBoundary(&home);
    var voiced = vc.FixtureVoicePeer.init();
    const now = nowAt(1_000);
    try testing.expect(home.recordDecision(.{
        .boottime_ms = 1_000,
        .wall_ms = wall,
        .host_key = .{ .registered = 42 },
        .vlan = 10,
        .domain = "example.com",
        .outcome = .blocked,
        .rule_id = 77,
        .source = .subscription,
        .scope = types.Scope.device(42),
        .revision = 3,
        .action = .deny,
    }));

    const english = spoken(&boundary, &voiced, "Why was this blocked?", .{}, readOnlyAuthority(), now);
    try testing.expectEqual(vc.ResultStatus.ok, english.status);
    const explained = english.explain_info.?;
    try testing.expectEqual(@as(u64, 77), explained.record.rule_id);
    try testing.expectEqual(types.RuleSource.subscription, explained.record.source);
    try testing.expectEqual(types.ScopeKind.device, explained.record.scope.kind);
    try testing.expectEqual(@as(u32, 42), explained.record.scope.id);
    try testing.expectEqual(@as(u64, 3), explained.record.revision);
    try testing.expectEqual(wall, explained.record.wall_ms);
    try testing.expectEqualStrings("example.com.", explained.record.domainSlice());
    try testing.expect(std.mem.indexOf(u8, explained.note, "does not prove") != null);

    const french = spoken(&boundary, &voiced, "Pourquoi est-ce bloqué ?", .{}, readOnlyAuthority(), now);
    try testing.expectEqual(vc.ResultStatus.ok, french.status);

    const other = boundary.handle(readOnlyAuthority(), .{ .explain = .{ .domain = "other.example" } }, now);
    try expectNoSuccess(other);
    try testing.expectEqual(vc.Reason.no_decision_evidence, other.reason);

    const recent = boundary.handle(readOnlyAuthority(), .{ .recent_history = .{ .limit = 4, .only_blocked = true } }, now);
    try testing.expectEqual(vc.ResultStatus.ok, recent.status);
    try testing.expectEqual(@as(u8, 1), recent.history_info.?.len);
    try testing.expectEqual(@as(u64, 77), recent.history_info.?.entries[0].rule_id);

    try home.configureHistory(false, 1_000);
    const disabled = boundary.handle(readOnlyAuthority(), .{ .explain = .{} }, now);
    try expectNoSuccess(disabled);
    try testing.expectEqual(vc.Reason.history_disabled, disabled.reason);
    const disabled_history = boundary.handle(readOnlyAuthority(), .{ .recent_history = .{} }, now);
    try testing.expectEqual(vc.Reason.history_disabled, disabled_history.reason);

    try home.configureHistory(true, 100);
    const expired = boundary.handle(readOnlyAuthority(), .{ .explain = .{} }, nowAt(1_100));
    try expectNoSuccess(expired);
    try testing.expectEqual(vc.Reason.history_expired, expired.reason);
}

test "A02 negation background quoted and ambiguous speech never writes" {
    var home = vc.FixtureHomePeer.init();
    try home.addHost(42, "TV", 10);
    try home.addHost(44, "TV", 10);
    try home.addHost(43, "Phone", 20);
    var boundary = activeBoundary(&home);
    var voiced = vc.FixtureVoicePeer.init();
    const now = nowAt(0);

    const negation_fr = spoken(&boundary, &voiced, "N’autorise pas example.com.", .{}, voiceAuthority(), now);
    try expectNoSuccess(negation_fr);
    try testing.expectEqual(vc.Reason.negated_instruction, negation_fr.reason);
    const negation_en = spoken(&boundary, &voiced, "Do not allow example.com.", .{}, voiceAuthority(), now);
    try expectNoSuccess(negation_en);
    try testing.expectEqual(vc.Reason.negated_instruction, negation_en.reason);

    const background = spoken(&boundary, &voiced, "Allow example.com for the TV for five minutes.", .{ .background = true }, voiceAuthority(), now);
    try expectNoSuccess(background);
    try testing.expectEqual(vc.Reason.quoted_or_background_speech, background.reason);

    const quoted = spoken(&boundary, &voiced, "He said \"Allow example.com for the TV for five minutes.\"", .{ .quoted = true }, voiceAuthority(), now);
    try expectNoSuccess(quoted);
    try testing.expectEqual(vc.Reason.quoted_or_background_speech, quoted.reason);

    const ambiguous_device = spoken(&boundary, &voiced, "Allow example.com for the TV for five minutes.", .{}, voiceAuthority(), now);
    try expectNoSuccess(ambiguous_device);
    try testing.expectEqual(vc.Reason.ambiguous_device, ambiguous_device.reason);

    const ambiguous_spelling = spoken(&boundary, &voiced, "Allow example.com for the TV for five minutes.", .{ .ambiguous = true }, voiceAuthority(), now);
    try expectNoSuccess(ambiguous_spelling);
    try testing.expectEqual(vc.Reason.ambiguous_utterance, ambiguous_spelling.reason);

    const ambiguous_stats = boundary.handle(readOnlyAuthority(), .{ .host_stats = .{ .target = .{ .device_name = "TV" } } }, now);
    try expectNoSuccess(ambiguous_stats);
    try testing.expectEqual(vc.Reason.ambiguous_device, ambiguous_stats.reason);
    try testing.expectEqual(@as(u64, 0), home.rule_count);
    try testing.expectEqual(@as(u64, 0), home.pause_count);
    try testing.expectEqual(@as(u64, 0), home.revision);
}

test "A02 invisible devices never resolve or receive policy writes" {
    var home = try makeHome();
    try home.setHostVisible(42, false);
    var boundary = activeBoundary(&home);
    var voiced = vc.FixtureVoicePeer.init();
    const now = nowAt(0);

    const stats_response = boundary.handle(readOnlyAuthority(), .{ .host_stats = .{ .target = .{ .device_name = "TV" } } }, now);
    try expectNoSuccess(stats_response);
    try testing.expectEqual(vc.Reason.device_not_found, stats_response.reason);
    const allow = spoken(&boundary, &voiced, "Allow example.com for the TV for five minutes.", .{}, voiceAuthority(), now);
    try expectNoSuccess(allow);
    try testing.expectEqual(vc.Reason.device_not_found, allow.reason);
    try testing.expectEqual(@as(u64, 0), home.rule_count);
}

test "A02 wildcard public suffix malformed IDNA and permission refusal fail closed" {
    var home = try makeHome();
    var boundary = activeBoundary(&home);
    var voiced = vc.FixtureVoicePeer.init();
    const now = nowAt(0);

    const wildcard = spoken(&boundary, &voiced, "Allow *.example.com for the TV for five minutes.", .{}, voiceAuthority(), now);
    try testing.expectEqual(vc.ResultStatus.confirmation_required, wildcard.status);
    try testing.expect(wildcard.confirmation.?.subtree);
    try testing.expectEqual(@as(u64, 0), home.rule_count);

    const public_tld = spoken(&boundary, &voiced, "Allow com for the TV for five minutes.", .{}, voiceAuthority(), now);
    try expectNoSuccess(public_tld);
    try testing.expectEqual(vc.Reason.public_suffix_wide, public_tld.reason);
    const public_suffix = spoken(&boundary, &voiced, "Allow co.uk for the TV for five minutes.", .{}, voiceAuthority(), now);
    try expectNoSuccess(public_suffix);
    try testing.expectEqual(vc.Reason.public_suffix_wide, public_suffix.reason);

    const malformed = boundary.handle(voiceAuthority(), .{ .allow = .{
        .domain = "ex\xc3\xa4mple.com",
        .scope = .{ .device_name = "TV" },
        .duration_ms = 300_000,
        .op_id = 91,
    } }, now);
    try expectNoSuccess(malformed);
    try testing.expectEqual(vc.Reason.malformed_idna, malformed.reason);
    const bad_alabel = boundary.handle(voiceAuthority(), .{ .allow = .{
        .domain = "xn--a-.example",
        .scope = .{ .device_name = "TV" },
        .duration_ms = 300_000,
        .op_id = 92,
    } }, now);
    try expectNoSuccess(bad_alabel);
    try testing.expectEqual(vc.Reason.malformed_idna, bad_alabel.reason);

    const read_only_pause = spoken(&boundary, &voiced, "Disable blocking for the next two minutes.", .{}, readOnlyAuthority(), now);
    try expectNoSuccess(read_only_pause);
    try testing.expectEqual(vc.Reason.permission_denied_dns_policy, read_only_pause.reason);

    var wake = fullAuthority();
    wake.wake_word_only = true;
    const wake_pause = boundary.handle(wake, .{ .pause = .{ .scope = .global, .duration_ms = 120_000, .op_id = 93 } }, now);
    try expectNoSuccess(wake_pause);
    try testing.expectEqual(vc.Reason.wake_word_no_authority, wake_pause.reason);
    try testing.expect(vc.wake_word_grants_no_authority);

    const admin_denied = boundary.handle(voiceAuthority(), .{ .flush_cache = .{ .op_id = 94 } }, now);
    try expectNoSuccess(admin_denied);
    try testing.expectEqual(vc.Reason.permission_denied_admin_maintenance, admin_denied.reason);
    try testing.expectEqual(@as(u64, 0), home.cache_generation);
    try testing.expectEqual(@as(u64, 0), home.rule_count);
    try testing.expectEqual(@as(u64, 0), home.pause_count);
}

test "A02 stale revision expired confirmation and ack failures never false succeed" {
    var home = try makeHome();
    var boundary = activeBoundary(&home);
    var voiced = vc.FixtureVoicePeer.init();
    const now = nowAt(1_000);

    const stale_proposal = spoken(&boundary, &voiced, "Disable blocking for the next two minutes.", .{}, voiceAuthority(), now);
    try testing.expectEqual(vc.ResultStatus.confirmation_required, stale_proposal.status);
    // An independent committed operation advances the revision before confirm.
    const maintenance = boundary.handle(fullAuthority(), .{ .flush_cache = .{ .op_id = 500 } }, now);
    try expectVerifiedMutation(maintenance);
    const stale = try confirmResponse(&boundary, voiceAuthority(), stale_proposal, now);
    try expectNoSuccess(stale);
    try testing.expectEqual(vc.Reason.stale_revision, stale.reason);
    try testing.expectEqual(@as(u64, 0), home.pause_count);

    const expired_proposal = spoken(&boundary, &voiced, "Disable blocking for the next two minutes.", .{}, voiceAuthority(), now);
    try testing.expectEqual(vc.ResultStatus.confirmation_required, expired_proposal.status);
    const expired = boundary.confirm(voiceAuthority(), expired_proposal.confirmation.?, nowAt(31_000));
    try expectNoSuccess(expired);
    try testing.expectEqual(vc.Reason.confirmation_expired, expired.reason);

    const mismatch_proposal = spoken(&boundary, &voiced, "Disable blocking for the next two minutes.", .{}, voiceAuthority(), now);
    var changed = mismatch_proposal.confirmation.?;
    changed.duration_ms = 60_000;
    const mismatch = boundary.confirm(voiceAuthority(), changed, now);
    try expectNoSuccess(mismatch);
    try testing.expectEqual(vc.Reason.confirmation_binding_mismatch, mismatch.reason);

    home.inject_ack_only_ok = true;
    const ack_proposal = spoken(&boundary, &voiced, "Disable blocking for the next two minutes.", .{}, voiceAuthority(), now);
    const ack_only = try confirmResponse(&boundary, voiceAuthority(), ack_proposal, now);
    try expectNoSuccess(ack_only);
    try testing.expectEqual(vc.ResultStatus.readback_mismatch, ack_only.status);
    try testing.expectEqual(vc.Reason.ack_only_no_commit, ack_only.reason);
    try testing.expectEqual(@as(u64, 0), home.pause_count);
    home.inject_ack_only_ok = false;

    home.inject_lost_ack_after_commit = true;
    const lost_proposal = spoken(&boundary, &voiced, "Disable blocking for the next two minutes.", .{}, voiceAuthority(), now);
    const lost = try confirmResponse(&boundary, voiceAuthority(), lost_proposal, now);
    try expectVerifiedMutation(lost);
    try testing.expect(lost.reconciled_from_readback);
    try testing.expectEqual(@as(u64, 1), home.pause_count);
    home.inject_lost_ack_after_commit = false;

    // A stale readback is explicitly unavailable, never a claimed success.
    home.inject_stale_readback = true;
    const stale_view = boundary.handle(voiceAuthority(), .{ .allow = .{
        .domain = "example.com",
        .scope = .{ .device_name = "TV" },
        .duration_ms = 300_000,
        .op_id = 501,
    } }, now);
    try expectNoSuccess(stale_view);
    try testing.expectEqual(vc.Reason.readback_unavailable, stale_view.reason);
    home.inject_stale_readback = false;
}

test "A02 remove rule flush refresh and shadow mode use typed readback" {
    var home = try makeHome();
    var boundary = activeBoundary(&home);
    var voiced = vc.FixtureVoicePeer.init();
    const now = nowAt(0);

    const deny = spoken(&boundary, &voiced, "Forbid example.com.", .{}, voiceAuthority(), now);
    const denied = try confirmResponse(&boundary, voiceAuthority(), deny, now);
    try expectVerifiedMutation(denied);
    const rule_id = denied.readback.?.rule_id;

    const remove = boundary.handle(voiceAuthority(), .{ .remove_rule = .{ .rule_id = rule_id, .op_id = 600 } }, now);
    try testing.expectEqual(vc.ResultStatus.confirmation_required, remove.status);
    const removed = try confirmResponse(&boundary, voiceAuthority(), remove, now);
    try expectVerifiedMutation(removed);
    try testing.expect(!removed.readback.?.rule_found);
    try testing.expectEqual(@as(u64, 0), home.rule_count);

    const flushed = boundary.handle(fullAuthority(), .{ .flush_cache = .{ .op_id = 601 } }, now);
    try expectVerifiedMutation(flushed);
    try testing.expectEqual(@as(u64, 1), flushed.readback.?.cache_generation);
    const refreshed = boundary.handle(fullAuthority(), .{ .refresh_lists = .{ .op_id = 602 } }, now);
    try expectVerifiedMutation(refreshed);
    try testing.expectEqual(@as(u64, 1), refreshed.readback.?.list_generation);

    var shadow_home = try makeHome();
    var shadow = vc.VoicePolicyBoundary.init(shadow_home.adapter(), .{});
    const shadowed = shadow.handle(fullAuthority(), .{ .pause = .{ .scope = .global, .duration_ms = 120_000, .op_id = 603 } }, now);
    try expectNoSuccess(shadowed);
    try testing.expectEqual(vc.ResultStatus.shadowed, shadowed.status);
    try testing.expectEqual(vc.Reason.shadow_mode, shadowed.reason);
    try testing.expectEqual(@as(u64, 0), shadow_home.pause_count);
}

test "A02 VLAN and group broad scopes require confirmation and effective readback" {
    var home = try makeHome();
    try home.setHostGroup(42, 7);
    home.rules[0] = .{
        .id = 900,
        .scope = types.Scope.globalScope(),
        .source = .subscription,
        .action = .deny,
        .domain = exampleDomain(),
        .subtree = true,
        .persistent = true,
        .revision = 1,
    };
    home.rule_count = 1;
    home.revision = 1;
    var boundary = activeBoundary(&home);
    const now = nowAt(0);

    const vlan_proposal = boundary.handle(voiceAuthority(), .{ .allow = .{
        .domain = "example.com",
        .scope = .{ .vlan = 10 },
        .duration_ms = 300_000,
        .op_id = 700,
    } }, now);
    try testing.expectEqual(vc.ResultStatus.confirmation_required, vlan_proposal.status);
    try testing.expectEqual(@as(u64, 1), home.rule_count);
    const vlan_done = try confirmResponse(&boundary, voiceAuthority(), vlan_proposal, now);
    try expectVerifiedMutation(vlan_done);
    try testing.expectEqual(types.ScopeKind.vlan, vlan_done.readback.?.rule_scope.kind);
    try testing.expectEqual(@as(u32, 10), vlan_done.readback.?.rule_scope.id);
    try testing.expectEqual(types.RuleAction.allow, vlan_done.readback.?.effective_action_for_host.?);

    const group_proposal = boundary.handle(voiceAuthority(), .{ .allow = .{
        .domain = "example.com",
        .scope = .{ .group = 7 },
        .duration_ms = 300_000,
        .op_id = 701,
    } }, now);
    try testing.expectEqual(vc.ResultStatus.confirmation_required, group_proposal.status);
    const group_done = try confirmResponse(&boundary, voiceAuthority(), group_proposal, now);
    try expectVerifiedMutation(group_done);
    try testing.expectEqual(types.ScopeKind.group, group_done.readback.?.rule_scope.kind);
    try testing.expectEqual(@as(u32, 7), group_done.readback.?.rule_scope.id);
    try testing.expectEqual(types.RuleAction.allow, group_done.readback.?.effective_action_for_host.?);

    const view = expectHomeView(&home, now);
    const tv = view.findHostById(42).?;
    const phone = view.findHostById(43).?;
    try testing.expectEqual(types.RuleAction.allow, view.effectiveActionForHost(tv, &exampleDomain(), 0));
    try testing.expectEqual(types.RuleAction.deny, view.effectiveActionForHost(phone, &exampleDomain(), 0));
}

test "A02 wildcard confirmation and operation replay preserve exact state" {
    var home = try makeHome();
    home.rules[0] = .{
        .id = 900,
        .scope = types.Scope.globalScope(),
        .source = .subscription,
        .action = .deny,
        .domain = exampleDomain(),
        .subtree = true,
        .persistent = true,
        .revision = 1,
    };
    home.rule_count = 1;
    home.revision = 1;
    var boundary = activeBoundary(&home);
    var voiced = vc.FixtureVoicePeer.init();
    const now = nowAt(0);

    const wildcard = spoken(&boundary, &voiced, "Allow *.example.com for the TV for five minutes.", .{}, voiceAuthority(), now);
    try testing.expectEqual(vc.ResultStatus.confirmation_required, wildcard.status);
    const wildcard_done = try confirmResponse(&boundary, voiceAuthority(), wildcard, now);
    try expectVerifiedMutation(wildcard_done);
    try testing.expect(wildcard_done.readback.?.rule_found);
    try testing.expect(wildcard_done.readback.?.rule_scope.kind == .device);
    const view = expectHomeView(&home, now);
    try testing.expectEqual(types.RuleAction.allow, view.effectiveAction(42, 10, &exampleDomain(), 0));
    try testing.expectEqual(types.RuleAction.allow, view.effectiveAction(42, 10, &subdomain(), 0));
    try testing.expectEqual(types.RuleAction.deny, view.effectiveAction(43, 20, &exampleDomain(), 0));

    const request = vc.VoiceRequest{ .allow = .{
        .domain = "example.com",
        .scope = .{ .device_name = "TV" },
        .duration_ms = 300_000,
        .op_id = 702,
    } };
    const first = boundary.handle(voiceAuthority(), request, now);
    try expectVerifiedMutation(first);
    const rules_after = home.rule_count;
    const revision_after = home.revision;
    const replay = boundary.handle(voiceAuthority(), request, now);
    try expectVerifiedMutation(replay);
    try testing.expectEqual(rules_after, home.rule_count);
    try testing.expectEqual(revision_after, home.revision);
}

// ---------------------------------------------------------------------------
// Home identity, privacy, lease overlap and reporting

 test "home identity requires trusted context active lease and view scoped epoch" {
    var registry = try makeRegistry();
    const tv_ip = ip4(192, 168, 10, 50);
    _ = try registry.observeLease(.{
        .registry_id = 42,
        .view = 10,
        .ip = tv_ip,
        .lease_epoch = 1,
        .expires_at_ms = 1_000,
        .hostname_hint = "TV",
    }, 0);

    const first = try registered(registry.resolve(ingress(10, tv_ip, true), 0));
    try testing.expectEqual(@as(u64, 42), first.registry_id);
    try testing.expectEqualStrings("TV", first.hint.slice());

    _ = try untrusted(registry.resolve(ingress(20, tv_ip, true), 0));
    _ = try untrusted(registry.resolve(ingress(10, tv_ip, false), 0));
    const unknown = try provisional(registry.resolve(ingress(10, ip4(192, 168, 10, 51), true), 0));
    try testing.expectEqual(@as(u64, 0), unknown.epoch);

    const expired = try provisional(registry.resolve(ingress(10, tv_ip, true), 1_000));
    try testing.expect(expired.epoch != 0);
    try testing.expect(!expired.hint.present());
    try testing.expect(!stats.hostKeyEql(first.host_key, expired.host_key));

    // Stable registry renewal keeps the ID; reassignment changes it and does
    // not transfer the old host key.
    _ = try registry.observeLease(.{
        .registry_id = 42,
        .view = 10,
        .ip = tv_ip,
        .lease_epoch = 2,
        .expires_at_ms = 2_000,
        .hostname_hint = "different-name",
    }, 500);
    _ = try registered(registry.resolve(ingress(10, tv_ip, true), 500));
    _ = try registry.observeLease(.{
        .registry_id = 43,
        .view = 10,
        .ip = tv_ip,
        .lease_epoch = 3,
        .expires_at_ms = 3_000,
        .hostname_hint = "TV",
    }, 1_000);
    // The renewed old lease is still active at 1000, so a conflicting new
    // registry ID fails closed until the old lease expires.
    _ = try ambiguous(registry.resolve(ingress(10, tv_ip, true), 1_000));
    const reassigned = try registered(registry.resolve(ingress(10, tv_ip, true), 2_000));
    try testing.expectEqual(@as(u64, 43), reassigned.registry_id);
    try testing.expect(!stats.hostKeyEql(first.host_key, reassigned.host_key));

    // IP-only evidence is provisional and view-scoped. The same address in a
    // second view gets a different host key even with an overlapping prefix.
    try registry.addTrustedNetwork(20, try prefix4(192, 168, 10, 0, 24));
    const other_ip = ip4(192, 168, 10, 60);
    _ = try registry.observeLease(.{ .view = 10, .ip = other_ip, .lease_epoch = 1, .expires_at_ms = 5_000 }, 0);
    _ = try registry.observeLease(.{ .view = 20, .ip = other_ip, .lease_epoch = 1, .expires_at_ms = 5_000 }, 0);
    const home_key = (try provisional(registry.resolve(ingress(10, other_ip, true), 0))).host_key;
    const iot_key = (try provisional(registry.resolve(ingress(20, other_ip, true), 0))).host_key;
    try testing.expect(!stats.hostKeyEql(home_key, iot_key));
    try testing.expect(registry.uniqueViewForSource(other_ip) == null);

    // IPv6 privacy addresses remain separate without registry evidence.
    const privacy_a = ip6(1);
    const privacy_b = ip6(2);
    try registry.addTrustedNetwork(10, try hb.IpPrefix.init(.{ .v6 = .{ 0xfd, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } }, 64));
    _ = try registry.observeLease(.{ .view = 10, .ip = privacy_a, .lease_epoch = 1, .expires_at_ms = 5_000, .hostname_hint = "phone" }, 0);
    _ = try registry.observeLease(.{ .view = 10, .ip = privacy_b, .lease_epoch = 1, .expires_at_ms = 5_000, .hostname_hint = "phone" }, 0);
    const privacy_key_a = (try provisional(registry.resolve(ingress(10, privacy_a, true), 0))).host_key;
    const privacy_key_b = (try provisional(registry.resolve(ingress(10, privacy_b, true), 0))).host_key;
    try testing.expect(!stats.hostKeyEql(privacy_key_a, privacy_key_b));
}

test "home PTR hostname hints are sanitized display only never ownership proof" {
    var registry = try makeRegistry();
    const tv_ip = ip4(192, 168, 10, 50);
    _ = try registry.observeLease(.{
        .registry_id = 42,
        .view = 10,
        .ip = tv_ip,
        .lease_epoch = 1,
        .expires_at_ms = 1_000,
        .hostname_hint = "TV\x00<script>",
        .ptr_hint = "evil.example",
    }, 0);
    const resolved = try registered(registry.resolve(ingress(10, tv_ip, true), 0));
    try testing.expectEqual(@as(u64, 42), resolved.registry_id);
    try testing.expectEqualStrings("TV script", resolved.hint.slice());

    const sanitized = hb.sanitizeDisplayHint("  TV\x00<script>  ", .ptr);
    try testing.expectEqualStrings("TV script", sanitized.hint.slice());
    try testing.expectEqual(hb.HintSource.ptr, sanitized.hint.source);

    // A spoofed name/PTR on another address cannot become the TV's identity.
    const spoof_ip = ip4(192, 168, 10, 51);
    _ = try registry.observeLease(.{
        .view = 10,
        .ip = spoof_ip,
        .lease_epoch = 1,
        .expires_at_ms = 1_000,
        .hostname_hint = "TV",
        .ptr_hint = "tv.home.arpa.",
    }, 0);
    const spoof = try provisional(registry.resolve(ingress(10, spoof_ip, true), 0));
    try testing.expect(spoof.epoch != 0);
    try testing.expect(!stats.hostKeyEql(resolved.host_key, spoof.host_key));

    // Hint changes on a renewal never change the stable host key.
    _ = try registry.observeLease(.{
        .registry_id = 42,
        .view = 10,
        .ip = tv_ip,
        .lease_epoch = 1,
        .expires_at_ms = 2_000,
        .hostname_hint = "totally-different",
        .ptr_hint = "stale.example",
    }, 100);
    const renewed = try registered(registry.resolve(ingress(10, tv_ip, true), 100));
    try testing.expectEqual(@as(u64, 42), renewed.registry_id);
    try testing.expectEqualStrings("totally-different", renewed.hint.slice());
}

test "home overlapping leases fail closed then expire and reassign safely" {
    var registry = try makeRegistry();
    const ip = ip4(192, 168, 10, 50);
    _ = try registry.observeLease(.{ .registry_id = 42, .view = 10, .ip = ip, .lease_epoch = 1, .expires_at_ms = 1_000 }, 0);
    const overlap = try registry.observeLease(.{ .registry_id = 43, .view = 10, .ip = ip, .lease_epoch = 2, .expires_at_ms = 2_000 }, 100);
    try testing.expectEqual(hb.LeaseObserveResult.overlapping, overlap);
    const conflict = try ambiguous(registry.resolve(ingress(10, ip, true), 100));
    try testing.expectEqual(@as(u16, 2), conflict.active_leases);
    try testing.expectEqual(@as(u64, 1), registry.ambiguous_resolutions);
    try testing.expect(registry.resolve(ingress(10, ip, true), 100).hostKey() == null);

    try testing.expectEqual(@as(usize, 1), registry.pruneExpired(1_000));
    const after = try registered(registry.resolve(ingress(10, ip, true), 1_000));
    try testing.expectEqual(@as(u64, 43), after.registry_id);
    _ = try registry.observeLease(.{ .registry_id = 44, .view = 10, .ip = ip, .lease_epoch = 3, .expires_at_ms = 3_000 }, 2_000);
    const reused = try registered(registry.resolve(ingress(10, ip, true), 2_000));
    try testing.expectEqual(@as(u64, 44), reused.registry_id);
    try testing.expect(!stats.hostKeyEql(after.host_key, reused.host_key));

    // Conflicting provisional evidence is also ambiguous, never last-writer-
    // wins attribution.
    const provisional_ip = ip4(192, 168, 10, 60);
    _ = try registry.observeLease(.{ .view = 10, .ip = provisional_ip, .lease_epoch = 1, .expires_at_ms = 1_000 }, 0);
    _ = try registry.observeLease(.{ .view = 10, .ip = provisional_ip, .lease_epoch = 2, .expires_at_ms = 2_000 }, 100);
    _ = try ambiguous(registry.resolve(ingress(10, provisional_ip, true), 100));
    _ = registry.pruneExpired(1_000);
    const surviving = try provisional(registry.resolve(ingress(10, provisional_ip, true), 1_000));
    try testing.expect(surviving.epoch != 0);
}

test "home lease and ring storage remain bounded" {
    var registry = try makeRegistry();
    var i: usize = 0;
    while (i < hb.max_leases) : (i += 1) {
        const last: u8 = @intCast(i + 1);
        _ = try registry.observeLease(.{
            .registry_id = @as(u64, i + 1),
            .view = 10,
            .ip = ip4(192, 168, 10, last),
            .lease_epoch = 1,
            .expires_at_ms = 10_000,
        }, 0);
    }
    try testing.expectError(error.LeaseTableFull, registry.observeLease(.{
        .registry_id = 999,
        .view = 10,
        .ip = ip4(192, 168, 10, 200),
        .lease_epoch = 1,
        .expires_at_ms = 10_000,
    }, 0));
    try testing.expectEqual(@as(u64, 1), registry.rejected_leases);

    registry.ring = try hb.DecisionRing.init(2, 1_000, true);
    var sequence: u64 = 0;
    while (sequence < 3) : (sequence += 1) {
        const record = registry.recordDecision(.{
            .boottime_ms = sequence,
            .wall_ms = wall + @as(i64, @intCast(sequence)),
            .host_key = .{ .registered = 42 },
            .vlan = 10,
            .domain = "example.com",
            .outcome = .blocked,
            .rule_id = sequence + 10,
            .source = .global_manual,
            .scope = types.Scope.globalScope(),
            .revision = sequence + 1,
        });
        try testing.expect(record != null);
    }
    try testing.expectEqual(@as(u64, 1), registry.ring.evicted);
    var records: [4]hb.DecisionRecord = undefined;
    const recent = registry.copyRecentDecisions(.{ .limit = 4 }, 2, records[0..]);
    try testing.expectEqual(hb.HistoryStatus.ok, recent.status);
    try testing.expectEqual(@as(usize, 2), recent.written);
    try testing.expectEqual(@as(u64, 3), records[0].sequence);
    try testing.expectEqual(@as(u64, 2), records[1].sequence);
    try testing.expectEqual(@as(u64, 12), records[0].rule_id);
    try testing.expectEqual(types.RuleSource.global_manual, records[0].source);
    try testing.expectEqual(types.ScopeKind.global, records[0].scope.kind);
    try testing.expectEqual(@as(u64, 3), records[0].revision);
    try testing.expectEqual(wall + 2, records[0].wall_ms);

    try registry.configureHistory(false, 1_000);
    const disabled = registry.copyRecentDecisions(.{}, 2, records[0..]);
    try testing.expectEqual(hb.HistoryStatus.unavailable_disabled, disabled.status);
    try registry.configureHistory(true, 100);
    const expired = registry.copyRecentDecisions(.{}, 102, records[0..]);
    try testing.expectEqual(hb.HistoryStatus.unavailable_expired, expired.status);
}

test "home capability snapshots aggregate counters status pause freshness and redaction" {
    var registry = try makeRegistry();
    const a = stats.HostKey{ .registered = 42 };
    const b = stats.HostKey{ .registered = 43 };
    var hosts = [_]stats.HostView{
        .{ .key = a, .counter = .{ .queries = 4, .forwarded = 2, .cached = 1, .blocked = 1, .physical_sends = 2 } },
        .{ .key = b, .counter = .{ .queries = 5, .blocked = 1, .local = 1, .coalesced = 1, .failed = 1, .denied = 1, .physical_sends = 2 } },
    };
    var vlans = [_]stats.VlanView{
        .{ .vlan = 10, .total = hosts[0].counter },
        .{ .vlan = 20, .total = hosts[1].counter },
    };
    const global = stats.CounterSnapshot{
        .queries = 9,
        .forwarded = 2,
        .cached = 1,
        .blocked = 2,
        .local = 1,
        .coalesced = 1,
        .failed = 1,
        .denied = 1,
        .physical_sends = 4,
    };
    var source = stats.Snapshot{
        .meta = .{ .epoch = 7, .sequence = 1, .published_at_ms = 100, .policy_revision = 5 },
        .global = global,
        .vlans = vlans[0..],
        .hosts = hosts[0..],
    };
    try testing.expect(source.reconcilesExact());

    const hint = hb.sanitizeDisplayHint("TV", .hostname).hint;
    try registry.setHostState(a, .{ .latency_ms = 12, .revision = 5 }, hint);
    try registry.setHostVlan(a, 10);
    try registry.setHostState(b, .{ .health = .healthy, .latency_ms = null, .revision = 5 }, null);
    try registry.setHostVlan(b, 20);
    registry.setGlobalState(.{ .health = .healthy, .latency_ms = 20, .revision = 5 });
    try registry.setVlanState(10, .{ .health = .healthy, .latency_ms = 11, .revision = 5 });
    try registry.setPause(types.Scope.globalScope(), 150, 6);

    var snapshot: hb.HomeSnapshot = undefined;
    registry.buildCapabilitySnapshot(&source, &snapshot, 100, wall, 2_500);
    try testing.expectEqual(@as(u64, 6), snapshot.revision);
    try testing.expectEqual(@as(usize, 0), snapshot.domain_entity_count);
    try testing.expectEqual(@as(u8, 2), snapshot.host_count);
    try testing.expectEqual(@as(u8, 2), snapshot.vlan_count);
    try testing.expectEqual(@as(u64, 9), snapshot.global.counters.queries);
    try testing.expect(snapshot.global.paused);
    try testing.expectEqual(hb.CapabilityStatus.paused, snapshot.global.status);
    try testing.expectEqual(@as(?u64, 150), snapshot.global.pause_deadline_ms);
    try testing.expectEqual(@as(?u32, 20), snapshot.global.latency_ms);
    try testing.expect(snapshot.global.latency_available);
    const host_a = snapshot.findHost(a).?;
    try testing.expectEqual(@as(u64, 4), host_a.counters.queries);
    try testing.expectEqual(@as(u64, 1), host_a.counters.blocked);
    try testing.expectEqualStrings("TV", host_a.display_hint.slice());
    try testing.expect(host_a.paused);
    try testing.expectEqual(@as(?u32, 12), host_a.latency_ms);
    try testing.expectEqual(hb.CapabilityStatus.paused, host_a.status);
    try testing.expectEqual(hb.HealthStatus.healthy, host_a.health);
    const vlan_a = snapshot.findVlan(10).?;
    try testing.expectEqual(@as(u64, 4), vlan_a.counters.queries);
    try testing.expect(vlan_a.paused);
    try testing.expectEqual(@as(?u32, 11), vlan_a.latency_ms);

    // Expiry is evaluated on the query path even without cleanup.
    registry.buildCapabilitySnapshot(&source, &snapshot, 150, wall, 2_500);
    try testing.expect(!snapshot.global.paused);
    try testing.expect(snapshot.global.pause_deadline_ms == null);

    // A stale stats snapshot is marked degraded/stale, not fresh.
    registry.buildCapabilitySnapshot(&source, &snapshot, 3_000, wall, 2_500);
    try testing.expectEqual(stats.Freshness.stale, snapshot.freshness);
    try testing.expectEqual(hb.CapabilityStatus.degraded, snapshot.global.status);
    try testing.expectEqual(hb.HealthStatus.degraded, snapshot.global.health);

    try testing.expect(hb.exportRedactedAggregate(&snapshot, .{}) == null);
    const exported = hb.exportRedactedAggregate(&snapshot, .{ .enabled = true }).?;
    try testing.expectEqual(@as(u64, 9), exported.queries);
    try testing.expectEqual(@as(u64, 2), exported.blocked);
    try testing.expectEqual(@as(u16, 2), exported.host_count);
    try testing.expectEqual(@as(u16, 2), exported.vlan_count);
    try testing.expect(!@hasField(hb.AggregateExport, "hosts"));
    try testing.expect(!@hasField(hb.AggregateExport, "decisions"));
    try testing.expect(!@hasField(hb.AggregateExport, "domains"));

    const record = hb.DecisionRecord{
        .host_key = a,
        .domain = exampleDomain(),
        .has_domain = true,
        .rule_id = 77,
        .outcome = .blocked,
        .revision = 6,
    };
    const trace = hb.redactDecisionForTrace(&record);
    try testing.expect(trace.redacted);
    try testing.expectEqual(hb.DecisionOutcome.blocked, trace.outcome);
    try testing.expectEqual(@as(u64, 6), trace.revision);
    try testing.expect(trace.had_rule);
    try testing.expect(!@hasField(hb.TraceDecision, "domain"));
    try testing.expect(!@hasField(hb.TraceDecision, "host_key"));
    try testing.expect(!@hasField(hb.TraceDecision, "wall_ms"));
}

// ---------------------------------------------------------------------------
// Independent domain parser and voice fixture bounds

 test "voice domain canonicalization rejects ambiguity IDNA and public suffixes" {
    var check = vc.canonicalizeDomain("Example.COM", false);
    try testing.expectEqual(vc.DomainIssue.none, check.issue);
    try testing.expectEqualStrings("example.com.", check.domain.slice());
    try testing.expect(!check.subtree);

    check = vc.canonicalizeDomain("blablabla", false);
    try testing.expectEqual(vc.DomainIssue.incomplete, check.issue);
    check = vc.canonicalizeDomain("com", false);
    try testing.expectEqual(vc.DomainIssue.public_suffix_wide, check.issue);
    check = vc.canonicalizeDomain("co.uk", false);
    try testing.expectEqual(vc.DomainIssue.public_suffix_wide, check.issue);
    check = vc.canonicalizeDomain("home.arpa", false);
    try testing.expectEqual(vc.DomainIssue.public_suffix_wide, check.issue);
    check = vc.canonicalizeDomain("*.example.com", false);
    try testing.expectEqual(vc.DomainIssue.wildcard, check.issue);
    check = vc.canonicalizeDomain("*.example.com", true);
    try testing.expectEqual(vc.DomainIssue.none, check.issue);
    try testing.expect(check.subtree);
    try testing.expectEqualStrings("example.com.", check.domain.slice());
    check = vc.canonicalizeDomain("ex\xc3\xa4mple.com", false);
    try testing.expectEqual(vc.DomainIssue.malformed_idna, check.issue);
    check = vc.canonicalizeDomain("xn--a-.example", false);
    try testing.expectEqual(vc.DomainIssue.malformed_idna, check.issue);
    check = vc.canonicalizeDomain("xn--bcher-kva.example", false);
    try testing.expectEqual(vc.DomainIssue.none, check.issue);
    try testing.expectEqualStrings("xn--bcher-kva.example.", check.domain.slice());
    check = vc.canonicalizeDomain("a..example.com", false);
    try testing.expectEqual(vc.DomainIssue.ambiguous, check.issue);
    check = vc.canonicalizeDomain("bad_name.example", false);
    try testing.expectEqual(vc.DomainIssue.invalid_characters, check.issue);
    check = vc.canonicalizeDomain("-bad.example", false);
    try testing.expectEqual(vc.DomainIssue.invalid_characters, check.issue);
    check = vc.canonicalizeDomain("example.com.", false);
    try testing.expectEqual(vc.DomainIssue.none, check.issue);

    const long_label = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example";
    check = vc.canonicalizeDomain(long_label, false);
    try testing.expectEqual(vc.DomainIssue.too_long, check.issue);
}

test "voice fixture peers are bounded typed and redact exports" {
    var home = vc.FixtureHomePeer.init();
    var i: usize = 0;
    while (i < vc.max_hosts) : (i += 1) {
        try home.addHost(@as(u64, i + 1), "device", 10);
    }
    try testing.expectError(error.HostTableFull, home.addHost(999, "overflow", 10));

    var voiced = vc.FixtureVoicePeer.init();
    const interpreted = voiced.interpretSpoken("Allow example.com for the TV for five minutes.", .{});
    try testing.expect(interpreted == .request);
    try testing.expect(interpreted.request.allow.op_id != 0);

    var boundary = activeBoundary(&home);
    // Add the TV after the capacity check so the exact request can resolve.
    // The full host table is intentionally not used for this mutation.
    var small_home = try makeHome();
    boundary = activeBoundary(&small_home);
    const response = boundary.handle(voiceAuthority(), interpreted.request, nowAt(0));
    try expectVerifiedMutation(response);
    const redacted = vc.redactResponseForExport(&response);
    try testing.expect(redacted.redacted);
    try testing.expectEqual(response.status, redacted.status);
    try testing.expectEqual(response.revision, redacted.revision);
    try testing.expect(!@hasField(vc.RedactedVoiceResponse, "canonical_domain"));
    try testing.expect(!@hasField(vc.RedactedVoiceResponse, "explain_info"));
    try testing.expect(!@hasField(vc.RedactedVoiceResponse, "actor_id"));
}
