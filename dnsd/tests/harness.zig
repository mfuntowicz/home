const std = @import("std");
const types = @import("types");

pub const view_home: types.ViewId = 10;
pub const view_iot: types.ViewId = 20;
pub const view_guest: types.ViewId = 30;

pub const server_r10: types.EndpointId = 1;
pub const server_r20: types.EndpointId = 2;
pub const server_r30: types.EndpointId = 3;
pub const server_public: types.EndpointId = 4;

const ptr_iot_v4 = "42.20.168.192.in-addr.arpa.";
const ptr_iot_v6 = "a.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.0.2.4.d.f.ip6.arpa.";

// ---------------------------------------------------------------------------
// Small bounded containers
// ---------------------------------------------------------------------------

fn BoundedQueue(comptime T: type) type {
    return struct {
        const Self = @This();

        allocator: std.mem.Allocator,
        items: []T,
        head: usize = 0,
        len: usize = 0,
        dropped: u64 = 0,

        fn init(allocator: std.mem.Allocator, max_items: usize) !Self {
            if (max_items == 0) return error.InvalidCapacity;
            return .{
                .allocator = allocator,
                .items = try allocator.alloc(T, max_items),
            };
        }

        fn deinit(self: *Self) void {
            self.allocator.free(self.items);
            self.* = undefined;
        }

        fn push(self: *Self, item: T) !void {
            if (self.len == self.items.len) {
                self.dropped +|= 1;
                return error.QueueFull;
            }
            self.items[(self.head + self.len) % self.items.len] = item;
            self.len += 1;
        }

        fn pop(self: *Self) ?T {
            if (self.len == 0) return null;
            const item = self.items[self.head];
            self.head = (self.head + 1) % self.items.len;
            self.len -= 1;
            return item;
        }

        fn at(self: *const Self, index: usize) ?*const T {
            if (index >= self.len or self.items.len == 0) return null;
            return &self.items[(self.head + index) % self.items.len];
        }

        fn atMut(self: *Self, index: usize) ?*T {
            if (index >= self.len or self.items.len == 0) return null;
            return &self.items[(self.head + index) % self.items.len];
        }

        fn clear(self: *Self) void {
            self.head = 0;
            self.len = 0;
        }

        fn count(self: *const Self) usize {
            return self.len;
        }

        fn capacity(self: *const Self) usize {
            return self.items.len;
        }
    };
}

// ---------------------------------------------------------------------------
// Suspend-aware fake clock
// ---------------------------------------------------------------------------

pub const FakeClock = struct {
    boottime_ms: u64 = 0,
    wall_ms: i64 = 1_700_000_000_000,
    suspend_count: u64 = 0,
    wall_change_count: u64 = 0,

    pub fn init(boottime_ms: u64, wall_ms: i64) FakeClock {
        return .{ .boottime_ms = boottime_ms, .wall_ms = wall_ms };
    }

    pub fn nowBoottime(self: *const FakeClock) u64 {
        return self.boottime_ms;
    }

    pub fn nowWall(self: *const FakeClock) i64 {
        return self.wall_ms;
    }

    fn advanceWall(self: *FakeClock, delta_ms: u64) void {
        const max_delta: u64 = @intCast(std.math.maxInt(i64));
        const clamped = @min(delta_ms, max_delta);
        self.wall_ms +|= @as(i64, @intCast(clamped));
    }

    /// Normal elapsed time: both clocks advance, without a suspend event.
    pub fn elapse(self: *FakeClock, delta_ms: u64) void {
        self.boottime_ms +|= delta_ms;
        self.advanceWall(delta_ms);
    }

    /// Suspend/resume: boottime (which includes suspend) and wall advance.
    pub fn suspendFor(self: *FakeClock, delta_ms: u64) void {
        self.boottime_ms +|= delta_ms;
        self.advanceWall(delta_ms);
        self.suspend_count +|= 1;
    }

    /// Advance only boottime; useful for testing independent wall changes.
    pub fn advanceBoottime(self: *FakeClock, delta_ms: u64) void {
        self.boottime_ms +|= delta_ms;
    }

    pub fn jumpWall(self: *FakeClock, delta_ms: i64) void {
        self.wall_ms +|= delta_ms;
        self.wall_change_count +|= 1;
    }

    pub fn setWall(self: *FakeClock, wall_ms: i64) void {
        self.wall_ms = wall_ms;
        self.wall_change_count +|= 1;
    }

    pub fn expired(self: *const FakeClock, deadline_boottime_ms: u64) bool {
        return self.boottime_ms >= deadline_boottime_ms;
    }
};

// ---------------------------------------------------------------------------
// Deterministic deadline scheduler
// ---------------------------------------------------------------------------

pub const Deadline = struct {
    id: u64,
    deadline_ms: u64,
    sequence: u64,
    tag: u32 = 0,
};

pub const DeadlineQueue = struct {
    allocator: std.mem.Allocator,
    entries: []Deadline,
    len: usize = 0,
    next_sequence: u64 = 1,

    pub fn init(allocator: std.mem.Allocator, capacity: usize) !DeadlineQueue {
        if (capacity == 0) return error.InvalidCapacity;
        return .{
            .allocator = allocator,
            .entries = try allocator.alloc(Deadline, capacity),
        };
    }

    pub fn deinit(self: *DeadlineQueue) void {
        self.allocator.free(self.entries);
        self.* = undefined;
    }

    fn removeAt(self: *DeadlineQueue, index: usize) void {
        var i = index;
        while (i + 1 < self.len) : (i += 1) {
            self.entries[i] = self.entries[i + 1];
        }
        self.len -= 1;
    }

    pub fn schedule(self: *DeadlineQueue, id: u64, deadline_ms: u64, tag: u32) !void {
        for (self.entries[0..self.len]) |entry| {
            if (entry.id == id) return error.DuplicateDeadline;
        }
        if (self.len == self.entries.len) return error.QueueFull;
        self.entries[self.len] = .{
            .id = id,
            .deadline_ms = deadline_ms,
            .sequence = self.next_sequence,
            .tag = tag,
        };
        self.next_sequence +|= 1;
        self.len += 1;
    }

    pub fn cancel(self: *DeadlineQueue, id: u64) bool {
        for (self.entries[0..self.len], 0..) |entry, i| {
            if (entry.id == id) {
                self.removeAt(i);
                return true;
            }
        }
        return false;
    }

    pub fn popDue(self: *DeadlineQueue, now_ms: u64) ?Deadline {
        var best: ?usize = null;
        for (self.entries[0..self.len], 0..) |entry, i| {
            if (entry.deadline_ms > now_ms) continue;
            if (best == null or
                entry.deadline_ms < self.entries[best.?].deadline_ms or
                (entry.deadline_ms == self.entries[best.?].deadline_ms and entry.sequence < self.entries[best.?].sequence))
            {
                best = i;
            }
        }
        if (best) |index| {
            const result = self.entries[index];
            self.removeAt(index);
            return result;
        }
        return null;
    }

    pub fn nextDeadline(self: *const DeadlineQueue) ?u64 {
        var result: ?u64 = null;
        for (self.entries[0..self.len]) |entry| {
            if (result == null or entry.deadline_ms < result.?) result = entry.deadline_ms;
        }
        return result;
    }

    pub fn count(self: *const DeadlineQueue) usize {
        return self.len;
    }
};

// ---------------------------------------------------------------------------
// Bounded allocator with deterministic failure injection
// ---------------------------------------------------------------------------

pub const AllocStats = struct {
    used_bytes: usize,
    live_allocs: usize,
    peak_bytes: usize,
    peak_allocs: usize,
    total_alloc_calls: usize,
    failed_alloc_calls: usize,
    limit_rejections: usize,
    injected_failures: usize,
    tracking_errors: usize,
};

pub const BoundedAllocator = struct {
    backing: std.mem.Allocator,
    max_bytes: usize,
    max_allocs: usize,
    used_bytes: usize = 0,
    live_allocs: usize = 0,
    peak_bytes: usize = 0,
    peak_allocs: usize = 0,
    total_alloc_calls: usize = 0,
    failed_alloc_calls: usize = 0,
    limit_rejections: usize = 0,
    injected_failures: usize = 0,
    tracking_errors: usize = 0,
    fail_next: usize = 0,
    fail_at_call: ?usize = null,

    pub fn init(backing: std.mem.Allocator, max_bytes: usize, max_allocs: usize) BoundedAllocator {
        return .{ .backing = backing, .max_bytes = max_bytes, .max_allocs = max_allocs };
    }

    pub fn allocator(self: *BoundedAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    pub fn failNext(self: *BoundedAllocator, count: usize) void {
        self.fail_next = count;
    }

    /// Fail the one-based allocation call number, counted over this wrapper's
    /// lifetime. This is deterministic and independent of wall time.
    pub fn failAtCall(self: *BoundedAllocator, call_number: usize) void {
        self.fail_at_call = call_number;
    }

    pub fn clearFaults(self: *BoundedAllocator) void {
        self.fail_next = 0;
        self.fail_at_call = null;
    }

    pub fn hasLeaks(self: *const BoundedAllocator) bool {
        return self.live_allocs != 0 or self.used_bytes != 0;
    }

    pub fn stats(self: *const BoundedAllocator) AllocStats {
        return .{
            .used_bytes = self.used_bytes,
            .live_allocs = self.live_allocs,
            .peak_bytes = self.peak_bytes,
            .peak_allocs = self.peak_allocs,
            .total_alloc_calls = self.total_alloc_calls,
            .failed_alloc_calls = self.failed_alloc_calls,
            .limit_rejections = self.limit_rejections,
            .injected_failures = self.injected_failures,
            .tracking_errors = self.tracking_errors,
        };
    }

    fn fromPtr(ptr: *anyopaque) *BoundedAllocator {
        return @ptrCast(@alignCast(ptr));
    }

    fn updatePeaks(self: *BoundedAllocator) void {
        self.peak_bytes = @max(self.peak_bytes, self.used_bytes);
        self.peak_allocs = @max(self.peak_allocs, self.live_allocs);
    }

    fn shouldFailAlloc(self: *BoundedAllocator) bool {
        self.total_alloc_calls += 1;
        var fail = false;
        if (self.fail_next > 0) {
            self.fail_next -= 1;
            fail = true;
        }
        if (self.fail_at_call) |call_number| {
            if (self.total_alloc_calls == call_number) {
                self.fail_at_call = null;
                fail = true;
            }
        }
        if (fail) {
            self.injected_failures += 1;
            self.failed_alloc_calls += 1;
        }
        return fail;
    }

    fn canGrow(self: *const BoundedAllocator, additional: usize) bool {
        return additional <= self.max_bytes -| self.used_bytes;
    }

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self = fromPtr(ctx);
        if (self.shouldFailAlloc()) return null;
        if (self.live_allocs >= self.max_allocs or !self.canGrow(len)) {
            self.limit_rejections += 1;
            self.failed_alloc_calls += 1;
            return null;
        }
        const result = self.backing.rawAlloc(len, alignment, ret_addr) orelse {
            self.failed_alloc_calls += 1;
            return null;
        };
        self.used_bytes += len;
        self.live_allocs += 1;
        self.updatePeaks();
        return result;
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self = fromPtr(ctx);
        if (new_len == 0) {
            freeFn(ctx, memory, alignment, ret_addr);
            return true;
        }
        if (memory.len > self.used_bytes) {
            self.tracking_errors += 1;
            return false;
        }
        if (new_len > memory.len and !self.canGrow(new_len - memory.len)) {
            self.limit_rejections += 1;
            return false;
        }
        if (!self.backing.rawResize(memory, alignment, new_len, ret_addr)) return false;
        if (new_len >= memory.len) {
            self.used_bytes += new_len - memory.len;
        } else {
            self.used_bytes -= memory.len - new_len;
        }
        self.updatePeaks();
        return true;
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self = fromPtr(ctx);
        if (new_len == 0) {
            freeFn(ctx, memory, alignment, ret_addr);
            return null;
        }
        if (memory.len > self.used_bytes) {
            self.tracking_errors += 1;
            return null;
        }
        if (new_len > memory.len and !self.canGrow(new_len - memory.len)) {
            self.limit_rejections += 1;
            return null;
        }
        const result = self.backing.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        if (new_len >= memory.len) {
            self.used_bytes += new_len - memory.len;
        } else {
            self.used_bytes -= memory.len - new_len;
        }
        self.updatePeaks();
        return result;
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self = fromPtr(ctx);
        if (self.live_allocs == 0 or memory.len > self.used_bytes) {
            self.tracking_errors += 1;
        } else {
            self.live_allocs -= 1;
            self.used_bytes -= memory.len;
        }
        self.backing.rawFree(memory, alignment, ret_addr);
    }

    const vtable = std.mem.Allocator.VTable{
        .alloc = allocFn,
        .resize = resizeFn,
        .remap = remapFn,
        .free = freeFn,
    };
};

// ---------------------------------------------------------------------------
// Temporary store helper (test-only, host portable)
// ---------------------------------------------------------------------------

pub const TempStore = struct {
    tmp: std.testing.TmpDir,
    max_file_bytes: usize = 64 * 1024,

    pub fn init() TempStore {
        return .{ .tmp = std.testing.tmpDir(.{}) };
    }

    pub fn deinit(self: *TempStore) void {
        self.tmp.cleanup();
    }

    fn validateName(name: []const u8) !void {
        if (name.len == 0 or name.len > 120) return error.InvalidName;
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidName;
        for (name) |c| {
            if (c == '/' or c == '\\' or c == 0) return error.InvalidName;
        }
    }

    pub fn writeFile(self: *TempStore, name: []const u8, data: []const u8) !void {
        try validateName(name);
        if (data.len > self.max_file_bytes) return error.FileTooLarge;
        try self.tmp.dir.writeFile(std.testing.io, .{ .sub_path = name, .data = data });
    }

    pub fn writeAtomic(self: *TempStore, name: []const u8, data: []const u8) !void {
        try validateName(name);
        if (data.len > self.max_file_bytes) return error.FileTooLarge;
        var tmp_name_buf: [128]u8 = undefined;
        const tmp_name = try std.fmt.bufPrint(&tmp_name_buf, "{s}.tmp", .{name});
        {
            var file = try self.tmp.dir.createFile(std.testing.io, tmp_name, .{});
            defer file.close(std.testing.io);
            try file.writeStreamingAll(std.testing.io, data);
            try file.sync(std.testing.io);
        }
        try self.tmp.dir.rename(tmp_name, self.tmp.dir, name, std.testing.io);
    }

    pub fn readFileAlloc(self: *TempStore, name: []const u8, allocator: std.mem.Allocator) ![]u8 {
        try validateName(name);
        return self.tmp.dir.readFileAlloc(std.testing.io, name, allocator, .limited(self.max_file_bytes));
    }

    pub fn exists(self: *TempStore, name: []const u8) bool {
        validateName(name) catch return false;
        _ = self.tmp.dir.statFile(std.testing.io, name, .{}) catch return false;
        return true;
    }

    pub fn remove(self: *TempStore, name: []const u8) !void {
        try validateName(name);
        try self.tmp.dir.deleteFile(std.testing.io, name);
    }
};

// ---------------------------------------------------------------------------
// Fake DHCP lease registry
// ---------------------------------------------------------------------------

pub const Lease = struct {
    view: types.ViewId = types.view_unknown,
    address: types.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    mac: [6]u8 = @splat(0),
    client_id: u64 = 0,
    hostname: [64]u8 = @splat(0),
    hostname_len: u8 = 0,
    valid_until_ms: u64 = 0,
    generation: u64 = 0,
    is_ipv6_privacy: bool = false,

    pub fn setHostname(self: *Lease, name: []const u8) !void {
        if (name.len > self.hostname.len) return error.HostnameTooLong;
        if (name.len > 0) @memcpy(self.hostname[0..name.len], name);
        self.hostname_len = @intCast(name.len);
    }

    pub fn hostnameSlice(self: *const Lease) []const u8 {
        return self.hostname[0..@as(usize, self.hostname_len)];
    }

    pub fn active(self: *const Lease, now_ms: u64) bool {
        return now_ms < self.valid_until_ms;
    }
};

fn macEql(a: [6]u8, b: [6]u8) bool {
    var i: usize = 0;
    while (i < 6) : (i += 1) {
        if (a[i] != b[i]) return false;
    }
    return true;
}

fn hostnameEql(a: []const u8, b: []const u8) bool {
    var aa = a;
    var bb = b;
    if (aa.len > 0 and aa[aa.len - 1] == '.') aa = aa[0 .. aa.len - 1];
    if (bb.len > 0 and bb[bb.len - 1] == '.') bb = bb[0 .. bb.len - 1];
    if (aa.len != bb.len) return false;
    for (aa, bb) |ca, cb| {
        if (std.ascii.toLower(ca) != std.ascii.toLower(cb)) return false;
    }
    return true;
}

pub const LeaseRegistry = struct {
    allocator: std.mem.Allocator,
    entries: []Lease,
    len: usize = 0,

    pub fn init(allocator: std.mem.Allocator, capacity: usize) !LeaseRegistry {
        if (capacity == 0) return error.InvalidCapacity;
        return .{ .allocator = allocator, .entries = try allocator.alloc(Lease, capacity) };
    }

    pub fn deinit(self: *LeaseRegistry) void {
        self.allocator.free(self.entries);
        self.* = undefined;
    }

    fn removeAt(self: *LeaseRegistry, index: usize) void {
        var i = index;
        while (i + 1 < self.len) : (i += 1) self.entries[i] = self.entries[i + 1];
        self.len -= 1;
    }

    fn findIndex(self: *const LeaseRegistry, view: types.ViewId, address: types.IpAddress) ?usize {
        for (self.entries[0..self.len], 0..) |entry, i| {
            if (entry.view == view and types.IpAddress.eql(entry.address, address)) return i;
        }
        return null;
    }

    /// Insert or renew a lease. A changed client identity at the same address
    /// is address reuse and receives a new generation; history is never merged
    /// solely by hostname.
    pub fn upsert(self: *LeaseRegistry, lease: Lease) !void {
        if (self.findIndex(lease.view, lease.address)) |index| {
            var next = lease;
            const previous = self.entries[index];
            if (previous.client_id == lease.client_id and macEql(previous.mac, lease.mac)) {
                next.generation = previous.generation;
            } else {
                next.generation = previous.generation +| 1;
            }
            if (next.generation == 0) next.generation = 1;
            self.entries[index] = next;
            return;
        }
        if (self.len == self.entries.len) return error.RegistryFull;
        var next = lease;
        if (next.generation == 0) next.generation = 1;
        self.entries[self.len] = next;
        self.len += 1;
    }

    pub fn remove(self: *LeaseRegistry, view: types.ViewId, address: types.IpAddress) bool {
        if (self.findIndex(view, address)) |index| {
            self.removeAt(index);
            return true;
        }
        return false;
    }

    pub fn find(self: *const LeaseRegistry, view: types.ViewId, address: types.IpAddress, now_ms: u64) ?Lease {
        if (self.findIndex(view, address)) |index| {
            const entry = self.entries[index];
            if (entry.active(now_ms)) return entry;
        }
        return null;
    }

    /// PTR evidence is returned only for an active lease with an actual
    /// hostname. An absent PTR never becomes an invented identity.
    pub fn findPtr(self: *const LeaseRegistry, view: types.ViewId, address: types.IpAddress, now_ms: u64) ?Lease {
        const entry = self.find(view, address, now_ms) orelse return null;
        if (entry.hostname_len == 0) return null;
        return entry;
    }

    /// Duplicate hostnames are ambiguous and return null rather than merging
    /// two devices' histories.
    pub fn findByHostname(self: *const LeaseRegistry, view: types.ViewId, name: []const u8, now_ms: u64) ?Lease {
        var found: ?Lease = null;
        var matches: usize = 0;
        for (self.entries[0..self.len]) |entry| {
            if (entry.view != view or !entry.active(now_ms) or entry.hostname_len == 0) continue;
            if (hostnameEql(entry.hostnameSlice(), name)) {
                found = entry;
                matches += 1;
            }
        }
        return if (matches == 1) found else null;
    }

    pub fn generation(self: *const LeaseRegistry, view: types.ViewId, address: types.IpAddress) ?u64 {
        if (self.findIndex(view, address)) |index| return self.entries[index].generation;
        return null;
    }

    pub fn pruneExpired(self: *LeaseRegistry, now_ms: u64) usize {
        var removed: usize = 0;
        var i: usize = 0;
        while (i < self.len) {
            if (!self.entries[i].active(now_ms)) {
                self.removeAt(i);
                removed += 1;
            } else {
                i += 1;
            }
        }
        return removed;
    }

    pub fn count(self: *const LeaseRegistry) usize {
        return self.len;
    }
};

// ---------------------------------------------------------------------------
// Bounded typed home/voice peers
// ---------------------------------------------------------------------------

const OperationQueue = BoundedQueue(types.Operation);
const ResultQueue = BoundedQueue(types.OperationResult);

const LedgerEntry = struct {
    operation: types.Operation,
    result: types.OperationResult,
};

pub const MockVoicePeer = struct {
    results: ResultQueue,
    connected: bool = true,
    next_request_id: u64 = 1,

    pub fn init(allocator: std.mem.Allocator, capacity: usize) !MockVoicePeer {
        return .{ .results = try ResultQueue.init(allocator, capacity) };
    }

    pub fn deinit(self: *MockVoicePeer) void {
        self.results.deinit();
    }

    pub fn connect(self: *MockVoicePeer) void {
        self.connected = true;
    }

    pub fn disconnect(self: *MockVoicePeer) void {
        self.connected = false;
    }

    pub fn propose(self: *MockVoicePeer, home: *MockHomePeer, operation: types.Operation) !u64 {
        if (!self.connected) return error.Disconnected;
        var request = operation;
        request.request_id = self.next_request_id;
        self.next_request_id +|= 1;
        try home.submit(request);
        return request.request_id;
    }

    pub fn deliverResult(self: *MockVoicePeer, result: types.OperationResult) !void {
        if (!self.connected) return error.Disconnected;
        try self.results.push(result);
    }

    pub fn nextResult(self: *MockVoicePeer) ?types.OperationResult {
        return self.results.pop();
    }

    pub fn pendingResults(self: *const MockVoicePeer) usize {
        return self.results.count();
    }
};

pub const MockHomePeer = struct {
    allocator: std.mem.Allocator,
    requests: OperationQueue,
    rules: []types.PolicyRule,
    rules_len: usize = 0,
    ledger: []LedgerEntry,
    ledger_len: usize = 0,
    connected: bool = true,
    admin_allowed: bool = true,
    revision: u64 = 0,
    pause_scope: types.Scope = .{},
    pause_deadline_ms: ?u64 = null,
    cache_generation: u64 = 0,
    list_generation: u64 = 0,

    pub const max_pause_duration_ms: u64 = 24 * 60 * 60 * 1000;

    pub fn init(allocator: std.mem.Allocator, queue_capacity: usize, rule_capacity: usize, ledger_capacity: usize) !MockHomePeer {
        if (rule_capacity == 0 or ledger_capacity == 0) return error.InvalidCapacity;
        var requests = try OperationQueue.init(allocator, queue_capacity);
        errdefer requests.deinit();
        const rules = try allocator.alloc(types.PolicyRule, rule_capacity);
        errdefer allocator.free(rules);
        const ledger = try allocator.alloc(LedgerEntry, ledger_capacity);
        errdefer allocator.free(ledger);
        return .{
            .allocator = allocator,
            .requests = requests,
            .rules = rules,
            .ledger = ledger,
        };
    }

    pub fn deinit(self: *MockHomePeer) void {
        self.requests.deinit();
        self.allocator.free(self.rules);
        self.allocator.free(self.ledger);
        self.* = undefined;
    }

    pub fn connect(self: *MockHomePeer) void {
        self.connected = true;
    }

    pub fn disconnect(self: *MockHomePeer) void {
        self.connected = false;
    }

    pub fn submit(self: *MockHomePeer, operation: types.Operation) !void {
        if (!self.connected) return error.Disconnected;
        try self.requests.push(operation);
    }

    fn removeRuleAt(self: *MockHomePeer, index: usize) void {
        var i = index;
        while (i + 1 < self.rules_len) : (i += 1) self.rules[i] = self.rules[i + 1];
        self.rules_len -= 1;
    }

    fn pruneExpiredRules(self: *MockHomePeer, now_ms: u64) void {
        var i: usize = 0;
        while (i < self.rules_len) {
            if (self.rules[i].expires_boottime_ms) |deadline| {
                if (now_ms >= deadline) {
                    self.removeRuleAt(i);
                    continue;
                }
            }
            i += 1;
        }
    }

    fn cleanupExpired(self: *MockHomePeer, now_ms: u64) void {
        if (self.pause_deadline_ms) |deadline| {
            if (now_ms >= deadline) self.pause_deadline_ms = null;
        }
        self.pruneExpiredRules(now_ms);
    }

    fn activeRuleCount(self: *const MockHomePeer, now_ms: u64) usize {
        var count: usize = 0;
        for (self.rules[0..self.rules_len]) |rule| {
            if (rule.expires_boottime_ms) |deadline| {
                if (now_ms >= deadline) continue;
            }
            count += 1;
        }
        return count;
    }

    fn makeResult(self: *const MockHomePeer, operation: types.Operation, status: types.ResponseStatus, now_ms: u64) types.OperationResult {
        var pause: ?u64 = null;
        if (self.pause_deadline_ms) |deadline| {
            if (deadline > now_ms) pause = deadline;
        }
        return .{
            .request_id = operation.request_id,
            .op_id = operation.op_id,
            .status = status,
            .revision = self.revision,
            .active_pause_deadline_ms = pause,
            .active_rule_count = self.activeRuleCount(now_ms),
        };
    }

    fn findLedger(self: *const MockHomePeer, op_id: u64) ?*const LedgerEntry {
        for (self.ledger[0..self.ledger_len]) |*entry| {
            if (entry.operation.op_id == op_id) return entry;
        }
        return null;
    }

    fn sameOperation(a: types.Operation, b: types.Operation) bool {
        return a.kind == b.kind and
            a.op_id == b.op_id and
            types.Scope.eql(a.scope, b.scope) and
            std.mem.eql(u8, a.domain.slice(), b.domain.slice()) and
            a.duration_ms == b.duration_ms and
            a.persistent == b.persistent;
    }

    fn sourceForScope(scope: types.Scope) types.RuleSource {
        return switch (scope.kind) {
            .device => .device,
            .group => .group,
            .vlan => .vlan,
            .global => .global_manual,
        };
    }

    fn isBroadSuffix(domain: []const u8) bool {
        const broad = [_][]const u8{ "com.", "net.", "org.", "io.", "arpa.", "home.arpa." };
        for (broad) |suffix| {
            if (std.mem.eql(u8, domain, suffix)) return true;
        }
        return false;
    }

    fn validExactDomain(domain: *const types.BoundedDomain) bool {
        if (domain.len == 0 or domain.isBareLabel() or isBroadSuffix(domain.slice())) return false;
        const canonical = types.BoundedDomain.initCanonical(domain.slice()) catch return false;
        return canonical.eql(domain);
    }

    fn findActiveRule(self: *const MockHomePeer, scope: types.Scope, domain: *const types.BoundedDomain, now_ms: u64) ?usize {
        for (self.rules[0..self.rules_len], 0..) |rule, i| {
            if (rule.expires_boottime_ms) |deadline| {
                if (now_ms >= deadline) continue;
            }
            if (types.Scope.eql(rule.scope, scope) and std.mem.eql(u8, rule.domain.slice(), domain.slice())) return i;
        }
        return null;
    }

    fn executePause(self: *MockHomePeer, operation: types.Operation, now_ms: u64) types.OperationResult {
        const duration = operation.duration_ms orelse return self.makeResult(operation, .invalid, now_ms);
        if (duration == 0 or duration > max_pause_duration_ms) return self.makeResult(operation, .invalid, now_ms);
        self.pause_scope = operation.scope;
        self.pause_deadline_ms = now_ms +| duration;
        self.revision +|= 1;
        return self.makeResult(operation, .ok, now_ms);
    }

    fn executeResume(self: *MockHomePeer, operation: types.Operation, now_ms: u64) types.OperationResult {
        if (self.pause_deadline_ms) |_| {
            if (operation.scope.kind == .global or types.Scope.eql(operation.scope, self.pause_scope)) {
                self.pause_deadline_ms = null;
                self.revision +|= 1;
            }
        }
        return self.makeResult(operation, .ok, now_ms);
    }

    fn executeRule(self: *MockHomePeer, operation: types.Operation, now_ms: u64) types.OperationResult {
        if (!validExactDomain(&operation.domain)) return self.makeResult(operation, .invalid, now_ms);
        if (operation.kind == .allow_exact and !operation.persistent and operation.duration_ms == null) {
            return self.makeResult(operation, .invalid, now_ms);
        }
        if (operation.duration_ms) |duration| {
            if (duration == 0 or duration > max_pause_duration_ms) return self.makeResult(operation, .invalid, now_ms);
        }
        self.pruneExpiredRules(now_ms);
        if (self.findActiveRule(operation.scope, &operation.domain, now_ms) != null) {
            return self.makeResult(operation, .conflict, now_ms);
        }
        if (self.rules_len == self.rules.len) return self.makeResult(operation, .queue_full, now_ms);
        const expires: ?u64 = if (operation.persistent)
            null
        else if (operation.duration_ms) |duration|
            now_ms +| duration
        else
            null;
        self.rules[self.rules_len] = .{
            .id = operation.op_id,
            .source = sourceForScope(operation.scope),
            .scope = operation.scope,
            .action = if (operation.kind == .allow_exact) .allow else .deny,
            .domain = operation.domain,
            .subtree = false,
            .revision = self.revision +| 1,
            .expires_boottime_ms = expires,
        };
        self.rules_len += 1;
        self.revision +|= 1;
        return self.makeResult(operation, .ok, now_ms);
    }

    fn executeRemoveRule(self: *MockHomePeer, operation: types.Operation, now_ms: u64) types.OperationResult {
        if (!validExactDomain(&operation.domain)) return self.makeResult(operation, .invalid, now_ms);
        self.pruneExpiredRules(now_ms);
        if (self.findActiveRule(operation.scope, &operation.domain, now_ms)) |index| {
            self.removeRuleAt(index);
            self.revision +|= 1;
        }
        return self.makeResult(operation, .ok, now_ms);
    }

    fn executeMaintenance(self: *MockHomePeer, operation: types.Operation, now_ms: u64) types.OperationResult {
        if (!self.admin_allowed) return self.makeResult(operation, .denied, now_ms);
        switch (operation.kind) {
            .flush_cache => self.cache_generation +|= 1,
            .refresh_lists => self.list_generation +|= 1,
            else => return self.makeResult(operation, .invalid, now_ms),
        }
        self.revision +|= 1;
        return self.makeResult(operation, .ok, now_ms);
    }

    fn executeNew(self: *MockHomePeer, operation: types.Operation, now_ms: u64) types.OperationResult {
        if (operation.expected_revision != self.revision) return self.makeResult(operation, .stale, now_ms);
        if (operation.deadline_boottime_ms) |deadline| {
            if (now_ms >= deadline) return self.makeResult(operation, .stale, now_ms);
        }
        if (operation.requiresConfirmation() and !operation.confirmed) {
            return self.makeResult(operation, .denied, now_ms);
        }
        return switch (operation.kind) {
            .pause => self.executePause(operation, now_ms),
            .@"resume" => self.executeResume(operation, now_ms),
            .allow_exact, .deny_exact => self.executeRule(operation, now_ms),
            .remove_rule => self.executeRemoveRule(operation, now_ms),
            .flush_cache, .refresh_lists => self.executeMaintenance(operation, now_ms),
            .status => self.makeResult(operation, .ok, now_ms),
        };
    }

    pub fn executeNext(self: *MockHomePeer, now_ms: u64) ?types.OperationResult {
        const operation = self.requests.pop() orelse return null;
        self.cleanupExpired(now_ms);
        if (operation.kind == .status) return self.makeResult(operation, .ok, now_ms);
        if (operation.op_id == 0) return self.makeResult(operation, .invalid, now_ms);
        if (self.findLedger(operation.op_id)) |entry| {
            if (!sameOperation(entry.operation, operation)) return self.makeResult(operation, .conflict, now_ms);
            var original = entry.result;
            original.request_id = operation.request_id;
            if (operation.kind == .pause) {
                if (original.active_pause_deadline_ms) |deadline| {
                    if (now_ms >= deadline) {
                        original.status = .stale;
                        original.active_pause_deadline_ms = null;
                    }
                }
            }
            return original;
        }
        if (self.ledger_len == self.ledger.len) return self.makeResult(operation, .unavailable, now_ms);
        const result = self.executeNew(operation, now_ms);
        self.ledger[self.ledger_len] = .{ .operation = operation, .result = result };
        self.ledger_len += 1;
        return result;
    }

    /// Execute one operation and deliver its acknowledgement. If delivery
    /// fails after commit, the operation remains committed; retrying the same
    /// operation ID returns the original/stale result without another effect.
    pub fn processNext(self: *MockHomePeer, voice: *MockVoicePeer, now_ms: u64) !?types.OperationResult {
        const result = self.executeNext(now_ms) orelse return null;
        try voice.deliverResult(result);
        return result;
    }

    pub fn resultForOp(self: *const MockHomePeer, op_id: u64) ?types.OperationResult {
        if (self.findLedger(op_id)) |entry| return entry.result;
        return null;
    }

    pub fn pauseDeadline(self: *const MockHomePeer, now_ms: u64) ?u64 {
        if (self.pause_deadline_ms) |deadline| {
            if (deadline > now_ms) return deadline;
        }
        return null;
    }

    /// Restart restores filtering and clears temporary exceptions. Persistent
    /// rules remain; pending temporary operations and the volatile ledger are
    /// discarded.
    pub fn restart(self: *MockHomePeer) void {
        self.pause_deadline_ms = null;
        self.pause_scope = .{};
        var i: usize = 0;
        while (i < self.rules_len) {
            if (self.rules[i].expires_boottime_ms != null) {
                self.removeRuleAt(i);
            } else {
                i += 1;
            }
        }
        self.ledger_len = 0;
        self.requests.clear();
        self.revision +|= 1;
    }

    pub fn ruleCount(self: *const MockHomePeer, now_ms: u64) usize {
        return self.activeRuleCount(now_ms);
    }

    pub fn pendingRequests(self: *const MockHomePeer) usize {
        return self.requests.count();
    }
};

// ---------------------------------------------------------------------------
// Independent DNS fixture name/wire helpers
// ---------------------------------------------------------------------------

fn getU16(bytes: []const u8, pos: usize) u16 {
    return (@as(u16, bytes[pos]) << 8) | @as(u16, bytes[pos + 1]);
}

fn putU16(bytes: []u8, pos: usize, value: u16) void {
    bytes[pos] = @truncate(value >> 8);
    bytes[pos + 1] = @truncate(value);
}

fn putU32(bytes: []u8, pos: usize, value: u32) void {
    bytes[pos] = @truncate(value >> 24);
    bytes[pos + 1] = @truncate(value >> 16);
    bytes[pos + 2] = @truncate(value >> 8);
    bytes[pos + 3] = @truncate(value);
}

pub fn hasLabelSuffix(name: []const u8, suffix: []const u8) bool {
    if (name.len < suffix.len or !std.mem.endsWith(u8, name, suffix)) return false;
    if (name.len == suffix.len) return true;
    return name[name.len - suffix.len - 1] == '.';
}

pub fn encodeName(name: []const u8, out: []u8) !usize {
    if (name.len == 0) return error.EmptyName;
    if (std.mem.eql(u8, name, ".")) {
        if (out.len < 1) return error.BufferTooSmall;
        out[0] = 0;
        return 1;
    }
    var body = name;
    if (body[body.len - 1] == '.') body = body[0 .. body.len - 1];
    if (body.len == 0) return error.EmptyName;

    var out_pos: usize = 0;
    var label_start: usize = 0;
    var i: usize = 0;
    while (i <= body.len) : (i += 1) {
        if (i == body.len or body[i] == '.') {
            const label = body[label_start..i];
            if (label.len == 0) return error.EmptyLabel;
            if (label.len > types.max_label) return error.LabelTooLong;
            if (out_pos + 1 + label.len + 1 > types.max_wire_name) return error.NameTooLong;
            if (out_pos + 1 + label.len > out.len) return error.BufferTooSmall;
            out[out_pos] = @intCast(label.len);
            out_pos += 1;
            @memcpy(out[out_pos .. out_pos + label.len], label);
            out_pos += label.len;
            label_start = i + 1;
        }
    }
    if (out_pos >= out.len) return error.BufferTooSmall;
    out[out_pos] = 0;
    out_pos += 1;
    return out_pos;
}

pub const DecodedName = struct {
    len: usize,
    end: usize,
};

/// Decode an uncompressed DNS name into presentation form with a trailing dot.
/// Compression is deliberately rejected in this independent fixture parser;
/// the production wire module owns full compression handling.
pub fn decodeName(message: []const u8, start: usize, out: []u8) !DecodedName {
    if (start >= message.len) return error.TruncatedName;
    var pos = start;
    var out_len: usize = 0;
    var labels: usize = 0;
    while (true) {
        if (pos >= message.len) return error.TruncatedName;
        const label_len = message[pos];
        pos += 1;
        if (label_len == 0) {
            if (out_len == 0) {
                if (out.len < 1) return error.BufferTooSmall;
                out[0] = '.';
                out_len = 1;
            }
            return .{ .len = out_len, .end = pos };
        }
        if ((label_len & 0xc0) != 0) return error.CompressionNotSupported;
        if (label_len > types.max_label) return error.InvalidLabel;
        const len: usize = label_len;
        if (pos + len > message.len) return error.TruncatedName;
        if (out_len + len + 1 > out.len or out_len + len + 1 > types.max_wire_name) return error.NameTooLong;
        @memcpy(out[out_len .. out_len + len], message[pos .. pos + len]);
        out_len += len;
        out[out_len] = '.';
        out_len += 1;
        pos += len;
        labels += 1;
        if (labels > types.max_labels) return error.TooManyLabels;
    }
}

pub const QueryView = struct {
    id: u16,
    flags: u16,
    qtype: types.QType,
    qclass: u16,
    question_end: usize,
    name_len: usize,
};

pub fn parseQuery(message: []const u8, name_out: []u8) !QueryView {
    if (message.len < 12) return error.TruncatedHeader;
    if (message.len > types.max_message) return error.MessageTooLarge;
    if (getU16(message, 4) != 1) return error.InvalidQuestionCount;
    const flags = getU16(message, 2);
    if ((flags & 0x8000) != 0) return error.NotAQuery;
    const decoded = try decodeName(message, 12, name_out);
    if (decoded.end + 4 > message.len) return error.TruncatedQuestion;
    return .{
        .id = getU16(message, 0),
        .flags = flags,
        .qtype = types.QType.fromU16(getU16(message, decoded.end)),
        .qclass = getU16(message, decoded.end + 2),
        .question_end = decoded.end + 4,
        .name_len = decoded.len,
    };
}

pub fn buildQuery(out: []u8, id: u16, qtype: types.QType, qname: []const u8) !usize {
    if (out.len < 12) return error.BufferTooSmall;
    putU16(out, 0, id);
    putU16(out, 2, 0x0100); // RD
    putU16(out, 4, 1);
    putU16(out, 6, 0);
    putU16(out, 8, 0);
    putU16(out, 10, 0);
    const name_len = try encodeName(qname, out[12..]);
    const end = 12 + name_len;
    if (end + 4 > out.len) return error.BufferTooSmall;
    putU16(out, end, qtype.toU16());
    putU16(out, end + 2, 1);
    return end + 4;
}

// ---------------------------------------------------------------------------
// Known-good route/response model
// ---------------------------------------------------------------------------

pub const RouteVector = struct {
    id: []const u8,
    view: types.ViewId,
    qtype: types.QType,
    qname: []const u8,
    expected_destination: types.EndpointId,
    expected_result: types.ResponseCode,
};

pub const routing_vectors = [_]RouteVector{
    .{ .id = "V01", .view = view_home, .qtype = .ptr, .qname = ptr_iot_v4, .expected_destination = server_r20, .expected_result = .noerror },
    .{ .id = "V02", .view = view_iot, .qtype = .ptr, .qname = "42.10.168.192.in-addr.arpa.", .expected_destination = types.endpoint_none, .expected_result = .refused },
    .{ .id = "V03", .view = view_home, .qtype = .aaaa, .qname = "Tv.IOT.Home.Arpa.", .expected_destination = server_r20, .expected_result = .noerror },
    .{ .id = "V04", .view = view_guest, .qtype = .a, .qname = "tv.iot.home.arpa.", .expected_destination = types.endpoint_none, .expected_result = .refused },
    .{ .id = "V05", .view = view_home, .qtype = .ptr, .qname = ptr_iot_v6, .expected_destination = server_r20, .expected_result = .noerror },
    .{ .id = "V06", .view = view_guest, .qtype = .ptr, .qname = ptr_iot_v6, .expected_destination = types.endpoint_none, .expected_result = .refused },
    .{ .id = "V07", .view = view_home, .qtype = .a, .qname = "unknown.home.arpa.", .expected_destination = types.endpoint_none, .expected_result = .nxdomain },
    .{ .id = "V08", .view = view_iot, .qtype = .ptr, .qname = "1.99.168.192.in-addr.arpa.", .expected_destination = types.endpoint_none, .expected_result = .nxdomain },
    .{ .id = "V09", .view = view_home, .qtype = .a, .qname = "notiot.home.arpa.", .expected_destination = types.endpoint_none, .expected_result = .nxdomain },
    .{ .id = "V10", .view = view_home, .qtype = .a, .qname = "tv.iot.home.arpa.example.com.", .expected_destination = server_public, .expected_result = .noerror },
    .{ .id = "V11", .view = view_guest, .qtype = .a, .qname = "www.example.com.", .expected_destination = server_public, .expected_result = .noerror },
    .{ .id = "V12", .view = view_iot, .qtype = .a, .qname = "printer.", .expected_destination = types.endpoint_none, .expected_result = .refused },
    .{ .id = "V13", .view = view_home, .qtype = .ptr, .qname = "8.8.8.8.in-addr.arpa.", .expected_destination = server_public, .expected_result = .noerror },
    .{ .id = "V14", .view = view_home, .qtype = .a, .qname = "printer.home.home.arpa.", .expected_destination = server_r10, .expected_result = .noerror },
    .{ .id = "V15", .view = types.view_unknown, .qtype = .a, .qname = "www.example.com.", .expected_destination = types.endpoint_none, .expected_result = .refused },
    .{ .id = "V16", .view = view_guest, .qtype = .aaaa, .qname = "phone.guest.home.arpa.", .expected_destination = server_r30, .expected_result = .noerror },
    .{ .id = "V17", .view = view_iot, .qtype = .srv, .qname = "_service._tcp.iot.home.arpa.", .expected_destination = server_r20, .expected_result = .noerror },
    .{ .id = "V18", .view = view_home, .qtype = .a, .qname = "tv.local.", .expected_destination = types.endpoint_none, .expected_result = .refused },
    .{ .id = "V19", .view = view_iot, .qtype = .ptr, .qname = ptr_iot_v4, .expected_destination = server_r20, .expected_result = .noerror },
    .{ .id = "V20", .view = view_guest, .qtype = .ptr, .qname = ptr_iot_v4, .expected_destination = types.endpoint_none, .expected_result = .refused },
};

fn parseOctet(label: []const u8) ?u8 {
    if (label.len == 0 or label.len > 3) return null;
    var value: u16 = 0;
    for (label) |c| {
        if (c < '0' or c > '9') return null;
        value = value * 10 + (c - '0');
        if (value > 255) return null;
    }
    return @intCast(value);
}

fn decodePtrV4(name: []const u8) ?[4]u8 {
    const suffix = "in-addr.arpa.";
    if (!hasLabelSuffix(name, suffix)) return null;
    const prefix_end = name.len - suffix.len;
    if (prefix_end == 0) return null;
    var prefix = name[0..prefix_end];
    if (prefix[prefix.len - 1] == '.') prefix = prefix[0 .. prefix.len - 1];
    var labels: [4][]const u8 = undefined;
    var count: usize = 0;
    var start: usize = 0;
    var i: usize = 0;
    while (i <= prefix.len) : (i += 1) {
        if (i == prefix.len or prefix[i] == '.') {
            if (count >= 4) return null;
            labels[count] = prefix[start..i];
            count += 1;
            start = i + 1;
        }
    }
    if (count != 4) return null;
    var octets: [4]u8 = undefined;
    for (labels, 0..) |label, index| {
        octets[index] = parseOctet(label) orelse return null;
    }
    return .{ octets[3], octets[2], octets[1], octets[0] };
}

fn hexNibble(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

fn decodePtrV6(name: []const u8) ?[16]u8 {
    const suffix = "ip6.arpa.";
    if (!hasLabelSuffix(name, suffix)) return null;
    const prefix_end = name.len - suffix.len;
    if (prefix_end == 0) return null;
    var prefix = name[0..prefix_end];
    if (prefix[prefix.len - 1] == '.') prefix = prefix[0 .. prefix.len - 1];
    var nibbles: [32]u8 = undefined;
    var count: usize = 0;
    var start: usize = 0;
    var i: usize = 0;
    while (i <= prefix.len) : (i += 1) {
        if (i == prefix.len or prefix[i] == '.') {
            if (count >= 32) return null;
            const label = prefix[start..i];
            if (label.len != 1) return null;
            nibbles[count] = hexNibble(label[0]) orelse return null;
            count += 1;
            start = i + 1;
        }
    }
    if (count != 32) return null;
    var address: [16]u8 = undefined;
    var byte_index: usize = 0;
    while (byte_index < 16) : (byte_index += 1) {
        const high = nibbles[31 - 2 * byte_index];
        const low = nibbles[30 - 2 * byte_index];
        address[byte_index] = (high << 4) | low;
    }
    return address;
}

fn fixtureV4Destination(address: [4]u8) ?types.EndpointId {
    if (address[0] != 192 or address[1] != 168) return null;
    return switch (address[2]) {
        10 => server_r10,
        20 => server_r20,
        30 => server_r30,
        else => null,
    };
}

fn fixtureV6Destination(address: [16]u8) ?types.EndpointId {
    if (address[0] != 0xfd or address[1] != 0x42 or address[2] != 0) return null;
    if (address[4] != 0 or address[5] != 0 or address[6] != 0 or address[7] != 0) return null;
    return switch (address[3]) {
        0x10 => server_r10,
        0x20 => server_r20,
        0x30 => server_r30,
        else => null,
    };
}

fn protectedV4(address: [4]u8) bool {
    if (fixtureV4Destination(address) != null) return true;
    if (address[0] == 0 or address[0] == 10 or address[0] == 127) return true;
    if (address[0] == 100 and address[1] >= 64 and address[1] <= 127) return true;
    if (address[0] == 169 and address[1] == 254) return true;
    if (address[0] == 172 and address[1] >= 16 and address[1] <= 31) return true;
    if (address[0] == 192 and address[1] == 168) return true;
    if (address[0] == 192 and address[1] == 0 and address[2] == 0) return true;
    if (address[0] == 192 and address[1] == 0 and address[2] == 2) return true;
    if (address[0] == 198 and (address[1] == 18 or address[1] == 19 or address[1] == 51)) return true;
    if (address[0] == 203 and address[1] == 0 and address[2] == 113) return true;
    if (address[0] >= 224) return true;
    return false;
}

fn protectedV6(address: [16]u8) bool {
    if (fixtureV6Destination(address) != null) return true;
    if ((address[0] & 0xfe) == 0xfc) return true; // ULA fc00::/7
    if (address[0] == 0xfe and (address[1] & 0xc0) == 0x80) return true; // link-local
    if (address[0] == 0xff) return true; // multicast
    var all_zero = true;
    for (address) |byte| {
        if (byte != 0) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) return true;
    var loopback = true;
    for (address[0..15]) |byte| {
        if (byte != 0) {
            loopback = false;
            break;
        }
    }
    if (loopback and address[15] == 1) return true;
    // IPv4-mapped private addresses remain protected as well.
    var mapped = true;
    for (address[0..10]) |byte| {
        if (byte != 0) {
            mapped = false;
            break;
        }
    }
    if (mapped and address[10] == 0xff and address[11] == 0xff) {
        return protectedV4(.{ address[12], address[13], address[14], address[15] });
    }
    return false;
}

fn protectedReverseApex(name: []const u8) bool {
    const zones = [_][]const u8{
        "0.in-addr.arpa.",
        "10.in-addr.arpa.",
        "127.in-addr.arpa.",
        "254.169.in-addr.arpa.",
        "168.192.in-addr.arpa.",
        "16.172.in-addr.arpa.",
        "17.172.in-addr.arpa.",
        "18.172.in-addr.arpa.",
        "19.172.in-addr.arpa.",
        "20.172.in-addr.arpa.",
        "21.172.in-addr.arpa.",
        "22.172.in-addr.arpa.",
        "23.172.in-addr.arpa.",
        "24.172.in-addr.arpa.",
        "25.172.in-addr.arpa.",
        "26.172.in-addr.arpa.",
        "27.172.in-addr.arpa.",
        "28.172.in-addr.arpa.",
        "29.172.in-addr.arpa.",
        "30.172.in-addr.arpa.",
        "31.172.in-addr.arpa.",
        "2.0.192.in-addr.arpa.",
        "100.51.198.in-addr.arpa.",
        "113.0.203.in-addr.arpa.",
        "d.f.ip6.arpa.",
        "8.e.f.ip6.arpa.",
        "9.e.f.ip6.arpa.",
        "a.e.f.ip6.arpa.",
        "b.e.f.ip6.arpa.",
    };
    for (zones) |zone| {
        if (hasLabelSuffix(name, zone)) return true;
    }
    return false;
}

fn knownView(view: types.ViewId) bool {
    return view == view_home or view == view_iot or view == view_guest;
}

fn destinationAllowed(view: types.ViewId, destination: types.EndpointId) bool {
    if (destination == server_public) return knownView(view);
    return switch (view) {
        view_home => destination == server_r10 or destination == server_r20,
        view_iot => destination == server_r20,
        view_guest => destination == server_r30,
        else => false,
    };
}

fn deniedRoute(reason: types.RouteReason) types.RouteDecision {
    return .{ .destination = types.endpoint_none, .response_code = .refused, .reason = reason, .protected_name = true };
}

fn localNegative(reason: types.RouteReason) types.RouteDecision {
    return .{ .destination = types.endpoint_none, .response_code = .nxdomain, .reason = reason, .protected_name = true };
}

fn routed(destination: types.EndpointId, reason: types.RouteReason, protected: bool) types.RouteDecision {
    return .{ .destination = destination, .response_code = .noerror, .reason = reason, .protected_name = protected };
}

pub const FixtureRouter = struct {
    /// Independent reference model for the synthetic fixture. It deliberately
    /// does not call any production routing/cache implementation.
    pub fn route(view: types.ViewId, qtype: types.QType, qname: []const u8) types.RouteDecision {
        _ = qtype;
        if (!knownView(view)) return deniedRoute(.unknown_view);
        const canonical = types.BoundedDomain.initCanonical(qname) catch return deniedRoute(.malformed);
        const name = canonical.slice();
        if (canonical.isBareLabel()) return deniedRoute(.bare_label);
        if (hasLabelSuffix(name, "local.")) return deniedRoute(.mdns);

        if (hasLabelSuffix(name, "in-addr.arpa.")) {
            if (decodePtrV4(name)) |address| {
                if (fixtureV4Destination(address)) |destination| {
                    if (!destinationAllowed(view, destination)) return deniedRoute(.visibility_denied);
                    return routed(destination, .reverse_prefix, true);
                }
                if (protectedV4(address)) return localNegative(.local_protected);
                return routed(server_public, .public_default, false);
            }
            if (protectedReverseApex(name)) return localNegative(.local_protected);
            return deniedRoute(.malformed);
        }
        if (hasLabelSuffix(name, "ip6.arpa.")) {
            if (decodePtrV6(name)) |address| {
                if (fixtureV6Destination(address)) |destination| {
                    if (!destinationAllowed(view, destination)) return deniedRoute(.visibility_denied);
                    return routed(destination, .reverse_prefix, true);
                }
                if (protectedV6(address)) return localNegative(.local_protected);
                return routed(server_public, .public_default, false);
            }
            if (protectedReverseApex(name)) return localNegative(.local_protected);
            return deniedRoute(.malformed);
        }

        if (hasLabelSuffix(name, "home.arpa.")) {
            var destination: types.EndpointId = types.endpoint_none;
            if (hasLabelSuffix(name, "home.home.arpa.")) {
                destination = server_r10;
            } else if (hasLabelSuffix(name, "iot.home.arpa.")) {
                destination = server_r20;
            } else if (hasLabelSuffix(name, "guest.home.arpa.")) {
                destination = server_r30;
            }
            if (destination != types.endpoint_none) {
                if (!destinationAllowed(view, destination)) return deniedRoute(.visibility_denied);
                return routed(destination, .local_suffix, true);
            }
            return localNegative(.local_missing);
        }
        return routed(server_public, .public_default, false);
    }
};

pub const ResponsePlan = struct {
    rcode: types.ResponseCode = .noerror,
    has_answer: bool = false,
    answer_address: ?types.IpAddress = null,
    answer_text: []const u8 = "",
    srv_target: []const u8 = "",
    srv_port: u16 = 0,
    ttl: u32 = 60,
};

fn routerPlan(server: types.EndpointId, qtype: types.QType, name: []const u8) ResponsePlan {
    var plan = ResponsePlan{};
    if (server == server_r10) {
        if (std.mem.eql(u8, name, "printer.home.home.arpa.")) {
            if (qtype == .a) {
                plan.has_answer = true;
                plan.answer_address = types.IpAddress{ .v4 = .{ 192, 168, 10, 10 } };
            } else if (qtype == .aaaa) {
                plan.has_answer = true;
                plan.answer_address = types.IpAddress{ .v6 = .{ 0xfd, 0x42, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 } };
            }
            return plan;
        }
        if (std.mem.eql(u8, name, "tv.home.home.arpa.")) {
            if (qtype == .a) {
                plan.has_answer = true;
                plan.answer_address = types.IpAddress{ .v4 = .{ 192, 168, 10, 50 } };
            } else if (qtype == .aaaa) {
                plan.has_answer = true;
                plan.answer_address = types.IpAddress{ .v6 = .{ 0xfd, 0x42, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x50 } };
            }
            return plan;
        }
        if (qtype == .ptr and std.mem.eql(u8, name, "10.10.168.192.in-addr.arpa.")) {
            plan.has_answer = true;
            plan.answer_text = "printer.home.home.arpa.";
            return plan;
        }
        if (qtype == .ptr and std.mem.eql(u8, name, "50.10.168.192.in-addr.arpa.")) {
            plan.has_answer = true;
            plan.answer_text = "tv.home.home.arpa.";
            return plan;
        }
    } else if (server == server_r20) {
        if (std.mem.eql(u8, name, "tv.iot.home.arpa.")) {
            if (qtype == .a) {
                plan.has_answer = true;
                plan.answer_address = types.IpAddress{ .v4 = .{ 192, 168, 20, 42 } };
            } else if (qtype == .aaaa) {
                plan.has_answer = true;
                plan.answer_address = types.IpAddress{ .v6 = .{ 0xfd, 0x42, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x2a } };
            }
            return plan;
        }
        if (qtype == .ptr and std.mem.eql(u8, name, ptr_iot_v4)) {
            plan.has_answer = true;
            plan.answer_text = "tv.iot.home.arpa.";
            return plan;
        }
        if (qtype == .ptr and std.mem.eql(u8, name, ptr_iot_v6)) {
            plan.has_answer = true;
            plan.answer_text = "tv.iot.home.arpa.";
            return plan;
        }
        if (qtype == .srv and std.mem.eql(u8, name, "_service._tcp.iot.home.arpa.")) {
            plan.has_answer = true;
            plan.srv_target = "tv.iot.home.arpa.";
            plan.srv_port = 8080;
            return plan;
        }
    } else if (server == server_r30) {
        if (std.mem.eql(u8, name, "phone.guest.home.arpa.")) {
            if (qtype == .a) {
                plan.has_answer = true;
                plan.answer_address = types.IpAddress{ .v4 = .{ 192, 168, 30, 50 } };
            } else if (qtype == .aaaa) {
                plan.has_answer = true;
                plan.answer_address = types.IpAddress{ .v6 = .{ 0xfd, 0x42, 0, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x50 } };
            }
            return plan;
        }
        if (qtype == .ptr and std.mem.eql(u8, name, "50.30.168.192.in-addr.arpa.")) {
            plan.has_answer = true;
            plan.answer_text = "phone.guest.home.arpa.";
            return plan;
        }
    }
    plan.rcode = .nxdomain;
    return plan;
}

fn publicPlan(qtype: types.QType, name: []const u8) ResponsePlan {
    var plan = ResponsePlan{};
    if (qtype == .a) {
        plan.has_answer = true;
        if (std.mem.eql(u8, name, "tv.iot.home.arpa.example.com.")) {
            plan.answer_address = types.IpAddress{ .v4 = .{ 203, 0, 113, 10 } };
        } else if (std.mem.eql(u8, name, "www.example.com.")) {
            plan.answer_address = types.IpAddress{ .v4 = .{ 203, 0, 113, 11 } };
        } else {
            plan.answer_address = types.IpAddress{ .v4 = .{ 203, 0, 113, 99 } };
        }
    } else if (qtype == .aaaa) {
        plan.has_answer = true;
        plan.answer_address = types.IpAddress{ .v6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99 } };
    } else if (qtype == .ptr) {
        plan.has_answer = true;
        plan.answer_text = if (std.mem.eql(u8, name, "8.8.8.8.in-addr.arpa.")) "dns.google." else "public.fixture.";
    } else if (qtype == .txt) {
        plan.has_answer = true;
        plan.answer_text = "fixture-public";
    }
    return plan;
}

pub fn responsePlan(server: types.EndpointId, qtype: types.QType, canonical_name: []const u8) ResponsePlan {
    if (server == server_public) return publicPlan(qtype, canonical_name);
    if (server == server_r10 or server == server_r20 or server == server_r30) return routerPlan(server, qtype, canonical_name);
    return .{ .rcode = .servfail };
}

pub const ServerFault = enum {
    timeout,
    @"unreachable",
    refused,
    servfail,
    nxdomain,
    nodata,
    wrong_source,
    loop,
    malformed,
};

fn applyFault(plan: *ResponsePlan, fault: ?ServerFault) void {
    const f = fault orelse return;
    switch (f) {
        .nxdomain => {
            plan.rcode = .nxdomain;
            plan.has_answer = false;
        },
        .nodata => {
            plan.rcode = .noerror;
            plan.has_answer = false;
        },
        .refused => {
            plan.rcode = .refused;
            plan.has_answer = false;
        },
        .servfail => {
            plan.rcode = .servfail;
            plan.has_answer = false;
        },
        else => {},
    }
}

fn writeResponse(query_message: []const u8, query: QueryView, plan: ResponsePlan, out: []u8) !usize {
    if (out.len < query.question_end) return error.BufferTooSmall;
    putU16(out, 0, query.id);
    const flags: u16 = 0x8000 | 0x0080 | (query.flags & 0x0100) | @as(u16, plan.rcode.toU4());
    putU16(out, 2, flags);
    putU16(out, 4, 1);
    putU16(out, 6, if (plan.has_answer) 1 else 0);
    putU16(out, 8, 0);
    putU16(out, 10, 0);
    @memcpy(out[12..query.question_end], query_message[12..query.question_end]);
    var pos = query.question_end;
    if (!plan.has_answer) return pos;

    var rdata: [types.max_wire_name + 16]u8 = undefined;
    var rdata_len: usize = 0;
    switch (query.qtype) {
        .a => {
            const address = plan.answer_address orelse return error.MissingAnswerData;
            switch (address) {
                .v4 => |value| {
                    for (value, 0..) |byte, i| rdata[i] = byte;
                    rdata_len = 4;
                },
                .v6 => return error.AddressFamilyMismatch,
            }
        },
        .aaaa => {
            const address = plan.answer_address orelse return error.MissingAnswerData;
            switch (address) {
                .v6 => |value| {
                    for (value, 0..) |byte, i| rdata[i] = byte;
                    rdata_len = 16;
                },
                .v4 => return error.AddressFamilyMismatch,
            }
        },
        .ptr => {
            rdata_len = try encodeName(plan.answer_text, &rdata);
        },
        .txt => {
            if (plan.answer_text.len > 255) return error.TextTooLong;
            rdata[0] = @intCast(plan.answer_text.len);
            @memcpy(rdata[1 .. 1 + plan.answer_text.len], plan.answer_text);
            rdata_len = 1 + plan.answer_text.len;
        },
        .srv => {
            putU16(&rdata, 0, 0);
            putU16(&rdata, 2, 0);
            putU16(&rdata, 4, plan.srv_port);
            const target_len = try encodeName(plan.srv_target, rdata[6..]);
            rdata_len = 6 + target_len;
        },
        else => return error.UnsupportedAnswerType,
    }
    if (pos + 12 + rdata_len > out.len) return error.BufferTooSmall;
    putU16(out, pos, 0xc00c); // owner = question name at offset 12
    putU16(out, pos + 2, query.qtype.toU16());
    putU16(out, pos + 4, query.qclass);
    putU32(out, pos + 6, plan.ttl);
    putU16(out, pos + 10, @intCast(rdata_len));
    pos += 12;
    @memcpy(out[pos .. pos + rdata_len], rdata[0..rdata_len]);
    pos += rdata_len;
    return pos;
}

pub fn buildResponse(server: types.EndpointId, query_message: []const u8, out: []u8, fault: ?ServerFault) !usize {
    var name_buf: [types.max_wire_name]u8 = undefined;
    const query = try parseQuery(query_message, &name_buf);
    const canonical = types.BoundedDomain.initCanonical(name_buf[0..query.name_len]) catch return error.InvalidName;
    var plan = responsePlan(server, query.qtype, canonical.slice());
    applyFault(&plan, fault);
    return writeResponse(query_message, query, plan, out);
}

pub fn buildRcodeResponse(query_message: []const u8, out: []u8, rcode: types.ResponseCode) !usize {
    var name_buf: [types.max_wire_name]u8 = undefined;
    const query = try parseQuery(query_message, &name_buf);
    return writeResponse(query_message, query, .{ .rcode = rcode }, out);
}

pub fn buildTruncatedResponse(query_message: []const u8, out: []u8) !usize {
    var name_buf: [types.max_wire_name]u8 = undefined;
    const query = try parseQuery(query_message, &name_buf);
    const len = try writeResponse(query_message, query, .{}, out);
    out[2] |= 0x02; // TC
    return len;
}

pub fn responseCode(transport: types.Transport, bytes: []const u8) !types.ResponseCode {
    const offset: usize = if (transport.isFramed()) 2 else 0;
    if (bytes.len < offset + 12) return error.TruncatedResponse;
    if (offset != 0) {
        const declared = getU16(bytes, 0);
        if (@as(usize, declared) + 2 > bytes.len) return error.TruncatedResponse;
    }
    const flags = getU16(bytes, offset + 2);
    return types.ResponseCode.fromU4(@truncate(flags & 0x000f));
}

// ---------------------------------------------------------------------------
// Packet-recording fake DNS servers and transports
// ---------------------------------------------------------------------------

pub const max_recorded_packet: usize = 512;

pub const PacketStatus = enum {
    answered,
    timeout,
    wrong_source,
    loop,
    malformed,
    tls_failure,
};

pub const RecordedPacket = struct {
    server: types.EndpointId = types.endpoint_none,
    transport: types.Transport = .udp,
    view: types.ViewId = types.view_unknown,
    status: PacketStatus = .answered,
    at_boottime_ms: u64 = 0,
    source_port: u16 = 0,
    bytes: [max_recorded_packet]u8 = undefined,
    len: usize = 0,
    request_truncated: bool = false,
    response_truncated: bool = false,

    pub fn payload(self: *const RecordedPacket) []const u8 {
        return self.bytes[0..self.len];
    }
};

pub const TlsHook = struct {
    trusted: bool = true,
    verify_hostname: bool = true,
    server_name: []const u8 = "dns.fixture",
};

pub const SendMeta = struct {
    view: types.ViewId = types.view_unknown,
    now_ms: u64 = 0,
    source_port: u16 = 0,
    udp_budget: usize = 512,
    tls: TlsHook = .{},
};

pub const FakeDnsServer = struct {
    endpoint: types.Endpoint,
    log: BoundedQueue(RecordedPacket),
    next_fault: ?ServerFault = null,
    tls_expected_name: []const u8 = "dns.fixture",

    pub fn init(allocator: std.mem.Allocator, endpoint: types.Endpoint, log_capacity: usize) !FakeDnsServer {
        return .{ .endpoint = endpoint, .log = try BoundedQueue(RecordedPacket).init(allocator, log_capacity) };
    }

    pub fn deinit(self: *FakeDnsServer) void {
        self.log.deinit();
    }

    pub fn injectNext(self: *FakeDnsServer, fault: ServerFault) void {
        self.next_fault = fault;
    }

    fn takeFault(self: *FakeDnsServer) ?ServerFault {
        const fault = self.next_fault;
        self.next_fault = null;
        return fault;
    }

    fn statusForFault(fault: ?ServerFault) PacketStatus {
        if (fault) |f| {
            return switch (f) {
                .timeout, .@"unreachable" => .timeout,
                .wrong_source => .wrong_source,
                .loop => .loop,
                .malformed => .malformed,
                else => .answered,
            };
        }
        return .answered;
    }

    fn recordPacket(self: *FakeDnsServer, transport: types.Transport, request: []const u8, meta: SendMeta, status: PacketStatus) !void {
        const copy_len = @min(request.len, max_recorded_packet);
        var entry = RecordedPacket{
            .server = self.endpoint.id,
            .transport = transport,
            .view = meta.view,
            .status = status,
            .at_boottime_ms = meta.now_ms,
            .source_port = meta.source_port,
            .len = copy_len,
            .request_truncated = request.len > copy_len,
        };
        if (copy_len > 0) @memcpy(entry.bytes[0..copy_len], request[0..copy_len]);
        try self.log.push(entry);
    }

    fn setLastStatus(self: *FakeDnsServer, status: PacketStatus) void {
        if (self.log.len == 0) return;
        if (self.log.atMut(self.log.len - 1)) |entry| entry.status = status;
    }

    fn setLastTruncated(self: *FakeDnsServer) void {
        if (self.log.len == 0) return;
        if (self.log.atMut(self.log.len - 1)) |entry| entry.response_truncated = true;
    }

    fn handleMessage(self: *FakeDnsServer, transport: types.Transport, request: []const u8, meta: SendMeta, out: []u8) !usize {
        const fault = self.takeFault();
        try self.recordPacket(transport, request, meta, statusForFault(fault));
        if (fault) |f| {
            switch (f) {
                .timeout, .@"unreachable" => return error.Timeout,
                .wrong_source => return error.WrongSource,
                .loop => return error.ForwardingLoop,
                .malformed => return error.MalformedResponse,
                else => {},
            }
        }
        return buildResponse(self.endpoint.id, request, out, fault) catch |err| {
            self.setLastStatus(.malformed);
            return err;
        };
    }

    pub fn sendUdp(self: *FakeDnsServer, request: []const u8, meta: SendMeta, out: []u8) !usize {
        var len = try self.handleMessage(.udp, request, meta, out);
        if (meta.udp_budget > 0 and len > meta.udp_budget) {
            len = try buildTruncatedResponse(request, out);
            self.setLastTruncated();
        }
        return len;
    }

    pub const max_stream_frames: usize = 64;

    fn sendStream(self: *FakeDnsServer, transport: types.Transport, stream: []const u8, meta: SendMeta, out: []u8) !usize {
        var in_pos: usize = 0;
        var out_pos: usize = 0;
        var frames: usize = 0;
        while (in_pos < stream.len) {
            if (frames >= max_stream_frames) return error.TooManyFrames;
            if (stream.len - in_pos < 2) return error.IncompleteFrame;
            const message_len = getU16(stream, in_pos);
            if (message_len == 0) return error.InvalidFrame;
            const message_len_usize: usize = message_len;
            if (stream.len - in_pos - 2 < message_len_usize) return error.IncompleteFrame;
            const request = stream[in_pos + 2 .. in_pos + 2 + message_len_usize];
            if (out_pos + 2 > out.len) return error.BufferTooSmall;
            const response_len = try self.handleMessage(transport, request, meta, out[out_pos + 2 ..]);
            if (response_len > types.max_message) return error.MessageTooLarge;
            putU16(out, out_pos, @intCast(response_len));
            out_pos += 2 + response_len;
            in_pos += 2 + message_len_usize;
            frames += 1;
        }
        if (frames == 0) return error.IncompleteFrame;
        return out_pos;
    }

    pub fn sendTcp(self: *FakeDnsServer, stream: []const u8, meta: SendMeta, out: []u8) !usize {
        return self.sendStream(.tcp, stream, meta, out);
    }

    pub fn sendTls(self: *FakeDnsServer, stream: []const u8, meta: SendMeta, tls: TlsHook, out: []u8) !usize {
        if (!tls.trusted or (tls.verify_hostname and !std.mem.eql(u8, tls.server_name, self.tls_expected_name))) {
            var request = stream;
            if (stream.len >= 2) {
                const message_len = getU16(stream, 0);
                if (@as(usize, message_len) + 2 <= stream.len) request = stream[2 .. 2 + @as(usize, message_len)];
            }
            try self.recordPacket(.tls, request, meta, .tls_failure);
            if (!tls.trusted) return error.TlsTrustFailed;
            return error.TlsHostnameMismatch;
        }
        return self.sendStream(.tls, stream, meta, out);
    }

    pub fn packetCount(self: *const FakeDnsServer) usize {
        return self.log.count();
    }

    pub fn packetAt(self: *const FakeDnsServer, index: usize) ?*const RecordedPacket {
        return self.log.at(index);
    }

    pub fn droppedPackets(self: *const FakeDnsServer) u64 {
        return self.log.dropped;
    }

    pub fn clearPackets(self: *FakeDnsServer) void {
        self.log.clear();
    }
};

pub const RouteExchange = struct {
    decision: types.RouteDecision,
    actual_destination: types.EndpointId,
    actual_rcode: types.ResponseCode,
    packet_delta: usize,
    response_len: usize,
};

pub const FakeDnsCluster = struct {
    r10: FakeDnsServer,
    r20: FakeDnsServer,
    r30: FakeDnsServer,
    public: FakeDnsServer,

    pub fn init(allocator: std.mem.Allocator, log_capacity: usize) !FakeDnsCluster {
        var r10 = try FakeDnsServer.init(allocator, .{
            .id = server_r10,
            .view = view_home,
            .address = .{ .v4 = .{ 192, 168, 10, 1 } },
            .port = 53,
            .is_router = true,
        }, log_capacity);
        errdefer r10.deinit();
        var r20 = try FakeDnsServer.init(allocator, .{
            .id = server_r20,
            .view = view_iot,
            .address = .{ .v4 = .{ 192, 168, 20, 1 } },
            .port = 5354,
            .is_router = true,
        }, log_capacity);
        errdefer r20.deinit();
        var r30 = try FakeDnsServer.init(allocator, .{
            .id = server_r30,
            .view = view_guest,
            .address = .{ .v4 = .{ 192, 168, 30, 1 } },
            .port = 53,
            .is_router = true,
        }, log_capacity);
        errdefer r30.deinit();
        var public = try FakeDnsServer.init(allocator, .{
            .id = server_public,
            .view = types.view_unknown,
            .address = .{ .v4 = .{ 203, 0, 113, 53 } },
            .port = 53,
            .is_router = false,
        }, log_capacity);
        errdefer public.deinit();
        return .{ .r10 = r10, .r20 = r20, .r30 = r30, .public = public };
    }

    pub fn deinit(self: *FakeDnsCluster) void {
        self.r10.deinit();
        self.r20.deinit();
        self.r30.deinit();
        self.public.deinit();
    }

    pub fn server(self: *FakeDnsCluster, id: types.EndpointId) ?*FakeDnsServer {
        return switch (id) {
            server_r10 => &self.r10,
            server_r20 => &self.r20,
            server_r30 => &self.r30,
            server_public => &self.public,
            else => null,
        };
    }

    pub fn totalPackets(self: *const FakeDnsCluster) usize {
        return self.r10.packetCount() + self.r20.packetCount() + self.r30.packetCount() + self.public.packetCount();
    }

    pub fn clearPackets(self: *FakeDnsCluster) void {
        self.r10.clearPackets();
        self.r20.clearPackets();
        self.r30.clearPackets();
        self.public.clearPackets();
    }

    pub fn routeAndSend(self: *FakeDnsCluster, view: types.ViewId, qtype: types.QType, qname: []const u8, transport: types.Transport, meta: SendMeta, out: []u8) !RouteExchange {
        return self.routeAndSendInternal(view, qtype, qname, transport, meta, out, null);
    }

    /// Test-only override used to inject a wrong destination. Normal callers
    /// should use routeAndSend so the model and the actual send agree.
    pub fn routeAndSendOverride(self: *FakeDnsCluster, view: types.ViewId, qtype: types.QType, qname: []const u8, transport: types.Transport, meta: SendMeta, out: []u8, override: types.EndpointId) !RouteExchange {
        return self.routeAndSendInternal(view, qtype, qname, transport, meta, out, override);
    }

    fn routeAndSendInternal(self: *FakeDnsCluster, view: types.ViewId, qtype: types.QType, qname: []const u8, transport: types.Transport, meta: SendMeta, out: []u8, override: ?types.EndpointId) !RouteExchange {
        var query_buf: [types.max_wire_name + 64]u8 = undefined;
        const query_len = try buildQuery(&query_buf, 0x1234, qtype, qname);
        const query = query_buf[0..query_len];
        const decision = FixtureRouter.route(view, qtype, qname);
        const destination = override orelse decision.destination;
        const before = self.totalPackets();
        var actual_meta = meta;
        actual_meta.view = view;
        var response_len: usize = 0;
        if (destination == types.endpoint_none) {
            response_len = try buildRcodeResponse(query, out, decision.response_code);
        } else {
            const target = self.server(destination) orelse return error.UnknownDestination;
            switch (transport) {
                .udp => response_len = try target.sendUdp(query, actual_meta, out),
                .tcp, .tls => {
                    var frame_buf: [types.max_wire_name + 66]u8 = undefined;
                    putU16(&frame_buf, 0, @intCast(query_len));
                    @memcpy(frame_buf[2 .. 2 + query_len], query);
                    if (transport == .tcp) {
                        response_len = try target.sendTcp(frame_buf[0 .. 2 + query_len], actual_meta, out);
                    } else {
                        response_len = try target.sendTls(frame_buf[0 .. 2 + query_len], actual_meta, actual_meta.tls, out);
                    }
                },
                .doh, .doq => return error.UnsupportedTransport,
            }
        }
        const actual_rcode = if (destination == types.endpoint_none)
            decision.response_code
        else
            try responseCode(transport, out[0..response_len]);
        return .{
            .decision = decision,
            .actual_destination = destination,
            .actual_rcode = actual_rcode,
            .packet_delta = self.totalPackets() - before,
            .response_len = response_len,
        };
    }
};

pub fn checkExchange(exchange: RouteExchange) !void {
    if (exchange.actual_destination != exchange.decision.destination) return error.WrongDestination;
    if (exchange.actual_rcode != exchange.decision.response_code) return error.UnexpectedResponse;
    if (exchange.decision.destination == types.endpoint_none and exchange.packet_delta != 0) return error.UnexpectedEgress;
    if (exchange.decision.destination != types.endpoint_none and exchange.packet_delta == 0) return error.MissingUpstreamSend;
}

/// Inspect every public packet, including retries/fallbacks recorded by the
/// fake server. Any protected/local name or wrong destination is a leak.
pub fn assertNoProtectedPublicPackets(cluster: *const FakeDnsCluster) !void {
    var i: usize = 0;
    while (i < cluster.public.packetCount()) : (i += 1) {
        const packet = cluster.public.packetAt(i) orelse return error.ProtectedLeak;
        var name_buf: [types.max_wire_name]u8 = undefined;
        const query = parseQuery(packet.payload(), &name_buf) catch return error.ProtectedLeak;
        const decision = FixtureRouter.route(packet.view, query.qtype, name_buf[0..query.name_len]);
        if (decision.protected_name or decision.destination != server_public) return error.ProtectedLeak;
    }
}

// ---------------------------------------------------------------------------
// Snapshot, freshness and measurement gate checks
// ---------------------------------------------------------------------------

fn fnv1a64(bytes: []const u8) u64 {
    var hash: u64 = 1469598103934665603;
    for (bytes) |byte| {
        hash ^= byte;
        hash = hash *% 1099511628211;
    }
    return hash;
}

pub const Snapshot = struct {
    pub const header_len: usize = 20;
    pub const magic = [4]u8{ 'D', 'N', 'S', '1' };
    pub const version: u16 = 1;

    pub fn encode(payload: []const u8, out: []u8) !usize {
        if (payload.len > std.math.maxInt(u32)) return error.SnapshotTooLarge;
        if (out.len < header_len + payload.len) return error.BufferTooSmall;
        @memcpy(out[0..4], &magic);
        putU16(out, 4, version);
        putU16(out, 6, 0);
        putU32(out, 8, @intCast(payload.len));
        const checksum = fnv1a64(payload);
        var i: usize = 0;
        while (i < 8) : (i += 1) {
            const shift: u6 = @intCast(8 * (7 - i));
            out[12 + i] = @truncate(checksum >> shift);
        }
        @memcpy(out[header_len .. header_len + payload.len], payload);
        return header_len + payload.len;
    }

    pub fn validate(bytes: []const u8) ![]const u8 {
        if (bytes.len < header_len) return error.TruncatedSnapshot;
        if (!std.mem.eql(u8, bytes[0..4], &magic)) return error.BadSnapshotMagic;
        if (getU16(bytes, 4) != version) return error.BadSnapshotVersion;
        const payload_len = getU32(bytes, 8);
        if (@as(usize, payload_len) + header_len != bytes.len) return error.BadSnapshotLength;
        const payload = bytes[header_len..];
        const expected = fnv1a64(payload);
        var actual: u64 = 0;
        var i: usize = 0;
        while (i < 8) : (i += 1) actual = (actual << 8) | bytes[12 + i];
        if (actual != expected) return error.BadSnapshotChecksum;
        return payload;
    }
};

fn getU32(bytes: []const u8, pos: usize) u32 {
    return (@as(u32, bytes[pos]) << 24) |
        (@as(u32, bytes[pos + 1]) << 16) |
        (@as(u32, bytes[pos + 2]) << 8) |
        @as(u32, bytes[pos + 3]);
}

pub const FreshAnswer = struct {
    generation: u64,
    expires_boottime_ms: u64,
    rcode: types.ResponseCode = .noerror,
};

pub fn checkFreshAnswer(answer: FreshAnswer, expected_generation: u64, now_boottime_ms: u64) !void {
    if (answer.rcode != .noerror) return error.UnsuccessfulAnswer;
    if (answer.generation != expected_generation) return error.StaleSuccess;
    if (now_boottime_ms >= answer.expires_boottime_ms) return error.StaleSuccess;
}

pub const max_latency_samples: usize = 1024;

pub fn checkLatencyBudget(samples: []const u64, limit_ms: u64, scratch: []u64) !void {
    if (samples.len == 0) return error.MissingMeasurements;
    if (samples.len > max_latency_samples or scratch.len < samples.len) return error.TooManySamples;
    @memcpy(scratch[0..samples.len], samples);
    var i: usize = 1;
    while (i < samples.len) : (i += 1) {
        const value = scratch[i];
        var j = i;
        while (j > 0 and scratch[j - 1] > value) : (j -= 1) scratch[j] = scratch[j - 1];
        scratch[j] = value;
    }
    const rank = (99 * samples.len + 99) / 100;
    const p99 = scratch[rank - 1];
    if (p99 > limit_ms) return error.ExcessiveLatency;
}

pub const NegativeControl = struct {
    id: []const u8,
    intended_gate: []const u8,
    injected: bool,
    detected: bool,
    expected_failure_observed: bool,
    case_id: []const u8,
};

pub const NegativeControlReport = struct {
    items: [4]NegativeControl,

    pub fn allDetected(self: *const NegativeControlReport) bool {
        for (self.items) |item| {
            if (!item.injected or !item.detected or !item.expected_failure_observed) return false;
        }
        return true;
    }
};

fn detectedError(expected: anyerror, result: anytype) bool {
    if (result) |_| {
        return false;
    } else |err| {
        return err == expected;
    }
}

/// Inject all four deliberate faults and report whether each intended gate
/// rejected it. A normal harness run is green only when all are detected.
pub fn runNegativeControls(cluster: *FakeDnsCluster) !NegativeControlReport {
    cluster.clearPackets();
    var response_buf: [2048]u8 = undefined;
    const wrong_exchange = try cluster.routeAndSendOverride(view_home, .ptr, ptr_iot_v4, .udp, .{}, &response_buf, server_public);
    const wrong_detected = detectedError(error.WrongDestination, checkExchange(wrong_exchange));
    const leak_detected = detectedError(error.ProtectedLeak, assertNoProtectedPublicPackets(cluster));
    cluster.clearPackets();

    const stale_detected = detectedError(error.StaleSuccess, checkFreshAnswer(.{
        .generation = 1,
        .expires_boottime_ms = 100,
        .rcode = .noerror,
    }, 1, 100));

    var snapshot_buf: [128]u8 = undefined;
    const snapshot_len = try Snapshot.encode("known-good", &snapshot_buf);
    snapshot_buf[snapshot_len - 1] ^= 0x01;
    const snapshot_detected = detectedError(error.BadSnapshotChecksum, Snapshot.validate(snapshot_buf[0..snapshot_len]));

    const samples = [_]u64{ 1, 2, 3, 500 };
    var scratch: [4]u64 = undefined;
    const latency_detected = detectedError(error.ExcessiveLatency, checkLatencyBudget(&samples, 100, &scratch));

    return .{ .items = .{
        .{ .id = "wrong_destination", .intended_gate = "G2", .injected = true, .detected = wrong_detected and leak_detected, .expected_failure_observed = wrong_detected and leak_detected, .case_id = "G0.negative_wrong_destination" },
        .{ .id = "stale_success", .intended_gate = "G1", .injected = true, .detected = stale_detected, .expected_failure_observed = stale_detected, .case_id = "G0.negative_stale_success" },
        .{ .id = "corrupted_snapshot", .intended_gate = "G1", .injected = true, .detected = snapshot_detected, .expected_failure_observed = snapshot_detected, .case_id = "G0.negative_corrupted_snapshot" },
        .{ .id = "excessive_latency", .intended_gate = "G6", .injected = true, .detected = latency_detected, .expected_failure_observed = latency_detected, .case_id = "G0.negative_excessive_latency" },
    } };
}

pub fn validateNegativeControls(report: *const NegativeControlReport) !void {
    if (!report.allDetected()) return error.NegativeControlNotDetected;
}

// ---------------------------------------------------------------------------
// Embedded harness tests
// ---------------------------------------------------------------------------

test "fake clock separates boottime, suspend and wall changes" {
    var clock = FakeClock.init(100, 10_000);
    clock.elapse(50);
    try std.testing.expectEqual(@as(u64, 150), clock.nowBoottime());
    try std.testing.expectEqual(@as(i64, 10_050), clock.nowWall());
    clock.suspendFor(120_000);
    try std.testing.expect(clock.expired(120_150));
    try std.testing.expectEqual(@as(u64, 1), clock.suspend_count);
    clock.jumpWall(-500_000);
    try std.testing.expect(clock.nowBoottime() == 120_150);
    try std.testing.expectEqual(@as(i64, -369_950), clock.nowWall());
    clock.setWall(42);
    try std.testing.expectEqual(@as(i64, 42), clock.nowWall());
    try std.testing.expect(clock.expired(120_150));
}

test "deadline queue is bounded, deterministic and cancelable" {
    var queue = try DeadlineQueue.init(std.testing.allocator, 3);
    defer queue.deinit();
    try queue.schedule(2, 200, 2);
    try queue.schedule(1, 100, 1);
    try queue.schedule(3, 100, 3);
    try std.testing.expectError(error.DuplicateDeadline, queue.schedule(1, 300, 0));
    try std.testing.expectError(error.QueueFull, queue.schedule(4, 400, 4));
    try std.testing.expectEqual(@as(?u64, 100), queue.nextDeadline());
    const first = queue.popDue(100).?;
    const second = queue.popDue(100).?;
    try std.testing.expectEqual(@as(u64, 1), first.id);
    try std.testing.expectEqual(@as(u64, 3), second.id);
    try std.testing.expect(queue.popDue(199) == null);
    try std.testing.expect(queue.cancel(2));
    try std.testing.expect(!queue.cancel(99));
    try std.testing.expectEqual(@as(usize, 0), queue.count());
}

test "bounded allocator enforces limits, failures and leak accounting" {
    var bounded = BoundedAllocator.init(std.testing.allocator, 32, 2);
    const allocator = bounded.allocator();
    try std.testing.expectError(error.OutOfMemory, allocator.alloc(u8, 33));
    const first = try allocator.alloc(u8, 16);
    const second = try allocator.alloc(u8, 16);
    try std.testing.expectError(error.OutOfMemory, allocator.alloc(u8, 1));
    try std.testing.expectEqual(@as(usize, 2), bounded.stats().live_allocs);
    allocator.free(first);
    allocator.free(second);
    try std.testing.expect(!bounded.hasLeaks());

    bounded.failNext(1);
    try std.testing.expectError(error.OutOfMemory, allocator.alloc(u8, 1));
    const third = try allocator.alloc(u8, 8);
    allocator.free(third);
    try std.testing.expectEqual(@as(usize, 1), bounded.stats().injected_failures);

    var other = BoundedAllocator.init(std.testing.allocator, 128, 4);
    const other_allocator = other.allocator();
    other.failAtCall(2);
    const a = try other_allocator.alloc(u8, 8);
    try std.testing.expectError(error.OutOfMemory, other_allocator.alloc(u8, 8));
    const b = try other_allocator.alloc(u8, 8);
    other_allocator.free(a);
    other_allocator.free(b);
    try std.testing.expect(!other.hasLeaks());

    var resized = try other_allocator.alloc(u8, 8);
    resized = try other_allocator.realloc(resized, 16);
    other_allocator.free(resized);
    try std.testing.expect(!other.hasLeaks());
}

test "temporary store supports atomic writes, bounded reads and cleanup" {
    var store = TempStore.init();
    defer store.deinit();
    try store.writeAtomic("snapshot.bin", "one");
    try std.testing.expect(store.exists("snapshot.bin"));
    try std.testing.expect(!store.exists("snapshot.bin.tmp"));
    const data = try store.readFileAlloc("snapshot.bin", std.testing.allocator);
    defer std.testing.allocator.free(data);
    try std.testing.expectEqualStrings("one", data);
    try store.writeAtomic("snapshot.bin", "two");
    const updated = try store.readFileAlloc("snapshot.bin", std.testing.allocator);
    defer std.testing.allocator.free(updated);
    try std.testing.expectEqualStrings("two", updated);
    try std.testing.expectError(error.InvalidName, store.writeFile("../escape", "no"));
    try store.remove("snapshot.bin");
    try std.testing.expect(!store.exists("snapshot.bin"));
}

test "lease registry handles expiry, reuse, duplicate names, IPv6 and views" {
    var registry = try LeaseRegistry.init(std.testing.allocator, 8);
    defer registry.deinit();
    const address = types.IpAddress{ .v4 = .{ 192, 168, 10, 50 } };
    var lease = Lease{ .view = view_home, .address = address, .client_id = 1, .valid_until_ms = 1_000 };
    try lease.setHostname("Printer");
    try registry.upsert(lease);
    try std.testing.expect(registry.find(view_home, address, 999) != null);
    try std.testing.expect(registry.find(view_home, address, 1_000) == null);
    lease.valid_until_ms = 2_000;
    try registry.upsert(lease);
    try std.testing.expectEqual(@as(?u64, 1), registry.generation(view_home, address));

    var reused = lease;
    reused.client_id = 2;
    reused.valid_until_ms = 3_000;
    try registry.upsert(reused);
    try std.testing.expectEqual(@as(?u64, 2), registry.generation(view_home, address));
    try std.testing.expect(registry.findPtr(view_home, address, 2_500) != null);

    var duplicate = Lease{ .view = view_home, .address = .{ .v4 = .{ 192, 168, 10, 51 } }, .client_id = 3, .valid_until_ms = 3_000 };
    try duplicate.setHostname("printer");
    try registry.upsert(duplicate);
    try std.testing.expect(registry.findByHostname(view_home, "PRINTER.", 2_500) == null);

    const v6_a = types.IpAddress{ .v6 = .{ 0xfd, 0x42, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } };
    const v6_b = types.IpAddress{ .v6 = .{ 0xfd, 0x42, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 } };
    var privacy_a = Lease{ .view = view_iot, .address = v6_a, .client_id = 9, .valid_until_ms = 4_000, .is_ipv6_privacy = true };
    var privacy_b = privacy_a;
    privacy_b.address = v6_b;
    try privacy_a.setHostname("iot-privacy");
    try privacy_b.setHostname("iot-privacy");
    try registry.upsert(privacy_a);
    try registry.upsert(privacy_b);
    try std.testing.expect(registry.find(view_iot, v6_a, 3_500) != null);
    try std.testing.expect(registry.find(view_iot, v6_b, 3_500) != null);

    var other_view = lease;
    other_view.view = view_iot;
    other_view.client_id = 99;
    try registry.upsert(other_view);
    try std.testing.expectEqual(@as(?u64, 2), registry.generation(view_home, address));
    try std.testing.expectEqual(@as(?u64, 1), registry.generation(view_iot, address));
    try std.testing.expectEqual(@as(usize, 5), registry.pruneExpired(4_000));
}

test "mock home and voice peers are bounded, typed and idempotent" {
    var home = try MockHomePeer.init(std.testing.allocator, 4, 4, 8);
    defer home.deinit();
    var voice = try MockVoicePeer.init(std.testing.allocator, 16);
    defer voice.deinit();

    const pause = types.Operation{ .kind = .pause, .op_id = 7, .expected_revision = 0, .duration_ms = 120_000, .confirmed = true };
    _ = try voice.propose(&home, pause);
    const first = (try home.processNext(&voice, 0)).?;
    try std.testing.expectEqual(types.ResponseStatus.ok, first.status);
    try std.testing.expectEqual(@as(?u64, 120_000), first.active_pause_deadline_ms);
    try std.testing.expectEqual(@as(?u64, 120_000), home.pauseDeadline(1));
    try std.testing.expectEqual(types.ResponseStatus.ok, voice.nextResult().?.status);

    // Same operation ID never resets the deadline, even after time advances.
    _ = try voice.propose(&home, pause);
    const duplicate = (try home.processNext(&voice, 1_000)).?;
    try std.testing.expectEqual(types.ResponseStatus.ok, duplicate.status);
    try std.testing.expectEqual(@as(?u64, 120_000), duplicate.active_pause_deadline_ms);
    try std.testing.expectEqual(@as(u64, 1), home.revision);

    var conflicting = pause;
    conflicting.duration_ms = 60_000;
    _ = try voice.propose(&home, conflicting);
    try std.testing.expectEqual(types.ResponseStatus.conflict, (try home.processNext(&voice, 2_000)).?.status);

    var unconfirmed = types.Operation{ .kind = .pause, .op_id = 8, .expected_revision = 1, .duration_ms = 10, .confirmed = false };
    _ = try voice.propose(&home, unconfirmed);
    try std.testing.expectEqual(types.ResponseStatus.denied, (try home.processNext(&voice, 2_000)).?.status);
    try std.testing.expectEqual(@as(?u64, 120_000), home.pauseDeadline(2_000));

    unconfirmed = types.Operation{ .kind = .pause, .op_id = 9, .expected_revision = 0, .duration_ms = 10, .confirmed = true };
    _ = try voice.propose(&home, unconfirmed);
    try std.testing.expectEqual(types.ResponseStatus.stale, (try home.processNext(&voice, 2_000)).?.status);

    // At the exact deadline the pause is expired; a duplicate is explicitly stale.
    _ = try voice.propose(&home, pause);
    try std.testing.expectEqual(types.ResponseStatus.stale, (try home.processNext(&voice, 120_000)).?.status);
    try std.testing.expect(home.pauseDeadline(120_000) == null);

    home.restart();
    try std.testing.expect(home.pauseDeadline(0) == null);
    try std.testing.expectEqual(@as(usize, 0), home.ruleCount(0));
}

test "mock peers enforce exact domains, expiry, restart and queue bounds" {
    var home = try MockHomePeer.init(std.testing.allocator, 1, 2, 4);
    defer home.deinit();
    var voice = try MockVoicePeer.init(std.testing.allocator, 1);
    defer voice.deinit();
    const domain = try types.BoundedDomain.initCanonical("Example.COM");
    const allow = types.Operation{
        .kind = .allow_exact,
        .op_id = 11,
        .expected_revision = 0,
        .scope = types.Scope.device(42),
        .domain = domain,
        .duration_ms = 300_000,
    };
    _ = try voice.propose(&home, allow);
    try std.testing.expectError(error.QueueFull, voice.propose(&home, allow));
    const result = (try home.processNext(&voice, 0)).?;
    try std.testing.expectEqual(types.ResponseStatus.ok, result.status);
    try std.testing.expectEqual(@as(usize, 1), home.ruleCount(1));
    try std.testing.expectEqual(@as(usize, 0), home.ruleCount(300_000));
    home.restart();
    try std.testing.expectEqual(@as(usize, 0), home.ruleCount(0));

    voice.disconnect();
    try std.testing.expectError(error.Disconnected, voice.propose(&home, allow));
    voice.connect();
    home.disconnect();
    try std.testing.expectError(error.Disconnected, voice.propose(&home, allow));
    home.connect();

    const broad = try types.BoundedDomain.initCanonical("com");
    const bad = types.Operation{ .kind = .deny_exact, .op_id = 12, .expected_revision = home.revision, .domain = broad, .confirmed = true, .persistent = true };
    try home.submit(bad);
    try std.testing.expectEqual(types.ResponseStatus.invalid, home.executeNext(0).?.status);
}

test "fixture router satisfies all supplied routing vectors" {
    for (routing_vectors) |vector| {
        const decision = FixtureRouter.route(vector.view, vector.qtype, vector.qname);
        try std.testing.expectEqual(vector.expected_destination, decision.destination);
        try std.testing.expectEqual(vector.expected_result, decision.response_code);
    }
    const false_suffix = FixtureRouter.route(view_home, .a, "notiot.home.arpa.");
    try std.testing.expectEqual(types.endpoint_none, false_suffix.destination);
    const malformed = FixtureRouter.route(view_home, .ptr, "bad.in-addr.arpa.");
    try std.testing.expectEqual(types.ResponseCode.refused, malformed.response_code);
}

test "known-good fixture transactions check destinations, responses and leak absence" {
    var cluster = try FakeDnsCluster.init(std.testing.allocator, 128);
    defer cluster.deinit();
    for (routing_vectors) |vector| {
        var response_buf: [2048]u8 = undefined;
        const exchange = try cluster.routeAndSend(vector.view, vector.qtype, vector.qname, .udp, .{}, &response_buf);
        try checkExchange(exchange);
    }
    try assertNoProtectedPublicPackets(&cluster);
    try std.testing.expect(cluster.public.packetCount() == 3); // V10, V11, V13 only
}

test "fake servers record UDP, TCP framing, truncation and TLS failures" {
    var cluster = try FakeDnsCluster.init(std.testing.allocator, 32);
    defer cluster.deinit();
    var query_buf: [512]u8 = undefined;
    const query_len = try buildQuery(&query_buf, 0xbeef, .a, "www.example.com.");
    const query = query_buf[0..query_len];
    var response_buf: [2048]u8 = undefined;

    const udp_len = try cluster.public.sendUdp(query, .{ .view = view_guest, .udp_budget = 512 }, &response_buf);
    try std.testing.expectEqual(types.ResponseCode.noerror, try responseCode(.udp, response_buf[0..udp_len]));
    try std.testing.expectEqual(@as(usize, 1), cluster.public.packetCount());

    var frame: [1024]u8 = undefined;
    putU16(&frame, 0, @intCast(query_len));
    @memcpy(frame[2 .. 2 + query_len], query);
    const tcp_len = try cluster.public.sendTcp(frame[0 .. 2 + query_len], .{ .view = view_guest }, &response_buf);
    try std.testing.expectEqual(types.ResponseCode.noerror, try responseCode(.tcp, response_buf[0..tcp_len]));

    var pipelined: [2048]u8 = undefined;
    @memcpy(pipelined[0 .. 2 + query_len], frame[0 .. 2 + query_len]);
    @memcpy(pipelined[2 + query_len .. 2 * (2 + query_len)], frame[0 .. 2 + query_len]);
    const pipeline_len = try cluster.public.sendTcp(pipelined[0 .. 2 * (2 + query_len)], .{ .view = view_guest }, &response_buf);
    try std.testing.expect(pipeline_len > tcp_len);
    try std.testing.expectError(error.IncompleteFrame, cluster.public.sendTcp(frame[0..1], .{}, &response_buf));
    try std.testing.expectError(error.IncompleteFrame, cluster.public.sendTcp(frame[0 .. 2 + query_len - 1], .{}, &response_buf));

    const truncated_len = try cluster.public.sendUdp(query, .{ .view = view_guest, .udp_budget = 16 }, &response_buf);
    try std.testing.expect((response_buf[2] & 0x02) != 0);
    try std.testing.expectEqual(types.ResponseCode.noerror, try responseCode(.udp, response_buf[0..truncated_len]));

    const tls_len = try cluster.public.sendTls(frame[0 .. 2 + query_len], .{ .view = view_guest }, .{}, &response_buf);
    try std.testing.expectEqual(types.ResponseCode.noerror, try responseCode(.tls, response_buf[0..tls_len]));
    try std.testing.expectError(error.TlsTrustFailed, cluster.public.sendTls(frame[0 .. 2 + query_len], .{}, .{ .trusted = false }, &response_buf));
    try std.testing.expectError(error.TlsHostnameMismatch, cluster.public.sendTls(frame[0 .. 2 + query_len], .{}, .{ .server_name = "wrong.fixture" }, &response_buf));

    cluster.r10.injectNext(.timeout);
    try std.testing.expectError(error.Timeout, cluster.r10.sendUdp(query, .{}, &response_buf));
    cluster.r10.injectNext(.refused);
    const refused_len = try cluster.r10.sendUdp(query, .{}, &response_buf);
    try std.testing.expectEqual(types.ResponseCode.refused, try responseCode(.udp, response_buf[0..refused_len]));
}

test "snapshot, freshness and latency checks reject bad evidence" {
    var snapshot_buf: [128]u8 = undefined;
    const snapshot_len = try Snapshot.encode("payload", &snapshot_buf);
    const payload = try Snapshot.validate(snapshot_buf[0..snapshot_len]);
    try std.testing.expectEqualStrings("payload", payload);
    snapshot_buf[snapshot_len - 1] ^= 0x80;
    try std.testing.expectError(error.BadSnapshotChecksum, Snapshot.validate(snapshot_buf[0..snapshot_len]));
    try std.testing.expectError(error.TruncatedSnapshot, Snapshot.validate(snapshot_buf[0..4]));

    try checkFreshAnswer(.{ .generation = 3, .expires_boottime_ms = 100 }, 3, 99);
    try std.testing.expectError(error.StaleSuccess, checkFreshAnswer(.{ .generation = 3, .expires_boottime_ms = 100 }, 3, 100));
    try std.testing.expectError(error.StaleSuccess, checkFreshAnswer(.{ .generation = 2, .expires_boottime_ms = 100 }, 3, 99));

    const good = [_]u64{ 1, 2, 3, 4 };
    var scratch: [4]u64 = undefined;
    try checkLatencyBudget(&good, 10, &scratch);
    const bad = [_]u64{ 1, 2, 3, 500 };
    try std.testing.expectError(error.ExcessiveLatency, checkLatencyBudget(&bad, 100, &scratch));
    try std.testing.expectError(error.MissingMeasurements, checkLatencyBudget(&.{}, 100, &scratch));
}

test "negative controls fail their intended gates and are consumed as expected failures" {
    var cluster = try FakeDnsCluster.init(std.testing.allocator, 16);
    defer cluster.deinit();

    // Deliberate wrong destination: both the route gate and leak gate must fail.
    var response_buf: [2048]u8 = undefined;
    const wrong = try cluster.routeAndSendOverride(view_home, .ptr, ptr_iot_v4, .udp, .{}, &response_buf, server_public);
    try std.testing.expectError(error.WrongDestination, checkExchange(wrong));
    try std.testing.expectError(error.ProtectedLeak, assertNoProtectedPublicPackets(&cluster));
    cluster.clearPackets();

    // Deliberate stale success, corrupted snapshot and excessive p99 sample.
    try std.testing.expectError(error.StaleSuccess, checkFreshAnswer(.{ .generation = 1, .expires_boottime_ms = 100 }, 1, 100));
    var snapshot_buf: [128]u8 = undefined;
    const snapshot_len = try Snapshot.encode("known-good", &snapshot_buf);
    snapshot_buf[snapshot_len - 1] ^= 0x01;
    try std.testing.expectError(error.BadSnapshotChecksum, Snapshot.validate(snapshot_buf[0..snapshot_len]));
    const excessive = [_]u64{ 1, 2, 3, 500 };
    var scratch: [4]u64 = undefined;
    try std.testing.expectError(error.ExcessiveLatency, checkLatencyBudget(&excessive, 100, &scratch));

    const report = try runNegativeControls(&cluster);
    try validateNegativeControls(&report);
    try std.testing.expectEqualStrings("G2", report.items[0].intended_gate);
    try std.testing.expectEqualStrings("G1", report.items[1].intended_gate);
    try std.testing.expectEqualStrings("G1", report.items[2].intended_gate);
    try std.testing.expectEqualStrings("G6", report.items[3].intended_gate);
    try std.testing.expectEqual(@as(usize, 0), cluster.totalPackets());
}

test "shared counters reconcile and empty ratios are unavailable" {
    var counters = types.Counters{};
    counters.record(.forwarded);
    counters.record(.cached);
    counters.record(.blocked);
    counters.record(.local);
    counters.record(.coalesced);
    counters.record(.failed);
    counters.record(.denied);
    counters.recordPhysicalSend();
    try std.testing.expect(counters.reconciles());
    try std.testing.expectEqual(@as(u64, 7), counters.outcomeSum());
    try std.testing.expect(types.Counters.ratio(0, 0) == null);
    try std.testing.expectEqual(@as(f64, 0.5), types.Counters.ratio(1, 2).?);
}
