//! Opt-in Vulkan 1.2 products. No implicit CPU or software-ICD fallback.
//! All operands are row-major: W[m,k] * X[k,n] -> Y[m,n]. W is an immutable
//! identity until clearWeights() or close(); neither X nor Y is retained.
const std = @import("std");
const builtin = @import("builtin");
const quant = @import("../quant.zig");
const workers = @import("../threadpool.zig");
const vk = @import("vk.zig");
const allocator = std.heap.page_allocator;
const supported = builtin.os.tag == .linux and builtin.link_libc and builtin.link_mode == .dynamic and
    @sizeOf(usize) == 8 and builtin.cpu.arch.endian() == .little;

pub const Error = quant.Error || workers.CancelError || error{
    Unavailable,
    UnsupportedShape,
    Busy,
    DeviceLost,
    RpcFailure,
    RpcTimeout,
    InvalidReply,
    OutOfMemory,
};
pub const Shape = @import("../hexagon/fastrpc.zig").Shape;
pub const max_cache_bytes = 3 << 30;
pub const Config = struct {
    /// Allow CPU ICDs only as a last resort. Virtual and unknown devices
    /// cannot establish hardware execution and are never selected.
    allow_software: bool = false,
    cache_bytes: usize = 2 << 30,
    /// Maximum fence wait per submission, not a driver initialization limit.
    timeout_ms: u32 = 5000,
};
pub const Capabilities = struct {
    /// Backed by the owning session until close(), even if Backend moves.
    device_name: []const u8,
    software: bool,
    device_type: u32,
    vendor_id: u32,
    device_id: u32,
    api_version: u32,
    driver_version: u32,
    queue_family: u32,
};

const Format = enum(u32) {
    f32_le = 0,
    q8_0 = 1,
    q4_0 = 2,
    q6_k = 3,

    fn validate(self: Format, src: []const u8) Error!void {
        if (self == .f32_le) return finite(std.mem.bytesAsSlice(f32, src));
        const stride: usize = switch (self) {
            .q8_0 => quant.Layout(.Q8_0).block_bytes,
            .q4_0 => quant.Layout(.Q4_0).block_bytes,
            .q6_k => quant.Layout(.Q6_K).block_bytes,
            .f32_le => unreachable,
        };
        var i: usize = if (self == .q6_k) 209 else 1;
        while (i < src.len) : (i += stride) if (src[i] & 0x7c == 0x7c) return error.NonFinite;
    }
};

fn finite(values: []align(1) const f32) Error!void {
    for (values) |value| if (!std.math.isFinite(value)) return error.NonFinite;
}

// Packed row sizes are distinct at every legal K. The typed kernel caller
// additionally checks its requested dtype before entering this byte API.
fn checked(w: []const u8, x: []const f32, y: []f32, s: Shape) Error!Format {
    if (s.m == 0 or s.k == 0 or s.n == 0) return error.InvalidShape;
    const inputs = try std.math.mul(usize, s.k, s.n);
    const outputs = try std.math.mul(usize, s.m, s.n);
    const macs = try std.math.mul(usize, outputs, s.k);
    if (x.len != inputs or y.len != outputs or w.len % s.m != 0) return error.InvalidShape;
    const row = w.len / s.m;
    const format: Format = if (row == try std.math.mul(usize, s.k, 4))
        .f32_le
    else if (s.k % 32 == 0 and row == try quant.Layout(.Q8_0).rowBytes(s.k))
        .q8_0
    else if (s.k % 32 == 0 and row == try quant.Layout(.Q4_0).rowBytes(s.k))
        .q4_0
    else if (s.k % 256 == 0 and row == try quant.Layout(.Q6_K).rowBytes(s.k))
        .q6_k
    else
        return error.InvalidShape;
    if (w.len > 512 << 20 or inputs > 16 << 20 or outputs > 16 << 20 or @as(u64, macs) > 1 << 32)
        return error.UnsupportedShape;
    try quant.disjoint(y, w);
    try quant.disjoint(y, std.mem.sliceAsBytes(x));
    try finite(x);
    return format;
}

fn check(result: i32) Error!void {
    return switch (result) {
        0 => {},
        2 => error.RpcTimeout,
        -1, -2, -5 => error.OutOfMemory,
        -3, -6, -7, -8, -9 => error.Unavailable,
        -4 => error.DeviceLost,
        else => error.RpcFailure,
    };
}

// Vulkan guarantees at least 128 MiB per storage descriptor, but even the
// tied Q8 projection is 265.625 MiB. Bind row windows on 256-byte boundaries
// (the largest legal minStorageBufferOffsetAlignment). With <=64 MiB rows
// and <=512 MiB weights, nine windows suffice including alignment slack.
const max_sets = 9;
const descriptor_limit = 128 << 20;
const Push = extern struct { rows: u32, k: u32, n: u32, first_row: u32, byte_offset: u32 };
const shader align(4) = @embedFile("matmul.spv").*;

const Buffer = struct {
    handle: vk.Handle = null,
    memory: vk.Handle = null,
    bytes: []u8 = &.{},
    charge: usize = 0,

    fn create(s: *Session, len: usize, weight: bool) Error!Buffer {
        const api = &s.api;
        const device = s.device;
        var handle: vk.Handle = null;
        try check(api.vkCreateBuffer(device, &.{ .size = len }, null, &handle));
        var buf = Buffer{ .handle = handle };
        errdefer buf.destroy(s);
        var req: vk.MemoryRequirements = undefined;
        api.vkGetBufferMemoryRequirements(device, handle, &req);
        const index = try s.memoryType(req.memory_types, weight);
        buf.charge = @intCast(req.size);
        if (weight) try s.reserve(buf.charge);
        var memory: vk.Handle = null;
        try check(api.vkAllocateMemory(device, &.{ .size = req.size, .memory_type = index }, null, &memory));
        buf.memory = memory;
        try check(api.vkBindBufferMemory(device, handle, memory, 0));
        var address: ?*anyopaque = null;
        try check(api.vkMapMemory(device, memory, 0, len, 0, &address));
        const ptr: [*]u8 = @ptrCast(address orelse return error.InvalidReply);
        buf.bytes = ptr[0..len];
        return buf;
    }

    fn grow(self: *Buffer, s: *Session, len: usize) Error!void {
        if (self.bytes.len >= len) return;
        self.destroy(s);
        self.* = try create(s, std.mem.alignForward(usize, len, 4096), false);
    }

    fn destroy(self: *Buffer, s: *Session) void {
        if (self.bytes.len != 0) s.api.vkUnmapMemory(s.device, self.memory);
        if (self.handle != null) s.api.vkDestroyBuffer(s.device, self.handle, null);
        if (self.memory != null) s.api.vkFreeMemory(s.device, self.memory, null);
        self.* = .{};
    }
};

const Key = struct {
    address: usize,
    m: usize,
    k: usize,
    format: Format,
};
const Entry = struct { key: Key, buffer: Buffer, stamp: u64 };

fn preference(kind: u32, allow_software: bool) u8 {
    return switch (kind) {
        2 => 3, // discrete
        1 => 2, // integrated
        4 => if (allow_software) 1 else 0, // CPU
        else => 0,
    };
}

const Session = struct {
    config: Config,
    lib: if (supported) std.DynLib else void,
    api: vk.Api,
    instance: vk.Handle = null,
    physical: vk.Handle = null,
    properties: vk.Properties = undefined,
    memory: vk.MemoryProperties = undefined,
    family: u32 = undefined,
    device: vk.Handle = null,
    queue: vk.Handle = null,
    set_layout: vk.Handle = null,
    pipeline_layout: vk.Handle = null,
    pipelines: [4]vk.Handle = @splat(null),
    pool: vk.Handle = null,
    sets: [max_sets]vk.Handle = undefined,
    command_pool: vk.Handle = null,
    command: vk.Handle = null,
    fence: vk.Handle = null,
    in_flight: bool = false,
    failed: ?Error = null,
    timer: std.Io.Threaded = .init_single_threaded,
    input: Buffer = .{},
    output: Buffer = .{},
    entries: [256]Entry = undefined,
    count: usize = 0,
    charged: usize = 0,
    stamp: u64 = 0,

    fn select(self: *Session) Error!void {
        const api = &self.api;
        var count: u32 = 0;
        try check(api.vkEnumeratePhysicalDevices(self.instance, &count, null));
        if (count == 0) return error.Unavailable;
        const devices = try allocator.alloc(vk.Handle, count);
        defer allocator.free(devices);
        try check(api.vkEnumeratePhysicalDevices(self.instance, &count, devices.ptr));
        var best: u8 = 0;
        for (devices[0..count]) |physical| {
            var props: vk.Properties = undefined;
            api.vkGetPhysicalDeviceProperties(physical, &props);
            const score = preference(props.device_type, self.config.allow_software);
            if (score <= best or props.api_version < vk.api_1_2) continue;
            var families: u32 = 0;
            api.vkGetPhysicalDeviceQueueFamilyProperties(physical, &families, null);
            const queues = try allocator.alloc(vk.QueueFamily, families);
            defer allocator.free(queues);
            api.vkGetPhysicalDeviceQueueFamilyProperties(physical, &families, queues.ptr);
            for (queues[0..families], 0..) |q, index| {
                if (q.count == 0 or q.flags & 2 == 0) continue;
                self.physical = physical;
                self.properties = props;
                self.family = @intCast(index);
                best = score;
                break;
            }
        }
        if (self.physical == null) return error.Unavailable;
        api.vkGetPhysicalDeviceMemoryProperties(self.physical, &self.memory);
    }

    fn memoryType(self: *Session, bits: u32, weight: bool) Error!u32 {
        const required = vk.host_visible | vk.host_coherent;
        var best: ?u32 = null;
        for (self.memory.types[0..self.memory.type_count], 0..) |mem, i| {
            if ((bits >> @intCast(i)) & 1 == 0 or mem.flags & required != required) continue;
            best = @intCast(i);
            const preferred = if (weight) @as(u32, vk.device_local) else @as(u32, vk.host_cached);
            if (mem.flags & preferred != 0) break;
        }
        return best orelse error.Unavailable;
    }

    fn create(self: *Session, comptime method: []const u8, info: anytype) Error!vk.Handle {
        var handle: vk.Handle = null;
        try check(@field(self.api, method)(self.device, &info, null, &handle));
        return handle;
    }

    fn init(self: *Session) Error!void {
        const api = &self.api;
        var instance: vk.Handle = null;
        try check(api.vkCreateInstance(&.{ .application = &.{} }, null, &instance));
        self.instance = instance;
        try self.select();
        const priority: f32 = 1;
        const q = vk.QueueInfo{ .family = self.family, .priorities = &priority };
        var device: vk.Handle = null;
        try check(api.vkCreateDevice(self.physical, &.{ .queues = &q }, null, &device));
        self.device = device;
        api.vkGetDeviceQueue(device, self.family, 0, &self.queue);
        const bindings = [_]vk.Binding{ .{ .binding = 0 }, .{ .binding = 1 }, .{ .binding = 2 } };
        self.set_layout = try self.create("vkCreateDescriptorSetLayout", vk.SetLayoutInfo{ .count = bindings.len, .bindings = &bindings });
        self.pipeline_layout = try self.create("vkCreatePipelineLayout", vk.PipelineLayoutInfo{
            .layouts = &self.set_layout,
            .ranges = &.{ .size = @sizeOf(Push) },
        });
        const module = try self.create("vkCreateShaderModule", vk.ShaderInfo{ .size = shader.len, .code = @ptrCast(&shader) });
        defer api.vkDestroyShaderModule(device, module, null);
        for (&self.pipelines, 0..) |*pipeline, index| {
            const id: u32 = @intCast(index);
            const spec = vk.Specialization{ .entries = &.{}, .data = &id };
            const info = vk.PipelineInfo{ .stage = .{ .module = module, .specialization = &spec }, .layout = self.pipeline_layout };
            try check(api.vkCreateComputePipelines(device, null, 1, &info, null, pipeline));
        }
        self.pool = try self.create("vkCreateDescriptorPool", vk.DescriptorPoolInfo{
            .max_sets = max_sets,
            .sizes = &.{ .count = max_sets * bindings.len },
        });
        const layouts: [max_sets]vk.Handle = @splat(self.set_layout);
        try check(api.vkAllocateDescriptorSets(device, &.{ .pool = self.pool, .count = max_sets, .layouts = &layouts }, &self.sets));
        self.command_pool = try self.create("vkCreateCommandPool", vk.CommandPoolInfo{ .family = self.family });
        try check(api.vkAllocateCommandBuffers(device, &.{ .pool = self.command_pool }, &self.command));
        self.fence = try self.create("vkCreateFence", vk.FenceInfo{});
    }

    fn deinit(self: *Session) void {
        const api = &self.api;
        const d = self.device;
        if (self.fence != null) api.vkDestroyFence(d, self.fence, null);
        if (self.command_pool != null) api.vkDestroyCommandPool(d, self.command_pool, null);
        if (self.pool != null) api.vkDestroyDescriptorPool(d, self.pool, null);
        for (self.pipelines) |pipeline| if (pipeline != null) api.vkDestroyPipeline(d, pipeline, null);
        if (self.pipeline_layout != null) api.vkDestroyPipelineLayout(d, self.pipeline_layout, null);
        if (self.set_layout != null) api.vkDestroyDescriptorSetLayout(d, self.set_layout, null);
        self.clear();
        self.input.destroy(self);
        self.output.destroy(self);
        if (d != null) api.vkDestroyDevice(d, null);
        if (self.instance != null) api.vkDestroyInstance(self.instance, null);
        if (supported) self.lib.close();
    }

    fn clear(self: *Session) void {
        for (self.entries[0..self.count]) |*entry| entry.buffer.destroy(self);
        self.count = 0;
        self.charged = 0;
    }

    fn reserve(self: *Session, bytes: usize) Error!void {
        if (bytes > self.config.cache_bytes) return error.UnsupportedShape;
        while (self.count == self.entries.len or self.charged > self.config.cache_bytes - bytes) {
            var oldest: usize = 0;
            for (self.entries[0..self.count], 0..) |entry, i| {
                if (self.stamp -% entry.stamp > self.stamp -% self.entries[oldest].stamp) oldest = i;
            }
            const victim = &self.entries[oldest].buffer;
            self.charged -= victim.charge;
            victim.destroy(self);
            self.count -= 1;
            if (oldest != self.count) self.entries[oldest] = self.entries[self.count];
        }
    }

    fn weights(self: *Session, key: Key, src: []const u8) Error!vk.Handle {
        self.stamp +%= 1;
        for (self.entries[0..self.count]) |*entry| {
            if (std.meta.eql(key, entry.key)) {
                entry.stamp = self.stamp;
                return entry.buffer.handle;
            }
        }
        try key.format.validate(src);
        const size = std.mem.alignForward(usize, src.len, 4);
        const buffer = try Buffer.create(self, size, true);
        @memcpy(buffer.bytes[0..src.len], src);
        @memset(buffer.bytes[src.len..], 0);
        self.entries[self.count] = .{ .key = key, .buffer = buffer, .stamp = self.stamp };
        self.count += 1;
        self.charged += buffer.charge;
        return buffer.handle;
    }

    fn record(self: *Session, key: Key, w: vk.Handle, stride: usize, n: usize) Error!void {
        const api = &self.api;
        const cmd = self.command;
        // RESET_COMMAND_BUFFER_BIT permits implicit reset by Begin.
        try check(api.vkBeginCommandBuffer(cmd, &.{}));
        api.vkCmdBindPipeline(cmd, vk.compute_bind_point, self.pipelines[@backingInt(key.format)]);
        var first: usize = 0;
        var window: usize = 0;
        while (first < key.m) : (window += 1) {
            const offset = std.mem.alignBackward(usize, first * stride, 256);
            const skip = first * stride - offset;
            const rows = @min(key.m - first, (descriptor_limit - skip) / stride);
            const set = &self.sets[window];
            const ranges = [_]vk.BufferRange{
                .{ .buffer = w, .offset = offset, .range = std.mem.alignForward(usize, skip + rows * stride, 4) },
                .{ .buffer = self.input.handle, .range = key.k * n * 4 },
                .{ .buffer = self.output.handle, .range = key.m * n * 4 },
            };
            var writes: [3]vk.Write = undefined;
            for (&writes, &ranges, 0..) |*write, *range, i| write.* = .{ .set = set.*, .binding = @intCast(i), .buffer = range };
            api.vkUpdateDescriptorSets(self.device, writes.len, &writes, 0, null);
            api.vkCmdBindDescriptorSets(cmd, vk.compute_bind_point, self.pipeline_layout, 0, 1, set, 0, null);
            const push = Push{ .rows = @intCast(rows), .k = @intCast(key.k), .n = @intCast(n), .first_row = @intCast(first), .byte_offset = @intCast(skip) };
            api.vkCmdPushConstants(cmd, self.pipeline_layout, vk.compute_stage, 0, @sizeOf(Push), &push);
            const groups = (rows * n + 63) / 64;
            const gx = @min(groups, 65535);
            api.vkCmdDispatch(cmd, @intCast(gx), @intCast((groups + gx - 1) / gx), 1);
            first += rows;
        }
        // Queue submission makes coherent host writes visible to the device.
        // The inverse needs a shader-write -> host-read dependency and fence.
        api.vkCmdPipelineBarrier(cmd, 0x800, 0x4000, 0, 1, &.{}, 0, null, 0, null);
        try check(api.vkEndCommandBuffer(cmd));
    }

    fn rejection(self: *const Session) ?Error {
        if (self.failed) |err| return err;
        if (self.in_flight) return error.Busy;
        return null;
    }

    fn wait(self: *Session, cancel: ?*const workers.CancelToken) Error!void {
        const io = self.timer.io();
        const start = std.Io.Clock.awake.now(io);
        const timeout = @as(u64, self.config.timeout_ms) * 1_000_000;
        while (true) {
            const elapsed = start.durationTo(std.Io.Clock.awake.now(io)).nanoseconds;
            if (cancel) |token| try token.check();
            if (elapsed >= timeout) return error.RpcTimeout;
            var ns = timeout - @as(u64, @intCast(elapsed));
            if (cancel) |token| {
                ns = @min(ns, 2_000_000);
                if (token.deadline) |deadline| {
                    const left = std.Io.Clock.awake.now(deadline.io).durationTo(deadline.at).nanoseconds;
                    if (left <= 0) return error.DeadlineExceeded;
                    ns = @intCast(@min(left, ns));
                }
            }
            const result = self.api.vkWaitForFences(self.device, 1, &self.fence, 1, ns);
            if (result == 2) continue;
            if (result == 0 or result == -4) self.in_flight = false;
            return check(result);
        }
    }

    fn product(self: *Session, key: Key, src: []const u8, x: []const f32, y: []f32, n: usize, cancel: ?*const workers.CancelToken) Error!void {
        const w = try self.weights(key, src);
        if (cancel) |token| try token.check();
        try self.input.grow(self, x.len * 4);
        try self.output.grow(self, y.len * 4);
        @memcpy(self.input.bytes[0 .. x.len * 4], std.mem.sliceAsBytes(x));
        try self.record(key, w, src.len / key.m, n);
        if (cancel) |token| try token.check();
        try check(self.api.vkResetFences(self.device, 1, &self.fence));
        try check(self.api.vkQueueSubmit(self.queue, 1, &.{ .commands = &self.command }, self.fence));
        self.in_flight = true;
        try self.wait(cancel);
        if (cancel) |token| try token.check();
        const result = std.mem.bytesAsSlice(f32, @as([]align(4) u8, @alignCast(self.output.bytes[0 .. y.len * 4])));
        try finite(result);
        @memcpy(y, result);
        if (cancel) |token| try token.check();
    }
};

/// One synchronous owner. Do not copy an open backend or race metadata
/// queries with close. Calls do not retain caller slices, even on timeout.
pub const Backend = struct {
    session: ?*Session = null,
    busy: std.atomic.Value(bool) = .init(false),

    pub fn open(config: Config) Error!Backend {
        if (config.cache_bytes == 0 or config.cache_bytes > max_cache_bytes or config.timeout_ms == 0 or config.timeout_ms > 120_000)
            return error.InvalidShape;
        if (!supported) return error.Unavailable;
        const s = try allocator.create(Session);
        errdefer allocator.destroy(s);
        var lib = std.DynLib.open("libvulkan.so.1") catch return error.Unavailable;
        const api = vk.Api.bind(&lib) catch |err| {
            lib.close();
            return err;
        };
        s.* = .{ .config = config, .lib = lib, .api = api };
        errdefer s.deinit();
        try s.init();
        return .{ .session = s };
    }

    /// An outstanding fence keeps the session quarantined for a close retry.
    /// Device loss is terminal: no further fence wait can recover that queue.
    pub fn close(self: *Backend) Error!void {
        if (self.busy.swap(true, .acq_rel)) return error.Busy;
        defer self.busy.store(false, .release);
        const s = self.session orelse return;
        const retired = try self.detach(if (s.in_flight) s.wait(null) else {});
        retired.deinit();
        allocator.destroy(retired);
    }

    // Transfer ownership to the teardown path only after the queue releases
    // the buffers. A lost device is equivalent to completion for lifetime.
    fn detach(self: *Backend, drained: Error!void) Error!*Session {
        const s = self.session.?;
        drained catch |err| {
            if (err != error.DeviceLost) {
                s.failed = err;
                return err;
            }
        };
        self.session = null;
        return s;
    }

    pub fn available(self: *const Backend) bool {
        const s = self.session orelse return false;
        return s.rejection() == null;
    }

    pub fn capabilities(self: *const Backend) ?Capabilities {
        const s = self.session orelse return null;
        if (s.rejection() != null) return null;
        const p = &s.properties;
        const len = std.mem.findScalar(u8, &p.name, 0) orelse p.name.len;
        return .{
            .device_name = p.name[0..len],
            .software = p.device_type == 4,
            .device_type = p.device_type,
            .vendor_id = p.vendor_id,
            .device_id = p.device_id,
            .api_version = p.api_version,
            .driver_version = p.driver_version,
            .queue_family = s.family,
        };
    }

    pub fn clearWeights(self: *Backend) Error!void {
        if (self.busy.swap(true, .acq_rel)) return error.Busy;
        defer self.busy.store(false, .release);
        const s = self.session orelse return error.Unavailable;
        if (s.rejection()) |err| return err;
        s.clear();
    }

    pub fn matvec(self: *Backend, weights: []const u8, input: []const f32, output: []f32) Error!void {
        return self.matmul(weights, input, output, .{ .m = output.len, .k = input.len, .n = 1 });
    }

    pub fn matmul(self: *Backend, weights: []const u8, input: []const f32, output: []f32, shape: Shape) Error!void {
        return self.matmulCancelable(weights, input, output, shape, null);
    }

    pub fn matmulCancelable(self: *Backend, weights: []const u8, input: []const f32, output: []f32, shape: Shape, cancel: ?*const workers.CancelToken) Error!void {
        if (self.busy.swap(true, .acq_rel)) return error.Busy;
        defer self.busy.store(false, .release);
        if (cancel) |token| try token.check();
        if (self.session) |s| {
            if (s.rejection()) |err| return err;
        }
        const format = try checked(weights, input, output, shape);
        const s = self.session orelse {
            try format.validate(weights);
            return error.Unavailable;
        };
        const key = Key{ .address = @intFromPtr(weights.ptr), .m = shape.m, .k = shape.k, .format = format };
        s.product(key, weights, input, output, shape.n, cancel) catch |err| {
            // A timed-out/cancelled queue may still own every buffer. Never
            // reuse, evict or unmap anything until close() retires its fence.
            if (s.in_flight or err == error.DeviceLost) s.failed = err;
            return err;
        };
    }
};

test "Vulkan rejects unavailable and invalid products before touching output" {
    const t = std.testing;
    try t.expectError(error.InvalidShape, Backend.open(.{ .timeout_ms = 0 }));
    try t.expectError(error.InvalidShape, Backend.open(.{ .cache_bytes = max_cache_bytes + 1 }));
    var backend: Backend = .{};
    var input: [256]f32 = @splat(1);
    var output = [_]f32{13};
    var packed_weights: [210]u8 = @splat(0);
    try t.expectError(error.InvalidShape, backend.matvec(packed_weights[0..33], input[0..32], &output));
    try t.expectError(error.InvalidShape, backend.matvec(packed_weights[0..18], input[0..31], &output));
    try t.expectError(error.Overflow, backend.matmul(&packed_weights, &input, &output, .{ .m = std.math.maxInt(usize), .k = 256, .n = 2 }));
    try t.expectError(error.AliasedOutput, backend.matvec(&packed_weights, &input, input[1..2]));
    try t.expectError(error.AliasedOutput, backend.matvec(std.mem.sliceAsBytes(input[0..])[0..210], &input, input[0..1]));
    input[1] = std.math.inf(f32);
    try t.expectError(error.NonFinite, backend.matvec(packed_weights[0..34], input[0..32], &output));
    input[1] = 1;
    packed_weights[209] = 0xfc;
    try t.expectError(error.NonFinite, backend.matvec(&packed_weights, &input, &output));
    packed_weights[1] = 0x7c;
    try t.expectError(error.NonFinite, backend.matvec(packed_weights[0..18], input[0..32], &output));
    const bad = [_]f32{std.math.nan(f32)};
    try t.expectError(error.NonFinite, backend.matvec(std.mem.asBytes(&bad), input[0..1], &output));
    var token: workers.CancelToken = .{};
    token.cancel();
    try t.expectError(error.Cancelled, backend.matmulCancelable(&packed_weights, &input, &output, .{ .m = 1, .k = 256, .n = 1 }, &token));
    packed_weights[209] = 0;
    try t.expectError(error.Unavailable, backend.matvec(&packed_weights, &input, &output));
    try t.expectEqual(13.0, output[0]);
}

test "Vulkan hardware selection fails closed without an eligible physical device" {
    try std.testing.expectEqual(0, preference(4, false));
    try std.testing.expectEqual(0, preference(3, false));
    try std.testing.expectEqual(0, preference(0, true));
    try std.testing.expect(preference(1, true) > preference(4, true));
    try std.testing.expect(preference(4, true) > 0);
    if (!supported) try std.testing.expectError(error.Unavailable, Backend.open(.{}));
}

test "Vulkan close quarantines a timed-out queue until retirement or device loss" {
    // Exercise the real timeout path without an ICD. A zero internal budget
    // expires before the first driver call; public open rejects this budget.
    var session: Session = .{
        .config = .{ .timeout_ms = 0 },
        .lib = undefined,
        .api = undefined,
        .in_flight = true,
    };
    var backend: Backend = .{ .session = &session };
    try std.testing.expect(!backend.available());
    try std.testing.expectError(error.Busy, backend.clearWeights());
    const weights = [_]f32{2};
    var output = [_]f32{17};
    for (0..2) |_| {
        try std.testing.expectError(error.RpcTimeout, backend.close());
        try std.testing.expect(backend.session == &session and session.in_flight);
        try std.testing.expect(!backend.available() and backend.capabilities() == null);
        try std.testing.expectError(error.RpcTimeout, backend.clearWeights());
        try std.testing.expectError(error.RpcTimeout, backend.matvec(std.mem.asBytes(&weights), &.{3}, &output));
        try std.testing.expectEqual(17.0, output[0]);
    }
    // A retry can report device loss instead of signaling the fence. The
    // teardown path must receive ownership immediately, not on a third call.
    const retired = try backend.detach(error.DeviceLost);
    try std.testing.expect(retired == &session and backend.session == null);
    try backend.close();
}

// With a dynamically linked test runner, opt in via HOME_TEST_VULKAN=lvp
// plus VK_DRIVER_FILES=/path/to/lvp_icd.json, or HOME_TEST_VULKAN=hardware.
test "Vulkan optional loader and exact packed products with odd rows and batched RHS" {
    if (!supported) return error.SkipZigTest;
    const requested = std.testing.environ.getPosix("HOME_TEST_VULKAN") orelse return error.SkipZigTest;
    const software = std.mem.eql(u8, requested, "lvp");
    if (software) try std.testing.expectError(error.Unavailable, Backend.open(.{}));
    var backend = try Backend.open(.{ .allow_software = software });
    errdefer backend.close() catch {};
    try std.testing.expectEqual(software, backend.capabilities().?.software);
    inline for (.{ .F32, .Q8_0, .Q4_0, .Q6_K }) |dtype| try checkProduct(&backend, dtype);

    var value = [_]f32{std.math.floatMax(f32)};
    var result = [_]f32{47};
    try std.testing.expectError(error.NonFinite, backend.matvec(std.mem.asBytes(&value), &.{2}, &result));
    try std.testing.expectEqual(47.0, result[0]);
    try backend.clearWeights();
    value[0] = 3;
    try backend.matvec(std.mem.asBytes(&value), &.{2}, &result);
    try std.testing.expectEqual(6.0, result[0]);
    try backend.clearWeights();
    try backend.close();
}

fn checkProduct(backend: *Backend, comptime dtype: @import("../tensor.zig").DataType) !void {
    @setFloatMode(.strict);
    const k = switch (dtype) {
        .F32 => 37,
        .Q6_K => 256,
        else => 96,
    };
    const stride = if (dtype == .F32) k * 4 else k / quant.Layout(dtype).block_len * quant.Layout(dtype).block_bytes;
    var storage: [3 * stride + 1]u8 align(4) = undefined;
    const weights = storage[1..];
    if (dtype == .F32) {
        for (0..3 * k) |i| {
            const value = (@as(f32, @floatFromInt(i % 23)) - 11) / 17;
            std.mem.writeInt(u32, weights[i * 4 ..][0..4], @bitCast(value), .little);
        }
    } else {
        for (weights, 0..) |*code, i| code.* = @truncate(i * 181 + 37);
        const scales = [_]u16{ 0xb555, 0x0001, 0x2800 };
        const step = quant.Layout(dtype).block_bytes;
        const d = if (dtype == .Q6_K) 208 else 0;
        for (0..weights.len / step) |i| std.mem.writeInt(u16, weights[i * step + d ..][0..2], scales[i % 3], .little);
    }
    errdefer backend.clearWeights() catch {};
    inline for (.{ 1, 3 }) |n| {
        var x: [k * n]f32 = undefined;
        for (&x, 0..) |*v, i| v.* = (@as(f32, @floatFromInt(i % 31)) - 15) / 19;
        var y: [3 * n]f32 = undefined;
        try backend.matmul(weights, &x, &y, .{ .m = 3, .k = k, .n = n });
        for (0..3) |r| {
            var unpacked: [k]f32 = undefined;
            const row = weights[r * stride ..][0..stride];
            if (dtype == .F32) {
                @memcpy(std.mem.asBytes(&unpacked), row);
            } else try quant.Layout(dtype).dequantize(row, &unpacked);
            for (0..n) |c| {
                var sum: f32 = 0;
                for (unpacked, 0..) |w, i| sum += w * x[i * n + c];
                try std.testing.expectEqual(sum, y[r * n + c]);
            }
        }
    }
    try backend.clearWeights();
}
