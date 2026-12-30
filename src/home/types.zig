const std = @import("std");
const catalog = @import("catalog.zig");
const io = @import("io.zig");

pub const Access = catalog.Access;
pub const Kind = catalog.Kind;
pub const Value = catalog.Value;
pub const Descriptor = catalog.Descriptor;

pub const Quality = enum {
    unknown,
    restored,
    confirmed,
    estimated,
    assumed,
    stale,
    unavailable,
};

/// Opaque, globally unique durable identifier. Its bytes are never a
/// process-local offset; use `Handle` for dense in-memory slots.
pub const PublicId = struct {
    bytes: [16]u8,

    pub fn nil() PublicId {
        return .{ .bytes = std.mem.zeroes([16]u8) };
    }

    pub fn isNil(self: PublicId) bool {
        for (self.bytes) |byte| {
            if (byte != 0) return false;
        }
        return true;
    }

    pub fn eql(self: PublicId, other: PublicId) bool {
        return std.mem.eql(u8, &self.bytes, &other.bytes);
    }
};

/// Dense process-local handle with a reuse generation. Never serialize a
/// handle as a durable identity.
pub const Handle = struct {
    index: u32,
    generation: u32 = 0,

    pub fn eql(self: Handle, other: Handle) bool {
        return self.index == other.index and self.generation == other.generation;
    }
};

/// Device reachability is independent from per-value `Quality`.
pub const Reachability = enum {
    unknown,
    reachable,
    @"unreachable",
};

/// Provenance for a reported value.
pub const Source = enum {
    unknown,
    driver,
    restored,
    command,
    external,
};

/// Per-capability state. Reported, desired and pending command IDs stay
/// separate, and missing values (`null`) stay distinct from `false`, `0` and
/// explicit symbols such as `"off"`.
pub const CapabilityState = struct {
    reported: ?Value = null,
    desired: ?Value = null,
    pending_command_id: ?[16]u8 = null,
    quality: Quality = .unknown,
    source: Source = .unknown,
    observed_utc_ms: u64 = 0,
    receipt_mono_ms: u64 = 0,
    revision: u64 = 0,
};

pub const Link = enum {
    local_push,
    local_poll,
    cloud,
};

pub const BleMatch = struct {
    service_uuid: ?[16]u8 = null,
    company_id: ?u16 = null,
    manufacturer_prefix: []const u8 = &.{},
};

pub const Match = union(enum) {
    ble: BleMatch,
    mdns: []const u8,
    ssdp: []const u8,
    vendor: []const u8,
};

pub const Manifest = struct {
    id: []const u8,
    name: []const u8,
    config_version: u16 = 1,
    link: Link,
    matches: []const Match = &.{},
    capabilities: []const Kind,
};

pub const Key = struct {
    external_device: []const u8,
    endpoint: []const u8,
    kind: Kind,
};

pub const Write = struct {
    command_id: [16]u8,
    key: Key,
    value: Value,
    deadline_mono_ms: u64,
};

pub const Delivery = enum {
    submitted,
    rejected,
    uncertain,
};

pub const DriverError = error{
    Timeout,
    Offline,
    Unauthorized,
    Unsupported,
    InvalidResponse,
    InvalidConfig,
    Busy,
    Cancelled,
    OutOfMemory,
    Transport,
};

pub const Clock = struct {
    mono_ms: u64 = 0,
    utc_ms: u64 = 0,

    pub fn remainingMs(self: Clock, deadline_mono_ms: u64) u32 {
        if (deadline_mono_ms <= self.mono_ms) return 0;
        const remaining = deadline_mono_ms - self.mono_ms;
        return if (remaining > std.math.maxInt(u32)) std.math.maxInt(u32) else @intCast(remaining);
    }
};

pub const Scratch = struct {
    fixed: std.heap.FixedBufferAllocator,

    pub fn init(buffer: []u8) Scratch {
        return .{ .fixed = std.heap.FixedBufferAllocator.init(buffer) };
    }

    pub fn allocator(self: *Scratch) std.mem.Allocator {
        return self.fixed.allocator();
    }

    pub fn reset(self: *Scratch) void {
        self.fixed.end_index = 0;
    }
};

pub const Cancellation = struct {
    flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    pub fn cancel(self: *Cancellation) void {
        self.flag.store(true, .release);
    }

    pub fn reset(self: *Cancellation) void {
        self.flag.store(false, .release);
    }

    pub fn isCancelled(self: *const Cancellation) bool {
        return self.flag.load(.acquire);
    }

    pub fn check(self: *const Cancellation) DriverError!void {
        if (self.isCancelled()) return error.Cancelled;
    }
};

pub const LogLevel = enum {
    debug,
    info,
    warn,
    err,
};

pub const LogFn = *const fn (context: *anyopaque, level: LogLevel, message: []const u8) void;

pub const Logger = struct {
    context: ?*anyopaque = null,
    write_fn: ?LogFn = null,
    min_level: LogLevel = .info,
    redact_values: []const []const u8 = &.{},

    pub fn enabled(self: Logger, level: LogLevel) bool {
        return @backingInt(level) >= @backingInt(self.min_level);
    }

    pub fn log(self: Logger, level: LogLevel, message: []const u8) void {
        if (!self.enabled(level)) return;
        if (self.write_fn) |write_fn| {
            if (self.context) |context| {
                write_fn(context, level, message);
            }
        }
    }

    pub fn logf(self: Logger, level: LogLevel, comptime format: []const u8, args: anytype) void {
        if (!self.enabled(level)) return;
        var buffer: [1024]u8 = undefined;
        const formatted = std.fmt.bufPrint(&buffer, format, args) catch return;
        if (self.redact_values.len == 0) {
            self.log(level, formatted);
            return;
        }
        var redacted: [1024]u8 = undefined;
        self.log(level, self.redactInto(formatted, &redacted));
    }

    pub fn redactInto(self: Logger, input: []const u8, output: []u8) []const u8 {
        var out_len: usize = 0;
        var input_index: usize = 0;
        while (input_index < input.len) {
            var matched: ?[]const u8 = null;
            for (self.redact_values) |secret| {
                if (secret.len != 0 and std.mem.startsWith(u8, input[input_index..], secret)) {
                    matched = secret;
                    break;
                }
            }
            if (matched) |secret| {
                const replacement = "[redacted]";
                if (out_len + replacement.len > output.len) break;
                @memcpy(output[out_len..][0..replacement.len], replacement);
                out_len += replacement.len;
                input_index += secret.len;
            } else {
                if (out_len == output.len) break;
                output[out_len] = input[input_index];
                out_len += 1;
                input_index += 1;
            }
        }
        return output[0..out_len];
    }

    pub fn info(self: Logger, comptime format: []const u8, args: anytype) void {
        self.logf(.info, format, args);
    }

    pub fn warn(self: Logger, comptime format: []const u8, args: anytype) void {
        self.logf(.warn, format, args);
    }

    pub fn err(self: Logger, comptime format: []const u8, args: anytype) void {
        self.logf(.err, format, args);
    }
};

pub const TransportRequest = struct {
    key: []const u8,
    body: []const u8 = &.{},
    timeout_ms: u32 = 3_000,
    /// Sensitive, borrowed only until send returns. Never record header values.
    headers: []const Header = &.{},
    /// Explicit, unauthenticated LAN HTTP only. Network transports require
    /// exactly one peer; in-process simulators may also handle non-HTTP keys.
    http_peer: ?HttpPeer = null,
    /// When present, authenticate this device with the vendor's TLS trust
    /// roots before sending any bytes. Never redirect a bound request.
    tls_peer: ?TlsPeer = null,

    pub const HttpPeer = struct {
        endpoint: []const u8,
        port: u16,
    };

    pub const TlsPeer = struct {
        endpoint: []const u8,
        port: u16,
        external_id: []const u8,
        certificate_sha256: ?[]const u8 = null,
    };

    pub const Header = struct {
        name: []const u8,
        value: []const u8,
    };
};

pub const TransportResponse = struct {
    /// Response slices are borrowed until the next send or transport shutdown.
    status: u16,
    body: []const u8,
    /// Verified by the host transport, never sourced from the HTTP body.
    verified_peer_id: ?[]const u8 = null,
};

pub const DtlsCertificate = struct {
    certificate_pem: []const u8,
    private_key_pem: []const u8,
};

pub const DtlsOpenOptions = struct {
    endpoint: []const u8,
    port: u16,
    certificate_chain_pem: []const u8,
    private_key_pem: []const u8,
    timeout_ms: u32 = 12_000,
    mtu: u16 = 1200,
};

pub const DtlsEvent = struct {
    seq: u64,
    payload: []const u8,
};

pub const DtlsCloseReason = enum {
    peer,
    timeout,
    transport,
    idle,
    overflow,
    service_shutdown,
};

pub const DtlsPollResult = struct {
    events: []const DtlsEvent = &.{},
    latest_seq: u64 = 0,
    gap_after_seq: ?u64 = null,
    gap_dropped: u32 = 0,
    close_reason: ?DtlsCloseReason = null,
};

pub const DtlsTransport = struct {
    ptr: ?*anyopaque = null,
    open_fn: ?*const fn (*anyopaque, DtlsOpenOptions, *u64) DriverError!void = null,
    send_fn: ?*const fn (*anyopaque, u64, []const u8, u32) DriverError!void = null,
    poll_fn: ?*const fn (*anyopaque, u64, u64, u32, u8, *DtlsPollResult) DriverError!void = null,
    close_fn: ?*const fn (*anyopaque, u64, u32) DriverError!void = null,
    mint_certificate_fn: ?*const fn (*anyopaque, *DtlsCertificate) DriverError!void = null,

    pub fn open(self: DtlsTransport, options: DtlsOpenOptions, session_id: *u64) DriverError!void {
        const open_fn = self.open_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return open_fn(ptr, options, session_id);
    }

    pub fn send(self: DtlsTransport, session_id: u64, payload: []const u8, timeout_ms: u32) DriverError!void {
        const send_fn = self.send_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return send_fn(ptr, session_id, payload, timeout_ms);
    }

    pub fn poll(self: DtlsTransport, session_id: u64, after_seq: u64, wait_ms: u32, max_events: u8, result: *DtlsPollResult) DriverError!void {
        const poll_fn = self.poll_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return poll_fn(ptr, session_id, after_seq, wait_ms, max_events, result);
    }

    pub fn close(self: DtlsTransport, session_id: u64, timeout_ms: u32) DriverError!void {
        const close_fn = self.close_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return close_fn(ptr, session_id, timeout_ms);
    }

    pub fn mintCertificate(self: DtlsTransport, certificate: *DtlsCertificate) DriverError!void {
        const mint_certificate_fn = self.mint_certificate_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return mint_certificate_fn(ptr, certificate);
    }
};

pub const Transport = struct {
    ptr: ?*anyopaque = null,
    send_fn: ?*const fn (*anyopaque, TransportRequest, *TransportResponse) DriverError!void = null,
    /// Only deterministic in-process transports can route simulated cloud
    /// accounts. An account ID is never a network destination.
    simulated: bool = false,

    /// Bind one owned credential to every request for this instance, including
    /// stream setup and teardown. Drivers validate the secret before binding.
    pub const Authenticated = struct {
        base: Transport,
        name: []const u8,
        value: []u8,
        tls_peer: ?TransportRequest.TlsPeer = null,

        pub fn send(self: *const Authenticated, request: TransportRequest, response: *TransportResponse) DriverError!void {
            if (request.headers.len != 0 or request.tls_peer != null or request.http_peer != null) return error.InvalidConfig;
            if (self.tls_peer == null and !self.base.simulated) return error.Unsupported;
            var bound = request;
            bound.tls_peer = self.tls_peer;
            bound.headers = &.{.{ .name = self.name, .value = self.value }};
            return self.base.send(bound, response);
        }

        pub fn deinit(self: *Authenticated, allocator: std.mem.Allocator) void {
            @memset(@as([]volatile u8, self.value), 0);
            allocator.free(self.value);
            self.* = undefined;
        }
    };

    pub fn send(self: Transport, request: TransportRequest, response: *TransportResponse) DriverError!void {
        const send_fn = self.send_fn orelse return error.Transport;
        const ptr = self.ptr orelse return error.Transport;
        return send_fn(ptr, request, response);
    }
};

pub const SecretRef = struct {
    scope: []const u8,
    key: []const u8,
};

pub const Secrets = struct {
    ptr: ?*anyopaque = null,
    get_fn: ?*const fn (*anyopaque, SecretRef) DriverError![]const u8 = null,

    pub fn get(self: Secrets, reference: SecretRef) DriverError![]const u8 {
        const get_fn = self.get_fn orelse return error.Unauthorized;
        const ptr = self.ptr orelse return error.Unauthorized;
        return get_fn(ptr, reference);
    }
};

pub const BleAddressType = enum {
    public,
    random,
    unknown,
};

pub const BleManufacturerRecord = struct {
    company_id: u16,
    data: []const u8,
};

pub const BleServiceData = struct {
    uuid: [16]u8,
    data: []const u8,
};

pub const BleReport = struct {
    address: []const u8,
    address_type: BleAddressType = .unknown,
    name: ?[]const u8 = null,
    service_uuids: []const [16]u8 = &.{},
    manufacturer_records: []const BleManufacturerRecord = &.{},
    service_data: []const BleServiceData = &.{},
    rssi: ?i8 = null,
    last_seen_mono_ms: u64,
};

pub const GattValue = struct {
    service_uuid: [16]u8,
    characteristic_uuid: [16]u8,
    locator: []const u8,
    value: []const u8,
    receipt_mono_ms: u64,
};

pub const BleEndpoint = struct {
    locator: []const u8,
};

pub const BleWrite = struct {
    endpoint: BleEndpoint,
    service_uuid: [16]u8,
    characteristic_uuid: [16]u8,
    value: []const u8,
    command_id: [16]u8,
    deadline_mono_ms: u64,
};

pub const BleService = struct {
    ptr: ?*anyopaque = null,
    read_fn: ?*const fn (*anyopaque, BleEndpoint, [16]u8, [16]u8, *GattValue) DriverError!void = null,
    subscribe_fn: ?*const fn (*anyopaque, BleEndpoint, [16]u8, [16]u8) DriverError!void = null,
    unsubscribe_fn: ?*const fn (*anyopaque, BleEndpoint, [16]u8, [16]u8) DriverError!void = null,
    write_fn: ?*const fn (*anyopaque, BleWrite) DriverError!Delivery = null,

    pub fn read(self: BleService, endpoint: BleEndpoint, service_uuid: [16]u8, characteristic_uuid: [16]u8, out: *GattValue) DriverError!void {
        const read_fn = self.read_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return read_fn(ptr, endpoint, service_uuid, characteristic_uuid, out);
    }

    pub fn subscribe(self: BleService, endpoint: BleEndpoint, service_uuid: [16]u8, characteristic_uuid: [16]u8) DriverError!void {
        const subscribe_fn = self.subscribe_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return subscribe_fn(ptr, endpoint, service_uuid, characteristic_uuid);
    }

    pub fn unsubscribe(self: BleService, endpoint: BleEndpoint, service_uuid: [16]u8, characteristic_uuid: [16]u8) DriverError!void {
        const unsubscribe_fn = self.unsubscribe_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return unsubscribe_fn(ptr, endpoint, service_uuid, characteristic_uuid);
    }

    pub fn write(self: BleService, request: BleWrite) DriverError!Delivery {
        const write_fn = self.write_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return write_fn(ptr, request);
    }
};

pub const Context = struct {
    allocator: std.mem.Allocator,
    scratch: *Scratch,
    clock: *const Clock,
    cancellation: *Cancellation,
    logger: Logger,
    transport: Transport,
    dtls: DtlsTransport = .{},
    secrets: Secrets,
    ble: BleService,
    io: ?*io.IoService = null,

    pub fn scratchAllocator(self: *Context) std.mem.Allocator {
        return self.scratch.allocator();
    }

    pub fn checkCancelled(self: *Context) DriverError!void {
        return self.cancellation.check();
    }

    pub fn secret(self: *Context, reference: SecretRef) DriverError![]const u8 {
        return self.secrets.get(reference);
    }
};

pub const ObserveFn = *const fn (*anyopaque, Key, Value, Quality, u64) DriverError!void;
pub const EventFn = *const fn (*anyopaque, Key, Value, []const u8) DriverError!void;

pub const Sink = struct {
    ptr: ?*anyopaque = null,
    observe_fn: ?ObserveFn = null,
    event_fn: ?EventFn = null,

    pub fn observe(self: *Sink, key: Key, value: Value, quality: Quality, observed_utc_ms: u64) DriverError!void {
        const observe_fn = self.observe_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return observe_fn(ptr, key, value, quality, observed_utc_ms);
    }

    pub fn event(self: *Sink, key: Key, value: Value, vendor_event_id: []const u8) DriverError!void {
        const event_fn = self.event_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return event_fn(ptr, key, value, vendor_event_id);
    }
};

pub const DeviceStageFn = *const fn (*anyopaque, []const u8, []const u8) DriverError!void;
pub const CapabilityStageFn = *const fn (*anyopaque, Key, Descriptor) DriverError!void;

pub const Inventory = struct {
    ptr: ?*anyopaque = null,
    device_fn: ?DeviceStageFn = null,
    capability_fn: ?CapabilityStageFn = null,

    pub fn device(self: *Inventory, external_id: []const u8, name: []const u8) DriverError!void {
        const device_fn = self.device_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return device_fn(ptr, external_id, name);
    }

    pub fn capability(self: *Inventory, key: Key, descriptor: Descriptor) DriverError!void {
        const capability_fn = self.capability_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return capability_fn(ptr, key, descriptor);
    }
};

pub const StepToken = [16]u8;

pub const FieldKind = enum {
    text,
    secret,
    pin,
    boolean,
    @"enum",
    host,
};

pub const EnumOption = struct {
    value: []const u8,
    label: []const u8,
};

pub const FormField = struct {
    id: []const u8,
    label: []const u8,
    kind: FieldKind = .text,
    required: bool = true,
    options: []const EnumOption = &.{},
};

pub const FieldInputValue = union(enum) {
    text: []const u8,
    secret: []const u8,
    pin: []const u8,
    boolean: bool,
    @"enum": []const u8,
    host: []const u8,
};

pub const FieldValue = struct {
    id: []const u8,
    value: FieldInputValue,
};

pub const Input = union(enum) {
    start: void,
    confirmation: struct {
        token: StepToken,
    },
    fields: struct {
        token: StepToken,
        values: []const FieldValue,
    },
    retry: struct {
        token: StepToken,
    },
    cancel: void,
};

pub const SelectionOption = struct {
    value: []const u8,
    label: []const u8,
};

pub const Step = union(enum) {
    information: struct {
        token: StepToken,
        title: []const u8,
        body: []const u8 = "",
    },
    physical_button: struct {
        token: StepToken,
        instruction: []const u8,
    },
    form: struct {
        token: StepToken,
        title: []const u8,
        description: []const u8 = "",
        fields: []const FormField,
    },
    selection: struct {
        token: StepToken,
        title: []const u8,
        description: []const u8 = "",
        options: []const SelectionOption,
    },
    completion: Completion,
    failure: struct {
        token: StepToken,
        message: []const u8,
        recoverable: bool = true,
    },

    /// Host-only, borrowed through the setup call. Only the token and the
    /// resulting public instance ID are returned to the owner.
    pub const Completion = struct {
        token: StepToken,
        external_id: ?[]const u8 = null,
        endpoint: ?[]const u8 = null,
        port: ?u16 = null,
        /// An opaque account for a managed cloud transport, not a network host.
        endpoint_is_account: bool = false,
        settings_json: ?[]const u8 = null,
        secret_key: ?[]const u8 = null,
        secret_value: ?[]const u8 = null,
        no_secret: bool = false,
    };
};

pub const TransportKind = enum {
    mdns,
    ssdp,
    ble,
    vendor,
    manual,
};

pub const Interface = struct {
    name: []const u8,
    index: u32 = 0,
};

pub const Advertisement = struct {
    transport: TransportKind = .manual,
    interface: []const u8 = "",
    service_type: []const u8 = "",
    instance_name: []const u8 = "",
    addresses: []const []const u8 = &.{},
    port: ?u16 = null,
    attributes: []const u8 = &.{},
    expires_mono_ms: u64 = 0,
};

pub const Hint = struct {
    external_id: ?[]const u8 = null,
    model: ?[]const u8 = null,
};

pub const Candidate = struct {
    advertisement: Advertisement,
    hint: ?Hint = null,
};

pub const InstanceConfig = struct {
    integration_id: []const u8,
    config_version: u16 = 1,
    external_id: []const u8 = "",
    endpoint: []const u8 = "",
    port: ?u16 = null,
    secret: ?SecretRef = null,
    settings: []const u8 = &.{},
};

pub const Flow = struct {
    ptr: *anyopaque,
    integration_id: []const u8,
    candidate: Candidate,
    token_fn: *const fn (*anyopaque) StepToken,
    /// Bounded per-step scratch. A flow without host services cannot do I/O.
    allocator: std.mem.Allocator = .failing,
    transport: Transport = .{},
    dtls: DtlsTransport = .{},

    pub fn nextToken(self: *Flow) StepToken {
        return self.token_fn(self.ptr);
    }
};

pub const DiscoveryLimits = struct {
    max_candidates: usize = 256,
    max_metadata_bytes: usize = 8 * 1024,
};

pub const CandidateFn = *const fn (*anyopaque, Advertisement) DriverError!void;

pub const DiscoverySink = struct {
    ptr: ?*anyopaque = null,
    candidate_fn: ?CandidateFn = null,

    pub fn candidate(self: *DiscoverySink, advertisement: Advertisement) DriverError!void {
        const candidate_fn = self.candidate_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return candidate_fn(ptr, advertisement);
    }
};

pub const DiscoveryContext = struct {
    allocator: std.mem.Allocator,
    clock: Clock,
    cancellation: *Cancellation,
    deadline_mono_ms: u64,
    interfaces: []const Interface,
    /// Borrowed for this scan only. A route is a locator, not a device ID.
    default_gateways: []const Gateway = &.{},
    limits: DiscoveryLimits,
    transport: Transport,
    sink: DiscoverySink,

    pub const Gateway = struct {
        interface: []const u8,
        address: [4]u8,
    };

    pub fn remainingMs(self: *const DiscoveryContext) u32 {
        const clock = Clock{ .mono_ms = self.clock.mono_ms, .utc_ms = 0 };
        return clock.remainingMs(self.deadline_mono_ms);
    }
};
