pub const catalog = @import("catalog.zig");
pub const types = @import("types.zig");
pub const validate = @import("validate.zig");
pub const io = @import("io.zig");
pub const trace = @import("trace.zig");

pub const Access = catalog.Access;
pub const Kind = catalog.Kind;
pub const Unit = catalog.Unit;
pub const Value = catalog.Value;
pub const Descriptor = catalog.Descriptor;
pub const Control = catalog.Control;
pub const HistoryPolicy = catalog.HistoryPolicy;
pub const FreshnessPolicy = catalog.FreshnessPolicy;
pub const descriptor = catalog.descriptor;
pub const ensureCanonical = catalog.ensureCanonical;
pub const validateValue = catalog.validateValue;
pub const DescriptorError = catalog.DescriptorError;
pub const ValueError = catalog.ValueError;
pub const ConversionError = catalog.ConversionError;
pub const celsiusToTenths = catalog.celsiusToTenths;
pub const percentageFromRatio = catalog.percentageFromRatio;
pub const energyWhFromJoules = catalog.energyWhFromJoules;

pub const Quality = types.Quality;
pub const PublicId = types.PublicId;
pub const Handle = types.Handle;
pub const Reachability = types.Reachability;
pub const Source = types.Source;
pub const CapabilityState = types.CapabilityState;
pub const Link = types.Link;
pub const BleMatch = types.BleMatch;
pub const Match = types.Match;
pub const Manifest = types.Manifest;
pub const Key = types.Key;
pub const Write = types.Write;
pub const Delivery = types.Delivery;
pub const DriverError = types.DriverError;

pub const Clock = types.Clock;
pub const Scratch = types.Scratch;
pub const Cancellation = types.Cancellation;
pub const LogLevel = types.LogLevel;
pub const Logger = types.Logger;
pub const TransportRequest = types.TransportRequest;
pub const TransportResponse = types.TransportResponse;
pub const DtlsCertificate = types.DtlsCertificate;
pub const DtlsOpenOptions = types.DtlsOpenOptions;
pub const DtlsEvent = types.DtlsEvent;
pub const DtlsCloseReason = types.DtlsCloseReason;
pub const DtlsPollResult = types.DtlsPollResult;
pub const DtlsTransport = types.DtlsTransport;
pub const Transport = types.Transport;
pub const SecretRef = types.SecretRef;
pub const Secrets = types.Secrets;
pub const BleAddressType = types.BleAddressType;
pub const BleManufacturerRecord = types.BleManufacturerRecord;
pub const BleServiceData = types.BleServiceData;
pub const BleReport = types.BleReport;
pub const GattValue = types.GattValue;
pub const BleEndpoint = types.BleEndpoint;
pub const BleWrite = types.BleWrite;
pub const BleService = types.BleService;
pub const Context = types.Context;
pub const Sink = types.Sink;
pub const Inventory = types.Inventory;
pub const StepToken = types.StepToken;
pub const FieldKind = types.FieldKind;
pub const EnumOption = types.EnumOption;
pub const FormField = types.FormField;
pub const FieldInputValue = types.FieldInputValue;
pub const FieldValue = types.FieldValue;
pub const Input = types.Input;
pub const SelectionOption = types.SelectionOption;
pub const Step = types.Step;
pub const TransportKind = types.TransportKind;
pub const Interface = types.Interface;
pub const Advertisement = types.Advertisement;
pub const Hint = types.Hint;
pub const Candidate = types.Candidate;
pub const InstanceConfig = types.InstanceConfig;
pub const Flow = types.Flow;
pub const DiscoveryLimits = types.DiscoveryLimits;
pub const DiscoverySink = types.DiscoverySink;
pub const DiscoveryContext = types.DiscoveryContext;

pub const IoService = io.IoService;
pub const IoBackend = io.BackendKind;
pub const IoConfig = io.Config;
pub const IoRequest = io.Request;
pub const IoCompletion = io.Completion;
pub const IoProbe = io.Probe;
pub const Trace = trace.Trace;
pub const TraceSpan = trace.Span;
pub const TraceContext = trace.TraceContext;

/// Host checks shared by LAN codecs and discovery. Keep provider metadata
/// exclusions ahead of any allowance for private or scoped peers.
pub const lan_address = struct {
    const std = @import("std");

    pub fn mappedIpv4(bytes: [16]u8) ?[4]u8 {
        const prefix = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
        if (!std.mem.eql(u8, bytes[0..12], &prefix)) return null;
        return bytes[12..16].*;
    }

    pub fn metadataIpv4(b: [4]u8) bool {
        return (b[0] == 169 and b[1] == 254 and
            ((b[2] == 169 and b[3] == 254) or (b[2] == 170 and (b[3] == 2 or b[3] == 23)))) or
            std.mem.eql(u8, &b, &.{ 100, 100, 100, 200 });
    }

    pub fn metadataIpv6(b: [16]u8) bool {
        if (mappedIpv4(b)) |ip| return metadataIpv4(ip);
        const ec2 = [_]u8{ 0xfd, 0, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        if (std.mem.eql(u8, b[0..14], &ec2)) {
            if ((b[14] == 0x02 and b[15] == 0x54) or (b[14] == 0 and b[15] == 0x23)) return true;
        }
        return b[0] == 0xfe and b[1] & 0xc0 == 0x80 and metadataIpv4(b[12..16].*);
    }

    /// Only RFC 1918 addresses qualify for automatic router suggestions.
    pub fn privateIpv4(b: [4]u8) bool {
        return b[0] == 10 or
            (b[0] == 172 and b[1] >= 16 and b[1] <= 31) or
            (b[0] == 192 and b[1] == 168);
    }

    pub fn localIpv4(b: [4]u8) bool {
        if (metadataIpv4(b)) return false;
        // RFC 1918, CGNAT and RFC 5737 offline fixtures. IPv4 link-local
        // peers, including mapped variants, are never control endpoints.
        return privateIpv4(b) or
            (b[0] == 100 and b[1] >= 64 and b[1] <= 127) or
            std.mem.eql(u8, b[0..3], &.{ 192, 0, 2 }) or
            std.mem.eql(u8, b[0..3], &.{ 198, 51, 100 }) or
            std.mem.eql(u8, b[0..3], &.{ 203, 0, 113 });
    }

    /// Validate a bare host, not a URL. Discovery must additionally check
    /// the selected interface, port and actual address before connecting.
    pub fn validEndpoint(raw: []const u8) bool {
        if (raw.len == 0 or raw.len > 253) return false;
        if (std.mem.findScalar(u8, raw, ':') != null) {
            const end = std.mem.findScalar(u8, raw, '%') orelse raw.len;
            const ip = std.Io.net.Ip6Address.parse(raw[0..end], 0) catch return false;
            if (metadataIpv6(ip.bytes)) return false;
            if (ip.isLinkLocal()) {
                if (end + 1 >= raw.len) return false;
                for (raw[end + 1 ..]) |c| {
                    if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '-') return false;
                }
                return true;
            }
            if (end != raw.len) return false;
            if (mappedIpv4(ip.bytes)) |mapped| return localIpv4(mapped);
            return (ip.bytes[0] & 0xfe) == 0xfc or std.mem.eql(u8, ip.bytes[0..4], &.{ 0x20, 1, 0x0d, 0xb8 });
        }
        if (std.Io.net.Ip4Address.parse(raw, 0)) |ip| return localIpv4(ip.bytes) else |_| {}
        if (std.ascii.eqlIgnoreCase(raw, "localhost")) return false;
        if (std.mem.findScalarLast(u8, raw, '.')) |dot| {
            const suffix = raw[dot..];
            if (!std.ascii.eqlIgnoreCase(suffix, ".local") and
                !std.ascii.eqlIgnoreCase(suffix, ".lan") and
                !std.ascii.eqlIgnoreCase(suffix, ".home")) return false;
        } else {
            // Some resolvers accept a whole IPv4 address as one integer.
            if (std.fmt.parseInt(u32, raw, 0)) |_| return false else |_| {}
        }
        var labels = std.mem.splitScalar(u8, raw, '.');
        while (labels.next()) |label| {
            if (label.len == 0 or label.len > 63 or label[0] == '-' or label[label.len - 1] == '-') return false;
            for (label) |c| if (!std.ascii.isAlphanumeric(c) and c != '-') return false;
        }
        return true;
    }
};

test {
    _ = @import("io.zig");
    _ = @import("trace.zig");
}
