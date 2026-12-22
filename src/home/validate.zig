const std = @import("std");
const catalog = @import("catalog.zig");
const types = @import("types.zig");

pub fn integration(comptime folder: []const u8, comptime integration_module: type) void {
    if (@typeInfo(integration_module) != .@"struct") fail(folder, "module", "integration root must be a struct namespace");
    if (!@hasDecl(integration_module, "manifest")) fail(folder, "manifest", "missing manifest declaration");
    if (@TypeOf(integration_module.manifest) != types.Manifest) fail(folder, "manifest", "manifest must have type home.Manifest");

    const manifest = integration_module.manifest;
    if (manifest.id.len == 0 or !std.mem.eql(u8, manifest.id, folder)) {
        fail(folder, "id", "manifest.id must equal the integration folder name");
    }
    if (manifest.name.len == 0) fail(folder, "name", "manifest.name must not be empty");
    if (manifest.config_version == 0) fail(folder, "config_version", "config_version starts at 1");

    const has_discover = @hasDecl(integration_module, "discover");
    validateMatches(folder, manifest.link, manifest.matches, has_discover);
    if (has_discover) {
        requireFn(folder, "discover", @TypeOf(integration_module.discover), fn (*types.DiscoveryContext) types.DriverError!void);
    }

    var requires_execute = false;
    var requires_poll = false;
    for (manifest.capabilities, 0..) |kind, index| {
        for (manifest.capabilities[index + 1 ..]) |other| {
            if (kind == other) fail(folder, "capabilities", "capability kinds must be unique");
        }
        const desc = catalog.descriptor(kind);
        if (desc.access == .read_write or desc.access == .action) requires_execute = true;
    }

    const has_ble_match = for (manifest.matches) |match| {
        break match == .ble;
    } else false;

    if (@hasDecl(integration_module, "identify")) {
        requireFn(folder, "identify", @TypeOf(integration_module.identify), fn (types.Advertisement) ?types.Hint);
    }

    if (!@hasDecl(integration_module, "Driver")) fail(folder, "Driver", "missing Driver declaration");
    const Driver = integration_module.Driver;
    if (@typeInfo(Driver) != .@"struct") fail(folder, "Driver", "Driver must be a struct");

    const has_ble_callbacks = @hasDecl(Driver, "onAdvertisement") or
        @hasDecl(Driver, "onGattValue");
    if (manifest.link == .local_push and !(has_ble_match and has_ble_callbacks)) {
        requires_poll = true;
    }

    if (!@hasDecl(Driver, "setup")) fail(folder, "setup", "Driver.setup is required");
    requireFn(folder, "setup", @TypeOf(Driver.setup), fn (*types.Flow, types.Input) types.DriverError!types.Step);

    if (!@hasDecl(Driver, "init")) fail(folder, "init", "Driver.init is required");
    requireFn(folder, "init", @TypeOf(Driver.init), fn (*types.Context, types.InstanceConfig) types.DriverError!Driver);

    if (!@hasDecl(Driver, "enumerate")) fail(folder, "enumerate", "Driver.enumerate is required");
    requireFn(folder, "enumerate", @TypeOf(Driver.enumerate), fn (*Driver, *types.Inventory) types.DriverError!void);

    if (!@hasDecl(Driver, "refresh")) fail(folder, "refresh", "Driver.refresh is required");
    requireFn(folder, "refresh", @TypeOf(Driver.refresh), fn (*Driver, *types.Sink) types.DriverError!void);

    if (@hasDecl(Driver, "poll")) {
        requireFn(folder, "poll", @TypeOf(Driver.poll), fn (*Driver, *types.Sink, u32) types.DriverError!void);
    } else if (requires_poll) {
        fail(folder, "poll", "driver-owned local_push stream requires poll");
    }

    if (@hasDecl(Driver, "execute")) {
        requireFn(folder, "execute", @TypeOf(Driver.execute), fn (*Driver, types.Write) types.DriverError!types.Delivery);
    } else if (requires_execute) {
        fail(folder, "execute", "writable capabilities require execute");
    }

    if (@hasDecl(Driver, "deinit")) {
        requireFn(folder, "deinit", @TypeOf(Driver.deinit), fn (*Driver) void);
    }
    if (@hasDecl(Driver, "onAdvertisement")) {
        requireFn(folder, "onAdvertisement", @TypeOf(Driver.onAdvertisement), fn (*Driver, types.BleReport, *types.Sink) types.DriverError!void);
    }
    if (@hasDecl(Driver, "onGattValue")) {
        requireFn(folder, "onGattValue", @TypeOf(Driver.onGattValue), fn (*Driver, types.GattValue, *types.Sink) types.DriverError!void);
    }
}

fn requireFn(comptime folder: []const u8, comptime field: []const u8, comptime actual: type, comptime expected: type) void {
    if (actual != expected) {
        fail(folder, field, "function signature does not match the driver contract");
    }
}

fn validateMatches(comptime folder: []const u8, comptime link: types.Link, comptime matches: []const types.Match, comptime has_discover: bool) void {
    if (link == .cloud and matches.len != 0) {
        fail(folder, "matches", "cloud integrations cannot declare local discovery matches");
    }
    for (matches) |match| switch (match) {
        .mdns => |service_type| {
            if (!validMdns(service_type)) fail(folder, "matches", "mdns match must be canonical lowercase and end with a dot");
        },
        .ssdp => |service_type| {
            if (!validPrintable(service_type)) fail(folder, "matches", "ssdp match must be a non-empty exact type");
        },
        .vendor => |routine| {
            if (!validVendorRoutine(routine)) fail(folder, "matches", "vendor match must name a reviewed discovery routine");
            if (!has_discover) fail(folder, "discover", "vendor match requires module discover hook");
        },
        .ble => |ble| {
            validateBleMatch(folder, ble);
        },
    };
}

fn validateBleMatch(comptime folder: []const u8, comptime ble: types.BleMatch) void {
    if (ble.service_uuid == null and ble.company_id == null and ble.manufacturer_prefix.len == 0) {
        fail(folder, "matches", "BLE matcher must specify service_uuid, company_id or manufacturer_prefix");
    }
    if (ble.manufacturer_prefix.len > 0 and ble.company_id == null) {
        fail(folder, "matches", "manufacturer_prefix requires company_id");
    }
    if (ble.manufacturer_prefix.len > 27) {
        fail(folder, "matches", "manufacturer_prefix exceeds the 27-byte advertisement bound");
    }
    if (ble.service_uuid) |uuid| {
        var all_zero = true;
        for (uuid) |byte| {
            if (byte != 0) {
                all_zero = false;
                break;
            }
        }
        if (all_zero) fail(folder, "matches", "service_uuid must not be all zero");
    }
}

fn validMdns(service_type: []const u8) bool {
    if (service_type.len < 3) return false;
    if (service_type[service_type.len - 1] != '.') return false;
    var label_length: usize = 0;
    for (service_type[0 .. service_type.len - 1]) |character| {
        if (character == '.') {
            if (label_length == 0) return false;
            label_length = 0;
            continue;
        }
        const valid = (character >= 'a' and character <= 'z') or
            (character >= '0' and character <= '9') or
            character == '-' or character == '_';
        if (!valid) return false;
        label_length += 1;
    }
    return label_length != 0;
}

fn validPrintable(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |character| {
        if (character < 0x21 or character > 0x7e) return false;
    }
    return true;
}

fn validVendorRoutine(routine: []const u8) bool {
    if (routine.len == 0) return false;
    for (routine) |character| {
        const valid = (character >= 'a' and character <= 'z') or
            (character >= '0' and character <= '9') or
            character == '.' or character == '-' or character == '_';
        if (!valid) return false;
    }
    return validVendorNameStart(routine[0]);
}

fn validVendorNameStart(character: u8) bool {
    return (character >= 'a' and character <= 'z') or (character >= '0' and character <= '9');
}

fn fail(comptime folder: []const u8, comptime field: []const u8, comptime detail: []const u8) noreturn {
    @compileError(detail ++ " [integration '" ++ folder ++ "', field '" ++ field ++ "']");
}
