//! One DoH POST on an authenticated, h2-negotiated connection. The caller
//! owns TLS, the socket, cancellation and the deadline for every I/O operation.

const std = @import("std");
const ng = @import("nghttp2");
const tls = @import("tls");
const wire = @import("wire");
const up = @import("upstream.zig");

const Session = ng.nghttp2_session;
const Frame = ng.nghttp2_frame;
const stream_id = 1; // First and only request on a fresh client session.
const callback_failed = ng.NGHTTP2_ERR_CALLBACK_FAILURE;

pub fn exchange(
    conn: *tls.Connection,
    authority: []const u8,
    path: []const u8,
    payload: []const u8,
    out: []u8,
    submission: *up.Submission,
) up.TransportError!up.DohResponse {
    var state = State{ .pending = payload, .out = out[0..@min(wire.max_message_len, out.len)] };
    const session = try newSession(&state);
    defer ng.nghttp2_session_del(session);

    // Apply the decoded header-list budget in onHeader. nghttp2 reports an
    // overrun of its optional SETTINGS limit as a generic protocol reset,
    // before delivering the offending field to the application.
    const settings = [_]ng.nghttp2_settings_entry{
        .{ .settings_id = ng.NGHTTP2_SETTINGS_ENABLE_PUSH, .value = 0 },
    };
    if (ng.nghttp2_submit_settings(session, ng.NGHTTP2_FLAG_NONE, &settings, settings.len) != 0)
        return error.TransportFailure;

    var length_buf: [5]u8 = undefined; // At most one 65535-byte DNS message.
    const length = std.fmt.bufPrint(&length_buf, "{d}", .{payload.len}) catch unreachable;
    const headers = [_]ng.nghttp2_nv{
        header(":method", "POST"),
        header(":scheme", "https"),
        header(":authority", authority),
        header(":path", path),
        header("accept", up.doh_media_type),
        header("accept-encoding", "identity"),
        header("content-type", up.doh_media_type),
        header("content-length", length),
    };
    const provider = ng.nghttp2_data_provider2{ .source = .{ .ptr = null }, .read_callback = readRequest };
    if (ng.nghttp2_submit_request2(session, null, &headers, headers.len, &provider, null) != stream_id)
        return error.TransportFailure;
    try state.flush(session, conn, submission);

    // Bound even ignored extensions, padding and empty TLS records. Decoded
    // metadata and the body have separate limits independent of fragmentation.
    var bytes_left = state.out.len + 32 * 1024;
    for (0..4096) |_| {
        const bytes = (conn.next() catch |err| return tlsFailure(err)) orelse return error.ConnectionReset;
        if (bytes.len > bytes_left) return error.ResponseTooLarge;
        bytes_left -= bytes.len;
        const used = ng.nghttp2_session_mem_recv2(session, bytes.ptr, bytes.len);
        if (used < 0) return state.failure(used);
        // None of our callbacks pauses reception; nghttp2 retains incomplete frames.
        if (used != bytes.len) return error.MalformedFrame;
        // Drain SETTINGS/PING ACKs, WINDOW_UPDATE and any unblocked request DATA.
        try state.flush(session, conn, submission);
        if (state.phase == .done) {
            if (submission.* != .submitted) return error.MalformedFrame;
            return state.metadata.finish(state.len);
        }
    }
    return error.ResponseTooLarge;
}

fn header(name: []const u8, value: []const u8) ng.nghttp2_nv {
    // All names are lowercase and both slices live through the exchange.
    return .{
        .name = @constCast(name.ptr),
        .value = @constCast(value.ptr),
        .namelen = name.len,
        .valuelen = value.len,
        .flags = ng.NGHTTP2_NV_FLAG_NO_COPY_NAME | ng.NGHTTP2_NV_FLAG_NO_COPY_VALUE,
    };
}

fn newSession(state: *State) up.TransportError!*Session {
    var callbacks: ?*ng.nghttp2_session_callbacks = undefined;
    if (ng.nghttp2_session_callbacks_new(&callbacks) != 0) return error.TransportFailure;
    defer ng.nghttp2_session_callbacks_del(callbacks);
    ng.nghttp2_session_callbacks_set_on_frame_send_callback(callbacks, onSend);
    ng.nghttp2_session_callbacks_set_on_begin_frame_callback(callbacks, onBeginFrame);
    ng.nghttp2_session_callbacks_set_on_header_callback(callbacks, onHeader);
    ng.nghttp2_session_callbacks_set_on_invalid_header_callback(callbacks, onInvalidHeader);
    ng.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, onData);
    ng.nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, onFrame);

    var session: ?*Session = undefined;
    if (ng.nghttp2_session_client_new(&session, callbacks, state) != 0) return error.TransportFailure;
    return session.?;
}

fn tlsFailure(err: (tls.Connection.ReadError || tls.Connection.WriteError)) up.TransportError {
    return switch (err) {
        error.ReadFailed, error.WriteFailed, error.TlsConnectionTruncated, error.TlsConnectionFailed => error.ConnectionReset,
        else => error.TlsHandshakeFailed,
    };
}

const State = struct {
    pending: []const u8,
    out: []u8,
    len: usize = 0,
    metadata: up.DohMetadata = .{},
    phase: enum { headers, body, done } = .headers,
    sending: enum { control, data, last_data } = .control,
    frames_left: usize = 256,
    callback_error: up.TransportError = error.MalformedFrame,

    fn from(ptr: ?*anyopaque) *State {
        return @ptrCast(@alignCast(ptr.?));
    }

    fn reject(self: *State, err: up.TransportError) c_int {
        self.callback_error = err;
        return callback_failed;
    }

    fn failure(self: *const State, code: ng.nghttp2_ssize) up.TransportError {
        return switch (code) {
            callback_failed => self.callback_error,
            ng.NGHTTP2_ERR_NOMEM => error.TransportFailure,
            else => error.MalformedFrame,
        };
    }

    fn flush(self: *State, session: *Session, conn: *tls.Connection, submission: *up.Submission) up.TransportError!void {
        while (true) {
            var bytes: [*c]const u8 = undefined;
            self.sending = .control;
            const n = ng.nghttp2_session_mem_send2(session, &bytes);
            if (n < 0) return self.failure(n);
            if (n == 0) return;

            // onSend identifies the serialized frame, not delivery. A failed
            // write may have sent a prefix; neither replay nor clear that fact.
            if (self.sending != .control) submission.* = .ambiguous;
            conn.writeAll(bytes[0..@intCast(n)]) catch |err| return tlsFailure(err);
            if (self.sending == .last_data) submission.* = .submitted;
        }
    }
};

fn readRequest(
    _: ?*Session,
    _: i32,
    buf: [*c]u8,
    capacity: usize,
    flags: [*c]u32,
    _: [*c]ng.nghttp2_data_source,
    ptr: ?*anyopaque,
) callconv(.c) ng.nghttp2_ssize {
    const state = State.from(ptr);
    const n = @min(capacity, state.pending.len);
    @memcpy(buf[0..n], state.pending[0..n]);
    state.pending = state.pending[n..];
    if (state.pending.len == 0) flags.* |= ng.NGHTTP2_DATA_FLAG_EOF;
    return @intCast(n);
}

fn onSend(_: ?*Session, frame: [*c]const Frame, ptr: ?*anyopaque) callconv(.c) c_int {
    const hd = frame.*.hd;
    switch (hd.type) {
        ng.NGHTTP2_DATA => {
            State.from(ptr).sending = if (hd.flags & ng.NGHTTP2_FLAG_END_STREAM != 0) .last_data else .data;
        },
        // Some protocol violations queue a reset instead of returning an error
        // from mem_recv2. Neither frame is ever initiated by this client.
        ng.NGHTTP2_RST_STREAM, ng.NGHTTP2_GOAWAY => return callback_failed,
        else => {},
    }
    return 0;
}

fn onBeginFrame(_: ?*Session, hd: [*c]const ng.nghttp2_frame_hd, ptr: ?*anyopaque) callconv(.c) c_int {
    const state = State.from(ptr);
    if (state.frames_left == 0) return state.reject(error.ResponseTooLarge);
    state.frames_left -= 1;
    if (hd.*.stream_id != 0 and hd.*.stream_id != stream_id) return callback_failed;
    switch (hd.*.type) {
        ng.NGHTTP2_PUSH_PROMISE, ng.NGHTTP2_RST_STREAM => return callback_failed,
        // A second header block (including trailers) is not part of this response.
        ng.NGHTTP2_HEADERS => if (state.phase != .headers) return callback_failed,
        ng.NGHTTP2_DATA => if (state.phase != .body) return callback_failed,
        else => {},
    }
    return 0;
}

fn onHeader(
    _: ?*Session,
    _: [*c]const Frame,
    name: [*c]const u8,
    name_len: usize,
    value: [*c]const u8,
    value_len: usize,
    _: u8,
    ptr: ?*anyopaque,
) callconv(.c) c_int {
    const state = State.from(ptr);
    state.metadata.add(name[0..name_len], value[0..value_len]) catch |err| return state.reject(err);
    return 0;
}

// Without this callback nghttp2 can silently discard invalid regular fields.
fn onInvalidHeader(
    _: ?*Session,
    _: [*c]const Frame,
    _: [*c]const u8,
    _: usize,
    _: [*c]const u8,
    _: usize,
    _: u8,
    _: ?*anyopaque,
) callconv(.c) c_int {
    return callback_failed;
}

fn onData(_: ?*Session, _: u8, _: i32, data: [*c]const u8, len: usize, ptr: ?*anyopaque) callconv(.c) c_int {
    const state = State.from(ptr);
    if (len > state.out.len - state.len) return state.reject(error.ResponseTooLarge);
    @memcpy(state.out[state.len..][0..len], data[0..len]);
    state.len += len;
    return 0;
}

fn onFrame(_: ?*Session, frame: [*c]const Frame, ptr: ?*anyopaque) callconv(.c) c_int {
    const state = State.from(ptr);
    const hd = frame.*.hd;
    switch (hd.type) {
        ng.NGHTTP2_HEADERS => {
            if (hd.flags & ng.NGHTTP2_FLAG_END_STREAM != 0) return callback_failed;
            state.phase = .body;
        },
        ng.NGHTTP2_DATA => {
            // END_STREAM in onData can describe only a fragment of the last frame.
            if (hd.flags & ng.NGHTTP2_FLAG_END_STREAM != 0) state.phase = .done;
        },
        ng.NGHTTP2_GOAWAY => {
            if (frame.*.goaway.error_code != ng.NGHTTP2_NO_ERROR or frame.*.goaway.last_stream_id < stream_id)
                return callback_failed;
        },
        else => {},
    }
    return 0;
}
