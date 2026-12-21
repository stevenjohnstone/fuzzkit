const std = @import("std");
const Process = @import("process.zig").Process;
const runtime = @import("runtime.zig");
const Runtime = runtime.Runtime;
const Error = runtime.Error;
const Value = @import("value.zig").Value;
const RString = @import("string.zig").RString;
const build_options = @import("build_options");

var g_threaded: std.Io.Threaded = undefined;
var g_vm: ?*Process = null;
var g_rbs_diff: bool = false;
var g_last_raised: bool = false;
var g_last_raised_rbs: bool = false;

fn captureSilent(_: *Runtime, raised: Value, _: Value) Error!Value {
    return raised;
}

fn captureTrack(rt: *Runtime, raised: Value, _: Value) Error!Value {
    g_last_raised = true;
    if (raised.isHeapObject()) {
        const cls = rt.classOf(raised);
        if (rt.inheritsFrom(cls, rt.eTypeError) or rt.inheritsFrom(cls, rt.eFrozenError)) {
            g_last_raised_rbs = true;
        }
    }
    return Value.qnil;
}

export fn zruby_fuzz_init() callconv(.c) c_int {
    if (build_options.gc_backend == .mmtk) @import("gc/mmtk_ffi.zig").ensureInit();
    if (std.c.getenv("FUZZ_ZRUBY_RBS_DIFF")) |p| {
        const s = std.mem.span(p);
        if (s.len > 0 and !std.mem.eql(u8, s, "0")) g_rbs_diff = true;
    }
    g_threaded = std.Io.Threaded.init(std.heap.c_allocator, .{});
    const io = g_threaded.io();
    const vm = Process.initWithEnviron(std.heap.c_allocator, io, std.process.Environ.empty) catch return 1;
    vm.pushLibraryPath(io) catch {};
    if (std.c.getenv("ZRUBY_LIB_DIR")) |p| {
        vm.pushIncludePath(std.mem.span(p)) catch {};
    }
    if (std.c.getenv("ZRUBY_STDLIB_DIR")) |p| {
        vm.pushIncludePath(std.mem.span(p)) catch {};
    }
    g_vm = vm;
    return 0;
}

export fn zruby_fuzz_before_fork() callconv(.c) void {
    if (build_options.gc_backend == .mmtk) @import("gc/mmtk_ffi.zig").beforeFork();
}

export fn zruby_fuzz_after_fork() callconv(.c) void {
    if (build_options.gc_backend == .mmtk) @import("gc/mmtk_ffi.zig").afterFork();
    // Seed Ruby's default PRNG (MT19937) *after* __AFL_INIT() fork so Ruby's
    // post-fork PRNG re-seeding does not randomize `rand` across child runs.
    if (g_vm) |vm| {
        const scope = vm.newScope();
        defer scope.release();
        if (vm.compileMainString(std.heap.c_allocator, "srand(1)", .{})) |seed_iseq| {
            const held = scope.holdRef(seed_iseq);
            _ = vm.rescueISeq(held.get(), captureSilent, Value.qnil) catch {};
        } else |_| {}
        vm.runtime().ec().errinfo = Value.qnil;
    }
}

fn isExpectedError(err: anyerror) bool {
    const name = @errorName(err);
    const allowed = [_][]const u8{
        "RubyException",
        "OutOfMemory",
        "NotImplemented",
        "NotImplementedError",
        "TooManyArguments",
        "FrameTooLarge",
        "TooManyChildren",
        "TargetOutOfRange",
    };
    for (allowed) |ok| {
        if (std.mem.eql(u8, name, ok)) return true;
    }
    return false;
}

const SnapKind = enum {
    err_other,
    err_rbs,
    nil_val,
    bool_val,
    fixnum_val,
    sym_val,
    str_val,
    other_ok,
};

const ValueSnap = struct {
    kind: SnapKind,
    int_val: i64 = 0,
    hash_val: u64 = 0,
    len_val: usize = 0,

    fn eql(a: ValueSnap, b: ValueSnap) bool {
        return a.kind == b.kind and a.int_val == b.int_val and a.hash_val == b.hash_val and a.len_val == b.len_val;
    }
};

fn fnv1a64(bytes: []const u8) u64 {
    var h: u64 = 14695981039346656037;
    for (bytes) |b| {
        h ^= b;
        h *%= 1099511628211;
    }
    return h;
}

fn snapshotValue(v: Value) ValueSnap {
    if (v.isNil()) return .{ .kind = .nil_val };
    if (v.isTrue() or v.isFalse()) return .{ .kind = .bool_val, .int_val = if (v.isTrue()) 1 else 0 };
    if (v.isFixnum()) return .{ .kind = .fixnum_val, .int_val = v.toInt() };
    if (v.isSymbol()) return .{ .kind = .sym_val, .hash_val = @intFromEnum(v.toSymbolId()) };
    if (v.isString()) {
        const s = v.cast(RString).slice();
        return .{ .kind = .str_val, .hash_val = fnv1a64(s), .len_val = s.len };
    }
    return .{ .kind = .other_ok };
}

fn runSnap(vm: *Process, src: []const u8) ?ValueSnap {
    const scope = vm.newScope();
    defer scope.release();

    const iseq = vm.compileMainString(std.heap.c_allocator, src, .{}) catch |err| {
        vm.runtime().ec().errinfo = Value.qnil;
        if (isExpectedError(err)) return null;
        std.debug.panic("zruby_fuzz compile internal error: {s}", .{@errorName(err)});
    };

    const held_iseq = scope.holdRef(iseq);
    g_last_raised = false;
    g_last_raised_rbs = false;
    const res = vm.rescueISeq(held_iseq.get(), captureTrack, Value.qnil) catch |err| {
        vm.runtime().ec().errinfo = Value.qnil;
        if (isExpectedError(err)) return null;
        std.debug.panic("zruby_fuzz exec internal error: {s}", .{@errorName(err)});
    };
    vm.runtime().ec().errinfo = Value.qnil;
    if (g_last_raised) {
        return .{ .kind = if (g_last_raised_rbs) .err_rbs else .err_other };
    }
    return snapshotValue(res);
}

fn hasRbsAnnotation(src: []const u8) bool {
    return std.mem.indexOf(u8, src, "#:") != null or
        std.mem.indexOf(u8, src, "@rbs") != null or
        std.mem.indexOf(u8, src, "@frozen") != null or
        std.mem.indexOf(u8, src, "@final") != null;
}

fn hasNondetHint(src: []const u8) bool {
    const needles = [_][]const u8{
        "rand", "Time", "object_id", "Ractor", "Thread", "Process", "fork", "ENV", "Socket", "File", "Dir",
    };
    for (needles) |n| {
        if (std.mem.indexOf(u8, src, n) != null) return true;
    }
    return false;
}

fn isRbsCommentStart(src: []const u8, pos: usize) bool {
    if (pos >= src.len or src[pos] != '#') return false;
    if (pos + 1 < src.len and src[pos + 1] == ':') return true;
    var j = pos + 1;
    while (j < src.len and (src[j] == ' ' or src[j] == '\t')) : (j += 1) {}
    const rest = src[j..];
    return std.mem.startsWith(u8, rest, "@rbs") or
        std.mem.startsWith(u8, rest, "@frozen") or
        std.mem.startsWith(u8, rest, "@final");
}

fn stripRbsComments(src: []const u8, out: []u8) []const u8 {
    var w: usize = 0;
    var i: usize = 0;
    while (i < src.len) {
        if (src[i] == '#' and (i == 0 or src[i - 1] == '\n' or src[i - 1] == ' ' or src[i - 1] == '\t') and isRbsCommentStart(src, i)) {
            // Skip through end of line (keep the newline itself to preserve statement separation).
            while (i < src.len and src[i] != '\n') : (i += 1) {}
            continue;
        }
        out[w] = src[i];
        w += 1;
        i += 1;
    }
    return out[0..w];
}

fn runRbsDiff(vm: *Process, src: []const u8) void {
    var stripped_buf: [16384]u8 = undefined;
    const stripped = stripRbsComments(src, &stripped_buf);
    if (stripped.len == src.len) return;

    const a = runSnap(vm, src) orelse return;
    if (a.kind == .err_rbs) return; // Expected TypeError / FrozenError from RBS guard/lock

    const b = runSnap(vm, stripped) orelse return;
    if (a.eql(b)) return;
    const a_err = (a.kind == .err_other or a.kind == .err_rbs);
    const b_err = (b.kind == .err_other or b.kind == .err_rbs);
    if (a_err and b_err) return;
    if (a.kind == .other_ok and b.kind == .other_ok) return;

    // Idempotency confirmation: A == A2 && B == B2 && A != B
    // Eliminates stateful scripts ($g += 1) and nondeterminism with zero false positives.
    const a2 = runSnap(vm, src) orelse return;
    if (!a2.eql(a)) return;
    const b2 = runSnap(vm, stripped) orelse return;
    if (!b2.eql(b)) return;

    std.debug.panic(
        "INVARIANT[zruby.rbs_diff]: annotated({s}, i={d}, h=0x{x}, l={d}) != stripped({s}, i={d}, h=0x{x}, l={d})",
        .{ @tagName(a.kind), a.int_val, a.hash_val, a.len_val, @tagName(b.kind), b.int_val, b.hash_val, b.len_val },
    );
}

export fn zruby_fuzz_one(ptr: [*]const u8, len: usize, compile_only: c_int) callconv(.c) void {
    const vm = g_vm orelse return;
    if (len == 0 or len > 16384) return;
    const src = ptr[0..len];

    if (g_rbs_diff and compile_only == 0 and hasRbsAnnotation(src) and !hasNondetHint(src)) {
        runRbsDiff(vm, src);
        return;
    }

    const scope = vm.newScope();
    defer scope.release();

    const iseq = vm.compileMainString(std.heap.c_allocator, src, .{}) catch |err| {
        vm.runtime().ec().errinfo = Value.qnil;
        if (isExpectedError(err)) return;
        std.debug.panic("zruby_fuzz compile internal error: {s}", .{@errorName(err)});
    };
    if (compile_only != 0) return;

    const held_iseq = scope.holdRef(iseq);
    _ = vm.rescueISeq(held_iseq.get(), captureSilent, Value.qnil) catch |err| {
        vm.runtime().ec().errinfo = Value.qnil;
        if (isExpectedError(err)) return;
        std.debug.panic("zruby_fuzz exec internal error: {s}", .{@errorName(err)});
    };
    vm.runtime().ec().errinfo = Value.qnil;
}
