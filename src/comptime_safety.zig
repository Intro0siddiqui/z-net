//! comptime_safety - Compile-time memory-safety verification primitives for z-net.
//!
//! Provides zero-runtime-cost static checks enforced during Zig comptime evaluation:
//! - `assertNoPointers` / `hasPointers`: recursively rejects raw pointers, slices,
//!   optionals-of-pointers, and `std.mem.Allocator`.
//! - `assertPod` / `isPod` / `podDiagnostic`: verifies fixed-layout plain-old-data
//!   (`extern`/`packed`) ring and wire structs with no pointers and `@sizeOf(T) > 0`.
//! - `assertNoEscapeReturn` / `assertSafeScratchArgs` / `withScratch`: escape-proof
//!   scratch arena wrapper that statically rejects pointer/slice returns, mutable
//!   out-pointer or allocator/arena arguments, and re-entrant arena use before
//!   `arena.reset(.retain_capacity)`.
//! - `Handle(Tag)`: nominal generational handle (`index: u32`, `generation: u32`)
//!   preventing cross-pool handle mixups at compile time.

const std = @import("std");

const ActiveFrame = struct {
    arena: *const std.heap.ArenaAllocator,
    prev: ?*const ActiveFrame,
};

threadlocal var active_scratch_head: ?*const ActiveFrame = null;

/// Returns `true` if `T` is `std.mem.Allocator`, a pointer/slice, or transitively
/// contains any pointer, slice, optional-of-pointer, or allocator field.
pub fn hasPointers(comptime T: type) bool {
    if (T == std.mem.Allocator) return true;

    return switch (@typeInfo(T)) {
        .pointer => true,
        .optional => |opt| hasPointers(opt.child),
        .array => |arr| hasPointers(arr.child),
        .vector => |vec| hasPointers(vec.child),
        .error_union => |eu| hasPointers(eu.payload),
        .@"struct" => |s| blk: {
            inline for (s.field_types) |field_type| {
                if (hasPointers(field_type)) break :blk true;
            }
            break :blk false;
        },
        .@"union" => |u| blk: {
            inline for (u.field_types) |field_type| {
                if (hasPointers(field_type)) break :blk true;
            }
            break :blk false;
        },
        .@"opaque", .@"fn" => true,
        else => false,
    };
}

/// Compile-time assertion that `T` contains no raw pointers, slices,
/// optionals-of-pointers, or `std.mem.Allocator` anywhere in its type graph.
pub fn assertNoPointers(comptime T: type) void {
    comptime {
        if (T == std.mem.Allocator) {
            @compileError("comptime_safety.assertNoPointers: std.mem.Allocator is not allowed");
        }

        switch (@typeInfo(T)) {
            .pointer => {
                @compileError("comptime_safety.assertNoPointers: pointer/slice type '" ++ @typeName(T) ++ "' is not allowed");
            },
            .optional => |opt| assertNoPointers(opt.child),
            .array => |arr| assertNoPointers(arr.child),
            .vector => |vec| assertNoPointers(vec.child),
            .error_union => |eu| assertNoPointers(eu.payload),
            .@"struct" => |s| {
                for (s.field_types) |field_type| {
                    assertNoPointers(field_type);
                }
            },
            .@"union" => |u| {
                for (u.field_types) |field_type| {
                    assertNoPointers(field_type);
                }
            },
            .@"opaque" => {
                @compileError("comptime_safety.assertNoPointers: opaque type '" ++ @typeName(T) ++ "' is not allowed");
            },
            .@"fn" => {
                @compileError("comptime_safety.assertNoPointers: function type '" ++ @typeName(T) ++ "' is not allowed");
            },
            else => {},
        }
    }
}

/// Returns a human-readable diagnostic explaining why `T` is not a valid POD type,
/// or `null` if `T` is a valid non-zero-sized, pointer-free, fixed-layout POD type.
/// Switches on `@typeInfo(T)` before calling `@sizeOf(T)` so comptime-only and
/// unsized types return cleanly without triggering a compile error.
pub fn podDiagnostic(comptime T: type) ?[]const u8 {
    if (T == std.mem.Allocator) return "std.mem.Allocator is not POD";

    return switch (@typeInfo(T)) {
        .int, .float, .bool => if (@sizeOf(T) == 0) "zero-sized primitive type is not POD" else null,
        .@"enum" => if (@sizeOf(T) == 0) "zero-sized enum type is not POD" else null,
        .array => |arr| if (arr.len == 0) "zero-length array is not POD" else podDiagnostic(arr.child),
        .vector => |vec| if (vec.len == 0) "zero-length vector is not POD" else podDiagnostic(vec.child),
        .@"struct" => |s| blk: {
            if (s.layout != .@"extern" and s.layout != .@"packed") {
                break :blk "struct must have extern or packed layout";
            }
            if (@sizeOf(T) == 0) break :blk "zero-sized struct is not POD";
            inline for (s.field_types) |field_type| {
                if (podDiagnostic(field_type)) |reason| break :blk reason;
            }
            break :blk null;
        },
        .@"union" => |u| blk: {
            if (u.layout != .@"extern" and u.layout != .@"packed") {
                break :blk "union must have extern or packed layout";
            }
            if (u.tag_type != null) break :blk "tagged union is not POD";
            if (@sizeOf(T) == 0) break :blk "zero-sized union is not POD";
            inline for (u.field_types) |field_type| {
                if (podDiagnostic(field_type)) |reason| break :blk reason;
            }
            break :blk null;
        },
        else => "type is not a fixed-layout POD type",
    };
}

/// Returns `true` if `T` is a non-zero-sized, pointer-free, fixed-layout plain-old-data
/// type suitable for shared-memory rings, wire headers, or C-ABI value structs.
pub fn isPod(comptime T: type) bool {
    return podDiagnostic(T) == null;
}

/// Compile-time assertion that `T` is a plain-old-data ring/wire type:
/// fixed layout (`extern`/`packed` for aggregates), zero pointers, and `@sizeOf(T) > 0`.
pub fn assertPod(comptime T: type) void {
    comptime {
        assertNoPointers(T);
        if (podDiagnostic(T)) |reason| {
            @compileError("comptime_safety.assertPod: type '" ++ @typeName(T) ++ "' is not POD (" ++ reason ++ ")");
        }
    }
}

/// Returns `true` if `T` is safe to pass as an argument into `withScratch`.
/// Recursively inspects `.pointer` child types so mutable out-pointers,
/// `std.mem.Allocator` / `std.heap.ArenaAllocator` handles, opaque handles,
/// and `*const`/`[]const` wrappers containing them are all rejected.
fn isSafeScratchArgInner(comptime T: type, comptime visited: []const type) bool {
    return comptime blk: {
        for (visited) |V| {
            if (V == T) break :blk true;
        }
        if (T == std.mem.Allocator or T == std.heap.ArenaAllocator) break :blk false;

        const next_arr = next_blk: {
            var buf: [visited.len + 1]type = undefined;
            for (visited, 0..) |V, i| {
                buf[i] = V;
            }
            buf[visited.len] = T;
            break :next_blk buf;
        };
        const next_visited: []const type = &next_arr;

        break :blk switch (@typeInfo(T)) {
            .pointer => |p| p.attrs.@"const" and isSafeScratchArgInner(p.child, next_visited),
            .optional => |opt| isSafeScratchArgInner(opt.child, next_visited),
            .array => |arr| isSafeScratchArgInner(arr.child, next_visited),
            .vector => |vec| isSafeScratchArgInner(vec.child, next_visited),
            .error_union => |eu| isSafeScratchArgInner(eu.payload, next_visited),
            .@"struct" => |s| struct_blk: {
                for (s.field_types) |field_type| {
                    if (!isSafeScratchArgInner(field_type, next_visited)) break :struct_blk false;
                }
                break :struct_blk true;
            },
            .@"union" => |u| union_blk: {
                for (u.field_types) |field_type| {
                    if (!isSafeScratchArgInner(field_type, next_visited)) break :union_blk false;
                }
                break :union_blk true;
            },
            .@"opaque" => false,
            else => true,
        };
    };
}

pub fn isSafeScratchArg(comptime T: type) bool {
    return isSafeScratchArgInner(T, &.{});
}

/// Compile-time assertion that every element of tuple `ArgsT` is safe to pass
/// to `withScratch` (no mutable out-pointers, allocator/arena handles, or
/// `*const`/`[]const` wrappers containing them).
pub fn assertSafeScratchArgs(comptime ArgsT: type) void {
    comptime {
        const info = @typeInfo(ArgsT);
        if (info != .@"struct" or !info.@"struct".is_tuple) {
            @compileError("comptime_safety.assertSafeScratchArgs: args must be a tuple, got '" ++ @typeName(ArgsT) ++ "'");
        }
        for (info.@"struct".field_types) |field_type| {
            if (!isSafeScratchArg(field_type)) {
                @compileError("comptime_safety.assertSafeScratchArgs: scratch arg type '" ++ @typeName(field_type) ++ "' may allow mutable out-pointer or allocator/arena escape");
            }
        }
    }
}

fn getFnInfo(comptime Fn: anytype) std.builtin.Type.Fn {
    const FnT = if (@TypeOf(Fn) == type) Fn else @TypeOf(Fn);
    return switch (@typeInfo(FnT)) {
        .@"fn" => |f| f,
        .pointer => |p| switch (@typeInfo(p.child)) {
            .@"fn" => |f| f,
            else => @compileError("comptime_safety: expected function or function pointer, got '" ++ @typeName(FnT) ++ "'"),
        },
        else => @compileError("comptime_safety: expected function or function pointer, got '" ++ @typeName(FnT) ++ "'"),
    };
}

/// Extracts the concrete return type of a function, function pointer, or function type.
pub fn ReturnTypeOf(comptime Fn: anytype) type {
    const fn_info = getFnInfo(Fn);
    return fn_info.return_type orelse @compileError("comptime_safety: function has unresolved generic return type");
}

/// Returns `true` if `Fn`'s return type (unwrapping error unions) contains no pointers or slices.
pub fn hasNoEscapeReturn(comptime Fn: anytype) bool {
    return !hasPointers(ReturnTypeOf(Fn));
}

/// Compile-time assertion that `Fn`'s return type cannot escape pointers, slices,
/// optionals-of-pointers, or allocators from a temporary arena.
pub fn assertNoEscapeReturn(comptime Fn: anytype) void {
    comptime {
        assertNoPointers(ReturnTypeOf(Fn));
    }
}

fn CallArgsTuple(comptime Fn: anytype, comptime ArgsT: type) type {
    const fn_info = getFnInfo(Fn);
    const args_info = @typeInfo(ArgsT);
    if (args_info != .@"struct" or !args_info.@"struct".is_tuple) {
        @compileError("comptime_safety.withScratch: args must be a tuple, got '" ++ @typeName(ArgsT) ++ "'");
    }

    const args_fields = args_info.@"struct".field_types;
    if (fn_info.param_types.len != args_fields.len + 1) {
        @compileError("comptime_safety.withScratch: workFn must accept a leading std.mem.Allocator plus all tuple args");
    }

    var types: [fn_info.param_types.len]type = undefined;
    types[0] = std.mem.Allocator;
    inline for (args_fields, 0..) |field_type, i| {
        types[i + 1] = fn_info.param_types[i + 1] orelse field_type;
    }
    return @Tuple(&types);
}

/// Executes `workFn(arena.allocator(), args...)` and resets `arena` (retaining capacity)
/// before returning. Statically rejects any `workFn` whose return type contains pointers,
/// slices, optionals-of-pointers, or `std.mem.Allocator`, rejects unsafe scratch arguments
/// (mutable out-pointers, allocator/arena handles, and `*const`/`[]const` wrappers containing
/// them), and guards against re-entrant use of the same `ArenaAllocator` on the current thread.
pub fn withScratch(
    arena: *std.heap.ArenaAllocator,
    comptime workFn: anytype,
    args: anytype,
) ReturnTypeOf(workFn) {
    comptime assertNoEscapeReturn(workFn);
    const ArgsT = @TypeOf(args);
    comptime assertSafeScratchArgs(ArgsT);

    const CallArgsT = CallArgsTuple(workFn, ArgsT);
    comptime {
        const call_fields = @typeInfo(CallArgsT).@"struct".field_types;
        for (call_fields[1..]) |field_type| {
            if (!isSafeScratchArg(field_type)) {
                @compileError("comptime_safety.withScratch: workFn parameter type '" ++ @typeName(field_type) ++ "' may allow mutable out-pointer or allocator/arena escape");
            }
        }
    }

    var cursor = active_scratch_head;
    while (cursor) |frame| : (cursor = frame.prev) {
        if (frame.arena == arena) {
            @panic("comptime_safety.withScratch: re-entrant use of the same ArenaAllocator");
        }
    }
    const frame = ActiveFrame{
        .arena = arena,
        .prev = active_scratch_head,
    };
    active_scratch_head = &frame;
    defer {
        active_scratch_head = frame.prev;
        _ = arena.reset(.retain_capacity);
    }

    const args_len = @typeInfo(ArgsT).@"struct".field_types.len;
    var call_args: CallArgsT = undefined;
    call_args[0] = arena.allocator();
    inline for (0..args_len) |i| {
        call_args[i + 1] = args[i];
    }
    return @call(.auto, workFn, call_args);
}

/// Nominal generational handle preventing cross-pool mixups at compile time.
/// Two handles with different `Tag` types are distinct Zig types despite identical layout.
pub fn Handle(comptime Tag: type) type {
    return extern struct {
        index: u32,
        generation: u32,

        pub const TagType = Tag;
        const Self = @This();

        pub const invalid: Self = .{
            .index = std.math.maxInt(u32),
            .generation = 0,
        };

        pub fn init(index: u32, generation: u32) Self {
            return .{
                .index = index,
                .generation = generation,
            };
        }

        pub fn isValid(self: Self) bool {
            return self.index != invalid.index or self.generation != invalid.generation;
        }

        pub fn eql(self: Self, other: Self) bool {
            return self.index == other.index and self.generation == other.generation;
        }
    };
}

// ============================================================================
// Unit Tests
// ============================================================================

const TestPodHeader = extern struct {
    magic: u32,
    version: u16,
    flags: u16,
    payload_len: u64,
    checksum: [4]u32,
};

const TestPackedFlags = packed struct(u32) {
    fin: bool,
    rsv: u3,
    opcode: u4,
    reserved: u24,
};

const TestValueWithOptional = struct {
    port: u16,
    timeout_ms: ?u32,
};

const TestStructWithSlice = struct {
    id: u64,
    slice: []const u8,
};

const TestStructWithOptionalPtr = struct {
    id: u64,
    ptr: ?*u8,
};

const TestStructWithAllocator = struct {
    alloc: std.mem.Allocator,
    count: usize,
};

const TestStructWithArena = struct {
    arena: std.heap.ArenaAllocator,
};

const TestConstWrapperWithMutPtr = struct {
    out: *[]const u8,
};

const TestEmptyExtern = extern struct {};

const ConnPoolTag = struct {};
const StreamPoolTag = struct {};

fn scratchSumBytes(alloc: std.mem.Allocator, input: []const u8, multiplier: u64) !u64 {
    const tmp = try alloc.dupe(u8, input);
    var total: u64 = 0;
    for (tmp) |b| {
        total += @as(u64, b) * multiplier;
    }
    return total;
}

fn scratchZeroArgs(alloc: std.mem.Allocator) !u32 {
    const buf = try alloc.alloc(u8, 32);
    @memset(buf, 1);
    var sum: u32 = 0;
    for (buf) |b| sum += b;
    return sum;
}

const TestSelfRefConstNode = struct {
    value: u64,
    next: ?*const TestSelfRefConstNode,
};

const TestSelfRefWithMutField = struct {
    next: ?*const TestSelfRefWithMutField,
    out: *u8,
};

fn scratchObserveActive(alloc: std.mem.Allocator) !bool {
    _ = try alloc.alloc(u8, 8);
    return active_scratch_head != null;
}

fn escapingSliceFn(_: std.mem.Allocator) []const u8 {
    return "leaked";
}

fn escapingErrSliceFn(_: std.mem.Allocator) ![]u8 {
    return error.OutOfMemory;
}

test "assertNoPointers and hasPointers accept value types and reject pointers/allocators" {
    comptime {
        assertNoPointers(u64);
        assertNoPointers(f64);
        assertNoPointers(bool);
        assertNoPointers(?u32);
        assertNoPointers([16]u8);
        assertNoPointers(@Vector(4, u32));
        assertNoPointers(TestPodHeader);
        assertNoPointers(TestPackedFlags);
        assertNoPointers(TestValueWithOptional);
        assertNoPointers(anyerror!u64);
    }

    try std.testing.expect(!hasPointers(TestPodHeader));
    try std.testing.expect(!hasPointers(TestValueWithOptional));
    try std.testing.expect(!hasPointers(anyerror!TestPodHeader));

    try std.testing.expect(hasPointers(*u8));
    try std.testing.expect(hasPointers([*]u8));
    try std.testing.expect(hasPointers([]const u8));
    try std.testing.expect(hasPointers(?*u8));
    try std.testing.expect(hasPointers(?[]const u8));
    try std.testing.expect(hasPointers([2]*u8));
    try std.testing.expect(hasPointers(std.mem.Allocator));
    try std.testing.expect(hasPointers(TestStructWithSlice));
    try std.testing.expect(hasPointers(TestStructWithOptionalPtr));
    try std.testing.expect(hasPointers(TestStructWithAllocator));
    try std.testing.expect(hasPointers(anyerror![]u8));
}

test "assertPod, isPod, and podDiagnostic handle POD, non-POD, comptime-only, and unsized types" {
    comptime {
        assertPod(u64);
        assertPod(TestPodHeader);
        assertPod(TestPackedFlags);
        assertPod(std.atomic.Value(u64));
        assertPod(Handle(ConnPoolTag));
    }

    try std.testing.expect(isPod(TestPodHeader));
    try std.testing.expect(isPod(TestPackedFlags));
    try std.testing.expect(isPod(Handle(ConnPoolTag)));
    try std.testing.expect(podDiagnostic(TestPodHeader) == null);

    try std.testing.expect(!isPod(void));
    try std.testing.expect(!isPod(TestEmptyExtern));
    try std.testing.expect(!isPod(TestValueWithOptional));
    try std.testing.expect(!isPod(TestStructWithSlice));
    try std.testing.expect(!isPod(TestStructWithAllocator));
    try std.testing.expect(!isPod(*u8));
    try std.testing.expect(!isPod([]const u8));

    // Comptime-only and unsized types must return false / diagnostic cleanly without @sizeOf compile error.
    try std.testing.expect(!isPod(comptime_int));
    try std.testing.expect(!isPod(comptime_float));
    try std.testing.expect(!isPod(type));
    try std.testing.expect(!isPod(anyopaque));
    try std.testing.expect(!isPod(noreturn));
    try std.testing.expect(podDiagnostic(comptime_int) != null);
    try std.testing.expect(podDiagnostic(type) != null);
    try std.testing.expect(podDiagnostic(anyopaque) != null);
}

test "isSafeScratchArg and assertSafeScratchArgs reject mutable out-pointers, allocators, and const wrappers containing them" {
    comptime {
        assertSafeScratchArgs(struct { []const u8, u64 });
        assertSafeScratchArgs(struct { *const TestPodHeader, ?[]const u8 });
        assertSafeScratchArgs(struct { []const TestStructWithSlice });
    }

    // Safe immutable inputs
    try std.testing.expect(isSafeScratchArg(u64));
    try std.testing.expect(isSafeScratchArg([]const u8));
    try std.testing.expect(isSafeScratchArg(*const [4]u8));
    try std.testing.expect(isSafeScratchArg(*const TestPodHeader));
    try std.testing.expect(isSafeScratchArg(TestStructWithSlice));
    try std.testing.expect(isSafeScratchArg([]const TestStructWithSlice));

    // Direct mutable pointers and allocator/arena handles
    try std.testing.expect(!isSafeScratchArg(*u8));
    try std.testing.expect(!isSafeScratchArg([]u8));
    try std.testing.expect(!isSafeScratchArg(?*u8));
    try std.testing.expect(!isSafeScratchArg(std.mem.Allocator));
    try std.testing.expect(!isSafeScratchArg(std.heap.ArenaAllocator));
    try std.testing.expect(!isSafeScratchArg(TestStructWithAllocator));
    try std.testing.expect(!isSafeScratchArg(TestStructWithArena));

    // Const pointers/slices wrapping mutable pointers or allocator/arena handles
    try std.testing.expect(!isSafeScratchArg(*const *u8));
    try std.testing.expect(!isSafeScratchArg([]const *u8));
    try std.testing.expect(!isSafeScratchArg(*const []u8));
    try std.testing.expect(!isSafeScratchArg(*const std.mem.Allocator));
    try std.testing.expect(!isSafeScratchArg(*const std.heap.ArenaAllocator));
    try std.testing.expect(!isSafeScratchArg(*const TestConstWrapperWithMutPtr));
    try std.testing.expect(!isSafeScratchArg([]const TestStructWithOptionalPtr));
    try std.testing.expect(!isSafeScratchArg(*const anyopaque));

    // Self-referential structs via const pointers must terminate without infinite comptime recursion
    try std.testing.expect(isSafeScratchArg(TestSelfRefConstNode));
    try std.testing.expect(isSafeScratchArg(*const TestSelfRefConstNode));
    try std.testing.expect(!isSafeScratchArg(TestSelfRefWithMutField));
}

test "assertNoEscapeReturn and withScratch execute safely, track active_scratch_head, and reset arena" {
    comptime {
        assertNoEscapeReturn(scratchSumBytes);
        assertNoEscapeReturn(scratchZeroArgs);
    }

    try std.testing.expect(hasNoEscapeReturn(scratchSumBytes));
    try std.testing.expect(hasNoEscapeReturn(scratchZeroArgs));
    try std.testing.expect(!hasNoEscapeReturn(escapingSliceFn));
    try std.testing.expect(!hasNoEscapeReturn(escapingErrSliceFn));

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    try std.testing.expect(active_scratch_head == null);
    const was_active = try withScratch(&arena, scratchObserveActive, .{});
    try std.testing.expect(was_active);
    try std.testing.expect(active_scratch_head == null);

    const sum = try withScratch(&arena, scratchSumBytes, .{ "ABC", 2 });
    try std.testing.expectEqual(@as(u64, (65 + 66 + 67) * 2), sum);

    const zero_arg_sum = try withScratch(&arena, scratchZeroArgs, .{});
    try std.testing.expectEqual(@as(u32, 32), zero_arg_sum);
}

test "Handle enforces nominal typing and generational equality" {
    const ConnHandle = Handle(ConnPoolTag);
    const StreamHandle = Handle(StreamPoolTag);

    try std.testing.expect(ConnHandle != StreamHandle);
    try std.testing.expectEqual(@as(usize, 8), @sizeOf(ConnHandle));

    const h1 = ConnHandle.init(3, 1);
    const h2 = ConnHandle.init(3, 1);
    const h3 = ConnHandle.init(3, 2);

    try std.testing.expect(h1.isValid());
    try std.testing.expect(!ConnHandle.invalid.isValid());
    try std.testing.expect(h1.eql(h2));
    try std.testing.expect(!h1.eql(h3));
}
