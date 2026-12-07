//! comptime_safety - Compile-time memory-safety verification primitives for z-net.
//!
//! Provides zero-runtime-cost static checks enforced during Zig comptime evaluation:
//! - `assertNoPointers` / `hasPointers`: recursively rejects raw pointers, slices,
//!   optionals-of-pointers, and `std.mem.Allocator`.
//! - `assertPod` / `isPod`: verifies fixed-layout plain-old-data (`extern`/`packed`)
//!   ring and wire structs with no pointers and `@sizeOf(T) > 0`.
//! - `assertNoEscapeReturn` / `withScratch`: escape-proof scratch arena wrapper that
//!   statically rejects pointer/slice returns before `arena.reset(.retain_capacity)`.
//! - `Handle(Tag)`: nominal generational handle (`index: u32`, `generation: u32`)
//!   preventing cross-pool handle mixups at compile time.

const std = @import("std");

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
            inline for (s.fields) |field| {
                if (hasPointers(field.type)) break :blk true;
            }
            break :blk false;
        },
        .@"union" => |u| blk: {
            inline for (u.fields) |field| {
                if (hasPointers(field.type)) break :blk true;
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
                inline for (s.fields) |field| {
                    assertNoPointers(field.type);
                }
            },
            .@"union" => |u| {
                inline for (u.fields) |field| {
                    assertNoPointers(field.type);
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

/// Returns `true` if `T` is a non-zero-sized, pointer-free, fixed-layout plain-old-data
/// type suitable for shared-memory rings, wire headers, or C-ABI value structs.
pub fn isPod(comptime T: type) bool {
    if (T == std.mem.Allocator) return false;

    return switch (@typeInfo(T)) {
        .int, .float, .bool => @sizeOf(T) > 0,
        .@"enum" => @sizeOf(T) > 0,
        .array => |arr| arr.len > 0 and isPod(arr.child),
        .vector => |vec| vec.len > 0 and isPod(vec.child),
        .@"struct" => |s| blk: {
            if (s.layout != .@"extern" and s.layout != .@"packed") break :blk false;
            if (@sizeOf(T) == 0) break :blk false;
            inline for (s.fields) |field| {
                if (!isPod(field.type)) break :blk false;
            }
            break :blk true;
        },
        .@"union" => |u| blk: {
            if (u.layout != .@"extern" and u.layout != .@"packed") break :blk false;
            if (u.tag_type != null) break :blk false;
            if (@sizeOf(T) == 0) break :blk false;
            inline for (u.fields) |field| {
                if (!isPod(field.type)) break :blk false;
            }
            break :blk true;
        },
        else => false,
    };
}

/// Compile-time assertion that `T` is a plain-old-data ring/wire type:
/// fixed layout (`extern`/`packed` for aggregates), zero pointers, and `@sizeOf(T) > 0`.
pub fn assertPod(comptime T: type) void {
    comptime {
        assertNoPointers(T);
        if (!isPod(T)) {
            @compileError("comptime_safety.assertPod: type '" ++ @typeName(T) ++ "' must be a non-zero-sized fixed-layout (extern/packed) POD type with no pointers");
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

    const args_fields = args_info.@"struct".fields;
    if (fn_info.params.len != args_fields.len + 1) {
        @compileError("comptime_safety.withScratch: workFn must accept a leading std.mem.Allocator plus all tuple args");
    }

    var types: [fn_info.params.len]type = undefined;
    types[0] = std.mem.Allocator;
    inline for (args_fields, 0..) |field, i| {
        types[i + 1] = fn_info.params[i + 1].type orelse field.type;
    }
    return std.meta.Tuple(&types);
}

/// Executes `workFn(arena.allocator(), args...)` and resets `arena` (retaining capacity)
/// before returning. Statically rejects any `workFn` whose return type contains pointers,
/// slices, optionals-of-pointers, or `std.mem.Allocator`, making arena use-after-reset
/// impossible by construction.
pub fn withScratch(
    arena: *std.heap.ArenaAllocator,
    comptime workFn: anytype,
    args: anytype,
) ReturnTypeOf(workFn) {
    comptime assertNoEscapeReturn(workFn);
    defer _ = arena.reset(.retain_capacity);

    const ArgsT = @TypeOf(args);
    const args_len = @typeInfo(ArgsT).@"struct".fields.len;
    var call_args: CallArgsTuple(workFn, ArgsT) = undefined;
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

test "assertPod and isPod validate fixed-layout POD structs and reject non-POD types" {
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

    try std.testing.expect(!isPod(void));
    try std.testing.expect(!isPod(TestEmptyExtern));
    try std.testing.expect(!isPod(TestValueWithOptional));
    try std.testing.expect(!isPod(TestStructWithSlice));
    try std.testing.expect(!isPod(TestStructWithAllocator));
    try std.testing.expect(!isPod(*u8));
    try std.testing.expect(!isPod([]const u8));
}

test "assertNoEscapeReturn and withScratch execute safely and reset arena" {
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
