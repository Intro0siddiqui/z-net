//! z_dns - DNS Resolution Layer
//! Support for DoH (DNS over HTTPS), DoT (DNS over TLS), and raw UDP DNS

const std = @import("std");
const json = std.json;
const http = @import("z_http");
const socket = @import("z_socket");
const tls = @import("tls");

pub const DnsError = error{
    NoResponse,
    ParseError,
    Timeout,
    NetworkError,
    InvalidQuery,
    UnsupportedRecord,
    OutOfMemory,
};

pub const DnsRecordType = enum(u16) {
    A = 1,
    AAAA = 28,
    CNAME = 5,
    MX = 15,
    NS = 2,
    TXT = 16,
    SRV = 33,
    CAA = 257,
};

pub const DnsQuery = struct {
    name: []const u8,
    record_type: DnsRecordType,
    class: u16 = 1, // IN (Internet)
};

pub const DnsAnswer = struct {
    name: []const u8,
    record_type: DnsRecordType,
    ttl: u32,
    data: []const u8,
};

pub const DnsResponse = struct {
    id: u16,
    flags: u16,
    questions: usize,
    answers: usize,
    authority: usize,
    additional: usize,
    queries: []DnsQuery,
    answers_list: []DnsAnswer,
};

pub const DnsResolver = struct {
    allocator: std.mem.Allocator,
    io_ctx: *std.Io,
    cache: *DnsCache,
    timeout: u32 = 5000, // 5 seconds
    prefer_doh: bool = true,

    const Self = @This();

    pub fn init(allocator: std.mem.Allocator, io_ctx: *std.Io, cache: *DnsCache) Self {
        return Self{
            .allocator = allocator,
            .io_ctx = io_ctx,
            .cache = cache,
        };
    }

    pub fn resolve(self: *Self, query: DnsQuery) DnsError![]DnsAnswer {
        // Check cache first
        if (self.cache.get(query.name, query.record_type)) |cached| {
            return cached;
        }

        // Try DoH first if preferred
        var answers: []DnsAnswer = undefined;

        if (self.prefer_doh) {
            answers = self.resolveDoh(query) catch {
                // Fall back to DoT
                answers = self.resolveDot(query) catch {
                    // Fall back to UDP
                    answers = self.resolveUdp(query) catch {
                        return error.NoResponse;
                    };
                };
            };
        } else {
            // Try UDP first
            answers = self.resolveUdp(query) catch {
                // Fall back to DoH
                answers = self.resolveDoh(query) catch {
                    // Fall back to DoT
                    answers = self.resolveDot(query) catch {
                        return error.NoResponse;
                    };
                };
            };
        }

        // Cache the results
        self.cache.put(query.name, query.record_type, answers);

        return answers;
    }

    fn resolveDoh(self: *Self, query: DnsQuery) DnsError![]DnsAnswer {
        // DNS over HTTPS implementation
        const doh_server = "https://dns.cloudflare.com/dns-query";
        const dns_query = try encodeDnsQuery(query);
        _ = dns_query;

        // Create HTTP request
        var http_req = http.HttpRequest.init(self.allocator);
        defer http_req.deinit();

        const headers = try std.fmt.allocPrint(self.allocator, "Accept: application/dns-json\r\n", .{});
        defer self.allocator.free(headers);

        const response = try http_req.get(doh_server, &.{
            .headers = headers,
            .timeout = self.timeout,
        });

        const json_response = try json.parseFromSlice(std.json.Value, self.allocator, response.body, .{});
        defer json_response.deinit();

        return try parseDoHResponse(json_response.value, query, self.allocator);
    }

    fn resolveDot(self: *Self, query: DnsQuery) DnsError![]DnsAnswer {
        // DNS over TLS implementation
        const dot_servers = &[_][]const u8{
            "1.1.1.1:853", // Cloudflare
            "8.8.8.8:853", // Google
            "9.9.9.9:853", // Quad9
        };

        for (dot_servers) |server| {
            const colon_idx = std.mem.indexOf(u8, server, ":").?;
            const host = server[0..colon_idx];
            const port = std.fmt.parseInt(u16, server[colon_idx + 1 ..], 10) catch continue;

            // Create TLS socket
            var socket_conn = socket.Socket.create(self.io_ctx, .inet, .stream) catch continue;
            defer socket_conn.close(self.io_ctx);

            const addr = std.Io.net.IpAddress.parseIp4(host, port) catch continue;
            socket_conn.connect(self.io_ctx, addr) catch continue;

            // Wrap in TLS
            var tls_conn = tls.TlsConnection.init(self.allocator, host) catch continue;
            defer tls_conn.deinit();

            tls_conn.connect(socket_conn) catch continue;

            // Send DNS query over TLS
            const dns_query = try encodeDnsQuery(query);
            const sent = tls_conn.send(dns_query) catch continue;

            if (sent == dns_query.len) {
                // Receive response
                var response_buffer: [4096]u8 = undefined;
                const received = tls_conn.recv(&response_buffer) catch continue;

                if (received > 0) {
                    return try parseDnsResponse(response_buffer[0..received], query, self.allocator);
                }
            }
        }

        return error.NoResponse;
    }

    fn resolveUdp(self: *Self, query: DnsQuery) DnsError![]DnsAnswer {
        // Raw UDP DNS implementation
        const dns_servers = &[_][]const u8{
            "1.1.1.1:53", // Cloudflare
            "8.8.8.8:53", // Google
            "9.9.9.9:53", // Quad9
        };

        for (dns_servers) |server| {
            const colon_idx = std.mem.indexOf(u8, server, ":").?;
            const host = server[0..colon_idx];
            const port = std.fmt.parseInt(u16, server[colon_idx + 1 ..], 10) catch continue;

            // Create UDP socket
            var socket_conn = socket.Socket.create(self.io_ctx, .inet, .dgram) catch continue;
            defer socket_conn.close(self.io_ctx);

            const addr = std.Io.net.IpAddress.parseIp4(host, port) catch continue;
            _ = addr;

            // Send DNS query
            const dns_query = try encodeDnsQuery(query);
            const sent = socket_conn.send(self.io_ctx, dns_query) catch continue;

            if (sent == dns_query.len) {
                // Receive response
                var response_buffer: [4096]u8 = undefined;
                const received = socket_conn.recv(self.io_ctx, &response_buffer) catch continue;

                if (received > 0) {
                    return try parseDnsResponse(response_buffer[0..received], query, self.allocator);
                }
            }
        }

        return error.NoResponse;
    }
};

pub const DnsCache = struct {
    allocator: std.mem.Allocator,
    entries: std.StringArrayHashMap(CacheEntry),

    const CacheEntry = struct {
        answers: []DnsAnswer,
        expires_at: i64,
    };

    const Self = @This();

    pub fn init(allocator: std.mem.Allocator) Self {
        return Self{
            .allocator = allocator,
            .entries = std.StringArrayHashMap(CacheEntry).init(allocator),
        };
    }

    pub fn get(self: *Self, name: []const u8, record_type: DnsRecordType) ?[]DnsAnswer {
        const key = std.fmt.allocPrint(self.allocator, "{s}:{d}", .{ name, @intFromEnum(record_type) }) catch return null;
        defer self.allocator.free(key);

        if (self.entries.get(key)) |entry| {
            if (std.time.timestamp() < entry.expires_at) {
                return entry.answers;
            }
        }

        return null;
    }

    pub fn put(self: *Self, name: []const u8, record_type: DnsRecordType, answers: []DnsAnswer) !void {
        const key = try std.fmt.allocPrint(self.allocator, "{s}:{d}", .{ name, @intFromEnum(record_type) });
        defer self.allocator.free(key);

        // Calculate expiry time
        const now = std.time.timestamp();
        var max_ttl: u32 = 300; // Default 5 minutes
        for (answers) |answer| {
            max_ttl = @max(max_ttl, answer.ttl);
        }

        const expires_at = now + max_ttl;

        // Store in cache
        try self.entries.put(key, CacheEntry{
            .answers = answers,
            .expires_at = expires_at,
        });
    }

    pub fn cleanup(self: *Self) void {
        const now = std.time.timestamp();
        var keys_to_remove = std.ArrayList([]u8).init(self.allocator);
        defer keys_to_remove.deinit();

        for (self.entries.keys(), self.entries.values()) |key, entry| {
            if (now >= entry.expires_at) {
                keys_to_remove.append(key) catch continue;
            }
        }

        for (keys_to_remove.items) |key| {
            _ = self.entries.swapRemove(key);
        }
    }

    pub fn deinit(self: *Self) void {
        for (self.entries.values()) |entry| {
            self.allocator.free(entry.answers);
        }
        self.entries.deinit();
    }
};

// DNS message encoding/decoding
fn encodeDnsQuery(query: DnsQuery) ![]u8 {
    var buffer = std.ArrayList(u8).init(std.heap.page_allocator);
    defer buffer.deinit();

    // DNS header
    const id = std.crypto.random.int(u16);
    const flags = 0x0100; // Standard query, recursion desired

    buffer.appendSlice(&std.mem.toBytes(id));
    buffer.appendSlice(&std.mem.toBytes(flags));
    buffer.appendSlice(&std.mem.toBytes(@as(u16, 1))); // Questions: 1
    buffer.appendSlice(&std.mem.toBytes(@as(u16, 0))); // Answers: 0
    buffer.appendSlice(&std.mem.toBytes(@as(u16, 0))); // Authority: 0
    buffer.appendSlice(&std.mem.toBytes(@as(u16, 0))); // Additional: 0

    // Question section
    var labels = std.mem.split(u8, query.name, ".");
    while (labels.next()) |label| {
        buffer.append(@intCast(label.len));
        buffer.appendSlice(label);
    }
    buffer.append(0); // End of name

    buffer.appendSlice(&std.mem.toBytes(@intFromEnum(query.record_type)));
    buffer.appendSlice(&std.mem.toBytes(query.class));

    return buffer.toOwnedSlice();
}

fn parseDnsResponse(data: []const u8, query: DnsQuery, allocator: std.mem.Allocator) DnsError![]DnsAnswer {
    _ = query;
    if (data.len < 12) return error.ParseError;

    var offset: usize = 0;

    // Parse header
    const id = std.mem.readInt(u16, data[offset .. offset + 2], .big);
    _ = id;
    offset += 2;

    const flags = std.mem.readInt(u16, data[offset .. offset + 2], .big);
    _ = flags;
    offset += 2;

    const questions = std.mem.readInt(u16, data[offset .. offset + 2], .big);
    offset += 2;

    const answers = std.mem.readInt(u16, data[offset .. offset + 2], .big);
    offset += 2;

    // Skip to answers section
    offset += 4; // Authority + Additional

    // Skip question section
    for (0..questions) |_| {
        while (data[offset] != 0) {
            if (data[offset] & 0xC0 != 0) {
                offset += 2;
                break;
            }
            offset += data[offset] + 1;
        }
        offset += 5; // Type + Class + TTL + Length
    }

    // Parse answers
    var answer_list = std.ArrayList(DnsAnswer).empty;
    errdefer {
        for (answer_list.items) |ans| {
            allocator.free(ans.name);
        }
        answer_list.deinit(allocator);
    }

    for (0..answers) |_| {
        const name = try parseDomainName(data, &offset, allocator);
        errdefer allocator.free(name);

        if (offset + 10 > data.len) return error.MalformedDnsMessage;
        const answer_type = std.mem.readInt(u16, data[offset .. offset + 2], .big);
        offset += 2;

        const answer_class = std.mem.readInt(u16, data[offset .. offset + 2], .big);
        _ = answer_class;
        offset += 2;

        const ttl = std.mem.readInt(u32, data[offset .. offset + 4], .big);
        offset += 4;

        const data_length = std.mem.readInt(u16, data[offset .. offset + 2], .big);
        offset += 2;

        if (offset + data_length > data.len) return error.MalformedDnsMessage;
        const answer_data = data[offset .. offset + data_length];
        offset += data_length;

        const record_type = std.enums.fromInt(DnsRecordType, answer_type) orelse continue;
        try answer_list.append(allocator, DnsAnswer{
            .name = name,
            .record_type = record_type,
            .ttl = ttl,
            .data = answer_data,
        });
    }

    return answer_list.toOwnedSlice(allocator);
}

pub fn parseDoHResponse(json_response: std.json.Value, query: DnsQuery, allocator: std.mem.Allocator) DnsError![]DnsAnswer {
    _ = query;
    var answer_list = std.ArrayList(DnsAnswer).empty;
    errdefer {
        for (answer_list.items) |ans| {
            allocator.free(ans.name);
            allocator.free(ans.data);
        }
        answer_list.deinit(allocator);
    }

    if (json_response == .object) {
        if (json_response.object.get("Answer")) |answers_val| {
            if (answers_val == .array) {
                for (answers_val.array.items) |answer| {
                    if (answer == .object) {
                        const name_val = answer.object.get("name") orelse continue;
                        const data_val = answer.object.get("data") orelse continue;

                        const name_str = switch (name_val) {
                            .string => |s| s,
                            else => continue,
                        };
                        const data_str = switch (data_val) {
                            .string => |s| s,
                            else => continue,
                        };

                        const record_type: DnsRecordType = blk: {
                            if (answer.object.get("type")) |t_val| {
                                switch (t_val) {
                                    .integer => |i| break :blk (std.enums.fromInt(DnsRecordType, @as(u16, @truncate(@as(u64, @bitCast(i))))) orelse .A),
                                    .string => |s| break :blk (std.enums.fromInt(DnsRecordType, std.fmt.parseInt(u16, s, 10) catch 1) orelse .A),
                                    else => break :blk .A,
                                }
                            }
                            break :blk .A;
                        };

                        const ttl: u32 = blk: {
                            if (answer.object.get("TTL")) |ttl_val| {
                                switch (ttl_val) {
                                    .integer => |i| break :blk @as(u32, @truncate(@as(u64, @bitCast(i)))),
                                    .string => |s| break :blk std.fmt.parseInt(u32, s, 10) catch 300,
                                    else => break :blk 300,
                                }
                            }
                            break :blk 300;
                        };

                        const name = allocator.dupe(u8, name_str) catch return error.OutOfMemory;
                        errdefer allocator.free(name);

                        const data = allocator.dupe(u8, data_str) catch return error.OutOfMemory;
                        errdefer allocator.free(data);

                        answer_list.append(allocator, DnsAnswer{
                            .name = name,
                            .record_type = record_type,
                            .ttl = ttl,
                            .data = data,
                        }) catch return error.OutOfMemory;
                    }
                }
            }
        }
    }

    return answer_list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn parseDomainName(data: []const u8, offset: *usize, allocator: std.mem.Allocator) ![]const u8 {
    var labels = std.ArrayList(u8).empty;
    errdefer labels.deinit(allocator);

    var current_offset = offset.*;
    var jumped = false;
    var return_offset = offset.*;
    var jumps_left: u8 = 16;

    while (current_offset < data.len) {
        const len_byte = data[current_offset];
        if (len_byte == 0) {
            current_offset += 1;
            break;
        }
        if ((len_byte & 0xC0) == 0xC0) {
            if (current_offset + 1 >= data.len) return error.MalformedDnsMessage;
            if (jumps_left == 0) return error.MalformedDnsMessage;
            jumps_left -= 1;
            const ptr: usize = (@as(usize, len_byte & 0x3F) << 8) | @as(usize, data[current_offset + 1]);
            if (ptr >= current_offset) return error.MalformedDnsMessage;
            if (!jumped) {
                return_offset = current_offset + 2;
                jumped = true;
            }
            current_offset = ptr;
            continue;
        }
        if ((len_byte & 0xC0) != 0) return error.MalformedDnsMessage;

        const label_length: usize = len_byte;
        current_offset += 1;
        if (current_offset + label_length > data.len) return error.MalformedDnsMessage;

        if (labels.items.len > 0) try labels.append(allocator, '.');
        try labels.appendSlice(allocator, data[current_offset .. current_offset + label_length]);
        current_offset += label_length;
    }

    offset.* = if (jumped) return_offset else current_offset;
    return labels.toOwnedSlice(allocator);
}

test "parseDoHResponse memory safety and errdefer on OOM" {
    const allocator = std.testing.allocator;
    const json_str =
        \\{
        \\  "Status": 0,
        \\  "Answer": [
        \\    {"name": "example.com", "type": 1, "TTL": 300, "data": "93.184.216.34"},
        \\    {"name": "example.com", "type": 1, "TTL": 300, "data": "93.184.216.35"}
        \\  ]
        \\}
    ;

    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, json_str, .{});
    defer parsed.deinit();

    const query = DnsQuery{
        .name = "example.com",
        .record_type = .A,
    };

    // 1. Success case with testing allocator (checks for leaks)
    const answers = try parseDoHResponse(parsed.value, query, allocator);
    defer {
        for (answers) |ans| {
            allocator.free(ans.name);
            allocator.free(ans.data);
        }
        allocator.free(answers);
    }

    try std.testing.expectEqual(@as(usize, 2), answers.len);
    try std.testing.expectEqualStrings("example.com", answers[0].name);
    try std.testing.expectEqualStrings("93.184.216.34", answers[0].data);
    try std.testing.expectEqualStrings("example.com", answers[1].name);
    try std.testing.expectEqualStrings("93.184.216.35", answers[1].data);

    // 2. Induced OOM case with failing allocator to test errdefer cleanup
    var failing_alloc_instance = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 2 });
    const failing_alloc = failing_alloc_instance.allocator();
    _ = parseDoHResponse(parsed.value, query, failing_alloc) catch |err| {
        try std.testing.expectEqual(error.OutOfMemory, err);
    };
}
