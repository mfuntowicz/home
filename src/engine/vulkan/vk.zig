//! Linux LP64 Vulkan 1.2 core ABI used by the compute backend. No SDK,
//! extensions, optional device features or link-time loader dependency.
const std = @import("std");

pub const Handle = ?*opaque {};
const Ptr = ?*const anyopaque;
const Result = i32;
pub const api_1_2 = (1 << 22) | (2 << 12);
pub const compute_stage = 0x20;
pub const compute_bind_point = 1;
pub const storage_buffer = 7;
pub const device_local = 1;
pub const host_visible = 2;
pub const host_coherent = 4;
pub const host_cached = 8;
pub const lazily_allocated = 0x10;
pub const protected_memory = 0x20;
pub const heap_device_local = 1;
pub const transfer_src = 1;
pub const transfer_dst = 2;
pub const storage_usage = 0x20;
pub const stage_compute = 0x800;
pub const stage_transfer = 0x1000;
pub const stage_host = 0x4000;
pub const shader_read = 0x20;
pub const shader_write = 0x40;
pub const transfer_read = 0x800;
pub const transfer_write = 0x1000;
pub const host_read = 0x2000;

pub const ApplicationInfo = extern struct {
    tag: u32 = 0,
    next: Ptr = null,
    application: [*:0]const u8 = "home",
    version: u32 = 0,
    engine: [*:0]const u8 = "home",
    engine_version: u32 = 0,
    api_version: u32 = api_1_2,
};
pub const InstanceInfo = extern struct {
    tag: u32 = 1,
    next: Ptr = null,
    flags: u32 = 0,
    application: *const ApplicationInfo,
    layer_count: u32 = 0,
    layers: Ptr = null,
    extension_count: u32 = 0,
    extensions: Ptr = null,
};
pub const Properties = extern struct {
    api_version: u32,
    driver_version: u32,
    vendor_id: u32,
    device_id: u32,
    device_type: u32,
    name: [256]u8,
    pipeline_cache_uuid: [16]u8,
    // Opaque VkPhysicalDeviceLimits (504) and sparse properties (20),
    // including tail padding. Dispatch uses only the required core minima.
    limits_and_sparse: [66]u64,
};
pub const QueueFamily = extern struct {
    flags: u32,
    count: u32,
    timestamp_bits: u32,
    transfer_granularity: [3]u32,
};
pub const MemoryProperties = extern struct {
    type_count: u32,
    types: [32]extern struct { flags: u32, heap: u32 },
    heap_count: u32,
    heaps: [16]extern struct { size: u64, flags: u32 },
};
pub const QueueInfo = extern struct {
    tag: u32 = 2,
    next: Ptr = null,
    flags: u32 = 0,
    family: u32,
    count: u32 = 1,
    priorities: *const f32,
};
pub const DeviceInfo = extern struct {
    tag: u32 = 3,
    next: Ptr = null,
    flags: u32 = 0,
    queue_count: u32 = 1,
    queues: *const QueueInfo,
    layer_count: u32 = 0,
    layers: Ptr = null,
    extension_count: u32 = 0,
    extensions: Ptr = null,
    features: Ptr = null,
};
pub const SubmitInfo = extern struct {
    tag: u32 = 4,
    next: Ptr = null,
    wait_count: u32 = 0,
    wait_semaphores: Ptr = null,
    wait_stages: Ptr = null,
    count: u32 = 1,
    commands: *const Handle,
    signal_count: u32 = 0,
    signal_semaphores: Ptr = null,
};
pub const AllocationInfo = extern struct {
    tag: u32 = 5,
    next: Ptr = null,
    size: u64,
    memory_type: u32,
};
pub const FenceInfo = extern struct { tag: u32 = 8, next: Ptr = null, flags: u32 = 0 };
pub const BufferInfo = extern struct {
    tag: u32 = 12,
    next: Ptr = null,
    flags: u32 = 0,
    size: u64,
    usage: u32 = storage_usage,
    sharing_mode: u32 = 0,
    family_count: u32 = 0,
    families: Ptr = null,
};
pub const MemoryRequirements = extern struct { size: u64, alignment: u64, memory_types: u32 };
pub const BufferCopy = extern struct { src_offset: u64 = 0, dst_offset: u64 = 0, size: u64 };
pub const ShaderInfo = extern struct {
    tag: u32 = 16,
    next: Ptr = null,
    flags: u32 = 0,
    size: usize,
    code: [*]const u32,
};
pub const SpecializationEntry = extern struct { id: u32 = 0, offset: u32 = 0, size: usize = 4 };
pub const Specialization = extern struct {
    count: u32 = 1,
    entries: *const SpecializationEntry,
    size: usize = 4,
    data: *const u32,
};
pub const ShaderStage = extern struct {
    tag: u32 = 18,
    next: Ptr = null,
    flags: u32 = 0,
    stage: u32 = compute_stage,
    module: Handle,
    name: [*:0]const u8 = "main",
    specialization: *const Specialization,
};
pub const PipelineInfo = extern struct {
    tag: u32 = 29,
    next: Ptr = null,
    flags: u32 = 0,
    stage: ShaderStage,
    layout: Handle,
    base: Handle = null,
    base_index: i32 = -1,
};
pub const PushRange = extern struct { stages: u32 = compute_stage, offset: u32 = 0, size: u32 };
pub const PipelineLayoutInfo = extern struct {
    tag: u32 = 30,
    next: Ptr = null,
    flags: u32 = 0,
    count: u32 = 1,
    layouts: *const Handle,
    push_count: u32 = 1,
    ranges: *const PushRange,
};
pub const Binding = extern struct {
    binding: u32,
    kind: u32 = storage_buffer,
    count: u32 = 1,
    stages: u32 = compute_stage,
    immutable_samplers: Ptr = null,
};
pub const SetLayoutInfo = extern struct {
    tag: u32 = 32,
    next: Ptr = null,
    flags: u32 = 0,
    count: u32,
    bindings: [*]const Binding,
};
pub const PoolSize = extern struct { kind: u32 = storage_buffer, count: u32 };
pub const DescriptorPoolInfo = extern struct {
    tag: u32 = 33,
    next: Ptr = null,
    flags: u32 = 0,
    max_sets: u32,
    count: u32 = 1,
    sizes: *const PoolSize,
};
pub const SetInfo = extern struct {
    tag: u32 = 34,
    next: Ptr = null,
    pool: Handle,
    count: u32,
    layouts: [*]const Handle,
};
pub const BufferRange = extern struct { buffer: Handle, offset: u64 = 0, range: u64 };
pub const Write = extern struct {
    tag: u32 = 35,
    next: Ptr = null,
    set: Handle,
    binding: u32,
    array_element: u32 = 0,
    count: u32 = 1,
    kind: u32 = storage_buffer,
    image: Ptr = null,
    buffer: *const BufferRange,
    texel: Ptr = null,
};
pub const CommandPoolInfo = extern struct {
    tag: u32 = 39,
    next: Ptr = null,
    flags: u32 = 2, // RESET_COMMAND_BUFFER_BIT
    family: u32,
};
pub const CommandInfo = extern struct {
    tag: u32 = 40,
    next: Ptr = null,
    pool: Handle,
    level: u32 = 0,
    count: u32 = 1,
};
pub const BeginInfo = extern struct {
    tag: u32 = 42,
    next: Ptr = null,
    flags: u32 = 1, // ONE_TIME_SUBMIT_BIT
    inheritance: Ptr = null,
};
pub const MemoryBarrier = extern struct {
    tag: u32 = 46,
    next: Ptr = null,
    src_access: u32 = shader_write,
    dst_access: u32 = host_read,
};

comptime {
    if (@sizeOf(usize) == 8 and (@sizeOf(Properties) != 824 or @sizeOf(MemoryProperties) != 520 or
        @sizeOf(PipelineInfo) != 96 or @sizeOf(Write) != 64 or @sizeOf(SubmitInfo) != 72 or
        @sizeOf(BufferCopy) != 24 or @sizeOf(MemoryBarrier) != 24))
        @compileError("invalid Vulkan LP64 ABI");
}

const Destroy = *const fn (Handle, Handle, Ptr) callconv(.c) void;
fn Create(comptime Info: type) type {
    return *const fn (Handle, *const Info, Ptr, *Handle) callconv(.c) Result;
}

pub const Api = struct {
    vkCreateInstance: *const fn (*const InstanceInfo, Ptr, *Handle) callconv(.c) Result,
    vkDestroyInstance: *const fn (Handle, Ptr) callconv(.c) void,
    vkEnumeratePhysicalDevices: *const fn (Handle, *u32, ?[*]Handle) callconv(.c) Result,
    vkGetPhysicalDeviceProperties: *const fn (Handle, *Properties) callconv(.c) void,
    vkGetPhysicalDeviceMemoryProperties: *const fn (Handle, *MemoryProperties) callconv(.c) void,
    vkGetPhysicalDeviceQueueFamilyProperties: *const fn (Handle, *u32, ?[*]QueueFamily) callconv(.c) void,
    vkCreateDevice: Create(DeviceInfo),
    vkDestroyDevice: *const fn (Handle, Ptr) callconv(.c) void,
    vkGetDeviceQueue: *const fn (Handle, u32, u32, *Handle) callconv(.c) void,
    vkCreateBuffer: Create(BufferInfo),
    vkDestroyBuffer: Destroy,
    vkGetBufferMemoryRequirements: *const fn (Handle, Handle, *MemoryRequirements) callconv(.c) void,
    vkAllocateMemory: Create(AllocationInfo),
    vkFreeMemory: Destroy,
    vkBindBufferMemory: *const fn (Handle, Handle, Handle, u64) callconv(.c) Result,
    vkMapMemory: *const fn (Handle, Handle, u64, u64, u32, *?*anyopaque) callconv(.c) Result,
    vkUnmapMemory: *const fn (Handle, Handle) callconv(.c) void,
    vkCreateDescriptorSetLayout: Create(SetLayoutInfo),
    vkDestroyDescriptorSetLayout: Destroy,
    vkCreatePipelineLayout: Create(PipelineLayoutInfo),
    vkDestroyPipelineLayout: Destroy,
    vkCreateShaderModule: Create(ShaderInfo),
    vkDestroyShaderModule: Destroy,
    vkCreateComputePipelines: *const fn (Handle, Handle, u32, *const PipelineInfo, Ptr, *Handle) callconv(.c) Result,
    vkDestroyPipeline: Destroy,
    vkCreateDescriptorPool: Create(DescriptorPoolInfo),
    vkDestroyDescriptorPool: Destroy,
    vkAllocateDescriptorSets: *const fn (Handle, *const SetInfo, [*]Handle) callconv(.c) Result,
    vkUpdateDescriptorSets: *const fn (Handle, u32, [*]const Write, u32, Ptr) callconv(.c) void,
    vkCreateCommandPool: Create(CommandPoolInfo),
    vkDestroyCommandPool: Destroy,
    vkAllocateCommandBuffers: *const fn (Handle, *const CommandInfo, *Handle) callconv(.c) Result,
    vkBeginCommandBuffer: *const fn (Handle, *const BeginInfo) callconv(.c) Result,
    vkEndCommandBuffer: *const fn (Handle) callconv(.c) Result,
    vkCmdBindPipeline: *const fn (Handle, u32, Handle) callconv(.c) void,
    vkCmdBindDescriptorSets: *const fn (Handle, u32, Handle, u32, u32, *const Handle, u32, Ptr) callconv(.c) void,
    vkCmdPushConstants: *const fn (Handle, Handle, u32, u32, u32, *const anyopaque) callconv(.c) void,
    vkCmdDispatch: *const fn (Handle, u32, u32, u32) callconv(.c) void,
    vkCmdCopyBuffer: *const fn (Handle, Handle, Handle, u32, *const BufferCopy) callconv(.c) void,
    vkCmdPipelineBarrier: *const fn (Handle, u32, u32, u32, u32, *const MemoryBarrier, u32, Ptr, u32, Ptr) callconv(.c) void,
    vkCreateFence: Create(FenceInfo),
    vkDestroyFence: Destroy,
    vkResetFences: *const fn (Handle, u32, *const Handle) callconv(.c) Result,
    vkWaitForFences: *const fn (Handle, u32, *const Handle, u32, u64) callconv(.c) Result,
    vkQueueSubmit: *const fn (Handle, u32, *const SubmitInfo, Handle) callconv(.c) Result,

    pub fn bind(lib: *std.DynLib) error{Unavailable}!Api {
        var api: Api = undefined;
        inline for (@typeInfo(Api).@"struct".field_names) |name| {
            @field(api, name) = lib.lookup(@TypeOf(@field(api, name)), name) orelse return error.Unavailable;
        }
        return api;
    }
};
