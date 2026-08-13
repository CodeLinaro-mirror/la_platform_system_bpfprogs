/*
 * cmaAllocation eBPF program
 *
 * Copyright (C) 2026 Google
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License version
 * 2 as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 */

#include <android_bpf_defs.h>
#include <bpf/bpf_helpers.h>
#include <bpf_telemetry.h>
#include <stdint.h>

#define CMA_MAX_NAME 64
#define CMA_START_MAP_ENTRIES 64
#define CMA_OUTPUT_MAP_ENTRIES 16

struct cma_key {
    char area_name[CMA_MAX_NAME];
};

// Temp map to store start time. Key: pid, Value: start_time_ns
DEFINE_BPF_MAP_GRO(cma_alloc_start_map, HASH, uint32_t, uint64_t, CMA_START_MAP_ENTRIES,
                   AID_SYSTEM);

// Output map. Key: cma_key, Value: accumulator_value
DEFINE_BPF_MAP_GRO(cma_alloc_latency_map, HASH, struct cma_key, struct accumulator_value,
                   CMA_OUTPUT_MAP_ENTRIES, AID_SYSTEM);

DEFINE_BPF_PROG("tp_btf/cma_alloc_start", AID_ROOT, AID_SYSTEM,
                tracepoint_cma_cma_alloc_start)(uint64_t* args) {
    (void)args;
    uint32_t pid = (uint32_t)bpf_get_current_pid_tgid();
    SAVE_START_TIME(cma_alloc_start_map, &pid);
    return 0;
}

DEFINE_BPF_PROG("tp_btf/cma_alloc_finish", AID_ROOT, AID_SYSTEM,
                tracepoint_cma_cma_alloc_finish)(uint64_t* args) {
    uint32_t pid = (uint32_t)bpf_get_current_pid_tgid();
    uint32_t bucket = GET_LATENCY_BUCKET(cma_alloc_start_map, &pid);
    if (bucket == BPF_TELEMETRY_INVALID_BUCKET) return 0;

    struct cma_key key = {};
    bpf_probe_read_kernel_str(&key.area_name, sizeof(key.area_name), (const char*)args[0]);

    INCREMENT_ACCUMULATOR(cma_alloc_latency_map, &key, bucket);
    return 0;
}

LICENSE("GPL");
