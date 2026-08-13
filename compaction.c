/*
 * compaction eBPF program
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

#define COMPACTION_START_MAP_ENTRIES 64
#define COMPACTION_OUTPUT_MAP_ENTRIES 1

struct compaction_key {
    uint32_t dummy_id;
};

// Temp map. Key: pid, Value: start_time
DEFINE_BPF_MAP_GRO(compaction_start_map, HASH, uint32_t, uint64_t, COMPACTION_START_MAP_ENTRIES,
                   AID_SYSTEM);

// Output map. Key: compaction_key, Value: accumulator_value
DEFINE_BPF_MAP_GRO(compaction_latency_map, HASH, struct compaction_key, struct accumulator_value,
                   COMPACTION_OUTPUT_MAP_ENTRIES, AID_SYSTEM);

DEFINE_BPF_PROG("tp_btf/mm_compaction_begin", AID_ROOT, AID_SYSTEM,
                tracepoint_compaction_mm_compaction_begin)(uint64_t* args) {
    (void)args;
    uint32_t pid = (uint32_t)bpf_get_current_pid_tgid();
    SAVE_START_TIME(compaction_start_map, &pid);
    return 0;
}

DEFINE_BPF_PROG("tp_btf/mm_compaction_end", AID_ROOT, AID_SYSTEM,
                tracepoint_compaction_mm_compaction_end)(uint64_t* args) {
    (void)args;
    uint32_t pid = (uint32_t)bpf_get_current_pid_tgid();
    uint32_t bucket = GET_LATENCY_BUCKET(compaction_start_map, &pid);
    if (bucket == BPF_TELEMETRY_INVALID_BUCKET) return 0;

    struct compaction_key key = {.dummy_id = 1};
    INCREMENT_ACCUMULATOR(compaction_latency_map, &key, bucket);
    return 0;
}

LICENSE("GPL");
