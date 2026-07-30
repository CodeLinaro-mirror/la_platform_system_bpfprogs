/*
 * kswapdLatency eBPF program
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

#define KSWAPD_MAP_ENTRIES 16

struct kswapd_key {
    uint32_t node_id;
};

// Temp map to store start time. Key: kswapd_key, Value: start_time_ns
DEFINE_BPF_MAP_GRO(kswapd_start_map, HASH, struct kswapd_key, uint64_t, KSWAPD_MAP_ENTRIES,
                   AID_SYSTEM);

// Output map. Key: kswapd_key, Value: accumulator_value
DEFINE_BPF_MAP_GRO(kswapd_latency_map, HASH, struct kswapd_key, struct accumulator_value,
                   KSWAPD_MAP_ENTRIES, AID_SYSTEM);

DEFINE_BPF_PROG("tp_btf/mm_vmscan_kswapd_wake", AID_ROOT, AID_SYSTEM,
                tracepoint_vmscan_mm_vmscan_kswapd_wake)(uint64_t* args) {
    struct kswapd_key key = {.node_id = (uint32_t)args[0]};
    SAVE_START_TIME(kswapd_start_map, &key);
    return 0;
}

DEFINE_BPF_PROG("tp_btf/mm_vmscan_kswapd_sleep", AID_ROOT, AID_SYSTEM,
                tracepoint_vmscan_mm_vmscan_kswapd_sleep)(uint64_t* args) {
    struct kswapd_key key = {.node_id = (uint32_t)args[0]};
    uint32_t bucket = GET_LATENCY_BUCKET(kswapd_start_map, &key);
    if (bucket == BPF_TELEMETRY_INVALID_BUCKET) return 0;

    INCREMENT_ACCUMULATOR(kswapd_latency_map, &key, bucket);
    return 0;
}

LICENSE("GPL");
