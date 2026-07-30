/*
 * directReclaim eBPF program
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
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf_telemetry.h>
#include <stdint.h>

// From frameworks/base/services/core/java/com/android/server/am/psc/Constants.java
#define NATIVE_ADJ             -1000
#define SYSTEM_ADJ             -900
#define PERSISTENT_PROC_ADJ    -800
#define FOREGROUND_APP_ADJ     0
#define VISIBLE_APP_ADJ        100
#define PERCEPTIBLE_APP_ADJ    200
#define BACKUP_APP_ADJ         300
#define CACHED_APP_MIN_ADJ     900

enum process_state {
    PROCESS_STATE_UNSPECIFIED = 0,
    STATE_NATIVE = 1,             // < -900 (Native / kernel tasks)
    STATE_SYSTEM = 2,             // [-900, -800) (System server / core services)
    STATE_PERSISTENT = 3,         // [-800, 0) (Persistent processes & services)
    STATE_FOREGROUND = 4,         // [0, 100) (Top active app)
    STATE_VISIBLE = 5,            // [100, 200) (Visible activity)
    STATE_PERCEPTIBLE = 6,        // [200, 300) (Background perceptible)
    STATE_SERVICE_BACKGROUND = 7, // [300, 900) (Services, backup, home, previous)
    STATE_CACHED = 8,             // >= 900 (Cached / empty processes)
};

static inline __always_inline enum process_state get_process_state(int oom_score_adj) {
    // From frameworks/base/services/core/java/com/android/server/am/ProcessList.java
    if (oom_score_adj >= CACHED_APP_MIN_ADJ)  return STATE_CACHED;
    if (oom_score_adj >= BACKUP_APP_ADJ)      return STATE_SERVICE_BACKGROUND;
    if (oom_score_adj >= PERCEPTIBLE_APP_ADJ) return STATE_PERCEPTIBLE;
    if (oom_score_adj >= VISIBLE_APP_ADJ)     return STATE_VISIBLE;
    if (oom_score_adj >= FOREGROUND_APP_ADJ)  return STATE_FOREGROUND;
    if (oom_score_adj >= PERSISTENT_PROC_ADJ) return STATE_PERSISTENT;
    if (oom_score_adj >= SYSTEM_ADJ)          return STATE_SYSTEM;
    return STATE_NATIVE;
}

struct direct_reclaim_key {
    uint32_t process_state;
};

struct signal_struct {
    int oom_score_adj;
};

struct task_struct {
    struct signal_struct* signal;
};

#define DIRECT_RECLAIM_START_MAP_ENTRIES 128
#define DIRECT_RECLAIM_OUTPUT_MAP_ENTRIES 8

// Temp map to store start time. Key: pid (thread_id), Value: start_time_ns
DEFINE_BPF_MAP_GRO(direct_reclaim_start_map, HASH, uint32_t, uint64_t,
                   DIRECT_RECLAIM_START_MAP_ENTRIES, AID_SYSTEM);

// Output map. Key: direct_reclaim_key, Value: accumulator_value
DEFINE_BPF_MAP_GRO(direct_reclaim_latency_map, HASH, struct direct_reclaim_key,
                   struct accumulator_value, DIRECT_RECLAIM_OUTPUT_MAP_ENTRIES, AID_SYSTEM);

DEFINE_BPF_PROG("tp_btf/mm_vmscan_direct_reclaim_begin", AID_ROOT, AID_SYSTEM,
                tracepoint_vmscan_mm_vmscan_direct_reclaim_begin)(
        uint64_t* args) {
    (void)args;
    uint32_t pid = (uint32_t)bpf_get_current_pid_tgid();
    SAVE_START_TIME(direct_reclaim_start_map, &pid);
    return 0;
}

DEFINE_BPF_PROG("tp_btf/mm_vmscan_direct_reclaim_end", AID_ROOT, AID_SYSTEM,
                tracepoint_vmscan_mm_vmscan_direct_reclaim_end)(
        uint64_t* args) {
    (void)args;
    uint32_t pid = (uint32_t)bpf_get_current_pid_tgid();
    uint32_t bucket = GET_LATENCY_BUCKET(direct_reclaim_start_map, &pid);
    if (bucket == BPF_TELEMETRY_INVALID_BUCKET) return 0;

    struct task_struct* task = (struct task_struct*)bpf_get_current_task();
    int oom_score_adj = BPF_CORE_READ(task, signal, oom_score_adj);
    enum process_state state = get_process_state(oom_score_adj);

    struct direct_reclaim_key key = {.process_state = (uint32_t)state};
    INCREMENT_ACCUMULATOR(direct_reclaim_latency_map, &key, bucket);
    return 0;
}

LICENSE("GPL");
