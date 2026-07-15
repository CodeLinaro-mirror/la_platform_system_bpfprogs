// SPDX-License-Identifier: GPL-2.0

#pragma once

#define MAX_CPUSTATS_CPUS 16

#if !defined(__BPF__)
#include <linux/types.h>
#endif

enum cpu_stat_event {
    CPU_STAT_SWITCH,
    CPU_STAT_SWITCH_x86,
    CPU_STAT_FREQ,
    CPU_STAT_FREE,
    NUM_CPU_STAT_EVENTS,
};

struct cpu_stat_event_header {
    __u32 event_type;
    __s32 cpu_id;
    __u64 timestamp_ns;
};

struct cpu_stat_task_info {
    __s32 pid;
    __s32 tgid;
    __u32 uid;
};

struct cpu_stat_switch_event {
    struct cpu_stat_event_header header;
    struct cpu_stat_task_info prev_task_info;
    __s32 next_pid;
};

struct cpu_stat_switch_event_x86 {
    struct cpu_stat_event_header header;
    struct cpu_stat_task_info prev_task_info;
    __s32 next_pid;
    __u64 cycle_count;
};

struct cpu_stat_freq_event {
    struct cpu_stat_event_header header;
    __u64 next_frequency;
};

struct cpu_stat_free_event {
    struct cpu_stat_event_header header;
    struct cpu_stat_task_info task_info;
};

#if defined(__cplusplus)
#include <stddef.h>
static_assert(offsetof(struct cpu_stat_switch_event, prev_task_info) ==
                      offsetof(struct cpu_stat_switch_event_x86, prev_task_info),
              "Struct layouts must match up to prev_task_info");
#endif
