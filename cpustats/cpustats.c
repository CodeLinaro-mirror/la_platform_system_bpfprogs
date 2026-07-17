// SPDX-License-Identifier: GPL-2.0

// clang-format off
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <android_bpf_defs.h>
#include "bpf_cpustats.h"
// clang-format on

#define BPF_MAP_PIN_SUBDIR "cpustats"

struct ringbuf_map {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 65536);
};

// TODO(b/515821158): These ringbufs will be dynamically populated based
// on the number of CPUs on the device in a later change.
struct ringbuf_map cpustats_ringbuf_0 SEC(".maps");
struct ringbuf_map cpustats_ringbuf_1 SEC(".maps");
struct ringbuf_map cpustats_ringbuf_2 SEC(".maps");
struct ringbuf_map cpustats_ringbuf_3 SEC(".maps");
struct ringbuf_map cpustats_ringbuf_4 SEC(".maps");
struct ringbuf_map cpustats_ringbuf_5 SEC(".maps");
struct ringbuf_map cpustats_ringbuf_6 SEC(".maps");
struct ringbuf_map cpustats_ringbuf_7 SEC(".maps");
struct ringbuf_map cpustats_ringbuf_8 SEC(".maps");
struct ringbuf_map cpustats_ringbuf_9 SEC(".maps");
struct ringbuf_map cpustats_ringbuf_10 SEC(".maps");
struct ringbuf_map cpustats_ringbuf_11 SEC(".maps");
struct ringbuf_map cpustats_ringbuf_12 SEC(".maps");
struct ringbuf_map cpustats_ringbuf_13 SEC(".maps");
struct ringbuf_map cpustats_ringbuf_14 SEC(".maps");
struct ringbuf_map cpustats_ringbuf_15 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    // cpustatsd checks to ensure that the number of online CPUs is <= MAX_CPUSTATS_CPUS.
    __uint(max_entries, MAX_CPUSTATS_CPUS);
    __type(key, int);
    __type(value, __u32);
    __array(values, struct ringbuf_map);
} cpu_stat_events_percpu SEC(".maps") = {
        .values =
                {
                        [0] = &cpustats_ringbuf_0,
                        [1] = &cpustats_ringbuf_1,
                        [2] = &cpustats_ringbuf_2,
                        [3] = &cpustats_ringbuf_3,
                        [4] = &cpustats_ringbuf_4,
                        [5] = &cpustats_ringbuf_5,
                        [6] = &cpustats_ringbuf_6,
                        [7] = &cpustats_ringbuf_7,
                        [8] = &cpustats_ringbuf_8,
                        [9] = &cpustats_ringbuf_9,
                        [10] = &cpustats_ringbuf_10,
                        [11] = &cpustats_ringbuf_11,
                        [12] = &cpustats_ringbuf_12,
                        [13] = &cpustats_ringbuf_13,
                        [14] = &cpustats_ringbuf_14,
                        [15] = &cpustats_ringbuf_15,
                },
};

DEFINE_BPF_MAP_GRW(cpustats_enabled_map, ARRAY, int, int, 1, AID_SYSTEM)

DEFINE_BPF_MAP_GRW(cpustats_ringbuf_reserve_failures_map, ARRAY, int, __u32, 1, AID_SYSTEM)

static __always_inline void record_ringbuf_reserve_failure() {
    int key = 0;
    __u32* val = bpf_cpustats_ringbuf_reserve_failures_map_lookup_elem(&key);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

#if defined(__TARGET_ARCH_x86)
DEFINE_BPF_MAP_GRW(cpustats_x86_perf_map, PERF_EVENT_ARRAY, int, int, 1024, AID_SYSTEM)
#endif

static __always_inline bool is_enabled() {
    int key = 0;
    int* enabled = bpf_cpustats_enabled_map_lookup_elem(&key);
    if (!enabled || *enabled == 0) {
        return false;
    }
    return true;
}

const int ALLOW = 1;

#define WAKEUP_WATERMARK 32768

static __always_inline void submit_to_ringbuf(void* inner_map, void* event) {
    __u64 flags = BPF_RB_NO_WAKEUP;
    if (bpf_ringbuf_query(inner_map, BPF_RB_AVAIL_DATA) > WAKEUP_WATERMARK) {
        flags = BPF_RB_FORCE_WAKEUP;
    }
    bpf_ringbuf_submit(event, flags);
}

static __always_inline void populate_task_info(struct cpu_stat_task_info* info,
                                               struct task_struct* task, bool is_free) {
    info->pid = task->pid;
    info->tgid = task->tgid;
    if (is_free) {
        info->uid = 0;
    } else {
        const struct cred* cred = task->cred;
        if (cred) {
            info->uid = cred->uid.val;
        } else {
            info->uid = 0;
        }
    }
}

#if defined(__TARGET_ARCH_arm64)
SEC("tp_btf/sched_switch")
int BPF_PROG(bpf_prog_sched_switch_arm64, __attribute__((unused)) bool preempt,
             struct task_struct* prev, struct task_struct* next) {
    __attribute__((unused)) const void* _ctx = ctx;

    if (!is_enabled()) return 0;

    int cpu_id = bpf_get_smp_processor_id();
    struct cpu_stat_switch_event* event;
    void* inner_map = bpf_map_lookup_elem(&cpu_stat_events_percpu, &cpu_id);
    if (!inner_map) return 0;

    event = bpf_ringbuf_reserve(inner_map, sizeof(*event), 0);
    if (!event) {
        record_ringbuf_reserve_failure();
        return 0;
    }
    __builtin_memset(event, 0, sizeof(*event));

    event->header.event_type = CPU_STAT_SWITCH;
    event->header.cpu_id = cpu_id;
    event->header.timestamp_ns = bpf_ktime_get_ns();

    populate_task_info(&event->prev_task_info, prev, false);
    event->next_pid = next->pid;

    submit_to_ringbuf(inner_map, event);
    return 0;
}

SEC("tp_btf/cpu_frequency")
int BPF_PROG(bpf_prog_cpu_frequency, int frequency, unsigned int cpu_id) {
    __attribute__((unused)) const void* _ctx = ctx;
    if (!is_enabled()) return 0;

    struct cpu_stat_freq_event* event;
    void* inner_map = bpf_map_lookup_elem(&cpu_stat_events_percpu, &cpu_id);
    if (!inner_map) return 0;

    event = bpf_ringbuf_reserve(inner_map, sizeof(*event), 0);
    if (!event) {
        record_ringbuf_reserve_failure();
        return 0;
    }
    __builtin_memset(event, 0, sizeof(*event));

    event->header.event_type = CPU_STAT_FREQ;
    event->header.cpu_id = cpu_id;
    event->header.timestamp_ns = bpf_ktime_get_ns();
    event->next_frequency = frequency;

    submit_to_ringbuf(inner_map, event);
    return 0;
}
#endif

#if defined(__TARGET_ARCH_x86)
SEC("tp_btf/sched_switch")
int BPF_PROG(bpf_prog_sched_switch_x86, __attribute__((unused)) bool preempt,
             struct task_struct* prev, struct task_struct* next) {
    __attribute__((unused)) const void* _ctx = ctx;

    if (!is_enabled()) return 0;

    int cpu_id = bpf_get_smp_processor_id();
    struct cpu_stat_switch_event_x86* event;
    void* inner_map = bpf_map_lookup_elem(&cpu_stat_events_percpu, &cpu_id);
    if (!inner_map) return 0;

    event = bpf_ringbuf_reserve(inner_map, sizeof(*event), 0);
    if (!event) {
        record_ringbuf_reserve_failure();
        return 0;
    }
    __builtin_memset(event, 0, sizeof(*event));

    event->header.event_type = CPU_STAT_SWITCH_x86;
    event->header.cpu_id = cpu_id;
    event->header.timestamp_ns = bpf_ktime_get_ns();

    struct bpf_perf_event_value val = {};
    if (bpf_perf_event_read_value(&cpustats_x86_perf_map, cpu_id, &val, sizeof(val)) == 0) {
        event->cycle_count = val.counter;
    } else {
        event->cycle_count = 0;
    }

    populate_task_info(&event->prev_task_info, prev, false);
    event->next_pid = next->pid;

    submit_to_ringbuf(inner_map, event);
    return 0;
}
#endif

SEC("tp_btf/sched_process_free")
int BPF_PROG(bpf_prog_sched_process_free, struct task_struct* p) {
    __attribute__((unused)) const void* _ctx = ctx;
    if (!is_enabled()) return 0;

    int cpu_id = bpf_get_smp_processor_id();
    struct cpu_stat_free_event* event;
    void* inner_map = bpf_map_lookup_elem(&cpu_stat_events_percpu, &cpu_id);
    if (!inner_map) return 0;

    event = bpf_ringbuf_reserve(inner_map, sizeof(*event), 0);
    if (!event) {
        record_ringbuf_reserve_failure();
        return 0;
    }
    __builtin_memset(event, 0, sizeof(*event));

    event->header.event_type = CPU_STAT_FREE;
    event->header.cpu_id = cpu_id;
    event->header.timestamp_ns = bpf_ktime_get_ns();

    populate_task_info(&event->task_info, p, true);

    submit_to_ringbuf(inner_map, event);
    return 0;
}

SEC("skfilter/test_inject")
int BPF_PROG(bpf_prog_test_inject) {
    __attribute__((unused)) const void* _ctx = ctx;
    if (!is_enabled()) return 0;

    int cpu_id = bpf_get_smp_processor_id();
    void* inner_map = bpf_map_lookup_elem(&cpu_stat_events_percpu, &cpu_id);
    if (!inner_map) return ALLOW;

    struct cpu_stat_switch_event* event = bpf_ringbuf_reserve(inner_map, sizeof(*event), 0);
    if (!event) {
        record_ringbuf_reserve_failure();
        return ALLOW;
    }
    __builtin_memset(event, 0, sizeof(*event));

    event->header.event_type = CPU_STAT_SWITCH;
    event->header.cpu_id = cpu_id;
    event->header.timestamp_ns = bpf_ktime_get_ns();
    event->next_pid = 1234;

    submit_to_ringbuf(inner_map, event);
    return ALLOW;
}

LICENSE("GPL");
