/*
 * wattson eBPF program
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
#include <errno.h>

#ifdef USE_VMLINUX
#include <vmlinux.h>
#endif

#include <bpf_wattson.h>

#ifndef UINT32_MAX
#define UINT32_MAX 0xFFFFFFFFU
#endif

#define READ_ONCE(x) (*(volatile typeof(x) *)&(x))
#define WRITE_ONCE(x, val) (*(volatile typeof(x) *)&(x) = (val))
#define PACKED_FREQ_AND_IDX(freq, idx) (((u64)(idx) & UINT32_MAX) << 32 | (freq & UINT32_MAX))
#define GET_FREQ_FROM_PACKED(freq_idx) (freq_idx & UINT32_MAX)
#define GET_IDX_FROM_PACKED(freq_idx) ((freq_idx >> 32) & UINT32_MAX)

static inline int contains_dsu(const char* s1, int len) {
#pragma clang loop unroll(full)
    for (int i = 0; i < 30; i++) {
        if (i >= len - 2) break;
        if (s1[i] == '\0') break;
        if (s1[i] == 'd' && s1[i+1] == 's' && s1[i+2] == 'u') {
            return i;
        }
    }
    return -1;
}

struct wattson_rodata_lut {
    u32 active_curves[TOTAL_LUT_ENTRIES];
    u32 idle_curves[TOTAL_LUT_ENTRIES];
    int32_t policy_dep_map[MAX_POLICIES];
    u32 num_freqs[MAX_POLICY_IDS];
    u32 freqs_khz[MAX_POLICY_IDS][MAX_FREQS_PER_POLICY];
    u32 precomputed_base[MAX_POLICIES][MAX_FREQS_PER_POLICY];
    u32 num_cpus_in_system;
};

struct cpu_state {
    struct bpf_spin_lock lock;
    u32 current_power_rate_uw;
    u32 current_tgid;
    u64 current_starttime;
    u32 last_non_idle_tgid;
    u64 last_non_idle_starttime;
    u16 current_lut_idx;
    u8 idle_state;
    u8 switch_count;
    u64 idle_transition_duration_ns;
    u64 idle_transition_energy_uw_ns;
    u64 last_update_ts;
    u64 pending_energy_uw_ns;
    u64 pending_duration_ns;
} __attribute__((aligned(64)));

struct policy_snapshot {
    u32 freq_idx;
    u32 fmin_freq;
    u32 active_cpus_mask;
};

struct global_soc_snapshot {
    u32 dsu_freq_idx;
    u8 cpu_to_policy[MAX_CPUS];
    struct policy_snapshot policies[MAX_POLICIES];
};

struct cache_entry {
    u32 tgid;
    u64 energy;
    u64 duration;
    u64 start_time;
};

struct processes_cache {
    struct cache_entry swapper;
    struct cache_entry entries[MAX_PROCESSES_CACHE];
    u32 idx;
};

volatile const struct wattson_rodata_lut gWattsonLut = {
        .active_curves = {[0] = 0xDEADBEEF}};  // Populated by BpfLoader

DEFINE_BPF_MAP_GRW(processes_cache_map, PERCPU_ARRAY, uint32_t, struct processes_cache, 1,
        AID_SYSTEM)
DEFINE_BPF_MAP_GRW(global_soc_map, ARRAY, uint32_t, struct global_soc_state, 1, AID_SYSTEM)
DEFINE_BPF_MAP_GRW(cpu_state_map, ARRAY, uint32_t, struct cpu_state, MAX_CPUS, AID_SYSTEM)
DEFINE_BPF_MAP_GRW(process_attribution_map, LRU_PERCPU_HASH, struct process_key, struct process_attribution,
                   MAX_PROCESSES_TRACKED, AID_SYSTEM)

static inline __always_inline void update_local_cpu_state(struct cpu_state* target_cpu, u64 now) {
    u64 last = target_cpu->last_update_ts;
    if (now <= last) {
        // CPU advanced past 'now' and already billed this window
        return;
    }
    u64 delta = now - last;
    u64 energy_slice = delta * target_cpu->current_power_rate_uw;

    if (target_cpu->idle_state == WATTSON_STATE_ACTIVE && target_cpu->current_tgid == 0) {
        target_cpu->idle_transition_energy_uw_ns += energy_slice;
        target_cpu->idle_transition_duration_ns += delta;
    } else {
        target_cpu->pending_energy_uw_ns += energy_slice;
        if (target_cpu->idle_state == WATTSON_STATE_ACTIVE || target_cpu->current_tgid == 0)
            target_cpu->pending_duration_ns += delta;
    }

    target_cpu->last_update_ts = now;
}

static inline __always_inline void bill_process_heavy(u32 tgid, u64 start_time, u64 energy, u64 duration) {
    struct process_key key = {.tgid = tgid, .start_time = start_time};
    struct process_attribution* total = bpf_process_attribution_map_lookup_elem(&key);
    if (total) {
        total->duration += duration;
        total->energy += energy;
    } else {
        struct process_attribution val = {.duration = duration, .energy = energy};
        long ret = bpf_process_attribution_map_update_elem(&key, &val, BPF_NOEXIST);
        if (ret != 0) {
            total = bpf_process_attribution_map_lookup_elem(&key);
            if (total) {
                total->duration += duration;
                total->energy += energy;
            }
        }
    }
}

__attribute__((noinline)) int bill_process(u32 tgid, u64 start_time, u64 energy, u64 duration) {
    if (energy == 0 && duration == 0) return 0;

    u32 zero = 0;
    struct processes_cache* cache = bpf_processes_cache_map_lookup_elem(&zero);
    if (!cache) {
        bill_process_heavy(tgid, start_time, energy, duration);
        return 0;
    }

    if (tgid == 0) {
        cache->swapper.energy += energy;
        cache->swapper.duration += duration;
        cache->swapper.tgid = 0;
        cache->swapper.start_time = 0;

        // Flush swapper values to map after 1s, since it will never be evicted
        if (cache->swapper.duration >= 1000000000ULL) {
            bill_process_heavy(0, 0, cache->swapper.energy, cache->swapper.duration);
            cache->swapper.energy = 0;
            cache->swapper.duration = 0;
        }
        return 0;
    }

#pragma clang loop unroll(full)
    for (int i = 0; i < MAX_PROCESSES_CACHE; i++) {
        if (cache->entries[i].tgid == tgid && cache->entries[i].start_time == start_time) {
            cache->entries[i].energy += energy;
            cache->entries[i].duration += duration;
            return 0;
        }
    }

    // Evict oldest entry
    u32 evict_idx = cache->idx & PROCESSES_CACHE_MASK;
    struct cache_entry* evict = &(cache->entries[evict_idx]);
    u32 evict_tgid = evict->tgid;
    u64 evict_start_time = evict->start_time;
    u64 evict_energy = evict->energy;
    u64 evict_duration = evict->duration;
    cache->idx++;

    // Store newest entry
    evict->tgid = tgid;
    evict->start_time = start_time;
    evict->energy = energy;
    evict->duration = duration;

    // Flush evicted to map
    if (evict_energy > 0 || evict_duration > 0)
        bill_process_heavy(evict_tgid, evict_start_time, evict_energy, evict_duration);
    return 0;
}

static inline __always_inline u32 get_freq_idx_fast(u32 policy, u32 freq) {
    if (policy >= MAX_POLICY_IDS) return 0;

    u32 max = gWattsonLut.num_freqs[policy];
    if (max > MAX_FREQS_PER_POLICY) max = MAX_FREQS_PER_POLICY;

    for (u32 i = 0; i < MAX_FREQS_PER_POLICY; i++) {
        if (i >= max) break;
        if (gWattsonLut.freqs_khz[policy][i] == freq) return i;
    }
    return 0;
}

static inline __always_inline u32 get_lut_idx(struct global_soc_snapshot* soc, u32 policy) {
    if (!soc || policy >= MAX_POLICIES) return 0;

    int32_t dep_source = gWattsonLut.policy_dep_map[policy];
    u32 dep_idx = 0;

    if (dep_source != NO_DEPENDENCY) {
        if (dep_source == DSU_POLICY_IDX) {
            dep_idx = soc->dsu_freq_idx;
        } else {
            u32 safe_dep = (u32)dep_source & POLICY_MASK;
            dep_idx = (soc->policies[safe_dep].active_cpus_mask == 0) ? 0
                                                                 : soc->policies[safe_dep].freq_idx;
        }
    }

    u32 freq_idx = soc->policies[policy].freq_idx;
    u32 safe_freq_idx = freq_idx & FREQ_MASK;
    u32 lut_idx = gWattsonLut.precomputed_base[policy][safe_freq_idx];

    return (lut_idx + dep_idx) & LUT_IDX_MASK;
}

static inline __always_inline void update_rates_and_idxs_split(struct global_soc_state* global_soc,
                                                               u64 now) {
    struct global_soc_snapshot snap = {};
    u32 cached_lut_idxs[MAX_POLICIES] = { [0 ... MAX_POLICIES - 1] = INVALID_IDX };

    snap.dsu_freq_idx = GET_IDX_FROM_PACKED(READ_ONCE(global_soc->dsu_freq_idx));
#pragma clang loop unroll(full)
    for (int i = 0; i < MAX_CPUS; i++) snap.cpu_to_policy[i] = global_soc->cpu_to_policy[i];

#pragma clang loop unroll(full)
    for (int i = 0; i < MAX_POLICIES; i++) {
        snap.policies[i].fmin_freq = global_soc->fmin_freqs[i];
        snap.policies[i].active_cpus_mask = READ_ONCE(global_soc->policy_active_cpus_mask[i]);
        snap.policies[i].freq_idx = GET_IDX_FROM_PACKED(READ_ONCE(global_soc->policy_freq_idxs[i]));
    }

    int num_cpus = (int)gWattsonLut.num_cpus_in_system;

    for (int i = 0; i < MAX_CPUS && i < num_cpus; i++) {
        u32 policy = snap.cpu_to_policy[i] & CPUS_MASK;
        u32 lut_idx = 0;

        if (policy < MAX_POLICIES) {
            if (cached_lut_idxs[policy] != INVALID_IDX) {
                lut_idx = cached_lut_idxs[policy];
            } else {
                lut_idx = get_lut_idx(&snap, policy);
                cached_lut_idxs[policy] = lut_idx;
            }
        }

        u32 key = i;
        struct cpu_state* target_cpu = bpf_cpu_state_map_lookup_elem(&key);
        if (!target_cpu) continue;

        if (target_cpu->current_lut_idx == lut_idx) continue;

        bpf_spin_lock(&target_cpu->lock);

        // Flush energy using old rate
        update_local_cpu_state(target_cpu, now);

        // Determine new rate based on cpu's lock-protected idle state
        target_cpu->current_lut_idx = lut_idx;
        u32 new_rate = 0;
        if (lut_idx < TOTAL_LUT_ENTRIES) {
            switch (target_cpu->idle_state) {
                case WATTSON_STATE_ACTIVE:
                    new_rate = gWattsonLut.active_curves[lut_idx];
                    break;
                case WATTSON_STATE_SHALLOW_IDLE:
                    new_rate = gWattsonLut.idle_curves[lut_idx];
                    break;
                default:
                    break;
            }
        }
        target_cpu->current_power_rate_uw = new_rate;

        bpf_spin_unlock(&target_cpu->lock);
    }
}

DEFINE_BPF_PROG("tp_btf/sched_switch", AID_ROOT, AID_SYSTEM, btf_sched_switch)
(uint64_t* args) {
    u64 now = bpf_ktime_get_ns();
    u32 cpu = bpf_get_smp_processor_id() & CPUS_MASK;

    struct cpu_state* target_cpu = bpf_cpu_state_map_lookup_elem(&cpu);
    if (!target_cpu) return 0;

    struct task_struct* prev = (struct task_struct*)args[1];
    struct task_struct* next = (struct task_struct*)args[2];

    // Attributing by Process (kernel field 'tgid' is the Process ID)
    u32 prev_tgid = prev->tgid;
    u32 next_tgid = next->tgid;
    u64 prev_start_time = prev->group_leader->start_time;
    u64 next_start_time = next->group_leader->start_time;

    bpf_spin_lock(&target_cpu->lock);
    update_local_cpu_state(target_cpu, now);

    // Deferred intra-process coalesce
    if (prev_tgid == next_tgid && prev_tgid != 0) {
        target_cpu->pending_energy_uw_ns += target_cpu->idle_transition_energy_uw_ns;
        target_cpu->pending_duration_ns += target_cpu->idle_transition_duration_ns;
        target_cpu->idle_transition_energy_uw_ns = 0;
        target_cpu->idle_transition_duration_ns = 0;
        bpf_spin_unlock(&target_cpu->lock);
        return 0;
    }

    u64 energy_to_prev = target_cpu->pending_energy_uw_ns;
    u64 duration_to_prev = target_cpu->pending_duration_ns;
    u64 energy_to_next = target_cpu->idle_transition_energy_uw_ns;
    u64 duration_to_next = target_cpu->idle_transition_duration_ns;

    target_cpu->pending_energy_uw_ns = 0;
    target_cpu->pending_duration_ns = 0;
    target_cpu->idle_transition_energy_uw_ns = 0;
    target_cpu->idle_transition_duration_ns = 0;
    target_cpu->current_tgid = next_tgid;
    target_cpu->current_starttime = next_start_time;

    if (next_tgid != 0) {
        u8 sc = target_cpu->switch_count;
        target_cpu->last_non_idle_tgid = next_tgid;
        target_cpu->last_non_idle_starttime = next_start_time;
        if (sc < 2) target_cpu->switch_count = sc + 1;
    }
    bpf_spin_unlock(&target_cpu->lock);

    if (prev_tgid == next_tgid) {
        bill_process(prev_tgid, prev_start_time, energy_to_prev + energy_to_next,
                     duration_to_prev + duration_to_next);
    } else {
        // Bill to previous thread (normal or deep idle)
        bill_process(prev_tgid, prev_start_time, energy_to_prev, duration_to_prev);

        // Bill to next thread (idle exit attribution)
        bill_process(next_tgid, next_start_time, energy_to_next, duration_to_next);
    }

    return 0;
}

DEFINE_BPF_PROG("tp_btf/cpu_frequency", AID_ROOT, AID_SYSTEM, btf_cpu_frequency)
(uint64_t* args) {
    u32 freq_khz = (u32)args[0];
    u32 cpu = (u32)args[1] & CPUS_MASK;

    uint32_t zero = 0;
    struct global_soc_state* global_soc = bpf_global_soc_map_lookup_elem(&zero);
    if (!global_soc || !global_soc->initialized) return 0;

    u32 policy = global_soc->cpu_to_policy[cpu & CPUS_MASK] & POLICY_MASK;

    // Other CPUs in cluster may have already updated freq, so quick exit
    if (GET_FREQ_FROM_PACKED(READ_ONCE(global_soc->policy_freq_idxs[policy])) == freq_khz) return 0;

    u32 freq_idx = get_freq_idx_fast(policy, freq_khz);
    WRITE_ONCE(global_soc->policy_freq_idxs[policy], PACKED_FREQ_AND_IDX(freq_khz, freq_idx));

    u64 now = bpf_ktime_get_ns();
    update_rates_and_idxs_split(global_soc, now);

    return 0;
}

DEFINE_BPF_PROG("tp_btf/cpu_idle", AID_ROOT, AID_SYSTEM, btf_cpu_idle)
(uint64_t* args) {
    u64 now = bpf_ktime_get_ns();
    u32 state_u32 = (u32)args[0];
    u8 state = (state_u32 == 0xFFFFFFFF) ? WATTSON_STATE_ACTIVE : (u8)state_u32;
    u32 cpu = (u32)args[1] & CPUS_MASK;

    uint32_t zero = 0;
    struct global_soc_state* global_soc = bpf_global_soc_map_lookup_elem(&zero);
    if (!global_soc || !global_soc->initialized) return 0;

    struct cpu_state* target_cpu = bpf_cpu_state_map_lookup_elem(&cpu);
    if (!target_cpu) return 0;

    u32 singleton_tgid = 0;
    u64 singleton_starttime = 0;
    u64 energy_to_bill = 0;
    u64 duration_to_bill = 0;
    u64 exit_energy = 0;
    u64 exit_dur = 0;

    bpf_spin_lock(&target_cpu->lock);
    update_local_cpu_state(target_cpu, now);

    u32 prev_state = target_cpu->idle_state;
    target_cpu->idle_state = state;

    if (state == WATTSON_STATE_ACTIVE) {
        // Waking up: Start tracking a new active window.
        target_cpu->switch_count = 0;
        target_cpu->last_non_idle_tgid = 0;
        target_cpu->last_non_idle_starttime = 0;
    } else {
        // Going to sleep: Finalize the idle entry and singleton billing.
        singleton_tgid = (target_cpu->switch_count == 1) ? target_cpu->last_non_idle_tgid : 0;
        singleton_starttime = (target_cpu->switch_count == 1) ? target_cpu->last_non_idle_starttime : 0;
        energy_to_bill = target_cpu->pending_energy_uw_ns;
        duration_to_bill = target_cpu->pending_duration_ns;
        exit_energy = target_cpu->idle_transition_energy_uw_ns;
        exit_dur = target_cpu->idle_transition_duration_ns;

        // Reset ALL buckets to prevent carry-over across deep sleep.
        target_cpu->pending_energy_uw_ns = 0;
        target_cpu->pending_duration_ns = 0;
        target_cpu->idle_transition_energy_uw_ns = 0;
        target_cpu->idle_transition_duration_ns = 0;
    }

    // Speculatively apply the cached lut idx rate assuming NO global transition occurred.
    u32 new_rate = 0;
    u32 lut_idx = target_cpu->current_lut_idx;
    if (lut_idx < TOTAL_LUT_ENTRIES) {
        switch (target_cpu->idle_state) {
            case WATTSON_STATE_ACTIVE:
                new_rate = gWattsonLut.active_curves[lut_idx];
                break;
            case WATTSON_STATE_SHALLOW_IDLE:
                new_rate = gWattsonLut.idle_curves[lut_idx];
                break;
            default:
                break;
        }
    }
    target_cpu->current_power_rate_uw = new_rate;
    bpf_spin_unlock(&target_cpu->lock);

    u32 policy = global_soc->cpu_to_policy[cpu & CPUS_MASK] & POLICY_MASK;
    bool policy_idle_exit = false, policy_idle_entry = false;
    u32 mask = 1 << cpu;
    if (prev_state != WATTSON_STATE_ACTIVE && state == WATTSON_STATE_ACTIVE) {
        // True only if we were the first CPU to wake up (0 -> non-zero)
        policy_idle_exit = (__sync_fetch_and_or(&global_soc->policy_active_cpus_mask[policy], mask) == 0);
    } else if (prev_state == WATTSON_STATE_ACTIVE && state != WATTSON_STATE_ACTIVE) {
        // True only if we are last CPU to go idle
        u32 old_mask = __sync_fetch_and_and(&global_soc->policy_active_cpus_mask[policy], ~mask);
        policy_idle_entry = (old_mask == mask);
    }

    if (policy_idle_exit || policy_idle_entry) update_rates_and_idxs_split(global_soc, now);

    bill_process(singleton_tgid, singleton_starttime, energy_to_bill + exit_energy, duration_to_bill + exit_dur);

    return 0;
}

DEFINE_BPF_PROG("tp_btf/devfreq_frequency", AID_ROOT, AID_SYSTEM, btf_devfreq_frequency)
(uint64_t* args) {
    uint32_t zero = 0;
    struct global_soc_state* global_soc = bpf_global_soc_map_lookup_elem(&zero);
    if (!global_soc || !global_soc->initialized) return 0;

    void* df = (void*)args[0];
    u32 freq = (u32)args[1];

    if (global_soc->dsu_devfreq_ptr == df || global_soc->dsu_devfreq_ptr == NULL) {
        if (global_soc->dsu_devfreq_ptr == NULL) {
            // Slow Path (Runs only on boot / first DSU event):
            const char* name_ptr = BPF_CORE_READ((struct devfreq*)df, dev.init_name);
            if (!name_ptr) name_ptr = BPF_CORE_READ((struct devfreq*)df, dev.kobj.name);
            if (!name_ptr) return 0;

            char devname[32];
            bpf_probe_read_kernel_str(devname, sizeof(devname), name_ptr);

            if (contains_dsu(devname, sizeof(devname)) < 0) return 0;
        }
        u64 now = bpf_ktime_get_ns();
        u32 dsu_idx = get_freq_idx_fast(DSU_POLICY_IDX, freq);
        WRITE_ONCE(global_soc->dsu_freq_idx, PACKED_FREQ_AND_IDX(freq, dsu_idx));
        global_soc->dsu_devfreq_ptr = df;

        update_rates_and_idxs_split(global_soc, now);
    }

    return 0;
}

LICENSE("GPL");
