/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#ifdef __cplusplus
#include <stdint.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#else
#include <vmlinux.h>
#ifndef __u8_defined
typedef unsigned char u8;
#define __u8_defined
#endif
#ifndef __u16_defined
typedef unsigned short u16;
#define __u16_defined
#endif
#ifndef __u32_defined
typedef unsigned int u32;
#define __u32_defined
#endif
#ifndef __u64_defined
typedef unsigned long long u64;
#define __u64_defined
#endif
#endif

// Hardware/Architecture
#define MAX_CPUS 16
#define MAX_POLICIES 4
#define DSU_CSV_POLICY 255

// Sentinel and states
#define NO_DEPENDENCY -1
#define INVALID_IDX ((u32) - 1)
#define WATTSON_STATE_ACTIVE ((u8) - 1)
#define WATTSON_STATE_SHALLOW_IDLE 0

// LUT strides and entries
#define FREQ_STRIDE 32
#define CLUSTER_STRIDE (FREQ_STRIDE * FREQ_STRIDE)
#define MAX_PROCESSES_TRACKED 4096
#define MAX_PROCESSES_CACHE 4
#define TOTAL_LUT_ENTRIES (MAX_POLICIES * CLUSTER_STRIDE)

// Bitwise masks
#define CPUS_MASK (MAX_CPUS - 1)
#define POLICY_MASK (MAX_POLICIES - 1)
#define LUT_IDX_MASK (TOTAL_LUT_ENTRIES - 1)
#define FREQ_MASK (FREQ_STRIDE - 1)
#define PROCESSES_CACHE_MASK (MAX_PROCESSES_CACHE - 1)

#define MAX_FREQS_PER_POLICY 32
#define MAX_POLICY_IDS (MAX_POLICIES + 1)
#define DSU_POLICY_IDX MAX_POLICIES

struct process_key {
    u32 tgid;
    u64 start_time;
};

struct process_attribution {
    u64 duration;
    u64 energy;
};

struct global_soc_state {
    struct bpf_spin_lock lock;
    u32 dsu_freq;
    u8 cpu_to_policy[MAX_CPUS];
    u8 policy_active_cpus[MAX_POLICIES];
    void* dsu_devfreq_ptr;
    u32 policy_freqs[MAX_POLICIES];
    u32 fmin_freqs[MAX_POLICIES];
    u32 policy_freq_idxs[MAX_POLICIES];
    u32 dsu_freq_idx;
    u8 initialized;
};

#ifdef __cplusplus
static_assert((MAX_CPUS & (MAX_CPUS - 1)) == 0, "MAX_CPUS must be a power of 2");
static_assert((MAX_POLICIES & (MAX_POLICIES - 1)) == 0, "MAX_POLICIES must be a power of 2");
static_assert((TOTAL_LUT_ENTRIES & (TOTAL_LUT_ENTRIES - 1)) == 0,
                "TOTAL_LUT_ENTRIES must be a power of 2");
static_assert((FREQ_STRIDE & (FREQ_STRIDE - 1)) == 0, "FREQ_STRIDE must be a power of 2");
static_assert((MAX_PROCESSES_TRACKED & (MAX_PROCESSES_TRACKED - 1)) == 0,
                "MAX_PROCESSES_TRACKED must be a power of 2");
static_assert((MAX_PROCESSES_CACHE & (MAX_PROCESSES_CACHE - 1)) == 0,
                "MAX_PROCESSES_CACHE must be a power of 2");
#else
_Static_assert((MAX_CPUS & (MAX_CPUS - 1)) == 0, "MAX_CPUS must be a power of 2");
_Static_assert((MAX_POLICIES & (MAX_POLICIES - 1)) == 0, "MAX_POLICIES must be a power of 2");
_Static_assert((TOTAL_LUT_ENTRIES & (TOTAL_LUT_ENTRIES - 1)) == 0,
               "TOTAL_LUT_ENTRIES must be a power of 2");
_Static_assert((FREQ_STRIDE & (FREQ_STRIDE - 1)) == 0, "FREQ_STRIDE must be a power of 2");
_Static_assert((MAX_PROCESSES_TRACKED & (MAX_PROCESSES_TRACKED - 1)) == 0,
                "MAX_PROCESSES_TRACKED must be a power of 2");
_Static_assert((MAX_PROCESSES_CACHE & (MAX_PROCESSES_CACHE - 1)) == 0,
                "MAX_PROCESSES_CACHE must be a power of 2");
#endif
