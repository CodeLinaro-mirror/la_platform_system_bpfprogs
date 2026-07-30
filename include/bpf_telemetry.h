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

#include <stdint.h>

#define BPF_TELEMETRY_NUM_BUCKETS 32
#define BPF_TELEMETRY_INVALID_BUCKET 0xFFFFFFFF

_Static_assert((BPF_TELEMETRY_NUM_BUCKETS > 0) &&
                   ((BPF_TELEMETRY_NUM_BUCKETS & (BPF_TELEMETRY_NUM_BUCKETS - 1)) == 0),
                   "BPF_TELEMETRY_NUM_BUCKETS must be a power of 2");

/**
 * Shared value structure for log2 accumulators.
 */
struct accumulator_value {
    // counts[] is the accumulator/histogram, and needs to be first element in this structure
    // (0th index). This drastically simplifies userspace BTF parsing of this structure.
    uint32_t counts[BPF_TELEMETRY_NUM_BUCKETS];
};

/**
 * Calculates log2 bucket index (0 to BPF_TELEMETRY_NUM_BUCKETS - 1) for a 64-bit value.
 * Used to categorize telemetry durations/sizes into log2 accumulators.
 */
static inline __always_inline uint32_t log2_bucket(uint64_t val) {
    if (val == 0) return 0;
    if (val >= (1ULL << (BPF_TELEMETRY_NUM_BUCKETS - 1))) return BPF_TELEMETRY_NUM_BUCKETS - 1;

    uint32_t b = 63 - __builtin_clzll(val);
    return b & (BPF_TELEMETRY_NUM_BUCKETS - 1);
}

/**
 * Saves the current boot timestamp into a start-tracking BPF map.
 * @param map_name The name of the BPF map.
 * @param key_ptr Pointer to the map key (e.g. &pid or &node_id).
 */
#define SAVE_START_TIME(map_name, key_ptr)                               \
    do {                                                                 \
        uint64_t start_time = bpf_ktime_get_boot_ns();                   \
        bpf_##map_name##_update_elem(key_ptr, &start_time, BPF_NOEXIST); \
    } while (0)

/**
 * Calculates log2 bucket index for a completed duration. Deletes start map entry.
 * @param map_name The name of the start-tracking BPF map.
 * @param key_ptr Pointer to the map key.
 * @return Log2 bucket index (0 to BPF_TELEMETRY_NUM_BUCKETS - 1) or 0xFFFFFFFF if start time was
 * missing.
 */
#define GET_LATENCY_BUCKET(map_name, key_ptr)                         \
    ({                                                                \
        uint64_t* start_time = bpf_##map_name##_lookup_elem(key_ptr); \
        uint32_t bucket = BPF_TELEMETRY_INVALID_BUCKET;               \
        if (start_time) {                                             \
            uint64_t delta = bpf_ktime_get_boot_ns() - *start_time;   \
            bpf_##map_name##_delete_elem(key_ptr);                    \
            bucket = log2_bucket(delta / 1000);                       \
        }                                                             \
        bucket;                                                       \
    })

/**
 * Atomically increments the appropriate bucket of the output accumulator map.
 * @param map_name The name of the output accumulator BPF map.
 * @param key_ptr Pointer to the map key.
 * @param bucket Log2 bucket index.
 */
#define INCREMENT_ACCUMULATOR(map_name, key_ptr, bucket)                                 \
    do {                                                                              \
        uint32_t _b = (uint32_t)(bucket);                                             \
        /* Force clang to treat _b as unknown register and guarantee that explicit    \
         * masking below is not elided, to satisfy the verifier                       \
         */                                                                           \
        asm volatile("" : "+r"(_b));                                                  \
        _b &= (BPF_TELEMETRY_NUM_BUCKETS - 1);                                        \
        struct accumulator_value* val_struct = bpf_##map_name##_lookup_elem(key_ptr); \
        if (val_struct) {                                                             \
            __sync_fetch_and_add(&val_struct->counts[_b], 1);                         \
        } else {                                                                      \
            struct accumulator_value init_val = {};                                   \
            init_val.counts[_b] = 1;                                                  \
            bpf_##map_name##_update_elem(key_ptr, &init_val, BPF_NOEXIST);            \
        }                                                                             \
    } while (0)
