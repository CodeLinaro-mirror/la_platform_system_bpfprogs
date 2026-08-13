/*
 * dmabufStats eBPF program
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
#include <asm/ptrace.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf_telemetry.h>
#include <stdint.h>

struct dma_buf_export_info {
    const char* exp_name;
    size_t size;
};

#define DMABUF_HEAP_NAME_LEN 32
#define DMABUF_MAP_ENTRIES 16

struct dmabuf_key {
    char heap_name[DMABUF_HEAP_NAME_LEN];
};

DEFINE_BPF_MAP_GRO(dmabuf_size_map, HASH, struct dmabuf_key, struct accumulator_value,
                   DMABUF_MAP_ENTRIES, AID_SYSTEM);

DEFINE_BPF_PROG("kprobe/dma_buf_export", AID_ROOT, AID_SYSTEM,
                dma_buf_export_entry)(struct pt_regs* ctx) {
    struct dma_buf_export_info* info = (struct dma_buf_export_info*)PT_REGS_PARM1(ctx);
    if (!info) return 0;

    struct dmabuf_key key = {};
    const char* name_ptr = BPF_CORE_READ(info, exp_name);
    size_t len = BPF_CORE_READ(info, size);

    if (name_ptr) {
        bpf_probe_read_kernel_str(key.heap_name, sizeof(key.heap_name), name_ptr);
    } else {
        bpf_probe_read_kernel_str(key.heap_name, sizeof(key.heap_name), "unknown");
    }

    uint32_t bucket = log2_bucket(len);
    INCREMENT_ACCUMULATOR(dmabuf_size_map, &key, bucket);
    return 0;
}

LICENSE("GPL");
