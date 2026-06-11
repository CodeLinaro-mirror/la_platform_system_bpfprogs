/*
 * wakeupsourceIter eBPF program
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
#include <vmlinux.h>

#define MAX_LOOP_ITER 1000
#include "bpf_wakeupsource.h"

DEFINE_BPF_RINGBUF(rb, struct wakeup_event_t, 16384 * 4, AID_ROOT, AID_SYSTEM, 0)

struct bpf_ws_lock {};
struct bpf_ws_lock *bpf_wakeup_sources_read_lock(void) __ksym;
void bpf_wakeup_sources_read_unlock(struct bpf_ws_lock *lock) __ksym;
void *bpf_wakeup_sources_get_head(void) __ksym;

DEFINE_BPF_PROG("syscall", AID_ROOT, AID_SYSTEM, iterate_wakeupsources)
(void *ctx) {
        (void) ctx;
        struct list_head *head = bpf_wakeup_sources_get_head();
        struct list_head *pos = head;
        struct bpf_ws_lock *lock;
        int error = 0;

        lock = bpf_wakeup_sources_read_lock();
        if (!lock)
                return 0;

        bpf_repeat(MAX_LOOP_ITER) {
                if (bpf_core_read(&pos, sizeof(pos), &pos->next) || !pos || pos == head)
                        break;

                struct wakeup_event_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
                if (!e) {
                        error = -ENOSPC;
                        goto exit;
                }

                struct wakeup_source *ws = (struct wakeup_source *)(
                        (void *)pos - bpf_core_field_offset(struct wakeup_source, entry));

                s64 active_time = 0;
                bool active = BPF_CORE_READ_BITFIELD_PROBED(ws, active);
                bool autosleep_enable = BPF_CORE_READ_BITFIELD_PROBED(ws, autosleep_enabled);
                s64 last_time = BPF_CORE_READ(ws, last_time);
                s64 max_time = BPF_CORE_READ(ws, max_time);
                s64 prevent_sleep_time = BPF_CORE_READ(ws, prevent_sleep_time);
                s64 total_time = BPF_CORE_READ(ws, total_time);

                if (active) {
                        s64 curr_time = bpf_ktime_get_ns();
                        s64 prevent_time = BPF_CORE_READ(ws, start_prevent_time);

                        if (curr_time > last_time)
                                active_time = curr_time - last_time;

                        total_time += active_time;
                        if (active_time > max_time)
                                max_time = active_time;
                        if (autosleep_enable && curr_time > prevent_time)
                                prevent_sleep_time += curr_time - prevent_time;
                }

                e->active_count = BPF_CORE_READ(ws, active_count);
                e->active_time_ns = active_time;
                e->event_count = BPF_CORE_READ(ws, event_count);
                e->expire_count = BPF_CORE_READ(ws, expire_count);
                e->last_time_ns = last_time;
                e->max_time_ns = max_time;
                e->prevent_sleep_time_ns = prevent_sleep_time;
                e->total_time_ns = total_time;
                e->wakeup_count = BPF_CORE_READ(ws, wakeup_count);

                const char *ws_name = BPF_CORE_READ(ws, name);
                if (bpf_probe_read_kernel_str(
                                e->name, WAKEUP_NAME_LEN, ws_name) < 0) {
                        e->name[0] = '\0';
                }

                bpf_ringbuf_submit(e, 0);
        }

        // Error if exited loop of MAX_LOOP_ITER but not at end of list
        struct list_head *next_pos = NULL;
        if (pos && pos != head && !bpf_core_read(&next_pos, sizeof(next_pos), &pos->next)) {
                if (next_pos != head) {
                        error = -E2BIG;
                }
        }

exit:
        bpf_wakeup_sources_read_unlock(lock);
        return error;
}

LICENSE("GPL");
