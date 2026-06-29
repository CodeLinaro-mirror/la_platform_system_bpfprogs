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

#ifndef __bpf__
#ifdef __cplusplus
#include <cstdint>
#else
#include <stdint.h>
#endif
#endif

#define WAKEUP_NAME_LEN 128

struct wakeup_event_t {
        uint64_t active_count;
        int64_t active_time_ns;
        uint64_t event_count;
        uint64_t expire_count;
        int64_t last_time_ns;
        int64_t max_time_ns;
        int64_t prevent_sleep_time_ns;
        int64_t total_time_ns;
        uint64_t wakeup_count;
        char name[WAKEUP_NAME_LEN];
};
