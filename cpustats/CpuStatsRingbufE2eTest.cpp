#include <android-base/logging.h>
#include <android-base/unique_fd.h>
#include <bpf/BpfMap.h>
#include <bpf/BpfUtils.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <bpf_cpustats.h>
#include <gtest/gtest.h>
#include <sched.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <memory>
#include <thread>
#include <vector>

#include <com_android_os_cpustats.h>

namespace android {

using android::base::unique_fd;
using android::bpf::BpfMap;

struct TestState {
    int targetPid;
    bool sawSwitchAway;
    bool sawFree;
};

static int processSample(void* ctx, void* data, [[maybe_unused]] size_t len) {
    TestState* state = static_cast<TestState*>(ctx);
    struct cpu_stat_event_header* header = static_cast<struct cpu_stat_event_header*>(data);

    if (header->event_type == CPU_STAT_SWITCH || header->event_type == CPU_STAT_SWITCH_x86) {
        // Both structures share the same initial layout up to next_pid.
        struct cpu_stat_switch_event* sw = static_cast<struct cpu_stat_switch_event*>(data);
        if (sw->prev_task_info.pid == state->targetPid) {
            state->sawSwitchAway = true;
        }
    } else if (header->event_type == CPU_STAT_FREE) {
        struct cpu_stat_free_event* fr = static_cast<struct cpu_stat_free_event*>(data);
        LOG(INFO) << "Received CPU_STAT_FREE for pid: " << fr->task_info.pid;
        if (fr->task_info.pid == state->targetPid) {
            state->sawFree = true;
        }
    }
    return 0;
}

class CpuStatsRingbufE2eTest : public ::testing::Test {
  protected:
    void SetUp() override {
        if (!com::android::os::cpustats::cpu_stats_migration_infra_enabled()) {
            GTEST_SKIP() << "cpu_stats_migration_infra_enabled is disabled";
        }
        mEnabledMap.init("/sys/fs/bpf/cpustats/map_cpustats_cpustats_enabled_map");
        ASSERT_TRUE(mEnabledMap.isValid());

        mOuterMap.init("/sys/fs/bpf/cpustats/map_cpustats_cpu_stat_events_percpu");
        ASSERT_TRUE(mOuterMap.isValid());

        // Enable the tracepoints to prevent dropping events
        int key = 0;
        auto res = mEnabledMap.readValue(key);
        if (res.ok()) {
            mOriginalEnabledValue = res.value();
        }
        int val = 1;
        ASSERT_RESULT_OK(mEnabledMap.writeValue(key, val, BPF_ANY));
    }

    void TearDown() override {
        if (mEnabledMap.isValid()) {
            int key = 0;
            mEnabledMap.writeValue(key, mOriginalEnabledValue, BPF_ANY);
        }
    }

    BpfMap<int, int> mEnabledMap;
    BpfMap<int, int> mOuterMap;
    int mOriginalEnabledValue = 0;
};

TEST_F(CpuStatsRingbufE2eTest, CapturesThreadEvents) {
    TestState state = {-1, false, false};

    // Pin parent to CPU 0 to ensure we only deal with CPU 0
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(0, &cpuset);
    sched_setaffinity(0, sizeof(cpu_set_t), &cpuset);

    int numCpus = sysconf(_SC_NPROCESSORS_CONF);
    std::vector<android::base::unique_fd> mapFds;
    std::unique_ptr<ring_buffer, decltype(&ring_buffer__free)> rb(nullptr, &ring_buffer__free);
    for (int cpu = 0; cpu < numCpus; cpu++) {
        auto innerId = mOuterMap.readValue(cpu);
        if (!innerId.ok()) continue;
        int fd = bpf_map_get_fd_by_id(innerId.value());
        if (fd < 0) continue;
        mapFds.push_back(android::base::unique_fd(fd));

        if (!rb) {
            rb.reset(ring_buffer__new(fd, processSample, &state, nullptr));
            ASSERT_NE(nullptr, rb) << "Failed to create ring buffer for CPU " << cpu;
        } else {
            int err = ring_buffer__add(rb.get(), fd, processSample, &state);
            ASSERT_EQ(0, err) << "Failed to add ring buffer for CPU " << cpu;
        }
    }
    ASSERT_NE(nullptr, rb) << "Failed to initialize ring buffer manager";

    // Drain existing events
    ring_buffer__consume(rb.get());

    // Spawn a child process instead of a thread to ensure clean process teardown
    pid_t childPid = fork();
    ASSERT_GE(childPid, 0);

    if (childPid == 0) {
        // Child process
        cpu_set_t cpuset;
        CPU_ZERO(&cpuset);
        CPU_SET(0, &cpuset);
        sched_setaffinity(0, sizeof(cpu_set_t), &cpuset);

        sched_yield();

        volatile int x = 0;
        for (int i = 0; i < 10000; ++i) {
            x += i;
        }
        _exit(0);
    }

    state.targetPid = childPid;
    LOG(INFO) << "Child PID: " << childPid;

    // Wait for the child process to exit and reap it
    int wStatus;
    waitpid(childPid, &wStatus, 0);

    // Poll the ring buffers a few times to give events time to arrive (RCU grace periods)
    for (int i = 0; i < 500; i++) {
        ring_buffer__consume(rb.get());
        if (state.sawSwitchAway && state.sawFree) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    ASSERT_TRUE(state.sawSwitchAway) << "Did not see sched_switch away from child process";
    ASSERT_TRUE(state.sawFree) << "Did not see sched_process_free for child process";
}

}  // namespace android
