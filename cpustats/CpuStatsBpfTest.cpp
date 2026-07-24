#include <android-base/logging.h>
#include <android-base/properties.h>
#include <android-base/unique_fd.h>
#include <bpf/BpfMap.h>
#include <bpf/BpfUtils.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <bpf_cpustats.h>
#include <gtest/gtest.h>
#include <sched.h>

#include <atomic>
#include <chrono>
#include <memory>
#include <thread>

#include <com_android_os_cpustats.h>

namespace android {

using android::base::unique_fd;
using android::bpf::BpfMap;

class CpuStatsBpfTest : public ::testing::Test {
  protected:
    void SetUp() override {
        if (!com::android::os::cpustats::cpu_stats_migration_infra_enabled()) {
            GTEST_SKIP() << "cpu_stats_migration_infra_enabled is disabled";
        }
        android::base::SetProperty("ctl.stop", "cpustatsd");
        std::this_thread::sleep_for(std::chrono::milliseconds(200));

        cpu_set_t cpuset;
        CPU_ZERO(&cpuset);
        CPU_SET(0, &cpuset);
        int rc = sched_setaffinity(0, sizeof(cpu_set_t), &cpuset);
        ASSERT_EQ(0, rc) << "Failed to pin test thread to CPU 0";

        const char* progPath = nullptr;
#if defined(__aarch64__) || defined(__x86_64__)
        progPath = "/sys/fs/bpf/cpustats/prog_cpustats_bpf_prog_test_inject";
#else
        GTEST_SKIP() << "Architecture not supported";
#endif
        mProgFd.reset(bpf_obj_get(progPath));
        ASSERT_GE(mProgFd.get(), 0) << "Failed to load BPF program";

        mEnabledMap.init("/sys/fs/bpf/cpustats/map_cpustats_cpustats_enabled_map");
        ASSERT_TRUE(mEnabledMap.isValid());

        auto res = mEnabledMap.readValue(0);
        if (res.ok()) {
            mOriginalEnabledValue = res.value();
        }

        mOuterMap.init("/sys/fs/bpf/cpustats/map_cpustats_cpu_stat_events_percpu");
        ASSERT_TRUE(mOuterMap.isValid());

        mFailuresMap.init(
                "/sys/fs/bpf/cpustats/map_cpustats_cpustats_ringbuf_reserve_failures_map");
        ASSERT_TRUE(mFailuresMap.isValid());
    }

    void TearDown() override {
        if (mEnabledMap.isValid()) {
            int key = 0;
            mEnabledMap.writeValue(key, mOriginalEnabledValue, BPF_ANY);
        }
        android::base::SetProperty("ctl.start", "cpustatsd");
    }

    int getInnerMapFd() {
        int cpuId = sched_getcpu();
        auto innerId = mOuterMap.readValue(cpuId);
        if (!innerId.ok()) {
            return -1;
        }
        return bpf_map_get_fd_by_id(innerId.value());
    }

    unique_fd mProgFd;
    BpfMap<int, int> mEnabledMap;
    BpfMap<int, int> mOuterMap;
    BpfMap<int, uint32_t> mFailuresMap;
    int mOriginalEnabledValue = 0;
};

static int processSample(void* ctx, [[maybe_unused]] void* data, [[maybe_unused]] size_t len) {
    std::atomic<int>* count = static_cast<std::atomic<int>*>(ctx);
    (*count)++;
    return 0;
}

TEST_F(CpuStatsBpfTest, TestTracepointPauseMechanism) {
    int key = 0;
    int val = 0;
    ASSERT_RESULT_OK(mEnabledMap.writeValue(key, val, BPF_ANY));

    int innerFd = getInnerMapFd();
    ASSERT_GE(innerFd, 0);

    std::atomic<int> count{0};
    std::unique_ptr<ring_buffer, decltype(&ring_buffer__free)> rb(
            ring_buffer__new(innerFd, processSample, &count, nullptr), &ring_buffer__free);
    ASSERT_NE(nullptr, rb);

    // Drain existing events
    ring_buffer__consume(rb.get());
    count = 0;

    DECLARE_LIBBPF_OPTS(bpf_test_run_opts, testOpts);
    testOpts.repeat = 100;
    uint8_t data[14] = {0};
    testOpts.data_in = data;
    testOpts.data_size_in = sizeof(data);

    int ret = bpf_prog_test_run_opts(mProgFd.get(), &testOpts);
    ASSERT_EQ(0, ret);

    ring_buffer__consume(rb.get());
    ASSERT_EQ(0, count) << "Expected 0 events when tracepoint is paused";
}

TEST_F(CpuStatsBpfTest, TestRingBufferOverflow) {
    int key = 0;
    int val = 1;
    ASSERT_RESULT_OK(mEnabledMap.writeValue(key, val, BPF_ANY));

    int innerFd = getInnerMapFd();
    ASSERT_GE(innerFd, 0);

    std::atomic<int> count{0};
    std::unique_ptr<ring_buffer, decltype(&ring_buffer__free)> rb(
            ring_buffer__new(innerFd, processSample, &count, nullptr), &ring_buffer__free);
    ASSERT_NE(nullptr, rb);

    // Drain existing events
    ring_buffer__consume(rb.get());
    count = 0;

    DECLARE_LIBBPF_OPTS(bpf_test_run_opts, testOpts);
    testOpts.repeat = 100000;
    uint8_t data[14] = {0};
    testOpts.data_in = data;
    testOpts.data_size_in = sizeof(data);

    auto initialFailuresRes = mFailuresMap.readValue(0);
    uint32_t initialFailures = initialFailuresRes.ok() ? initialFailuresRes.value() : 0;

    int ret = bpf_prog_test_run_opts(mProgFd.get(), &testOpts);
    ASSERT_EQ(0, ret) << "BPF program crashed or failed during overflow";

    ring_buffer__consume(rb.get());
    ASSERT_GT(count, 0) << "Expected some events in the buffer";
    ASSERT_LT(count, 100000) << "Expected ring buffer to overflow and drop some events";

    auto failuresRes = mFailuresMap.readValue(0);
    ASSERT_TRUE(failuresRes.ok());
    ASSERT_GT(failuresRes.value(), initialFailures)
            << "Expected ringbuf reserve failures to be recorded";
}

TEST_F(CpuStatsBpfTest, TestStress50kEvents) {
    int key = 0;
    int val = 1;
    ASSERT_RESULT_OK(mEnabledMap.writeValue(key, val, BPF_ANY));

    int innerFd = getInnerMapFd();
    ASSERT_GE(innerFd, 0);

    std::atomic<int> count{0};
    std::unique_ptr<ring_buffer, decltype(&ring_buffer__free)> rb(
            ring_buffer__new(innerFd, processSample, &count, nullptr), &ring_buffer__free);
    ASSERT_NE(nullptr, rb);

    // Drain existing events
    ring_buffer__consume(rb.get());
    count = 0;

    DECLARE_LIBBPF_OPTS(bpf_test_run_opts, testOpts);
    testOpts.repeat = 50000;
    uint8_t data[14] = {0};
    testOpts.data_in = data;
    testOpts.data_size_in = sizeof(data);

    std::atomic<bool> stopConsumer{false};
    std::thread consumer([&]() {
        while (!stopConsumer) {
            ring_buffer__consume(rb.get());
            std::this_thread::yield();
        }
        ring_buffer__consume(rb.get());
    });

    auto start = std::chrono::high_resolution_clock::now();
    int ret = bpf_prog_test_run_opts(mProgFd.get(), &testOpts);
    auto end = std::chrono::high_resolution_clock::now();

    stopConsumer = true;
    consumer.join();

    ASSERT_EQ(0, ret);

    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    LOG(INFO) << "50k events injected and consumed in " << duration.count()
              << " ms. Events: " << count;
}

}  // namespace android
