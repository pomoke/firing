#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define PAGE_SIZE 0x1000

char __license[] SEC("license") = "Dual MIT/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 4096);
} pidcnt SEC(".maps");

struct ProcessIpKey {
    u64 ip;
    u32 pid;
};

// IPs in dsocnt are truncated to page boundaries, which are 4K on most platforms.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __type(key, struct ProcessIpKey);
    __type(value, u32);
    __uint(max_entries, 16384);
} dsocnt SEC(".maps");

SEC("perf_event")
int count_process(struct bpf_perf_event_data *ctx)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;

    u32 *cnt;

    cnt = bpf_map_lookup_elem(&pidcnt, &pid);
    if (cnt) {
        (*cnt)++;
    } else {
        u32 one = 1;
        bpf_map_update_elem(&pidcnt, &pid, &one, BPF_NOEXIST);
    }
    return 0;
}

SEC("perf_event")
int count_proc_ip(struct bpf_perf_event_data *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;

    u32 *cnt;

    u64 ip = PT_REGS_IP_CORE(&ctx->regs);

    struct ProcessIpKey current = {
        // Align to page
        ip & (-PAGE_SIZE),
        pid,
    };
    cnt = bpf_map_lookup_elem(&dsocnt, &current);
    if (cnt) {
        (*cnt)++;
    } else {
        u32 one = 1;
        bpf_map_update_elem(&dsocnt, &current, &one, BPF_NOEXIST);
    }

    return 0;
}
