#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char __license[] SEC("license") = "Dual MIT/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 4096);
} pidcnt SEC(".maps");

SEC("perf_event")
int fire(struct bpf_perf_event_data *ctx)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;

    u32 *cnt, one = 1;

    cnt = bpf_map_lookup_elem(&pidcnt, &pid);
    if (cnt) {
        (*cnt)++;
    } else {
        bpf_map_update_elem(&pidcnt, &pid, &one, BPF_NOEXIST);
    }
}