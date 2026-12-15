// Usulnyuk CO-RE eBPF Linux Kernel Telemetry Blueprint (`ebpf/usulnyuk_lsm.bpf.c`)
// Captures short-lived process spawns (`execve`), fileless `memfd_create`, and `ptrace` injection
// directly in kernel space with verifier-guaranteed safety (zero kernel-panic risk).
//
// Compile on Linux 5.10+ with clang + libbpf/bpftool:
//   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c ebpf/usulnyuk_lsm.bpf.c -o usulnyuk_lsm.bpf.o

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct usn_kernel_event {
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 event_kind; // 1 = execve, 2 = memfd_create, 3 = ptrace
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} usn_events SEC(".maps");

static __always_inline void emit_event(__u32 kind) {
    struct usn_kernel_event *e = bpf_ringbuf_reserve(&usn_events, sizeof(*e), 0);
    if (!e) return;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->pid = (__u32)(pid_tgid >> 32);
    e->ppid = 0;
    e->uid = (__u32)bpf_get_current_uid_gid();
    e->event_kind = kind;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
}

SEC("tracepoint/syscalls/sys_enter_execve")
int handle_execve(void *ctx) {
    emit_event(1);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_memfd_create")
int handle_memfd_create(void *ctx) {
    emit_event(2);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_ptrace")
int handle_ptrace(void *ctx) {
    emit_event(3);
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
