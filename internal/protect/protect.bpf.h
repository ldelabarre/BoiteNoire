// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
//
// Frame of the eBPF protections of Boîte noire. The server puts this file in
// front of every protection before compiling it: the protection itself only
// says what to refuse, with the BLOCK_* macros and the helpers below.
//
// The programs attach to the LSM hooks of the kernel (Linux 5.8 or later, with
// BTF and the BPF LSM). Kernel structures are declared minimally; CO-RE
// relocates each field for the kernel that runs the program.

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef signed char __s8;
typedef short __s16;
typedef int __s32;
typedef long long __s64;
typedef __u16 __be16;
typedef __u32 __be32;
typedef __u64 __be64;
typedef __u16 __sum16;
typedef __u32 __wsum;
enum { BPF_MAP_TYPE_ARRAY = 2, BPF_MAP_TYPE_PERCPU_ARRAY = 6 };

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#pragma clang diagnostic ignored "-Wunused-function"

#define KERN __attribute__((preserve_access_index))

struct in6_addr { union { __u8 u6_addr8[16]; } in6_u; } KERN;
struct sock_common {
	union { struct { __u32 skc_daddr; __u32 skc_rcv_saddr; }; };
	union { struct { __u16 skc_dport; __u16 skc_num; }; };
	unsigned short skc_family;
	struct in6_addr skc_v6_daddr;
} KERN;
struct request_sock { struct sock_common __req_common; } KERN;
struct qstr { const unsigned char *name; } KERN;
struct dentry { struct dentry *d_parent; struct qstr d_name; } KERN;
struct vfsmount { struct dentry *mnt_root; } KERN;
struct mount { struct mount *mnt_parent; struct dentry *mnt_mountpoint; struct vfsmount mnt; } KERN;
struct path { struct vfsmount *mnt; struct dentry *dentry; } KERN;
struct file { unsigned int f_mode; struct path f_path; } KERN;
struct linux_binprm { struct file *file; } KERN;
struct msghdr { void *msg_name; int msg_namelen; } KERN;
struct mm_struct { struct file *exe_file; } KERN;
struct task_struct { struct mm_struct *mm; } KERN;
struct socket;
struct sockaddr;
struct sock;
struct sk_buff;

// ---- verdict ----

#define ALLOW 0
#define DENY 1
#define EPERM 1

// Set by the agent before loading. Neither the agent nor PID 1 is ever blocked:
// without them, nobody could remove the protection.
volatile const __u32 agent_pid = 0;

struct tally { __u64 count; __u64 last; }; // last: ns since boot
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct tally);
} blocked SEC(".maps");

static __always_inline int refuse(void)
{
	__u32 z = 0;
	struct tally *t = bpf_map_lookup_elem(&blocked, &z);
	if (t) {
		__sync_fetch_and_add(&t->count, 1);
		t->last = bpf_ktime_get_boot_ns();
	}
	return -EPERM;
}

static __always_inline int spared(void)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	return pid == 1 || pid == agent_pid;
}

// ---- paths ----

#define PATH_LEN 512
#define NAME_LEN 256
#define PATH_DEPTH 48
struct path_buf {
	__u32 pos;
	char name[NAME_LEN];
	char back[PATH_LEN + NAME_LEN]; // filled from the end
	char path[PATH_LEN];
};
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct path_buf);
} paths SEC(".maps");

// Keeps the compiler from forgetting a bound the verifier needs to see.
#define keep(x) asm volatile("" : "+r"(x))

// full_path writes the absolute path of f, symbolic links resolved, as the agent
// reports it. An unreadable path, or one that is too long, gives an empty string,
// which matches nothing.
static __noinline int full_path(struct file *f, __u32 slot)
{
	struct path_buf *b = bpf_map_lookup_elem(&paths, &slot);
	if (!b)
		return 0;
	b->path[0] = 0;
	b->back[PATH_LEN - 1] = 0;
	b->pos = PATH_LEN - 1;
	if (!f)
		return 0;
	struct dentry *d = BPF_CORE_READ(f, f_path.dentry);
	struct mount *m = (void *)BPF_CORE_READ(f, f_path.mnt) - bpf_core_field_offset(struct mount, mnt);
	for (int i = 0; i < PATH_DEPTH; i++) {
		struct dentry *up = BPF_CORE_READ(d, d_parent);
		if (d == up || d == BPF_CORE_READ(m, mnt.mnt_root)) {
			struct mount *pm = BPF_CORE_READ(m, mnt_parent);
			if (pm == m || !pm) {
				__u64 at = *(volatile __u32 *)&b->pos;
				keep(at);
				if (at < PATH_LEN)
					bpf_probe_read_kernel_str(b->path, PATH_LEN, b->back + at);
				return 0;
			}
			d = BPF_CORE_READ(m, mnt_mountpoint);
			m = pm;
			continue;
		}
		long n = bpf_probe_read_kernel_str(b->name, NAME_LEN, BPF_CORE_READ(d, d_name.name));
		if (n <= 1)
			return 0;
		__u64 len = n - 1, at = *(volatile __u32 *)&b->pos;
		if (at < len + 1)
			return 0;
		at -= len;
		keep(len);
		keep(at);
		if (len >= NAME_LEN || at >= PATH_LEN || at < 1)
			return 0;
		bpf_probe_read_kernel(b->back + at, len, b->name);
		b->back[at - 1] = '/';
		*(volatile __u32 *)&b->pos = at - 1;
		d = up;
	}
	return 0;
}

static __always_inline const char *path_of(struct file *f, __u32 slot)
{
	full_path(f, slot);
	struct path_buf *b = bpf_map_lookup_elem(&paths, &slot);
	return b ? b->path : 0;
}

static __always_inline int same(const char *a, const char *b, __u32 n)
{
	for (__u32 i = 0; i < n; i++)
		if (a[i] != b[i])
			return 0;
	return 1;
}

static __always_inline struct file *current_exe(void)
{
	struct task_struct *t = (void *)bpf_get_current_task();
	return BPF_CORE_READ(t, mm, exe_file);
}

static __always_inline int file_named(struct file *f, const char *name, __u32 n)
{
	char s[64] = {};
	bpf_probe_read_kernel_str(s, sizeof(s), BPF_CORE_READ(f, f_path.dentry, d_name.name));
	return same(s, name, n);
}

#define LITERAL(s, max) _Static_assert(sizeof("" s) > 1 && sizeof("" s) <= (max), "this text is empty or too long")
#define MATCH(f, slot, s, n) ({ LITERAL(s, PATH_LEN); const char *p_ = path_of(f, slot); p_ && same(p_, s, n); })

// path_is: the file, or the program, is exactly this one.
#define path_is(f, s) MATCH(f, 0, s, sizeof(s))
// path_under: it is somewhere under this directory; s ends with "/".
#define path_under(f, s) ({ _Static_assert(s[sizeof(s) - 2] == '/', "the directory must end with /"); MATCH(f, 0, s, sizeof(s) - 1); })
// name_is: its name, without the directory.
#define name_is(f, s) ({ LITERAL(s, 64); file_named(f, s, sizeof(s)); })

// current_is, current_under: the program that asks. For BLOCK_EXEC, it is the one
// that launches the other.
#define current_is(s) MATCH(current_exe(), 1, s, sizeof(s))
#define current_under(s) ({ _Static_assert(s[sizeof(s) - 2] == '/', "the directory must end with /"); MATCH(current_exe(), 1, s, sizeof(s) - 1); })

// uid: numeric identifier of the user of the current process.
static __always_inline __u32 uid(void) { return (__u32)bpf_get_current_uid_gid(); }

// for_writing: the file is being opened for writing.
static __always_inline int for_writing(struct file *f) { return (BPF_CORE_READ(f, f_mode) & 2) != 0; }

// ---- addresses ----

struct ip { __u32 w[4]; };
#define IP4(a, b, c, d) ((struct ip){{0, 0, bpf_htonl(0xffff), bpf_htonl((__u32)(a) << 24 | (b) << 16 | (c) << 8 | (d))}})
#define IP6(a, b, c, d, e, f, g, h) ((struct ip){{bpf_htonl((__u32)(a) << 16 | (b)), bpf_htonl((__u32)(c) << 16 | (d)), bpf_htonl((__u32)(e) << 16 | (f)), bpf_htonl((__u32)(g) << 16 | (h))}})

struct remote { struct ip ip; __u16 port, local_port; };

static __always_inline int same_ip(const struct remote *r, struct ip b)
{
	return r->ip.w[0] == b.w[0] && r->ip.w[1] == b.w[1] && r->ip.w[2] == b.w[2] && r->ip.w[3] == b.w[3];
}
#define remote_is(r, ...) same_ip(r, __VA_ARGS__)
#define remote_port(r) ((r)->port)
#define local_port(r) ((r)->local_port)

static __always_inline int read_addr(struct remote *r, const void *a, int len)
{
	__u16 family = 0, port = 0;
	if (!a || len < 16)
		return 0;
	bpf_probe_read_kernel(&family, 2, a);
	bpf_probe_read_kernel(&port, 2, a + 2);
	r->port = bpf_ntohs(port);
	if (family == 10 && len >= 24)
		return !bpf_probe_read_kernel(&r->ip, 16, a + 8);
	if (family != 2 && family != 0) // UDP takes AF_UNSPEC for IPv4
		return 0;
	r->ip.w[2] = bpf_htonl(0xffff);
	return !bpf_probe_read_kernel(&r->ip.w[3], 4, a + 4);
}

// ---- hooks ----
// The body that follows the macro answers ALLOW or DENY.

// BLOCK_EXEC(program): a program is about to be launched.
#define BLOCK_EXEC(arg) \
static __always_inline int on_exec(struct file *arg); \
SEC("lsm/bprm_check_security") int BPF_PROG(block_exec, struct linux_binprm *bprm, int ret) \
{ \
	if (ret) \
		return ret; \
	return !spared() && on_exec(BPF_CORE_READ(bprm, file)) ? refuse() : 0; \
} \
static __always_inline int on_exec(struct file *arg)

// BLOCK_OPEN(file): a file is about to be opened, for reading or writing.
#define BLOCK_OPEN(arg) \
static __always_inline int on_open(struct file *arg); \
SEC("lsm/file_open") int BPF_PROG(block_open, struct file *f, int ret) \
{ \
	if (ret) \
		return ret; \
	return !spared() && on_open(f) ? refuse() : 0; \
} \
static __always_inline int on_open(struct file *arg)

// BLOCK_CONNECT(remote): an outbound connection (TCP), or a message (UDP).
#define BLOCK_CONNECT(arg) \
static __always_inline int on_connect(struct remote *arg); \
SEC("lsm/socket_connect") int BPF_PROG(block_connect, struct socket *s, struct sockaddr *a, int len, int ret) \
{ \
	if (ret) \
		return ret; \
	struct remote r = {}; \
	return !spared() && read_addr(&r, a, len) && on_connect(&r) ? refuse() : 0; \
} \
SEC("lsm/socket_sendmsg") int BPF_PROG(block_send, struct socket *s, struct msghdr *m, int size, int ret) \
{ \
	if (ret) \
		return ret; \
	struct remote r = {}; \
	void *a = BPF_CORE_READ(m, msg_name); \
	return a && !spared() && read_addr(&r, a, BPF_CORE_READ(m, msg_namelen)) && on_connect(&r) ? refuse() : 0; \
} \
static __always_inline int on_connect(struct remote *arg)

// BLOCK_ACCEPT(remote): an inbound TCP connection. No process is involved yet:
// uid and current_is mean nothing here.
#define BLOCK_ACCEPT(arg) \
static __always_inline int on_accept(struct remote *arg); \
SEC("lsm/inet_conn_request") int BPF_PROG(block_accept, struct sock *sk, struct sk_buff *skb, struct request_sock *req, int ret) \
{ \
	if (ret) \
		return ret; \
	struct remote r = {}; \
	r.port = bpf_ntohs(BPF_CORE_READ(req, __req_common.skc_dport)); \
	r.local_port = BPF_CORE_READ(req, __req_common.skc_num); \
	if (BPF_CORE_READ(req, __req_common.skc_family) == 10) { \
		BPF_CORE_READ_INTO(&r.ip, req, __req_common.skc_v6_daddr); \
	} else { \
		r.ip.w[2] = bpf_htonl(0xffff); \
		r.ip.w[3] = BPF_CORE_READ(req, __req_common.skc_daddr); \
	} \
	return on_accept(&r) ? refuse() : 0; \
} \
static __always_inline int on_accept(struct remote *arg)

char LICENSE[] SEC("license") = "Dual BSD/GPL";
