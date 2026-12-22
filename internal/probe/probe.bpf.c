//go:build ignore

// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
//
// Sondes eBPF de Boîte noire : cycle de vie des processus, connexions TCP,
// échanges UDP. Aucune sonde TCP n'est posée sur le chemin des données : les
// octets sont lus dans tcp_sock à la fermeture et par un itérateur.
//
// Les structures du noyau sont déclarées a minima ; CO-RE replace chaque champ
// selon le noyau qui exécute le programme (Linux 5.8 ou plus, avec BTF).

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#define COMM_LEN 16
#define FILE_LEN 256
#define CG_LEN 96
#define ARGS_MAX 4096
#define AF_INET 2
#define AF_INET6 10
#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT 2
#define TCP_CLOSE 7
#define TCP_LISTEN 10

#define KERN __attribute__((preserve_access_index))

// ---- structures du noyau ----

typedef struct { int counter; } atomic_t;
typedef struct { __u32 val; } kuid_t;
struct ns_common { unsigned int inum; } KERN;
struct net { struct ns_common ns; } KERN;
typedef struct { struct net *net; } KERN possible_net_t;
struct nsproxy { struct net *net_ns; } KERN;
struct in6_addr { union { __u8 u6_addr8[16]; } in6_u; } KERN;

struct sock_common {
	union { struct { __u32 skc_daddr; __u32 skc_rcv_saddr; }; };
	union { struct { __u16 skc_dport; __u16 skc_num; }; };
	unsigned short skc_family;
	volatile unsigned char skc_state;
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
	possible_net_t skc_net;
} KERN;
struct inode { unsigned long i_ino; } KERN;
struct file { struct inode *f_inode; } KERN;
struct socket { struct file *file; } KERN;
struct sock {
	struct sock_common __sk_common;
	struct socket *sk_socket;
	int sk_err;
	__u16 sk_protocol;
} KERN;
struct tcp_sock { __u64 bytes_received; __u64 bytes_acked; } KERN;

struct sk_buff {
	unsigned char *head;
	__u16 transport_header;
	__u16 network_header;
} KERN;
struct msghdr { void *msg_name; } KERN;

struct mm_struct { unsigned long arg_start, arg_end; } KERN;
struct signal_struct { atomic_t live; } KERN;
struct kernfs_node { const char *name; } KERN;
struct cgroup { struct kernfs_node *kn; } KERN;
struct css_set { struct cgroup *dfl_cgrp; } KERN;
struct task_struct {
	int pid;
	int tgid;
	int exit_code;
	char comm[COMM_LEN];
	struct task_struct *group_leader;
	struct task_struct *real_parent;
	struct mm_struct *mm;
	struct signal_struct *signal;
	struct nsproxy *nsproxy;
	struct css_set *cgroups;
	kuid_t loginuid;
	__u64 start_boottime;
} KERN;
struct linux_binprm { const char *filename; } KERN;
struct trace_event_raw_mark_victim { int pid; } KERN;

struct seq_file;
struct bpf_iter_meta { struct seq_file *seq; } KERN;
struct bpf_iter__bpf_map_elem { struct bpf_iter_meta *meta; void *map; void *key; void *value; } KERN;
struct bpf_iter__tcp { struct bpf_iter_meta *meta; struct sock_common *sk_common; __u32 uid; } KERN;

// ---- événements ----

enum kind { EV_FORK = 1, EV_EXEC, EV_EXIT, EV_OOM, EV_TCP_OPEN, EV_TCP_OWNER, EV_TCP_CLOSE, EV_TCP_FAIL };

struct proc_event {
	__u32 kind;
	__u32 pid;
	__u64 ts; // CLOCK_BOOTTIME, ns
	__u64 start; // démarrage du processus, même horloge
	__u32 ppid;
	__u32 uid;
	__u32 loginuid;
	__s32 exit_code;
	__u32 netns;
	__u32 args_len; // taille réelle, même si la copie est tronquée
	__u64 pstart; // démarrage du parent
	char comm[COMM_LEN];
	char cgroup[CG_LEN];
	char file[FILE_LEN];
	char args[ARGS_MAX];
};
#define SHORT_EVENT __builtin_offsetof(struct proc_event, file)

struct conn {
	__u64 start;
	__u64 pstart;
	__u32 pid;
	__u32 netns;
	__u16 family;
	__u16 lport;
	__u16 rport;
	__u8 inbound;
	__u8 pad;
	__u8 laddr[16];
	__u8 raddr[16];
	char comm[COMM_LEN];
};

struct conn_event {
	__u32 kind;
	__s32 err;
	__u64 ts;
	__u64 sk;
	__u64 tx;
	__u64 rx;
	struct conn c;
};

struct conn_bytes { __u64 sk; __u64 start; __u64 tx; __u64 rx; };

// Connexions déjà ouvertes au démarrage de l'agent.
struct seed { __u64 sk; __u64 inode; __u64 tx; __u64 rx; struct conn c; };

struct udp_key {
	__u32 pid;
	__u32 netns;
	__u16 family;
	__u16 lport;
	__u16 rport;
	__u16 pad;
	__u8 raddr[16];
};
struct udp_val {
	__u64 first;
	__u64 last;
	__u64 tx;
	__u64 rx;
	__u64 pstart;
	__u8 laddr[16];
	char comm[COMM_LEN];
	__u32 first_rx; // le premier paquet vu était reçu
	__u32 pad;
};

const struct proc_event *unused1 __attribute__((unused));
const struct conn_event *unused2 __attribute__((unused));
const struct conn_bytes *unused3 __attribute__((unused));
const struct seed *unused4 __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 16 << 20);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 131072);
	__type(key, __u64);
	__type(value, struct conn);
} live SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct udp_key);
	__type(value, struct udp_val);
} udp SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} lost SEC(".maps");

// Un emplacement par programme : struct proc_event dépasse la pile eBPF.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, struct proc_event);
} scratch SEC(".maps");

static __always_inline void emit(void *e, __u64 size)
{
	if (bpf_ringbuf_output(&events, e, size, 0) != 0) {
		__u32 z = 0;
		__u64 *n = bpf_map_lookup_elem(&lost, &z);
		if (n)
			__sync_fetch_and_add(n, 1);
	}
}

// ---- processus ----

static __always_inline struct proc_event *proc_event(__u32 kind, __u32 slot, struct task_struct *t)
{
	struct proc_event *e = bpf_map_lookup_elem(&scratch, &slot);
	if (!e)
		return 0;
	struct task_struct *l = BPF_CORE_READ(t, group_leader);
	e->kind = kind;
	e->ts = bpf_ktime_get_boot_ns();
	e->pid = BPF_CORE_READ(t, tgid);
	e->start = BPF_CORE_READ(l, start_boottime);
	e->ppid = BPF_CORE_READ(l, real_parent, tgid);
	e->pstart = BPF_CORE_READ(l, real_parent, group_leader, start_boottime);
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->loginuid = bpf_core_field_exists(l->loginuid) ? BPF_CORE_READ(l, loginuid.val) : (__u32)-1;
	e->exit_code = 0;
	e->args_len = 0;
	e->netns = BPF_CORE_READ(t, nsproxy, net_ns, ns.inum);
	e->cgroup[0] = 0;
	bpf_probe_read_kernel_str(e->cgroup, CG_LEN, BPF_CORE_READ(t, cgroups, dfl_cgrp, kn, name));
	BPF_CORE_READ_STR_INTO(&e->comm, l, comm);
	return e;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
	if (BPF_CORE_READ(child, pid) != BPF_CORE_READ(child, tgid))
		return 0; // un thread
	struct proc_event *e = proc_event(EV_FORK, 0, child);
	if (e) {
		// real_parent du fils peut être le grand-parent (CLONE_PARENT) :
		// c'est bien ce que /proc montrerait.
		emit(e, SHORT_EVENT);
	}
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm)
{
	struct proc_event *e = proc_event(EV_EXEC, 1, p);
	if (!e)
		return 0;
	e->file[0] = 0;
	bpf_probe_read_kernel_str(e->file, FILE_LEN, BPF_CORE_READ(bprm, filename));
	unsigned long a = BPF_CORE_READ(p, mm, arg_start), b = BPF_CORE_READ(p, mm, arg_end);
	__u64 len = b > a ? b - a : 0;
	e->args_len = len;
	if (len > ARGS_MAX - 1)
		len = ARGS_MAX - 1;
	len &= ARGS_MAX - 1;
	if (bpf_probe_read_user(e->args, len, (void *)a) != 0) {
		e->args_len = 0;
		len = 0;
	}
	emit(e, __builtin_offsetof(struct proc_event, args) + len);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *p)
{
	if (BPF_CORE_READ(p, signal, live.counter) != 0)
		return 0; // il reste des threads
	struct proc_event *e = proc_event(EV_EXIT, 2, p);
	if (!e)
		return 0;
	e->exit_code = BPF_CORE_READ(p, exit_code);
	emit(e, SHORT_EVENT);
	return 0;
}

SEC("tracepoint/oom/mark_victim")
int on_oom(struct trace_event_raw_mark_victim *ctx)
{
	__u32 slot = 3;
	struct proc_event *e = bpf_map_lookup_elem(&scratch, &slot);
	if (!e)
		return 0;
	e->kind = EV_OOM;
	e->ts = bpf_ktime_get_boot_ns();
	e->pid = BPF_CORE_READ(ctx, pid);
	e->start = 0;
	emit(e, SHORT_EVENT);
	return 0;
}

// ---- TCP ----

static __always_inline void set_owner(struct conn *c)
{
	struct task_struct *t = (void *)bpf_get_current_task();
	c->pid = bpf_get_current_pid_tgid() >> 32;
	c->pstart = BPF_CORE_READ(t, group_leader, start_boottime);
	BPF_CORE_READ_STR_INTO(&c->comm, t, group_leader, comm);
}

static __always_inline void set_addrs(struct conn *c, struct sock_common *sk)
{
	c->family = BPF_CORE_READ(sk, skc_family);
	c->netns = BPF_CORE_READ(sk, skc_net.net, ns.inum);
	c->lport = BPF_CORE_READ(sk, skc_num);
	c->rport = bpf_ntohs(BPF_CORE_READ(sk, skc_dport));
	if (c->family == AF_INET) {
		__u32 l = BPF_CORE_READ(sk, skc_rcv_saddr), r = BPF_CORE_READ(sk, skc_daddr);
		__builtin_memcpy(c->laddr, &l, 4);
		__builtin_memcpy(c->raddr, &r, 4);
	} else {
		BPF_CORE_READ_INTO(&c->laddr, sk, skc_v6_rcv_saddr.in6_u.u6_addr8);
		BPF_CORE_READ_INTO(&c->raddr, sk, skc_v6_daddr.in6_u.u6_addr8);
	}
}

static __always_inline void set_bytes(__u64 *tx, __u64 *rx, void *sk)
{
	*tx = BPF_CORE_READ((struct tcp_sock *)sk, bytes_acked);
	*rx = BPF_CORE_READ((struct tcp_sock *)sk, bytes_received);
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(on_state, struct sock *sk, int old, int new)
{
	if (BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol) != 6)
		return 0;
	__u64 key = (__u64)sk;

	if (new == TCP_SYN_SENT) { // connect(), dans le processus appelant
		struct conn c = {};
		c.start = bpf_ktime_get_boot_ns();
		set_owner(&c);
		set_addrs(&c, &sk->__sk_common);
		bpf_map_update_elem(&live, &key, &c, BPF_ANY);
		return 0;
	}
	if (new == TCP_ESTABLISHED) {
		struct conn_event e = {};
		e.kind = EV_TCP_OPEN;
		e.ts = bpf_ktime_get_boot_ns();
		e.sk = key;
		if (old == TCP_SYN_SENT) {
			struct conn *c = bpf_map_lookup_elem(&live, &key);
			if (c)
				e.c = *c;
		} else {
			e.c.inbound = 1; // accept() donnera le processus
		}
		if (!e.c.start)
			e.c.start = e.ts;
		set_addrs(&e.c, &sk->__sk_common);
		bpf_map_update_elem(&live, &key, &e.c, BPF_ANY);
		emit(&e, sizeof(e));
		return 0;
	}
	if (new == TCP_CLOSE && old != TCP_LISTEN && old != TCP_CLOSE) {
		struct conn_event e = {};
		e.ts = bpf_ktime_get_boot_ns();
		e.sk = key;
		struct conn *c = bpf_map_lookup_elem(&live, &key);
		if (c)
			e.c = *c;
		if (old == TCP_SYN_SENT) {
			e.kind = EV_TCP_FAIL;
			e.err = BPF_CORE_READ(sk, sk_err);
			__u16 p = BPF_CORE_READ(sk, __sk_common.skc_num);
			if (p)
				e.c.lport = p;
		} else {
			e.kind = EV_TCP_CLOSE;
			set_bytes(&e.tx, &e.rx, sk);
		}
		bpf_map_delete_elem(&live, &key);
		emit(&e, sizeof(e));
	}
	return 0;
}

static __always_inline int accepted(struct sock *sk)
{
	if (!sk)
		return 0;
	__u64 key = (__u64)sk;
	struct conn *c = bpf_map_lookup_elem(&live, &key);
	if (!c)
		return 0;
	set_owner(c);
	struct conn_event e = {};
	e.kind = EV_TCP_OWNER;
	e.ts = bpf_ktime_get_boot_ns();
	e.sk = key;
	e.c = *c;
	emit(&e, sizeof(e));
	return 0;
}

// inet_csk_accept a changé de signature dans Linux 6.10. Le chargeur essaie
// d'abord l'ancienne : le vérificateur la refuse sur un noyau récent.
SEC("fexit/inet_csk_accept")
int BPF_PROG(on_accept_old, struct sock *sk, int flags, int *err, _Bool kern, struct sock *ret)
{
	return accepted(ret);
}

SEC("fexit/inet_csk_accept")
int BPF_PROG(on_accept, struct sock *sk, void *arg, struct sock *ret)
{
	return accepted(ret);
}

// Octets des connexions encore ouvertes, lus à la demande de l'agent.
SEC("iter/bpf_map_elem")
int read_bytes(struct bpf_iter__bpf_map_elem *ctx)
{
	__u64 *key = ctx->key;
	struct conn *c = ctx->value;
	if (!key || !c)
		return 0;
	struct conn_bytes b = {.sk = *key, .start = c->start};
	set_bytes(&b.tx, &b.rx, (void *)b.sk);
	bpf_seq_write(ctx->meta->seq, &b, sizeof(b));
	return 0;
}

// Connexions ouvertes avant l'agent, dans l'espace réseau du lecteur.
SEC("iter/tcp")
int read_existing(struct bpf_iter__tcp *ctx)
{
	struct sock_common *sk = ctx->sk_common;
	if (!sk)
		return 0;
	__u8 st = BPF_CORE_READ(sk, skc_state);
	// Ni LISTEN, ni les mini-sockets TIME_WAIT (6) et NEW_SYN_RECV (12).
	if (st != 1 && st != 4 && st != 5 && st != 8 && st != 9 && st != 11)
		return 0;
	struct seed s = {};
	s.sk = (__u64)sk;
	s.c.start = bpf_ktime_get_boot_ns();
	s.inode = BPF_CORE_READ((struct sock *)sk, sk_socket, file, f_inode, i_ino);
	set_addrs(&s.c, sk);
	set_bytes(&s.tx, &s.rx, sk);
	// BPF_NOEXIST : une connexion déjà vue par on_state garde ses données.
	if (bpf_map_update_elem(&live, &s.sk, &s.c, BPF_NOEXIST) != 0)
		return 0;
	bpf_seq_write(ctx->meta->seq, &s, sizeof(s));
	return 0;
}

// ---- UDP ----

static __always_inline void udp_add(struct udp_key *k, __u8 *laddr, __u64 tx, __u64 rx)
{
	__u64 now = bpf_ktime_get_boot_ns();
	struct udp_val *v = bpf_map_lookup_elem(&udp, k);
	if (v) {
		if (tx)
			__sync_fetch_and_add(&v->tx, tx);
		if (rx)
			__sync_fetch_and_add(&v->rx, rx);
		v->last = now;
		return;
	}
	struct udp_val n = {.first = now, .last = now, .tx = tx, .rx = rx, .first_rx = rx != 0};
	struct task_struct *t = (void *)bpf_get_current_task();
	n.pstart = BPF_CORE_READ(t, group_leader, start_boottime);
	BPF_CORE_READ_STR_INTO(&n.comm, t, group_leader, comm);
	__builtin_memcpy(n.laddr, laddr, 16);
	bpf_map_update_elem(&udp, k, &n, BPF_ANY);
}

static __always_inline int udp_sent(struct sock *sk, struct msghdr *msg, int ret, __u16 family)
{
	if (ret <= 0)
		return 0;
	struct conn c = {};
	set_addrs(&c, &sk->__sk_common);
	struct udp_key k = {.pid = bpf_get_current_pid_tgid() >> 32, .netns = c.netns, .family = c.family,
		.lport = c.lport, .rport = c.rport};
	__builtin_memcpy(k.raddr, c.raddr, 16);
	void *name = BPF_CORE_READ(msg, msg_name);
	if (name) { // sendto() : sockaddr_in ou sockaddr_in6, déjà copié dans le noyau
		__u16 fam = 0, port = 0;
		bpf_probe_read_kernel(&fam, 2, name);
		bpf_probe_read_kernel(&port, 2, name + 2);
		__builtin_memset(k.raddr, 0, 16);
		if (fam == AF_INET6) {
			bpf_probe_read_kernel(k.raddr, 16, name + 8);
			k.family = AF_INET6;
		} else {
			bpf_probe_read_kernel(k.raddr, 4, name + 4);
			k.family = AF_INET;
		}
		k.rport = bpf_ntohs(port);
	} else if (family == AF_INET && c.family == AF_INET6) {
		return 0;
	}
	if (k.family == AF_INET6 && family == AF_INET6) {
		__u32 *w = (void *)k.raddr; // ::ffff:a.b.c.d est compté par udp_sendmsg
		if (w[0] == 0 && w[1] == 0 && w[2] == bpf_htonl(0xffff))
			return 0;
	}
	udp_add(&k, c.laddr, ret, 0);
	return 0;
}

SEC("fexit/udp_sendmsg")
int BPF_PROG(on_udp_send, struct sock *sk, struct msghdr *msg, __u64 len, int ret)
{
	return udp_sent(sk, msg, ret, AF_INET);
}

SEC("fexit/udpv6_sendmsg")
int BPF_PROG(on_udp6_send, struct sock *sk, struct msghdr *msg, __u64 len, int ret)
{
	return udp_sent(sk, msg, ret, AF_INET6);
}

SEC("fentry/skb_consume_udp")
int BPF_PROG(on_udp_recv, struct sock *sk, struct sk_buff *skb, int len)
{
	if (len <= 0)
		return 0;
	unsigned char *head = BPF_CORE_READ(skb, head);
	unsigned char *ip = head + BPF_CORE_READ(skb, network_header);
	__u8 ver = 0, laddr[16] = {};
	__u16 port = 0;
	struct udp_key k = {.pid = bpf_get_current_pid_tgid() >> 32};
	k.netns = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
	k.lport = BPF_CORE_READ(sk, __sk_common.skc_num);
	bpf_probe_read_kernel(&ver, 1, ip);
	if (ver >> 4 == 4) {
		k.family = AF_INET;
		bpf_probe_read_kernel(k.raddr, 4, ip + 12);
		bpf_probe_read_kernel(laddr, 4, ip + 16);
	} else if (ver >> 4 == 6) {
		k.family = AF_INET6;
		bpf_probe_read_kernel(k.raddr, 16, ip + 8);
		bpf_probe_read_kernel(laddr, 16, ip + 24);
	} else {
		return 0;
	}
	bpf_probe_read_kernel(&port, 2, head + BPF_CORE_READ(skb, transport_header));
	k.rport = bpf_ntohs(port);
	udp_add(&k, laddr, 0, len);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
