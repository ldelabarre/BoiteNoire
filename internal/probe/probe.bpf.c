//go:build ignore

// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
//
// Sondes eBPF de Boîte noire : cycle de vie des processus, connexions TCP,
// échanges UDP, accès aux fichiers. Aucune sonde TCP n'est posée sur le chemin des données : les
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
struct super_block { unsigned long s_magic; } KERN;
struct inode { unsigned long i_ino; unsigned short i_mode; struct super_block *i_sb; } KERN;
struct qstr { const unsigned char *name; } KERN;
struct dentry { struct dentry *d_parent; struct qstr d_name; struct inode *d_inode; } KERN;
struct vfsmount { struct dentry *mnt_root; } KERN;
struct mount { struct mount *mnt_parent; struct dentry *mnt_mountpoint; struct vfsmount mnt; } KERN;
struct path { struct vfsmount *mnt; struct dentry *dentry; } KERN;
struct file { struct inode *f_inode; unsigned int f_mode; unsigned int f_flags; struct path f_path; } KERN;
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

// Un accès à un fichier. paths contient les noms du fichier vers la racine,
// chacun terminé par un octet nul : d'abord path, puis old (len1, len2 octets).
#define PATHS_LEN 4096
struct file_event {
	__u32 op;
	__u32 pid;
	__u64 ts;
	__u64 start;
	__u32 uid;
	__u16 len1;
	__u16 len2;
	__u8 cut1; // chemin trop long : il manque le début
	__u8 cut2;
	__u8 raw2; // old est un texte tel quel (cible d'un lien symbolique)
	__u8 pad;
	__u32 pos; // fin de ce qui est écrit dans paths
	char comm[COMM_LEN];
	char paths[PATHS_LEN];
};
#define NAME_KEY 64
struct file_name { char s[NAME_KEY]; };
struct file_conf { __u32 self; __u32 all_reads; };

const struct file_event *unused5 __attribute__((unused));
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

// ---- fichiers ----
//
// Un noyau ouvre des milliers de fichiers par seconde : le tri se fait ici.
// Seules partent les ouvertures en écriture et les lectures de fichiers dont le
// nom, ou celui du dossier, est surveillé ; l'agent vérifie le chemin complet.

enum file_op { F_READ = 1, F_WRITE, F_CREATE, F_RENAME, F_DELETE };

#define FMODE_WRITE 0x2
#define FMODE_CREATED 0x100000
#define FMODE_NOACCOUNT 0x20000000 // ouverture interne d'overlayfs, déjà vue
#define O_TMPFILE_BIT 020000000
#define S_IFMT 0170000
#define S_IFREG 0100000
#define S_IFLNK 0120000
#define S_IFDIR 0040000
#define PROC_MAGIC 0x9fa0

// À part : une rafale de fichiers ne doit pas faire perdre des processus.
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 << 20);
} file_events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct file_conf);
} file_config SEC(".maps");

// Noms surveillés en lecture. Valeur : 1 pour un fichier, 2 pour un dossier.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct file_name);
	__type(value, __u32);
} file_names SEC(".maps");

// Les fonctions security_path_* connaissent le point de montage mais passent
// avant le contrôle des droits ; security_inode_* passent après, sans le
// connaître. La première note, la seconde envoie.
struct file_pending { __u64 mnt; __u64 dentry; };
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, struct file_pending);
} file_wait SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct file_event);
} file_scratch SEC(".maps");

// bound garde la valeur dans le registre que le vérificateur vient de borner.
#define bound(v) asm volatile("" : "+r"(v))

#define PATH_DEPTH 40
// walk ajoute à e->paths les noms de d jusqu'à la racine, à travers les
// montages ; *cut dit s'il en manque. La position reste en mémoire : dans un
// registre, le vérificateur en suivrait chaque valeur possible.
static __always_inline void walk(struct file_event *e, __u32 max, struct dentry *d, struct vfsmount *mnt, __u8 *cut)
{
	struct mount *m = (void *)mnt - bpf_core_field_offset(struct mount, mnt);
	*cut = 1;
	for (int i = 0; i < PATH_DEPTH; i++) {
		struct dentry *up = BPF_CORE_READ(d, d_parent);
		if (d == up || d == BPF_CORE_READ(m, mnt.mnt_root)) {
			struct mount *pm = BPF_CORE_READ(m, mnt_parent);
			if (pm == m || !pm) {
				*cut = 0;
				return;
			}
			d = BPF_CORE_READ(m, mnt_mountpoint);
			m = pm;
			continue;
		}
		__u64 off = *(volatile __u32 *)&e->pos;
		bound(off);
		if (off > max - 256)
			return;
		long n = bpf_probe_read_kernel_str(e->paths + off, 256, BPF_CORE_READ(d, d_name.name));
		if (n <= 0)
			return;
		*(volatile __u32 *)&e->pos = off + n;
		d = up;
	}
}

static __always_inline struct file_event *file_event(__u32 op)
{
	__u32 z = 0;
	struct file_event *e = bpf_map_lookup_elem(&file_scratch, &z);
	if (!e)
		return 0;
	struct task_struct *t = (void *)bpf_get_current_task();
	e->op = op;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->ts = bpf_ktime_get_boot_ns();
	e->start = BPF_CORE_READ(t, group_leader, start_boottime);
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->len1 = e->len2 = 0;
	e->pos = 0;
	e->cut1 = e->cut2 = e->raw2 = 0;
	BPF_CORE_READ_STR_INTO(&e->comm, t, group_leader, comm);
	return e;
}

static __always_inline void file_emit(struct file_event *e)
{
	__u64 len = *(volatile __u32 *)&e->pos;
	bound(len);
	if (len > PATHS_LEN || !e->len1) // sans nom : memfd
		return;
	// Réveiller l'agent à chaque accès coûterait plus que l'accès : il vide le
	// tampon à son rythme, ou plus tôt si un quart est plein.
	__u64 flags = bpf_ringbuf_query(&file_events, BPF_RB_AVAIL_DATA) > (2 << 20) ? BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP;
	if (bpf_ringbuf_output(&file_events, e, __builtin_offsetof(struct file_event, paths) + len, flags) != 0) {
		__u32 z = 0;
		__u64 *n = bpf_map_lookup_elem(&lost, &z);
		if (n)
			__sync_fetch_and_add(n, 1);
	}
}

static __always_inline struct file_conf *file_conf(void)
{
	__u32 z = 0;
	struct file_conf *c = bpf_map_lookup_elem(&file_config, &z);
	// Les fichiers de l'agent lui-même : les suivre en créerait d'autres.
	return c && c->self != bpf_get_current_pid_tgid() >> 32 ? c : 0;
}

// Les réglages que le noyau expose en fichiers ne sont pas des fichiers. /proc
// passe quand même : l'agent y garde /proc/sys.
static __always_inline int unreal(unsigned long magic)
{
	switch (magic) {
	case 0x62656572: // sysfs
	case 0x63677270: // cgroup2
	case 0x27e0eb: // cgroup
	case 0x64626720: // debugfs
	case 0x74726163: // tracefs
	case 0x73636673: // securityfs
	case 0xcafe4a11: // bpf
		return 1;
	}
	return 0;
}

static __always_inline int named(struct dentry *d, __u32 bit)
{
	struct file_name k = {};
	bpf_probe_read_kernel_str(k.s, sizeof(k.s), BPF_CORE_READ(d, d_name.name));
	__u32 *v = bpf_map_lookup_elem(&file_names, &k);
	return v && *v & bit;
}

SEC("fexit/security_file_open")
int BPF_PROG(on_file_open, struct file *file, int ret)
{
	struct inode *ino = file->f_inode;
	if (ret != 0 || (ino->i_mode & S_IFMT) != S_IFREG)
		return 0;
	unsigned int mode = file->f_mode;
	if (mode & FMODE_NOACCOUNT)
		return 0;
	struct file_conf *c = file_conf();
	if (!c)
		return 0;
	unsigned long magic = ino->i_sb->s_magic;
	struct dentry *d = file->f_path.dentry;
	__u32 op = F_READ;
	if (mode & FMODE_WRITE) {
		op = mode & FMODE_CREATED ? F_CREATE : F_WRITE;
		if (file->f_flags & O_TMPFILE_BIT)
			return 0; // sans nom
	} else if (mode & FMODE_CREATED) {
		op = F_CREATE;
	} else if (!(c->all_reads && magic != PROC_MAGIC) && !named(d, 1) && !named(BPF_CORE_READ(d, d_parent), 2)) {
		return 0;
	}
	if (unreal(magic))
		return 0;
	struct file_event *e = file_event(op);
	if (!e)
		return 0;
	walk(e, PATHS_LEN, d, file->f_path.mnt, &e->cut1);
	e->len1 = e->pos;
	file_emit(e);
	return 0;
}

static __always_inline int file_note(const struct path *dir, struct dentry *d)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct file_pending p = {.mnt = (__u64)BPF_CORE_READ(dir, mnt), .dentry = (__u64)d};
	bpf_map_update_elem(&file_wait, &id, &p, BPF_ANY);
	return 0;
}

// file_noted renvoie le montage noté pour d, une seule fois : overlayfs refait
// l'opération sur ses propres couches dans le même appel.
static __always_inline struct vfsmount *file_noted(struct dentry *d)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct file_pending *p = bpf_map_lookup_elem(&file_wait, &id);
	if (!p || p->dentry != (__u64)d)
		return 0;
	struct vfsmount *m = (void *)p->mnt;
	bpf_map_delete_elem(&file_wait, &id);
	return file_conf() ? m : 0;
}

static __always_inline int kept(struct inode *ino, int dirs)
{
	unsigned short t = BPF_CORE_READ(ino, i_mode) & S_IFMT;
	return (t == S_IFREG || t == S_IFLNK || (dirs && t == S_IFDIR)) && !unreal(BPF_CORE_READ(ino, i_sb, s_magic));
}

static __always_inline int file_moved(__u32 op, struct dentry *from, struct dentry *to)
{
	struct vfsmount *m = file_noted(from);
	if (!m || !kept(BPF_CORE_READ(from, d_inode), op == F_RENAME))
		return 0;
	struct file_event *e = file_event(op);
	if (!e)
		return 0;
	walk(e, PATHS_LEN / 2, to, m, &e->cut1);
	e->len1 = e->pos;
	walk(e, PATHS_LEN, from, m, &e->cut2);
	e->len2 = e->pos - e->len1;
	file_emit(e);
	return 0;
}

SEC("fentry/security_path_unlink")
int BPF_PROG(on_path_unlink, const struct path *dir, struct dentry *d)
{
	return file_note(dir, d);
}

SEC("fexit/security_inode_unlink")
int BPF_PROG(on_unlink, struct inode *dir, struct dentry *d, int ret)
{
	struct vfsmount *m = ret ? 0 : file_noted(d);
	if (!m || !kept(BPF_CORE_READ(d, d_inode), 0))
		return 0;
	struct file_event *e = file_event(F_DELETE);
	if (!e)
		return 0;
	walk(e, PATHS_LEN, d, m, &e->cut1);
	e->len1 = e->pos;
	file_emit(e);
	return 0;
}

SEC("fentry/security_path_rename")
int BPF_PROG(on_path_rename, const struct path *old_dir, struct dentry *old)
{
	return file_note(old_dir, old);
}

SEC("fexit/security_inode_rename")
int BPF_PROG(on_rename, struct inode *old_dir, struct dentry *old, struct inode *new_dir, struct dentry *new, unsigned int flags, int ret)
{
	return ret ? 0 : file_moved(F_RENAME, old, new);
}

SEC("fentry/security_path_link")
int BPF_PROG(on_path_link, struct dentry *old, const struct path *dir)
{
	return file_note(dir, old);
}

SEC("fexit/security_inode_link")
int BPF_PROG(on_link, struct dentry *old, struct inode *dir, struct dentry *new, int ret)
{
	return ret ? 0 : file_moved(F_CREATE, old, new);
}

SEC("fentry/security_path_symlink")
int BPF_PROG(on_path_symlink, const struct path *dir, struct dentry *d)
{
	return file_note(dir, d);
}

SEC("fexit/security_inode_symlink")
int BPF_PROG(on_symlink, struct inode *dir, struct dentry *d, const char *target, int ret)
{
	struct vfsmount *m = ret ? 0 : file_noted(d);
	if (!m || unreal(BPF_CORE_READ(dir, i_sb, s_magic)))
		return 0;
	struct file_event *e = file_event(F_CREATE);
	if (!e)
		return 0;
	walk(e, PATHS_LEN / 2, d, m, &e->cut1);
	__u64 n = *(volatile __u32 *)&e->pos;
	e->len1 = n;
	e->raw2 = 1;
	bound(n);
	if (n > PATHS_LEN / 2)
		return 0;
	long t = bpf_probe_read_kernel_str(e->paths + n, PATHS_LEN / 2, target);
	if (t > 0) {
		e->len2 = t;
		e->pos = n + t;
	}
	file_emit(e);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
