// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2026 Jarkko Sakkinen
 *
 * BPF LSM boundary enforcement for ucells over Linux runfd(2) hooks.
 */

#include <linux/bpf.h>
#include <linux/errno.h>
#include <linux/sched.h>
#include <bpf/bpf_helpers.h>

#include "ucells_lsm.h"

#define AF_UNIX		1
#define AF_PACKET	17
#define SOCK_RAW	3
#define SOCK_TYPE_MASK	0x0f

#define ATTR_MODE	(1U << 0)
#define S_IFMT		00170000
#define S_IFDIR		0040000
#define S_ISUID		0004000
#define S_ISGID		0002000

#define CELL_NET_RAW	(1ULL << 9)

struct ns_common {
	unsigned int inum;
	unsigned int ns_type;
} __attribute__((preserve_access_index));

struct user_namespace {
	struct ns_common ns;
} __attribute__((preserve_access_index));

struct run {
	struct user_namespace *user_ns;
} __attribute__((preserve_access_index));

struct kuid_t {
	unsigned int val;
} __attribute__((preserve_access_index));

struct cred {
	struct kuid_t euid;
	struct user_namespace *user_ns;
} __attribute__((preserve_access_index));

struct task_struct {
	const struct cred *real_cred;
} __attribute__((preserve_access_index));

struct inode {
	unsigned short i_mode;
} __attribute__((preserve_access_index));

struct dentry {
	struct inode *d_inode;
} __attribute__((preserve_access_index));

struct iattr {
	unsigned int ia_valid;
	unsigned short ia_mode;
} __attribute__((preserve_access_index));

struct sock_common {
	unsigned short skc_family;
} __attribute__((preserve_access_index));

struct sock {
	struct sock_common __sk_common;
	const struct cred *sk_peer_cred;
} __attribute__((preserve_access_index));

struct socket {
	short type;
	struct sock *sk;
} __attribute__((preserve_access_index));

struct msghdr {
	__u64 msg_controllen;
} __attribute__((preserve_access_index));

/* libbpf sets this before load; volatile prevents constant folding. */
const volatile __u32 supervisor_tgid;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct cell_policy);
} CELL_BY_USERNS SEC(".maps");

static __always_inline __u32 current_tgid(void)
{
	return (__u32)(bpf_get_current_pid_tgid() >> 32);
}

static __always_inline int is_supervisor_task(void)
{
	return supervisor_tgid && supervisor_tgid == current_tgid();
}

static __always_inline struct cell_policy *
task_cell_policy(const struct task_struct *task)
{
	const struct cred *cred;
	struct user_namespace *uns;
	__u32 inum;

	if (!task)
		return 0;
	cred = task->real_cred;
	if (!cred)
		return 0;
	uns = cred->user_ns;
	if (!uns)
		return 0;
	inum = uns->ns.inum;
	return bpf_map_lookup_elem(&CELL_BY_USERNS, &inum);
}

static __always_inline struct cell_policy *current_cell_policy(void)
{
	return task_cell_policy(bpf_get_current_task_btf());
}

/*
 * lsm/runfd_alloc: tasks inside a cell cannot allocate runs.
 */
SEC("lsm/runfd_alloc")
int ucells_runfd_alloc(__u64 *ctx)
{
	if (ctx[2])
		return (int)ctx[2];
	if (current_cell_policy())
		return -EPERM;
	return 0;
}

/*
 * lsm/namespace_free: drop cell policy when its user namespace is freed.
 */
SEC("lsm/namespace_free")
int ucells_namespace_free(__u64 *ctx)
{
	struct ns_common *ns = (struct ns_common *)ctx[0];
	__u32 inum;

	if (!ns || ns->ns_type != CLONE_NEWUSER)
		return 0;
	inum = ns->inum;
	bpf_map_delete_elem(&CELL_BY_USERNS, &inum);
	return 0;
}

/*
 * lsm/runfd_clone: only the supervisor may spawn tasks into a managed run,
 * and tasks inside a cell may not spawn into any run.
 */
SEC("lsm/runfd_clone")
int ucells_runfd_clone(__u64 *ctx)
{
	struct run *run = (struct run *)ctx[0];
	struct user_namespace *uns;
	__u32 inum;

	if (ctx[1])
		return (int)ctx[1];
	if (current_cell_policy())
		return -EPERM;
	if (!run)
		return 0;
	uns = run->user_ns;
	if (!uns)
		return 0;
	inum = uns->ns.inum;
	if (bpf_map_lookup_elem(&CELL_BY_USERNS, &inum) && !is_supervisor_task())
		return -EPERM;
	return 0;
}

/*
 * lsm/kernel_module_request: no module is loaded because a cell asked.
 */
SEC("lsm/kernel_module_request")
int ucells_kmod_request(__u64 *ctx)
{
	(void)ctx;
	if (current_cell_policy())
		return -EPERM;
	return 0;
}

/*
 * lsm/ptrace_traceme: refuse PTRACE_TRACEME across cells.
 */
SEC("lsm/ptrace_traceme")
int ucells_ptrace_traceme(__u64 *ctx)
{
	struct task_struct *parent = (struct task_struct *)ctx[0];
	struct cell_policy *cur = current_cell_policy();
	struct cell_policy *par = task_cell_policy(parent);
	__u64 cur_id = cur ? cur->cell_id : 0;
	__u64 par_id = par ? par->cell_id : 0;

	if (cur_id != par_id)
		return -EPERM;
	return 0;
}

/*
 * lsm/ptrace_access_check: refuse ptrace across cells, and block unprivileged
 * host tasks from ptracing a same-UID one-ID cell.
 */
SEC("lsm/ptrace_access_check")
int ucells_ptrace_access(__u64 *ctx)
{
	struct task_struct *child = (struct task_struct *)ctx[0];
	struct cell_policy *cur = current_cell_policy();
	struct cell_policy *target = task_cell_policy(child);
	__u64 cur_id = cur ? cur->cell_id : 0;
	__u64 dst_id = target ? target->cell_id : 0;

	if (cur_id != 0 && cur_id != dst_id)
		return -EPERM;
	if (cur_id == 0 && dst_id != 0 && (__u32)bpf_get_current_uid_gid() != 0)
		return -EPERM;
	return 0;
}

/*
 * lsm/task_kill: a UID means nothing across cells.
 */
SEC("lsm/task_kill")
int ucells_task_kill(__u64 *ctx)
{
	struct task_struct *target_task = (struct task_struct *)ctx[0];
	struct cell_policy *cur = current_cell_policy();
	struct cell_policy *dst = task_cell_policy(target_task);
	__u64 cur_id = cur ? cur->cell_id : 0;
	__u64 dst_id = dst ? dst->cell_id : 0;

	if (cur_id != 0 && cur_id != dst_id)
		return -EPERM;
	if (cur_id == 0 && dst_id != 0 && !is_supervisor_task() &&
	    (__u32)bpf_get_current_uid_gid() != 0)
		return -EPERM;
	return 0;
}

/*
 * lsm/inode_setattr: block S_ISUID and non-directory S_ISGID inside cells.
 */
SEC("lsm/inode_setattr")
int ucells_inode_setattr(__u64 *ctx)
{
	struct dentry *dentry = (struct dentry *)ctx[1];
	struct iattr *attr = (struct iattr *)ctx[2];
	struct inode *inode;
	unsigned short mode;

	if (!current_cell_policy() || !attr)
		return 0;
	if (!(attr->ia_valid & ATTR_MODE))
		return 0;

	mode = attr->ia_mode;
	if (mode & S_ISUID)
		return -EPERM;
	if (mode & S_ISGID) {
		inode = dentry ? dentry->d_inode : 0;
		if (!inode || (inode->i_mode & S_IFMT) != S_IFDIR)
			return -EPERM;
	}
	return 0;
}

/*
 * lsm/socket_create: enforce empty "net" slot (AF_UNIX only) and CELL_NET_RAW.
 */
SEC("lsm/socket_create")
int ucells_socket_create(__u64 *ctx)
{
	int family = (int)ctx[0];
	int type = (int)ctx[1];
	int kern = (int)ctx[3];
	struct cell_policy *pol;

	if (kern)
		return 0;
	pol = current_cell_policy();
	if (!pol)
		return 0;
	if (pol->no_net && family != AF_UNIX)
		return -EAFNOSUPPORT;
	if (((type & SOCK_TYPE_MASK) == SOCK_RAW || family == AF_PACKET) &&
	    !(pol->net_rights & CELL_NET_RAW))
		return -EPERM;
	return 0;
}

/*
 * lsm/socket_sendmsg: forbid AF_UNIX ancillary control messages across cells.
 */
SEC("lsm/socket_sendmsg")
int ucells_socket_sendmsg(__u64 *ctx)
{
	struct socket *sock = (struct socket *)ctx[0];
	struct msghdr *msg = (struct msghdr *)ctx[1];
	struct cell_policy *sender;
	struct cell_policy *peer_pol;
	struct sock *sk;
	const struct cred *peer_cred;
	struct user_namespace *peer_uns;
	__u32 peer_inum;

	if (!sock || !msg || msg->msg_controllen == 0)
		return 0;
	sender = current_cell_policy();
	sk = sock->sk;
	if (!sk || sk->__sk_common.skc_family != AF_UNIX)
		return 0;
	peer_cred = sk->sk_peer_cred;
	if (!peer_cred)
		return 0;
	peer_uns = peer_cred->user_ns;
	if (!peer_uns)
		return 0;
	peer_inum = peer_uns->ns.inum;
	peer_pol = bpf_map_lookup_elem(&CELL_BY_USERNS, &peer_inum);

	if ((sender ? sender->cell_id : 0) != (peer_pol ? peer_pol->cell_id : 0))
		return -EPERM;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
