// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2026 Jarkko Sakkinen

#include <ctype.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/magic.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/queue.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/statfs.h>

#include "base.h"
#include "cell.h"
#include "handle.h"
#include "handler.h"
#include "runfd.h"
#include "supervisor.h"
#include "sysctl.h"
#include "tracee.h"

#define MAX_EPOLL_EVENTS 64
#define LISTENER_TOKEN UINT64_C(1)
#define SIGNAL_TOKEN UINT64_C(2)

enum watch_type {
	WATCH_CELL,
	WATCH_RUNFD,
	WATCH_EMBRYO,
	WATCH_PIDNS,
};

struct watch {
	TAILQ_ENTRY(watch) link;
	uint64_t token;
	enum watch_type type;
};

struct tracked_handle {
	TAILQ_ENTRY(tracked_handle) link;
	struct handle_pair pair;
	struct watch watch;
	uint64_t cell_id;
};

struct cell_entry {
	TAILQ_ENTRY(cell_entry) link;
	struct cell cell;
	struct tracked_handle handle;
	struct watch runfd_watch;
	bool exit_synced;
	bool refill_armed;
};

struct embryo_entry {
	struct embryo embryo;
	struct tracked_handle handle;
};

struct supervisor {
	int epoll;
	struct cell_resources resources;
	struct sysctl sysctl;
	uint64_t next_cell_id;
	uint64_t next_token;

	TAILQ_HEAD(, cell_entry) cells;
	TAILQ_HEAD(, tracked_handle) handles;
	TAILQ_HEAD(, watch) watches;
};

static bool status_id(const char *ids, int field, uint32_t *id)
{
	unsigned long val;
	char *end;

	for (int i = 0;; i++) {
		ids += strspn(ids, " \t");
		if (!isdigit((unsigned char)*ids))
			return false;
		errno = 0;
		val = strtoul(ids, &end, 10);
		if (errno || val > UINT32_MAX ||
		    (*end && !isspace((unsigned char)*end)))
			return false;
		if (i == field) {
			*id = val;
			return true;
		}
		ids = end;
	}
}

int caller_cred_from_pid(uint32_t pid, struct caller_cred *out)
{
	char path[sizeof("/proc/4294967295/status")];
	bool seen_uid = false, seen_gid = false, valid = true;
	struct caller_cred cred;
	char *line = NULL;
	size_t cap = 0;
	int ret = 0;
	FILE *file;

	snprintf(path, sizeof(path), "/proc/%" PRIu32 "/status", pid);
	file = fopen(path, "re");
	if (!file)
		return -errno;
	while (!seen_uid || !seen_gid) {
		errno = 0;
		if (getline(&line, &cap, file) < 0) {
			if (!feof(file))
				ret = errno ? -errno : -EIO;
			break;
		}
		if (!seen_uid && !strncmp(line, "Uid:", 4)) {
			seen_uid = true;
			valid = valid && status_id(line + 4, 1, &cred.uid) &&
				status_id(line + 4, 3, &cred.fsuid);
		} else if (!seen_gid && !strncmp(line, "Gid:", 4)) {
			seen_gid = true;
			valid = valid && status_id(line + 4, 1, &cred.gid);
		}
	}
	free(line);
	fclose(file);
	if (ret < 0)
		return ret;
	if (!seen_uid || !seen_gid || !valid)
		return -EINVAL;
	*out = cred;
	return 0;
}

static int epoll_control(int epoll, int op, int fd, uint32_t flags,
			 uint64_t token)
{
	struct epoll_event event = {.events = flags, .data.u64 = token};

	return epoll_ctl(epoll, op, fd, &event) < 0 ? -errno : 0;
}

static int register_watch(struct supervisor *sup, struct watch *watch,
			  enum watch_type type, int fd, uint32_t flags)
{
	uint64_t token = sup->next_token;
	int ret;

	/* Never recycle tokens: a queued event may outlive its registration. */
	if (token == UINT64_MAX)
		return -EOVERFLOW;
	sup->next_token++;
	ret = epoll_control(sup->epoll, EPOLL_CTL_ADD, fd, flags, token);
	if (ret < 0)
		return ret;
	watch->token = token;
	watch->type = type;
	TAILQ_INSERT_TAIL(&sup->watches, watch, link);
	return 0;
}

static void unregister_watch(struct supervisor *sup, struct watch *watch,
			     int fd)
{
	if (!watch->token)
		return;
	TAILQ_REMOVE(&sup->watches, watch, link);
	watch->token = 0;
	if (fd >= 0)
		epoll_ctl(sup->epoll, EPOLL_CTL_DEL, fd, NULL);
}

static int register_handle(struct supervisor *sup,
			   struct tracked_handle *handle, enum watch_type type)
{
	int ret;

	ret = register_watch(sup, &handle->watch, type,
			     handle->pair.supervisor_fd, 0);
	if (ret < 0)
		return ret;
	TAILQ_INSERT_TAIL(&sup->handles, handle, link);
	return 0;
}

static void untrack_handle(struct supervisor *sup,
			   struct tracked_handle *handle)
{
	unregister_watch(sup, &handle->watch, handle->pair.supervisor_fd);
	TAILQ_REMOVE(&sup->handles, handle, link);
}

static struct cell_entry *cell_by_id(const struct supervisor *sup, uint64_t id)
{
	struct cell_entry *entry;

	for (entry = TAILQ_FIRST(&sup->cells); entry;
	     entry = TAILQ_NEXT(entry, link)) {
		if (entry->cell.id == id)
			return entry;
	}
	return NULL;
}

static uint64_t cell_id_of_pid(const struct supervisor *sup, uint32_t pid)
{
	char path[sizeof("/proc/4294967295/ns/user")];
	struct cell_entry *entry;
	struct stat st;

	snprintf(path, sizeof(path), "/proc/%" PRIu32 "/ns/user", pid);
	if (stat(path, &st) < 0 || st.st_ino > UINT32_MAX)
		return 0;
	for (entry = TAILQ_FIRST(&sup->cells); entry;
	     entry = TAILQ_NEXT(entry, link)) {
		if (entry->cell.state != CELL_DEAD &&
		    entry->cell.userns_inum == st.st_ino)
			return entry->cell.id;
	}
	return 0;
}

static struct tracked_handle *handle_by_identity(const struct supervisor *sup,
						 const struct file_identity *id)
{
	struct tracked_handle *handle;

	for (handle = TAILQ_FIRST(&sup->handles); handle;
	     handle = TAILQ_NEXT(handle, link)) {
		if (handle->pair.client_id.dev == id->dev &&
		    handle->pair.client_id.ino == id->ino)
			return handle;
	}
	return NULL;
}

static int lookup_handle(const struct supervisor *sup, int fd,
			 enum watch_type type, struct tracked_handle **out)
{
	struct tracked_handle *handle;
	struct file_identity id;
	int ret;

	ret = file_identity_of_fd(fd, &id);
	if (ret < 0)
		return ret;
	handle = handle_by_identity(sup, &id);
	if (!handle || handle->watch.type != type)
		return type == WATCH_EMBRYO ? -EPERM : -EINVAL;
	*out = handle;
	return 0;
}

static int cell_by_fd(const struct supervisor *sup, int fd,
		      struct cell_entry **out)
{
	struct tracked_handle *handle;
	int ret;

	ret = lookup_handle(sup, fd, WATCH_CELL, &handle);
	if (ret < 0)
		return ret;
	*out = container_of(handle, struct cell_entry, handle);
	return 0;
}

static void detach_runfd(struct supervisor *sup, struct cell_entry *entry)
{
	unregister_watch(sup, &entry->runfd_watch, entry->cell.runfd);
}

static void sync_post_death(struct supervisor *sup, struct cell_entry *entry)
{
	struct tracked_handle *handle = &entry->handle;
	int status = entry->cell.exit_status;

	if (entry->cell.state != CELL_DEAD)
		return;
	detach_runfd(sup, entry);
	if (!entry->exit_synced) {
		entry->exit_synced = true;
		entry->refill_armed =
			handle_push_exit_status(&handle->pair, status);
	}
	if (entry->refill_armed && handle->watch.token)
		epoll_control(sup->epoll, EPOLL_CTL_MOD,
			      handle->pair.supervisor_fd, EPOLLOUT,
			      handle->watch.token);
}

static void kill_cell(struct supervisor *sup, struct cell_entry *entry)
{
	if (entry->cell.state == CELL_BUILDING ||
	    entry->cell.state == CELL_SEALED)
		detach_runfd(sup, entry);
	cell_kill(&entry->cell, &sup->resources);
	sync_post_death(sup, entry);
}

static void drop_cell(struct supervisor *sup, struct cell_entry *entry)
{
	detach_runfd(sup, entry);
	untrack_handle(sup, &entry->handle);
	TAILQ_REMOVE(&sup->cells, entry, link);
	close_fd(entry->handle.pair.supervisor_fd);
	free(entry);
}

static void handle_cell_event(struct supervisor *sup, struct cell_entry *entry,
			      uint32_t events)
{
	struct tracked_handle *handle = &entry->handle;

	if (events & (EPOLLHUP | EPOLLERR)) {
		kill_cell(sup, entry);
		if (entry->cell.state == CELL_DEAD)
			drop_cell(sup, entry);
		else
			unregister_watch(sup, &handle->watch,
					 handle->pair.supervisor_fd);
		return;
	}
	if (!(events & EPOLLOUT) || entry->cell.state != CELL_DEAD)
		return;
	if (handle_push_exit_status(&handle->pair, entry->cell.exit_status))
		return;
	epoll_control(sup->epoll, EPOLL_CTL_MOD, handle->pair.supervisor_fd, 0,
		      handle->watch.token);
	entry->refill_armed = false;
}

static void handle_run_exit(struct supervisor *sup, struct cell_entry *entry)
{
	detach_runfd(sup, entry);
	cell_on_run_exit(&entry->cell, &sup->resources);
	sync_post_death(sup, entry);
	if (!entry->handle.watch.token)
		drop_cell(sup, entry);
}

static void destroy_embryo(struct embryo_entry *entry)
{
	embryo_destroy(&entry->embryo);
	close_fd(entry->handle.pair.supervisor_fd);
	free(entry);
}

static void drop_handle(struct supervisor *sup, struct tracked_handle *handle)
{
	untrack_handle(sup, handle);
	if (handle->watch.type == WATCH_EMBRYO) {
		struct embryo_entry *entry;

		entry = container_of(handle, struct embryo_entry, handle);
		destroy_embryo(entry);
	} else {
		close_fd(handle->pair.supervisor_fd);
		free(handle);
	}
}

int supervisor_create(struct supervisor **out)
{
	struct supervisor *sup;
	int ret;

	ret = runfd_probe();
	if (ret < 0)
		return ret;

	sup = calloc(1, sizeof(*sup));
	if (!sup)
		return err_ctx(-ENOMEM, "allocate supervisor");
	sup->next_cell_id = 1;
	sup->next_token = SIGNAL_TOKEN + 1;
	TAILQ_INIT(&sup->cells);
	TAILQ_INIT(&sup->handles);
	TAILQ_INIT(&sup->watches);
	ret = bpf_lsm_load(&sup->resources.bpf_lsm);
	if (ret < 0)
		goto free_sup;
	sup->epoll = epoll_create1(EPOLL_CLOEXEC);
	if (sup->epoll < 0) {
		ret = err_ctx(-errno, "epoll_create1");
		goto destroy_bpf;
	}
	ret = sysctl_create(&sup->sysctl);
	if (ret < 0) {
		err_ctx(ret, "create synthetic quota sysctl");
		goto close_epoll;
	}
	ret = id_block_pool_init(&sup->resources.id_pool);
	if (ret < 0)
		goto destroy_sysctl;
	*out = sup;
	return 0;

destroy_sysctl:
	sysctl_destroy(&sup->sysctl);
close_epoll:
	close_fd(sup->epoll);
destroy_bpf:
	bpf_lsm_destroy(&sup->resources.bpf_lsm);
free_sup:
	free(sup);
	return ret;
}

void supervisor_destroy(struct supervisor *sup)
{
	const char *saved_error = ucells_error;

	if (!sup)
		return;
	while (!TAILQ_EMPTY(&sup->cells)) {
		struct cell_entry *entry = TAILQ_FIRST(&sup->cells);

		kill_cell(sup, entry);
		if (entry->cell.state != CELL_DEAD) {
			detach_runfd(sup, entry);
			cell_on_run_exit(&entry->cell, &sup->resources);
		}
		drop_cell(sup, entry);
	}
	while (!TAILQ_EMPTY(&sup->handles))
		drop_handle(sup, TAILQ_FIRST(&sup->handles));
	id_block_pool_destroy(&sup->resources.id_pool);
	sysctl_destroy(&sup->sysctl);
	close_fd(sup->epoll);
	bpf_lsm_destroy(&sup->resources.bpf_lsm);
	free(sup);
	ucells_error = saved_error;
}

int supervisor_sysctl_notification(struct supervisor *sup, int listener,
				   const struct seccomp_notif *notif,
				   struct dispatch_outcome *out)
{
	uint16_t quota = sup->resources.id_pool.max_per_user;
	int ret;

	ret = sysctl_dispatch(&sup->sysctl, listener, notif, &quota, out);
	if (ret >= 0)
		sup->resources.id_pool.max_per_user = quota;
	return ret;
}

static void dispatch_watch(struct supervisor *sup, uint64_t token,
			   uint32_t events)
{
	struct cell_entry *entry;
	struct tracked_handle *handle;
	struct watch *watch;

	for (watch = TAILQ_FIRST(&sup->watches); watch;
	     watch = TAILQ_NEXT(watch, link)) {
		if (watch->token == token)
			break;
	}
	if (!watch)
		return;
	switch (watch->type) {
	case WATCH_CELL:
		handle = container_of(watch, struct tracked_handle, watch);
		entry = container_of(handle, struct cell_entry, handle);
		handle_cell_event(sup, entry, events);
		break;
	case WATCH_RUNFD:
		if (events & EPOLLHUP)
			handle_run_exit(sup,
					container_of(watch, struct cell_entry,
						     runfd_watch));
		break;
	case WATCH_EMBRYO:
	case WATCH_PIDNS:
		if (events & (EPOLLHUP | EPOLLERR))
			drop_handle(sup,
				    container_of(watch, struct tracked_handle,
						 watch));
		break;
	}
}

int supervisor_run(struct supervisor *sup, struct tracee *tracee, int listener,
		   int sigfd)
{
	struct epoll_event events[MAX_EPOLL_EVENTS];
	int ret, count, exit_code;

	ret = epoll_control(sup->epoll, EPOLL_CTL_ADD, listener, EPOLLIN,
			    LISTENER_TOKEN);
	if (ret < 0)
		return err_ctx(ret, "register seccomp listener in epoll");
	ret = epoll_control(sup->epoll, EPOLL_CTL_ADD, sigfd, EPOLLIN,
			    SIGNAL_TOKEN);
	if (ret < 0)
		return err_ctx(ret, "register signalfd in epoll");

	for (;;) {
		ret = tracee_poll_exit(tracee, &exit_code);
		if (ret)
			return ret < 0 ? ret : exit_code;

		count = epoll_wait(sup->epoll, events, MAX_EPOLL_EVENTS, -1);
		if (count < 0) {
			if (errno == EINTR)
				continue;
			return err_ctx(-errno, "epoll_wait");
		}
		for (int i = 0; i < count; i++) {
			uint64_t token = events[i].data.u64;
			uint32_t flags = events[i].events;

			if (token == LISTENER_TOKEN) {
				struct seccomp_notif notif;

				if (!(flags & EPOLLIN))
					continue;
				ret = notif_recv(listener, &notif);
				if (ret > 0)
					ret = handle_notification(listener, sup,
								  &notif);
				if (ret < 0)
					return ret;
			} else if (token == SIGNAL_TOKEN) {
				struct signalfd_siginfo info;
				ssize_t n = read(sigfd, &info, sizeof(info));

				if (n < 0) {
					if (errno == EAGAIN || errno == EINTR)
						continue;
					return err_ctx(-errno, "read signalfd");
				}
				if ((size_t)n != sizeof(info))
					return err_ctx(-EIO,
						       "short signalfd read");
				if (info.ssi_signo != SIGCHLD)
					return 128 + (int)info.ssi_signo;
			} else {
				dispatch_watch(sup, token, flags);
			}
		}
	}
}

int supervisor_cell_configure(struct supervisor *sup, int cfd,
			      const struct slot_action *action, int *aux_fd,
			      const struct caller_cred *caller)
{
	struct cell_entry *entry;
	int ret;

	ret = cell_by_fd(sup, cfd, &entry);
	if (ret < 0)
		return ret;
	return cell_configure(&entry->cell, action, aux_fd, caller,
			      &sup->resources);
}

int supervisor_cell_seal(struct supervisor *sup, int cfd,
			 const struct caller_cred *caller)
{
	struct cell_entry *entry;
	int ret;

	ret = cell_by_fd(sup, cfd, &entry);
	if (ret < 0)
		return ret;
	return cell_seal(&entry->cell, caller, &sup->resources);
}

int supervisor_cell_kill(struct supervisor *sup, int cfd)
{
	struct cell_entry *entry;
	int ret;

	ret = cell_by_fd(sup, cfd, &entry);
	if (ret < 0)
		return ret;
	kill_cell(sup, entry);
	return 0;
}

int supervisor_cell_idmap_fd(const struct supervisor *sup, int cfd)
{
	struct cell_entry *entry;
	int ret;

	ret = cell_by_fd(sup, cfd, &entry);
	if (ret < 0)
		return ret;
	return cell_idmap_fd(&entry->cell);
}

int supervisor_cell_create(struct supervisor *sup, int32_t parent,
			   uint32_t flags, uint32_t pid)
{
	struct caller_cred caller;
	struct cell_entry *entry;
	uint64_t id;
	int client, ret;

	if (flags || parent != CELL_SELF)
		return -EINVAL;
	if (cell_id_of_pid(sup, pid))
		return -EPERM;
	id = sup->next_cell_id;
	if (id == UINT64_MAX)
		return -EOVERFLOW;
	sup->next_cell_id++;

	ret = caller_cred_from_pid(pid, &caller);
	if (ret < 0)
		return ret;
	entry = calloc(1, sizeof(*entry));
	if (!entry)
		return -ENOMEM;
	ret = cell_init(&entry->cell, id, &caller);
	if (ret < 0)
		goto free_entry;
	client = handle_pair_create(false, &entry->handle.pair);
	if (client < 0) {
		ret = client;
		goto close_runfd;
	}
	ret = register_handle(sup, &entry->handle, WATCH_CELL);
	if (ret < 0)
		goto close_pair;
	ret = register_watch(sup, &entry->runfd_watch, WATCH_RUNFD,
			     entry->cell.runfd, EPOLLHUP);
	if (ret < 0)
		goto untrack;
	TAILQ_INSERT_TAIL(&sup->cells, entry, link);
	return client;

untrack:
	untrack_handle(sup, &entry->handle);
close_pair:
	close_fd(client);
	close_fd(entry->handle.pair.supervisor_fd);
close_runfd:
	close_fd(entry->cell.runfd);
free_entry:
	free(entry);
	return ret;
}

void supervisor_cell_info_self(const struct supervisor *sup, uint64_t mask,
			       uint32_t pid, struct cell_info *out)
{
	*out = (struct cell_info){
		.mask = mask & CELL_INFO_ID,
		.supported_mask = CELL_INFO_ALL,
		.id = cell_id_of_pid(sup, pid),
	};
}

int supervisor_cell_info(const struct supervisor *sup, int cfd, uint64_t mask,
			 struct cell_info *out)
{
	struct cell_entry *entry;
	int ret;

	ret = cell_by_fd(sup, cfd, &entry);
	if (ret < 0)
		return ret;
	cell_snapshot(&entry->cell, mask, out);
	return 0;
}

int supervisor_cell_open(struct supervisor *sup, int cfd, enum open_slot slot)
{
	struct tracked_handle *handle;
	struct cell_entry *entry;
	int client, ret;

	ret = cell_by_fd(sup, cfd, &entry);
	if (ret < 0)
		return ret;
	if (entry->cell.state != CELL_BUILDING || entry->cell.runfd < 0)
		return -EBUSY;
	if (slot == OPEN_SLOT_NET)
		return cell_open_net(&entry->cell);
	if (slot != OPEN_SLOT_PIDS)
		return -EINVAL;

	handle = calloc(1, sizeof(*handle));
	if (!handle)
		return -ENOMEM;
	client = handle_pair_create(false, &handle->pair);
	if (client < 0) {
		ret = client;
		goto free_handle;
	}
	handle->cell_id = entry->cell.id;
	ret = register_handle(sup, handle, WATCH_PIDNS);
	if (ret < 0)
		goto close_pair;
	return client;

close_pair:
	close_fd(client);
	close_fd(handle->pair.supervisor_fd);
free_handle:
	free(handle);
	return ret;
}

int supervisor_fsconfig_pidns(const struct supervisor *sup, int fsfd,
			      int pidns_fd)
{
	struct tracked_handle *handle;
	struct cell_entry *entry;
	int ret;

	ret = lookup_handle(sup, pidns_fd, WATCH_PIDNS, &handle);
	if (ret < 0)
		return ret;
	entry = cell_by_id(sup, handle->cell_id);
	if (!entry || entry->cell.runfd < 0)
		return -ESRCH;
	return runfd_bind_fsconfig(entry->cell.runfd, fsfd);
}

int supervisor_pidfd_open_empty(struct supervisor *sup, int cfd, uint32_t flags,
				uint32_t pid)
{
	const uint32_t allowed = PIDFD_EMPTY | O_NONBLOCK;
	struct embryo_entry *entry;
	struct cell_entry *owner;
	int client, ret;

	if (cell_id_of_pid(sup, pid))
		return -EPERM;
	if (!(flags & PIDFD_EMPTY) || (flags & ~allowed))
		return -EINVAL;
	ret = cell_by_fd(sup, cfd, &owner);
	if (ret < 0)
		return ret;
	ret = cell_check_spawnable(&owner->cell);
	if (ret < 0)
		return ret;

	entry = calloc(1, sizeof(*entry));
	if (!entry)
		return -ENOMEM;
	client = handle_pair_create(flags & O_NONBLOCK, &entry->handle.pair);
	if (client < 0) {
		ret = client;
		goto free_entry;
	}
	entry->embryo.cgroup_fd = -1;
	entry->handle.cell_id = owner->cell.id;
	ret = register_handle(sup, &entry->handle, WATCH_EMBRYO);
	if (ret < 0)
		goto close_pair;
	return client;

close_pair:
	close_fd(client);
	close_fd(entry->handle.pair.supervisor_fd);
free_entry:
	free(entry);
	return ret;
}

static int validate_passable_fd(const struct supervisor *sup, int fd)
{
	char path[sizeof("/proc/self/fd/") + sizeof(int) * CHAR_BIT];
	char target[PATH_MAX + 1];
	struct file_identity id;
	struct statfs st;
	ssize_t len;
	int ret;

	if (fd < 0)
		return -EBADF;
	ret = file_identity_of_fd(fd, &id);
	if (ret < 0)
		return ret;
	if (handle_by_identity(sup, &id))
		return -EINVAL;
	if (fstatfs(fd, &st) < 0)
		return -errno;
	if (st.f_type == NSFS_MAGIC)
		return -EINVAL;

	snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
	len = readlink(path, target, sizeof(target) - 1);
	if (len >= 0) {
		target[len] = '\0';
		if (strstr(target, "[io_uring]"))
			return -EINVAL;
	}
	return 0;
}

int supervisor_pidfd_configure(struct supervisor *sup, int efd,
			       struct embryo_action *action, int *aux_fd)
{
	struct tracked_handle *handle;
	struct embryo_entry *entry;
	int ret;

	ret = lookup_handle(sup, efd, WATCH_EMBRYO, &handle);
	if (ret < 0)
		return ret;
	if (action->type == EMBRYO_PLACE_FD) {
		ret = validate_passable_fd(sup, *aux_fd);
		if (ret < 0)
			return ret;
	}
	entry = container_of(handle, struct embryo_entry, handle);
	return embryo_configure(&entry->embryo, action, aux_fd);
}

int supervisor_pidfd_start(struct supervisor *sup, int efd)
{
	struct tracked_handle *handle;
	struct embryo_entry *entry;
	struct cell_entry *owner;
	int ret;

	ret = lookup_handle(sup, efd, WATCH_EMBRYO, &handle);
	if (ret < 0)
		return ret;
	entry = container_of(handle, struct embryo_entry, handle);
	untrack_handle(sup, handle);

	owner = cell_by_id(sup, handle->cell_id);
	if (owner) {
		ret = cell_start_embryo(&owner->cell, &entry->embryo,
					&sup->resources);
		sync_post_death(sup, owner);
	} else {
		ret = -ESRCH;
	}
	destroy_embryo(entry);
	return ret;
}
