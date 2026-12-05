// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2026 Jarkko Sakkinen

#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>

#include "base.h"
#include "memory.h"
#include "notify.h"
#include "uapi.h"

#define TRACEE_READ_PAGE_SIZE 4096

static int check_range(uint32_t pid, uint64_t addr)
{
	if (!addr || addr > UINTPTR_MAX)
		return -EFAULT;
	if (pid > INT_MAX)
		return -EINVAL;
	return 0;
}

static int read_bytes(int listener, uint64_t id, uint32_t pid, uint64_t addr,
		      void *out, size_t len)
{
	struct iovec local = {.iov_base = out, .iov_len = len};
	struct iovec remote = {
		.iov_base = (void *)(uintptr_t)addr,
		.iov_len = len,
	};
	ssize_t n;

	n = process_vm_readv((pid_t)pid, &local, 1, &remote, 1, 0);
	if (n < 0)
		return -errno;
	if ((size_t)n != len)
		return -EFAULT;
	return notif_is_id_valid(listener, id) ? 0 : -EINTR;
}

int read_tracee_bytes(int listener, uint64_t id, uint32_t pid, uint64_t addr,
		      void *out, size_t len)
{
	int ret;

	if (!len)
		return 0;
	ret = check_range(pid, addr);
	if (ret < 0)
		return ret;
	return read_bytes(listener, id, pid, addr, out, len);
}

int read_tracee_alloc(int listener, uint64_t id, uint32_t pid, uint64_t addr,
		      size_t len, void **out)
{
	void *data;
	int ret;

	if (!len) {
		*out = NULL;
		return 0;
	}
	ret = check_range(pid, addr);
	if (ret < 0)
		return ret;
	data = malloc(len);
	if (!data)
		return -ENOMEM;
	ret = read_bytes(listener, id, pid, addr, data, len);
	if (ret < 0) {
		free(data);
		return ret;
	}

	*out = data;
	return 0;
}

int read_tracee_cstring(int listener, uint64_t id, uint32_t pid, uint64_t addr,
			char *out, size_t max_len)
{
	size_t offset = 0;
	uintptr_t ptr;
	int ret;

	ret = check_range(pid, addr);
	if (ret < 0)
		return ret;
	ptr = (uintptr_t)addr;
	while (offset < max_len) {
		size_t page_rem = TRACEE_READ_PAGE_SIZE -
				  (ptr & (TRACEE_READ_PAGE_SIZE - 1));
		size_t len = max_len - offset;
		struct iovec local, remote;
		const char *nul;
		ssize_t n;

		if (len > page_rem)
			len = page_rem;
		local = (struct iovec){.iov_base = out + offset,
				       .iov_len = len};
		remote =
			(struct iovec){.iov_base = (void *)ptr, .iov_len = len};
		n = process_vm_readv((pid_t)pid, &local, 1, &remote, 1, 0);
		if (n < 0)
			return -errno;
		if (!n)
			return -EFAULT;
		nul = memchr(out + offset, 0, (size_t)n);
		if (nul) {
			if (!notif_is_id_valid(listener, id))
				return -EINTR;
			return valid_utf8(out, (size_t)(nul - out)) ? 0
								    : -EINVAL;
		}
		offset += (size_t)n;
		if (offset < max_len && (uintptr_t)n > UINTPTR_MAX - ptr)
			return -EFAULT;
		ptr += (uintptr_t)n;
	}

	return -ENAMETOOLONG;
}

int write_tracee_bytes(int listener, uint64_t id, uint32_t pid, uint64_t addr,
		       const void *bytes, size_t len)
{
	struct iovec local = {.iov_base = (void *)bytes, .iov_len = len};
	struct iovec remote = {
		.iov_base = (void *)(uintptr_t)addr,
		.iov_len = len,
	};
	ssize_t n;
	int ret;

	if (!addr)
		return -EFAULT;
	if (!notif_is_id_valid(listener, id))
		return -EINTR;
	ret = check_range(pid, addr);
	if (ret < 0)
		return ret;
	n = process_vm_writev((pid_t)pid, &local, 1, &remote, 1, 0);
	if (n < 0)
		return -errno;
	return (size_t)n == len ? 0 : -EFAULT;
}

int dup_tracee_fd(int listener, uint64_t id, uint32_t pid, int remote_fd)
{
	int pidfd, fd;

	if (remote_fd < 0)
		return -EBADF;
	if (pid > INT_MAX)
		return -EINVAL;

	/* A notification identifies a thread; PIDFD_THREAD is O_EXCL. */
	pidfd = syscall(__NR_pidfd_open, (pid_t)pid, O_EXCL);
	if (pidfd < 0)
		return -errno;
	fd = syscall(__NR_pidfd_getfd, pidfd, remote_fd, 0U);
	close_fd(pidfd);
	if (fd < 0)
		return -errno;
	if (!notif_is_id_valid(listener, id)) {
		close_fd(fd);
		return -EINTR;
	}

	return fd;
}
