/* SPDX-License-Identifier: GPL-2.0-only */
// Copyright (c) 2026 Jarkko Sakkinen

#ifndef UCELLS_MEMORY_H
#define UCELLS_MEMORY_H

#include <stddef.h>
#include <stdint.h>

int read_tracee_bytes(int listener, uint64_t id, uint32_t pid, uint64_t addr,
		      void *out, size_t len);
int read_tracee_alloc(int listener, uint64_t id, uint32_t pid, uint64_t addr,
		      size_t len, void **out);
int read_tracee_cstring(int listener, uint64_t id, uint32_t pid, uint64_t addr,
			char *out, size_t max_len);
int write_tracee_bytes(int listener, uint64_t id, uint32_t pid, uint64_t addr,
		       const void *bytes, size_t len);
int dup_tracee_fd(int listener, uint64_t id, uint32_t pid, int remote_fd);

#endif
