/* SPDX-License-Identifier: GPL-2.0-only */
// Copyright (c) 2026 Jarkko Sakkinen

#ifndef UCELLS_BUDGET_H
#define UCELLS_BUDGET_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

struct budget_path;
struct caller_cred;

struct budget_registry {
	struct budget_path *paths;
};

struct budget {
	int fd;
	uint64_t cgroup_id;
	struct budget_path *path;
	uid_t orig_uid;
	gid_t orig_gid;
	bool delegated;
};

/* Takes ownership of fd on success only. */
int budget_claim(int fd, const struct caller_cred *caller,
		 struct budget_registry *registry, struct budget *out);
int budget_delegate(struct budget *budget, uint32_t uid, uint32_t gid);
int budget_validate_spawn_cgroup(const struct budget *budget, int fd);
void budget_kill_all(const struct budget *budget);
/* Consumes the budget; false means lent IDs cannot be reclaimed safely. */
bool budget_teardown(struct budget *budget, struct budget_registry *registry);

#endif
