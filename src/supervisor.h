/* SPDX-License-Identifier: GPL-2.0-only */
// Copyright (c) 2026 Jarkko Sakkinen

#ifndef UCELLS_SUPERVISOR_H
#define UCELLS_SUPERVISOR_H

#include "uapi.h"

struct dispatch_outcome;
struct seccomp_notif;
struct supervisor;
struct tracee;

int supervisor_create(struct supervisor **out);
void supervisor_destroy(struct supervisor *sup);
int supervisor_run(struct supervisor *sup, struct tracee *tracee, int listener,
		   int sigfd);

int caller_cred_from_pid(uint32_t pid, struct caller_cred *out);
int supervisor_cell_configure(struct supervisor *sup, int cfd,
			      const struct slot_action *action, int *aux_fd,
			      const struct caller_cred *caller);
int supervisor_cell_seal(struct supervisor *sup, int cfd,
			 const struct caller_cred *caller);
int supervisor_cell_kill(struct supervisor *sup, int cfd);
int supervisor_cell_idmap_fd(const struct supervisor *sup, int cfd);
int supervisor_pidfd_configure(struct supervisor *sup, int efd,
			       struct embryo_action *action, int *aux_fd);
int supervisor_cell_create(struct supervisor *sup, int32_t parent,
			   uint32_t flags, uint32_t pid);
void supervisor_cell_info_self(const struct supervisor *sup, uint64_t mask,
			       uint32_t pid, struct cell_info *out);
int supervisor_cell_info(const struct supervisor *sup, int cfd, uint64_t mask,
			 struct cell_info *out);
int supervisor_cell_open(struct supervisor *sup, int cfd, enum open_slot slot);
int supervisor_fsconfig_pidns(const struct supervisor *sup, int fsfd,
			      int pidns_fd);
int supervisor_pidfd_open_empty(struct supervisor *sup, int cfd, uint32_t flags,
				uint32_t pid);
int supervisor_pidfd_start(struct supervisor *sup, int efd);
int supervisor_sysctl_notification(struct supervisor *sup, int listener,
				   const struct seccomp_notif *notif,
				   struct dispatch_outcome *out);

#endif
