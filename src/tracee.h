/* SPDX-License-Identifier: GPL-2.0-only */
// Copyright (c) 2026 Jarkko Sakkinen

#ifndef UCELLS_TRACEE_H
#define UCELLS_TRACEE_H

#include <sys/types.h>

struct tracee {
	pid_t pid;
};

void tracee_destroy(struct tracee *tracee);
int tracee_poll_exit(struct tracee *tracee, int *exit_code);
void tracee_kill(struct tracee *tracee);

#endif
