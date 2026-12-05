/* SPDX-License-Identifier: GPL-2.0-only */
// Copyright (c) 2026 Jarkko Sakkinen

#ifndef UCELLS_HANDLER_H
#define UCELLS_HANDLER_H

#include <linux/seccomp.h>

struct supervisor;

int handle_notification(int listener, struct supervisor *supervisor,
			const struct seccomp_notif *notif);

#endif
