/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (c) 2026 Jarkko Sakkinen */

#ifndef UCELLS_LSM_H
#define UCELLS_LSM_H

#include <linux/types.h>

struct cell_policy {
	__u64 cell_id;
	__u64 net_rights;
	__u32 no_net;
	__u32 single_id;
};

#endif
