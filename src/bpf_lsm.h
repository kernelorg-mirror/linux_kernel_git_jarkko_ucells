/* SPDX-License-Identifier: GPL-2.0-only */
// Copyright (c) 2026 Jarkko Sakkinen

#ifndef UCELLS_BPF_LSM_H
#define UCELLS_BPF_LSM_H

#include <stdbool.h>
#include <stdint.h>

struct ucells_lsm;

struct bpf_lsm {
	struct ucells_lsm *skel;
};

int bpf_lsm_load(struct bpf_lsm *out);
void bpf_lsm_destroy(struct bpf_lsm *lsm);
int bpf_lsm_upsert(struct bpf_lsm *lsm, uint32_t userns_inum, uint64_t cell_id,
		   uint64_t net_rights, bool no_net, bool single_id);
void bpf_lsm_remove(struct bpf_lsm *lsm, uint32_t userns_inum);

#endif
