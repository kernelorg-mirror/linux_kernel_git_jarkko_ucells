// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2026 Jarkko Sakkinen

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "base.h"
#include "bpf_lsm.h"
#include "ucells_lsm.h"
#include "ucells_lsm.skel.h"

#define LSM_PATH "/sys/kernel/security/lsm"

static int require_bpf_lsm(void)
{
	char *line = NULL, *names, *name;
	size_t cap = 0;
	ssize_t len;
	FILE *file;
	int ret;

	file = fopen(LSM_PATH, "re");
	if (!file)
		return err_ctx(-errno, "read " LSM_PATH);

	errno = 0;
	len = getline(&line, &cap, file);
	if (len < 0) {
		ret = err_ctx(errno ? -errno : -EIO, "read " LSM_PATH);
		goto out;
	}
	if (len && line[len - 1] == '\n')
		line[len - 1] = '\0';
	names = line;
	while ((name = strsep(&names, ","))) {
		if (!strcmp(name, "bpf")) {
			ret = 0;
			goto out;
		}
	}
	ret = err_ctx(-EOPNOTSUPP, "BPF LSM is not enabled in " LSM_PATH);
out:
	free(line);
	fclose(file);
	return ret;
}

int bpf_lsm_load(struct bpf_lsm *out)
{
	struct ucells_lsm *skel;
	int ret;

	ret = require_bpf_lsm();
	if (ret)
		return ret;

	skel = ucells_lsm__open();
	if (!skel)
		return err_ctx(errno ? -errno : -EIO,
			       "open embedded BPF LSM object");

	skel->rodata->supervisor_tgid = getpid();
	ret = ucells_lsm__load(skel);
	if (ret < 0) {
		err_ctx(ret, "load embedded BPF LSM object");
		goto destroy;
	}
	ret = ucells_lsm__attach(skel);
	if (ret < 0) {
		err_ctx(ret, "attach BPF LSM programs");
		goto destroy;
	}
	out->skel = skel;
	return 0;

destroy:
	ucells_lsm__destroy(skel);
	return ret;
}

void bpf_lsm_destroy(struct bpf_lsm *lsm)
{
	ucells_lsm__destroy(lsm->skel);
	lsm->skel = NULL;
}

int bpf_lsm_upsert(struct bpf_lsm *lsm, uint32_t userns_inum, uint64_t cell_id,
		   uint64_t net_rights, bool no_net, bool single_id)
{
	const struct cell_policy policy = {cell_id, net_rights, no_net,
					   single_id};
	int ret;

	ret = bpf_map__update_elem(lsm->skel->maps.CELL_BY_USERNS, &userns_inum,
				   sizeof(userns_inum), &policy, sizeof(policy),
				   BPF_ANY);
	if (ret < 0)
		return err_ctx(ret,
			       "install BPF LSM policy for user namespace");
	return 0;
}

void bpf_lsm_remove(struct bpf_lsm *lsm, uint32_t userns_inum)
{
	int ret;

	ret = bpf_map__delete_elem(lsm->skel->maps.CELL_BY_USERNS, &userns_inum,
				   sizeof(userns_inum), 0);
	if (ret < 0 && ret != -ENOENT)
		fprintf(stderr, "ucells: remove BPF policy for userns %u: %s\n",
			userns_inum, strerror(-ret));
}
