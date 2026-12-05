/* SPDX-License-Identifier: GPL-2.0-only */
// Copyright (c) 2026 Opinsys Oy

#ifndef UCELLS_SECCOMP_FILTER_H
#define UCELLS_SECCOMP_FILTER_H

#include <asm/unistd.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>

#define SC_WORD(offset) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offset))
#define SC_OFFSET(field) offsetof(struct seccomp_data, field)
#define SC_LOAD(field) SC_WORD(SC_OFFSET(field))
#define SC_RET(action) BPF_STMT(BPF_RET | BPF_K, (action))
#define SC_EQ(value, yes, no)                                                  \
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (value), (yes), (no))

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define SC_ARG_LO(n) SC_LOAD(args[n])
#define SC_ARG_HI(n) SC_WORD(SC_OFFSET(args[n]) + 4)
#else
#define SC_ARG_LO(n) SC_WORD(SC_OFFSET(args[n]) + 4)
#define SC_ARG_HI(n) SC_LOAD(args[n])
#endif

#if defined(__x86_64__) && !defined(__ILP32__)
#define SC_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__) && !defined(__ILP32__)
#define SC_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#error "ucells seccomp requires x86-64 or AArch64 Linux"
#endif

#endif
