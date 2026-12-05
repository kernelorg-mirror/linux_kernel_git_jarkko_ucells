/* SPDX-License-Identifier: GPL-2.0-only */
// Copyright (c) 2026 Jarkko Sakkinen

#ifndef UCELLS_FDPASS_H
#define UCELLS_FDPASS_H

int fd_pair(int fds[2]);
int send_fd(int socket, int fd);
int recv_fd(int socket);

#endif
