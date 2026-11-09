// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * IS-IS Rout(e)ing protocol - BFD support
 * Copyright (C) 2018 Christian Franke
 */
#ifndef ISIS_BFD_H
#define ISIS_BFD_H

#include "isisd/isis_circuit.h"

struct event_loop;

void isis_bfd_circuit_cmd(struct isis_circuit *circuit);
void isis_bfd_init(struct event_loop *tm);

/* RFC 6213: BFD mode helpers */
struct isis_adjacency;
const char *isis_bfd_mode_str(enum isis_bfd_mode mode);
bool isis_bfd_strict_applies(const struct isis_adjacency *adj);
void isis_bfd_adj_establish(struct isis_adjacency *adj);
bool isis_bfd_adj_blocked(struct isis_adjacency *adj);
const char *isis_bfd_block_reason(const struct isis_adjacency *adj);
bool isis_bfd_hold_time_suppressed(struct isis_adjacency *adj);
void isis_bfd_peer_advertised_changed(struct isis_adjacency *adj);

#endif

