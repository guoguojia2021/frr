// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Link-time stand-ins for what pathd/path_main.c would otherwise provide.
 *
 * libpath.a already excludes path_main.c, so a gtest binary linking it has to
 * supply these itself. `master` is handed a real but never-run event loop by
 * tests/gtest/gtest_env.c, which is what keeps pathd's hook timers inert.
 */

#include <zebra.h>

#include "frrevent.h"
#include "privs.h"

#include "pathd/pathd.h"

struct event_loop *master;

bool srv6_tepolicy_hot_standby;

/* static, so it can never collide with zebra's own _caps_p under -fno-common. */
static zebra_capabilities_t pathd_stubs_caps[] = {};

struct zebra_privs_t pathd_privs = {
	.caps_p = pathd_stubs_caps,
	.cap_num_p = array_size(pathd_stubs_caps),
	.cap_num_i = 0,
};
