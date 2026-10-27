// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Link-time stand-ins for what zebra/main.c would otherwise provide.
 *
 * libzebra.a deliberately excludes main.o so a gtest binary can bring its own
 * main(). The rest of the archive still references a handful of globals and two
 * functions that live in main.c, so they are reproduced here.
 *
 * Neither function is ever executed by a test: zebra_finalize() sits on the
 * daemon shutdown path and zebra_main_router_started() is only called from
 * zebra_ns_init(), and the suites enter neither. They exist purely to satisfy
 * the linker.
 */

#include <zebra.h>

#ifdef GNU_LINUX
#include <linux/rtnetlink.h>
#endif

#include "frrevent.h"
#include "log.h"
#include "privs.h"

#include "zebra/rib.h"
#include "zebra/zserv.h"
#include "zebra/zebra_router.h"

pid_t pid;

int preserve_bgp;

unsigned long zebra_config_fib_max;
unsigned long ZEBRA_TABLE_FIB_MAX = 51200;

bool v6_rr_semantics;
bool fpm_pic_nexthop = true;
bool v6_fib_single_weight;

/* Only consumed by setsockopt() on real netlink sockets, which tests never open. */
uint32_t rcvbufsize = 128 * 1024;

uint32_t rt_table_main_id = RT_TABLE_MAIN;

/* static, so it can never collide with pathd's own _caps_p under -fno-common. */
static zebra_capabilities_t zebra_stubs_caps[] = {};

struct zebra_privs_t zserv_privs = {
	.caps_p = zebra_stubs_caps,
	.cap_num_p = array_size(zebra_stubs_caps),
	.cap_num_i = 0,
};

void zebra_finalize(struct event *event)
{
	zlog_err("zebra_finalize() under gtest: the code under test shut zebra down");
	abort();
}

void zebra_main_router_started(void)
{
}
