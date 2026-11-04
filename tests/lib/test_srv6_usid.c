/*
 * SRv6 uSID helper test.
 *
 * This file is part of FRR.
 *
 * FRR is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2, or (at your option) any
 * later version.
 *
 * FRR is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program; see the file COPYING; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301 USA
 */

#include <zebra.h>
#include "srv6.h"

static struct in6_addr sid_of(const char *str)
{
	struct in6_addr addr;

	assert(inet_pton(AF_INET6, str, &addr) == 1);

	return addr;
}

static void expect_skip(const char *in, const char *want)
{
	struct in6_addr src = sid_of(in);
	struct in6_addr want_addr = sid_of(want);
	struct in6_addr got;

	srv6_usid_skip_first_hop(&src, &got);
	assert(IPV6_ADDR_SAME(&got, &want_addr));
}

static void test_hop_count(void)
{
	struct in6_addr sid;

	sid = sid_of("fd00:20c::");
	assert(srv6_usid_hop_count(&sid) == 0);

	sid = sid_of("fd00:20c:e110::");
	assert(srv6_usid_hop_count(&sid) == 1);

	sid = sid_of("fd00:20c:c1:371:8b1::");
	assert(srv6_usid_hop_count(&sid) == 3);

	/* all 6 hop slots occupied */
	sid = sid_of("fd00:20c:e001:2:3:4:5:6");
	assert(srv6_usid_hop_count(&sid) == 6);
}

static void test_first_hop_is_endx(void)
{
	struct in6_addr sid;

	/* no hop at all */
	sid = sid_of("fd00:20c::");
	assert(!srv6_usid_first_hop_is_endx(&sid));

	/* remote End SID, high nibble is neither E nor F */
	sid = sid_of("fd00:20c:c1:371:8b1::");
	assert(!srv6_usid_first_hop_is_endx(&sid));

	/* local End.X, 0xExxx */
	sid = sid_of("fd00:20c:e110:371:8b1::");
	assert(srv6_usid_first_hop_is_endx(&sid));

	/* local End.X, 0xFxxx */
	sid = sid_of("fd00:20c:f110::");
	assert(srv6_usid_first_hop_is_endx(&sid));

	/* boundary: 0xE000 and 0xDfff */
	sid = sid_of("fd00:20c:e000::");
	assert(srv6_usid_first_hop_is_endx(&sid));
	sid = sid_of("fd00:20c:dfff::");
	assert(!srv6_usid_first_hop_is_endx(&sid));
}

static void test_skip_first_hop(void)
{
	/* three hops -> two hops, block prefix preserved */
	expect_skip("fd00:20c:e110:371:8b1::", "fd00:20c:371:8b1::");

	/* single hop -> no hop left, only block prefix */
	expect_skip("fd00:20c:f110::", "fd00:20c::");

	/* full six hops -> five hops, tail zeroed */
	expect_skip("fd00:20c:e001:2:3:4:5:6", "fd00:20c:2:3:4:5:6:0");

	/* no hop -> unchanged block prefix */
	expect_skip("fd00:20c::", "fd00:20c::");

	/* skipping twice drains the list */
	{
		struct in6_addr a = sid_of("fd00:20c:e110:371::");
		struct in6_addr b, c;

		srv6_usid_skip_first_hop(&a, &b);
		assert(srv6_usid_hop_count(&b) == 1);
		srv6_usid_skip_first_hop(&b, &c);
		assert(srv6_usid_hop_count(&c) == 0);
	}
}

int main(int argc, char **argv)
{
	test_hop_count();
	test_first_hop_is_endx();
	test_skip_first_hop();
	printf("Simple test passed.\n");

	return 0;
}
