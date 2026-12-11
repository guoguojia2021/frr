// SPDX-License-Identifier: GPL-2.0-or-later
#include <zebra.h>

#include "isisd/isis_te.c"
#include "test_common.h"

static struct ls_node_id test_node_id(uint8_t id)
{
	struct ls_node_id node = { .origin = ISIS_L2 };

	node.id.iso.sys_id[0] = 0x10;
	node.id.iso.sys_id[2] = 0x01;
	node.id.iso.sys_id[5] = id;
	node.id.iso.level = 2;
	return node;
}

static void test_lsp_router_scope(void)
{
	struct ls_ted *ted = ls_ted_new(1, "LSP router scope", 0);
	struct ls_node_id a = test_node_id(1), b = test_node_id(2);
	struct ls_node_id c = test_node_id(3), d = test_node_id(4);
	struct isis_ext_subtlvs tlvs = { 0 };
	struct isis_te_args args = { .ted = ted };
	const struct in_addr any = { .s_addr = INADDR_ANY };
	struct ls_vertex *source_a, *source_c;
	struct ls_attributes *attr;
	struct ls_edge *ab, *cd;

	source_a = ls_vertex_add(ted, ls_node_new(a, any, in6addr_any));
	ls_vertex_add(ted, ls_node_new(b, any, in6addr_any));
	source_c = ls_vertex_add(ted, ls_node_new(c, any, in6addr_any));
	ls_vertex_add(ted, ls_node_new(d, any, in6addr_any));
	SET_FLAG(tlvs.status, EXT_LLRI);
	tlvs.local_llri = 1;
	tlvs.remote_llri = 2;
	args.vertex = source_a;
	lsp_to_edge_cb(b.id.iso.sys_id, 10, false, &tlvs, &args);
	args.vertex = source_c;
	lsp_to_edge_cb(d.id.iso.sys_id, 10, false, &tlvs, &args);
	assert(edges_count(&ted->edges) == 2);
	attr = get_attributes(a, &tlvs);
	ab = ls_find_edge_by_source(ted, attr);
	ls_attributes_del(attr);
	attr = get_attributes(c, &tlvs);
	cd = ls_find_edge_by_source(ted, attr);
	ls_attributes_del(attr);
	assert(ab != cd);
	assert(ab->source == source_a);
	assert(ab->destination == ls_find_vertex_by_id(ted, b));
	assert(cd->source == source_c);
	assert(cd->destination == ls_find_vertex_by_id(ted, d));
	ls_ted_del_all(&ted);
}

static void test_lsp_equal_ids(void)
{
	struct ls_ted *ted = ls_ted_new(1, "LSP equal IDs", 0);
	struct ls_node_id a = test_node_id(1), b = test_node_id(2);
	struct isis_ext_subtlvs tlvs = { 0 };
	struct isis_te_args args = { .ted = ted };
	const struct in_addr any = { .s_addr = INADDR_ANY };
	struct ls_attributes *attr;
	struct ls_edge *ab;
	struct ls_vertex *source_a, *source_b;

	source_a = ls_vertex_add(ted, ls_node_new(a, any, in6addr_any));
	source_b = ls_vertex_add(ted, ls_node_new(b, any, in6addr_any));
	SET_FLAG(tlvs.status, EXT_LLRI);
	tlvs.local_llri = tlvs.remote_llri = 3;
	args.vertex = source_a;
	lsp_to_edge_cb(b.id.iso.sys_id, 10, false, &tlvs, &args);
	attr = get_attributes(a, &tlvs);
	ab = ls_find_edge_by_source(ted, attr);
	ls_attributes_del(attr);
	assert(ab);
	assert(ab->source == source_a);
	assert(ab->destination == source_b);
	args.vertex = source_b;
	lsp_to_edge_cb(a.id.iso.sys_id, 10, false, &tlvs, &args);
	assert(edges_count(&ted->edges) == 2);
	assert(ab->source == source_a);
	assert(ab->destination == source_b);
	ls_ted_del_all(&ted);
}

static void test_prefix_igp_flags(void)
{
	struct ls_ted *ted = ls_ted_new(1, "Prefix IGP flags", 0);
	struct ls_node_id a = test_node_id(1);
	struct isis_te_args args = { .ted = ted };
	const struct in_addr any = { .s_addr = INADDR_ANY };
	struct ls_vertex *vertex;
	struct ls_subnet *subnet;
	struct ls_prefix *pref;
	struct prefix p = {};

	vertex = ls_vertex_add(ted, ls_node_new(a, any, in6addr_any));
	args.vertex = vertex;
	args.mt_id = 0;
	args.export = false;

	p.family = AF_INET;
	p.prefixlen = 24;
	p.u.prefix4.s_addr = htonl(0x0a000000); /* 10.0.0.0/24 */

	/* Prefix reachability with the IS-IS up/down bit set. */
	lsp_to_subnet_cb(&p, 10, false, true, NULL, &args);
	subnet = ls_find_subnet(ted, &p, 0, a);
	assert(subnet);
	pref = subnet->ls_pref;
	assert(CHECK_FLAG(pref->flags, LS_PREF_IGP_FLAG));
	assert(pref->igp_flag == ISIS_IGP_FLAG_DOWN);

	/* Clearing the down bit must clear the IGP Flags in the TED. */
	lsp_to_subnet_cb(&p, 10, false, false, NULL, &args);
	assert(!CHECK_FLAG(pref->flags, LS_PREF_IGP_FLAG));
	assert(pref->igp_flag == 0);

	ls_ted_del_all(&ted);
}

static void test_prefix_route_tags(void)
{
	/* TLV 135: 10.0.0.0/24, down bit, Route Tag 100, Extended Tag 200. */
	const uint8_t raw[] = {
		0x87, 0x19,			       /* TLV 135, length 25 */
		0x00, 0x00, 0x00, 0x00,		       /* metric */
		0xd8,				       /* down | subtlv | /24 */
		0x0a, 0x00, 0x00,		       /* 10.0.0.0 */
		0x10,				       /* sub-TLV length */
		0x01, 0x04, 0x00, 0x00, 0x00, 0x64,   /* Route Tag 100 */
		0x02, 0x08, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0xc8,		       /* Extended Tag 200 */
	};
	struct stream *s = stream_new(sizeof(raw));
	struct isis_tlvs *tlvs = NULL;
	const char *log = NULL;
	struct isis_extended_ip_reach *r;
	struct ls_ted *ted;
	struct ls_node_id a = test_node_id(1);
	struct isis_te_args args;
	const struct in_addr any = { .s_addr = INADDR_ANY };
	struct ls_vertex *vertex;
	struct ls_subnet *subnet;
	struct ls_prefix *pref;

	stream_put(s, raw, sizeof(raw));
	stream_set_getp(s, 0);
	assert(isis_unpack_tlvs(STREAM_READABLE(s), s, &tlvs, &log) == 0);

	r = (struct isis_extended_ip_reach *)tlvs->extended_ip_reach.head;
	assert(r);
	assert(r->down);
	assert(r->subtlvs);
	assert(r->subtlvs->has_route_tag);
	assert(r->subtlvs->route_tag == 100);
	assert(r->subtlvs->has_extended_route_tag);
	assert(r->subtlvs->extended_route_tag == 200);

	/* Tags must survive a pack/unpack round trip. */
	struct stream *s2 = stream_new(sizeof(raw) + 64);
	struct isis_tlvs *tlvs2 = NULL;
	const char *log2 = NULL;
	struct isis_extended_ip_reach *r2;

	assert(isis_pack_tlvs(tlvs, s2, (size_t)-1, false, false) == 0);
	stream_set_getp(s2, 0);
	assert(isis_unpack_tlvs(STREAM_READABLE(s2), s2, &tlvs2, &log2) == 0);
	r2 = (struct isis_extended_ip_reach *)tlvs2->extended_ip_reach.head;
	assert(r2 && r2->subtlvs);
	assert(r2->subtlvs->has_route_tag && r2->subtlvs->route_tag == 100);
	assert(r2->subtlvs->has_extended_route_tag);
	assert(r2->subtlvs->extended_route_tag == 200);

	/* The parsed tags must be propagated into the TED prefix. */
	ted = ls_ted_new(1, "Prefix route tags", 0);
	vertex = ls_vertex_add(ted, ls_node_new(a, any, in6addr_any));
	memset(&args, 0, sizeof(args));
	args.ted = ted;
	args.vertex = vertex;

	lsp_to_subnet_cb((struct prefix *)&r->prefix, r->metric, false, r->down,
			 r->subtlvs, &args);
	subnet = ls_find_subnet(ted, (struct prefix *)&r->prefix, 0, a);
	assert(subnet);
	pref = subnet->ls_pref;
	assert(CHECK_FLAG(pref->flags, LS_PREF_IGP_FLAG));
	assert(pref->igp_flag == ISIS_IGP_FLAG_DOWN);
	assert(CHECK_FLAG(pref->flags, LS_PREF_ROUTE_TAG));
	assert(pref->route_tag == 100);
	assert(CHECK_FLAG(pref->flags, LS_PREF_EXTENDED_TAG));
	assert(pref->extended_tag == 200);

	ls_ted_del_all(&ted);
	isis_free_tlvs(tlvs2);
	stream_free(s2);
	isis_free_tlvs(tlvs);
	stream_free(s);
}

static void test_prefix_route_tags_multi(void)
{
	/*
	 * TLV 135: 10.0.0.0/24 carrying two 32-bit tags (sub-TLV length 8)
	 * and two 64-bit tags (sub-TLV length 16). RFC 5130 allows multiple
	 * tags and requires only the first one to be considered.
	 */
	const uint8_t raw[] = {
		0x87, 0x25,			       /* TLV 135, length 37 */
		0x00, 0x00, 0x00, 0x00,		       /* metric */
		0xd8,				       /* down | subtlv | /24 */
		0x0a, 0x00, 0x00,		       /* 10.0.0.0 */
		0x1c,				       /* sub-TLV length 28 */
		0x01, 0x08,			       /* Route Tag, length 8 */
		0x00, 0x00, 0x00, 0x64,		       /*   tag 100 */
		0x00, 0x00, 0x00, 0xc8,		       /*   tag 200 */
		0x02, 0x10,			       /* Extended Tag, length 16 */
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc8,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x2c,
	};
	struct stream *s = stream_new(sizeof(raw));
	struct isis_tlvs *tlvs = NULL;
	const char *log = NULL;
	struct isis_extended_ip_reach *r;

	stream_put(s, raw, sizeof(raw));
	stream_set_getp(s, 0);
	assert(isis_unpack_tlvs(STREAM_READABLE(s), s, &tlvs, &log) == 0);

	r = (struct isis_extended_ip_reach *)tlvs->extended_ip_reach.head;
	assert(r);
	assert(r->subtlvs);
	assert(r->subtlvs->has_route_tag);
	assert(r->subtlvs->route_tag == 100);
	assert(r->subtlvs->has_extended_route_tag);
	assert(r->subtlvs->extended_route_tag == 200);

	isis_free_tlvs(tlvs);
	stream_free(s);
}

static void test_prefix_repeated_advertisements(void)
{
	/*
	 * The same prefix can appear several times in one LSP. A later
	 * advertisement without tags or Prefix-SID must not clear the values
	 * learned from an earlier advertisement of the same parse; they are
	 * only cleared on a later parse that no longer has them at all, and an
	 * unchanged final value must not trigger an UPDATE.
	 */
	struct ls_ted *ted = ls_ted_new(1, "Prefix repeated advertisements", 0);
	struct ls_node_id a = test_node_id(1);
	struct isis_te_args args = { .ted = ted };
	const struct in_addr any = { .s_addr = INADDR_ANY };
	struct ls_vertex *vertex;
	struct ls_subnet *subnet;
	struct ls_prefix *pref;
	struct prefix p = {};
	struct isis_subtlvs subtlvs = {};
	struct isis_prefix_sid psid = { .value = 100 };
	struct isis_subtlvs ext_sid_tlvs = {};
	struct isis_prefix_sid ext_psid = {
		.flags = ISIS_PREFIX_SID_READVERTISED,
		.value = 200,
	};
	struct isis_subtlvs int_sid_tlvs = {};
	struct isis_prefix_sid int_psid = { .value = 100 };
	uint32_t gen;

	vertex = ls_vertex_add(ted, ls_node_new(a, any, in6addr_any));
	args.vertex = vertex;
	args.mt_id = 0;
	args.export = false;

	p.family = AF_INET;
	p.prefixlen = 24;
	p.u.prefix4.s_addr = htonl(0x0a000000); /* 10.0.0.0/24 */

	subtlvs.has_route_tag = true;
	subtlvs.route_tag = 42;
	subtlvs.has_extended_route_tag = true;
	subtlvs.extended_route_tag = 4200;
	subtlvs.prefix_sids.head = (struct isis_item *)&psid;
	subtlvs.prefix_sids.count = 1;

	gen = ++te_parse_gen;

	/* First advertisement of the parse carries all three attributes. */
	lsp_to_subnet_cb(&p, 10, false, false, &subtlvs, &args);
	subnet = ls_find_subnet(ted, &p, 0, a);
	assert(subnet);
	pref = subnet->ls_pref;
	assert(te_parse_gen == gen);
	lsp_finalize_prefix_attrs(pref, subnet);
	assert(CHECK_FLAG(pref->flags, LS_PREF_ROUTE_TAG));
	assert(pref->route_tag == 42);
	assert(CHECK_FLAG(pref->flags, LS_PREF_EXTENDED_TAG));
	assert(pref->extended_tag == 4200);
	assert(CHECK_FLAG(pref->flags, LS_PREF_SR));
	assert(pref->sr.sid == 100);

	/* Later advertisement in the same parse has no tags and no SID. */
	subnet->status = ORPHAN;
	pref->prior_pref_flags =
		pref->flags & (LS_PREF_ROUTE_TAG | LS_PREF_EXTENDED_TAG |
			       LS_PREF_SR);
	pref->prior_route_tag = pref->route_tag;
	pref->prior_extended_tag = pref->extended_tag;
	pref->prior_sr = pref->sr;
	pref->prior_metric = pref->metric;
	lsp_to_subnet_cb(&p, 10, false, false, NULL, &args);
	assert(te_parse_gen == gen);
	lsp_finalize_prefix_attrs(pref, subnet);
	assert(CHECK_FLAG(pref->flags, LS_PREF_ROUTE_TAG));
	assert(pref->route_tag == 42);
	assert(CHECK_FLAG(pref->flags, LS_PREF_EXTENDED_TAG));
	assert(pref->extended_tag == 4200);
	assert(CHECK_FLAG(pref->flags, LS_PREF_SR));
	assert(pref->sr.sid == 100);
	assert(pref->metric == 10);
	assert(subnet->status == SYNC);

	/*
	 * An untagged advertisement followed by an advertisement with the same
	 * tag as the previous parse must not mark the prefix UPDATE.
	 */
	subnet->status = SYNC;
	te_parse_gen++;
	lsp_to_subnet_cb(&p, 10, false, false, NULL, &args);
	lsp_to_subnet_cb(&p, 10, false, false, &subtlvs, &args);
	lsp_finalize_prefix_attrs(pref, subnet);
	assert(CHECK_FLAG(pref->flags, LS_PREF_ROUTE_TAG));
	assert(pref->route_tag == 42);
	assert(CHECK_FLAG(pref->flags, LS_PREF_EXTENDED_TAG));
	assert(pref->extended_tag == 4200);
	assert(CHECK_FLAG(pref->flags, LS_PREF_SR));
	assert(pref->sr.sid == 100);
	assert(subnet->status == SYNC);

	/* A new parse without any advertisement carrying them clears them. */
	pref->prior_pref_flags =
		pref->flags & (LS_PREF_ROUTE_TAG | LS_PREF_EXTENDED_TAG |
			       LS_PREF_SR);
	pref->prior_route_tag = pref->route_tag;
	pref->prior_extended_tag = pref->extended_tag;
	pref->prior_sr = pref->sr;
	pref->prior_metric = pref->metric;
	te_parse_gen++;
	subnet->status = SYNC;
	lsp_to_subnet_cb(&p, 10, false, false, NULL, &args);
	lsp_finalize_prefix_attrs(pref, subnet);
	assert(!CHECK_FLAG(pref->flags, LS_PREF_ROUTE_TAG));
	assert(pref->route_tag == 0);
	assert(!CHECK_FLAG(pref->flags, LS_PREF_EXTENDED_TAG));
	assert(pref->extended_tag == 0);
	assert(!CHECK_FLAG(pref->flags, LS_PREF_SR));
	assert(subnet->status == UPDATE);

	/*
	 * An external Prefix-SID followed by the internal copy must select the
	 * internal one regardless of advertisement order.
	 */
	ext_sid_tlvs.prefix_sids.head = (struct isis_item *)&ext_psid;
	ext_sid_tlvs.prefix_sids.count = 1;
	int_sid_tlvs.prefix_sids.head = (struct isis_item *)&int_psid;
	int_sid_tlvs.prefix_sids.count = 1;
	pref->prior_pref_flags =
		pref->flags & (LS_PREF_ROUTE_TAG | LS_PREF_EXTENDED_TAG |
			       LS_PREF_SR);
	pref->prior_sr = pref->sr;
	pref->prior_metric = pref->metric;
	te_parse_gen++;
	subnet->status = SYNC;
	lsp_to_subnet_cb(&p, 10, true, false, &ext_sid_tlvs, &args);
	lsp_to_subnet_cb(&p, 10, false, false, &int_sid_tlvs, &args);
	lsp_finalize_prefix_attrs(pref, subnet);
	assert(CHECK_FLAG(pref->flags, LS_PREF_SR));
	assert(pref->sr.sid == 100);
	assert(!CHECK_FLAG(pref->sr.sid_flag, ISIS_PREFIX_SID_READVERTISED));
	assert(subnet->status == UPDATE);

	ls_ted_del_all(&ted);
}

static void test_prefix_route_tags_malformed(void)
{
	/*
	 * A Route Tag sub-TLV with a length that is not a multiple of 4 must
	 * be skipped without failing the whole TLV/LSP.
	 */
	const uint8_t raw[] = {
		0x87, 0x11,			       /* TLV 135, length 17 */
		0x00, 0x00, 0x00, 0x00,		       /* metric */
		0xd8,				       /* down | subtlv | /24 */
		0x0a, 0x00, 0x00,		       /* 10.0.0.0 */
		0x08,				       /* sub-TLV length 8 */
		0x01, 0x06,			       /* Route Tag, length 6 */
		0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
	};
	struct stream *s = stream_new(sizeof(raw));
	struct isis_tlvs *tlvs = NULL;
	const char *log = NULL;
	struct isis_extended_ip_reach *r;

	stream_put(s, raw, sizeof(raw));
	stream_set_getp(s, 0);
	assert(isis_unpack_tlvs(STREAM_READABLE(s), s, &tlvs, &log) == 0);

	r = (struct isis_extended_ip_reach *)tlvs->extended_ip_reach.head;
	assert(r);
	assert(!r->subtlvs || !r->subtlvs->has_route_tag);

	isis_free_tlvs(tlvs);
	stream_free(s);
}

int main(int argc, char **argv)
{
	const struct {
		const char *name;
		void (*run)(void);
	} tests[] = {
		{ "LSP router scope", test_lsp_router_scope },
		{ "LSP equal IDs", test_lsp_equal_ids },
		{ "Prefix IGP flags", test_prefix_igp_flags },
		{ "Prefix route tags", test_prefix_route_tags },
		{ "Prefix route tags multi", test_prefix_route_tags_multi },
		{ "Prefix repeated advertisements",
		  test_prefix_repeated_advertisements },
		{ "Prefix route tags malformed",
		  test_prefix_route_tags_malformed },
	};
	bool matched = false;

	for (size_t i = 0; i < array_size(tests); i++) {
		if (argc > 1 && strcmp(argv[1], tests[i].name))
			continue;
		matched = true;
		tests[i].run();
		printf("%s: OK\n", tests[i].name);
	}
	return matched ? 0 : 1;
}
