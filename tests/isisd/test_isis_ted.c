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

int main(int argc, char **argv)
{
	const struct {
		const char *name;
		void (*run)(void);
	} tests[] = {
		{ "LSP router scope", test_lsp_router_scope },
		{ "LSP equal IDs", test_lsp_equal_ids },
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
