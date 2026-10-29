#include <zebra.h>

#include "isisd/isis_spf.c"

#include "test_common.h"

static struct isis_vertex **vertices;
static size_t vertex_count;

static void setup_test_vertices(void)
{
	struct isis_spftree t = {
	};
	struct prefix_pair p = {
	};
	uint8_t node_id[7];

	vertices = XMALLOC(MTYPE_TMP, sizeof(*vertices) * 16);

	p.dest.family = AF_INET;
	p.dest.prefixlen = 24;
	inet_pton(AF_INET, "192.168.1.0", &p.dest.u.prefix4);
	vertices[vertex_count] = isis_vertex_new(&t, &p, VTYPE_IPREACH_TE);
	vertices[vertex_count]->d_N = 20;
	vertex_count++;

	p.dest.family = AF_INET;
	p.dest.prefixlen = 24;
	inet_pton(AF_INET, "192.168.2.0", &p.dest.u.prefix4);
	vertices[vertex_count] = isis_vertex_new(&t, &p, VTYPE_IPREACH_TE);
	vertices[vertex_count]->d_N = 20;
	vertex_count++;

	memset(node_id, 0, sizeof(node_id));
	node_id[6] = 1;
	vertices[vertex_count] = isis_vertex_new(&t, node_id,
						 VTYPE_PSEUDO_TE_IS);
	vertices[vertex_count]->d_N = 15;
	vertex_count++;

	memset(node_id, 0, sizeof(node_id));
	node_id[5] = 2;
	vertices[vertex_count] = isis_vertex_new(&t, node_id,
						 VTYPE_NONPSEUDO_TE_IS);
	vertices[vertex_count]->d_N = 15;
	vertex_count++;

	p.dest.family = AF_INET;
	p.dest.prefixlen = 24;
	inet_pton(AF_INET, "192.168.3.0", &p.dest.u.prefix4);
	vertices[vertex_count] = isis_vertex_new(&t, &p, VTYPE_IPREACH_TE);
	vertices[vertex_count]->d_N = 20;
	vertex_count++;
};

static void cleanup_test_vertices(void)
{
	for (size_t i = 0; i < vertex_count; i++)
		isis_vertex_del(vertices[i]);
	XFREE(MTYPE_TMP, vertices);
	vertex_count = 0;
}

static void test_ordered(void)
{
	struct isis_vertex_queue q;

	isis_vertex_queue_init(&q, NULL, true);
	for (size_t i = 0; i < vertex_count; i++)
		isis_vertex_queue_insert(&q, vertices[i]);

	assert(isis_vertex_queue_count(&q) == vertex_count);

	for (size_t i = 0; i < vertex_count; i++) {
		assert(isis_find_vertex(&q, &vertices[i]->N, vertices[i]->type) == vertices[i]);
	}

	assert(isis_vertex_queue_pop(&q) == vertices[2]);
	assert(isis_find_vertex(&q, &vertices[2]->N, vertices[2]->type) == NULL);

	assert(isis_vertex_queue_pop(&q) == vertices[3]);
	assert(isis_find_vertex(&q, &vertices[3]->N, vertices[3]->type) == NULL);

	assert(isis_vertex_queue_pop(&q) == vertices[0]);
	assert(isis_find_vertex(&q, &vertices[0]->N, vertices[0]->type) == NULL);

	assert(isis_vertex_queue_pop(&q) == vertices[1]);
	assert(isis_find_vertex(&q, &vertices[1]->N, vertices[1]->type) == NULL);

	isis_vertex_queue_delete(&q, vertices[4]);
	assert(isis_find_vertex(&q, &vertices[4]->N, vertices[4]->type) == NULL);

	assert(isis_vertex_queue_count(&q) == 0);
	assert(isis_vertex_queue_pop(&q) == NULL);

	isis_vertex_queue_free(&q);
}

static void test_adj_find_without_link_id(void)
{
	enum { ADJ_COUNT = 3 };
	const uint8_t id[ISIS_SYS_ID_LEN] = {0, 0, 0, 0, 0, 1};
	const unsigned int order[] = {2, 0, 1};
	uint16_t mt_set[] = {ISIS_MT_IPV4_UNICAST, ISIS_MT_IPV6_UNICAST};
	const int families[] = {AF_INET, AF_INET6};
	struct isis_circuit circuits[ADJ_COUNT] = {0};
	struct isis_adjacency adjs[ADJ_COUNT] = {0};
	struct isis_ext_subtlvs subtlvs = {0};
	struct list *adj_list = list_new();

	for (size_t i = 0; i < ADJ_COUNT; i++) {
		circuits[i].circ_type = CIRCUIT_T_P2P;
		memcpy(adjs[i].sysid, id, sizeof(id));
		adjs[i].level = IS_LEVEL_1;
		adjs[i].adj_state = ISIS_ADJ_UP;
		adjs[i].circuit = &circuits[i];
		adjs[i].mt_set = mt_set;
		adjs[i].mt_count = array_size(mt_set);
		adjs[i].nlpids.count = 2;
		adjs[i].nlpids.nlpids[0] = NLPID_IP;
		adjs[i].nlpids.nlpids[1] = NLPID_IPV6;
	}

	for (size_t f = 0; f < array_size(families); f++) {
		for (size_t i = 0; i < ADJ_COUNT; i++)
			listnode_add(adj_list, &adjs[order[i]]);
		assert(adj_find(adj_list, id, IS_LEVEL_1, mt_set[f], families[f],
				NULL) == &adjs[2]);
		for (size_t i = 0; i < ADJ_COUNT; i++) {
			struct isis_adjacency *found;

			found = adj_find(adj_list, id, IS_LEVEL_1, mt_set[f],
					 families[f], &subtlvs);
			assert(found == &adjs[order[i]]);
			listnode_delete(adj_list, found);
		}
		assert(listcount(adj_list) == 0);
		assert(adj_find(adj_list, id, IS_LEVEL_1, mt_set[f], families[f],
				&subtlvs) == NULL);
	}

	for (size_t i = 0; i < ADJ_COUNT; i++)
		listnode_add(adj_list, &adjs[order[i]]);
	adjs[2].adj_state = ISIS_ADJ_DOWN;
	assert(adj_find(adj_list, id, IS_LEVEL_1, ISIS_MT_IPV4_UNICAST,
			AF_INET, &subtlvs) == &adjs[0]);
	adjs[2].adj_state = ISIS_ADJ_UP;
	adjs[2].mt_count = 0;
	assert(adj_find(adj_list, id, IS_LEVEL_1, ISIS_MT_IPV4_UNICAST,
			AF_INET, &subtlvs) == &adjs[0]);
	adjs[2].mt_count = array_size(mt_set);
	adjs[2].nlpids.count = 0;
	assert(adj_find(adj_list, id, IS_LEVEL_1, ISIS_MT_IPV4_UNICAST,
			AF_INET, &subtlvs) == &adjs[0]);
	adjs[2].nlpids.count = 2;

	circuits[2].circ_type = CIRCUIT_T_BROADCAST;
	for (size_t f = 0; f < array_size(families); f++) {
		assert(adj_find(adj_list, id, IS_LEVEL_1, mt_set[f], families[f],
				&subtlvs) == &adjs[2]);
		assert(adj_find(adj_list, id, IS_LEVEL_1, mt_set[f], families[f],
				NULL) == &adjs[2]);
	}
	list_delete(&adj_list);
}

static void test_adj_find_link_id(void)
{
	const uint8_t id[ISIS_SYS_ID_LEN] = {0, 0, 0, 0, 0, 1};
	const unsigned int order[] = {2, 0, 1};
	const int families[] = {AF_INET, AF_INET6};
	uint16_t mt_set[] = {ISIS_MT_IPV4_UNICAST, ISIS_MT_IPV6_UNICAST};
	struct interface interfaces[3] = {0};
	struct isis_circuit circuits[3] = {0};
	struct isis_adjacency adjs[3] = {0};
	struct isis_ext_subtlvs subtlvs = {0};
	struct list *adj_list = list_new();

	for (size_t i = 0; i < array_size(adjs); i++) {
		interfaces[i].ifindex = 201 + i;
		circuits[i].interface = &interfaces[i];
		circuits[i].idx = i;
		circuits[i].circ_type = CIRCUIT_T_P2P;
		adjs[i].circuit = &circuits[i];
		adjs[i].adj_state = ISIS_ADJ_UP;
		adjs[i].mt_set = mt_set;
		adjs[i].mt_count = array_size(mt_set);
		adjs[i].nlpids.count = 2;
		adjs[i].nlpids.nlpids[0] = NLPID_IP;
		adjs[i].nlpids.nlpids[1] = NLPID_IPV6;
		memcpy(adjs[i].sysid, id, sizeof(id));
	}
	for (int level = IS_LEVEL_1; level <= IS_LEVEL_2; level++) {
		for (size_t f = 0; f < array_size(families); f++) {
			for (size_t i = 0; i < array_size(adjs); i++) {
				adjs[i].level = level;
				listnode_add(adj_list, &adjs[order[i]]);
			}
			subtlvs.status = EXT_LLRI | EXT_NEIGH_ADDR | EXT_NEIGH_ADDR6;
			for (size_t i = 0; i < array_size(adjs); i++) {
				struct isis_adjacency *found;

				subtlvs.local_llri = i;
				subtlvs.remote_llri = 201 + i;
				found = adj_find(adj_list, id, level, mt_set[f],
						 families[f], &subtlvs);
				assert(found == &adjs[i]);
				listnode_delete(adj_list, found);
			}
			assert(listcount(adj_list) == 0);
		}
	}

	for (size_t i = 0; i < array_size(adjs); i++) {
		adjs[i].level = IS_LEVEL_1;
		listnode_add(adj_list, &adjs[order[i]]);
	}
	subtlvs.status = EXT_LLRI;
	subtlvs.local_llri = UINT32_MAX;
	assert(adj_find(adj_list, id, IS_LEVEL_1, mt_set[0], AF_INET,
			&subtlvs) == NULL);
	subtlvs.local_llri = 0;
	adjs[0].adj_state = ISIS_ADJ_DOWN;
	assert(adj_find(adj_list, id, IS_LEVEL_1, mt_set[0], AF_INET,
			&subtlvs) == NULL);
	adjs[0].adj_state = ISIS_ADJ_UP;
	adjs[0].level = IS_LEVEL_2;
	assert(adj_find(adj_list, id, IS_LEVEL_1, mt_set[0], AF_INET,
			&subtlvs) == NULL);
	adjs[0].level = IS_LEVEL_1;
	adjs[0].sysid[5] = 2;
	assert(adj_find(adj_list, id, IS_LEVEL_1, mt_set[0], AF_INET,
			&subtlvs) == NULL);
	adjs[0].sysid[5] = 1;
	adjs[0].mt_count = 0;
	assert(adj_find(adj_list, id, IS_LEVEL_1, mt_set[0], AF_INET,
			&subtlvs) == NULL);
	adjs[0].mt_count = array_size(mt_set);
	adjs[0].nlpids.count = 0;
	assert(adj_find(adj_list, id, IS_LEVEL_1, mt_set[0], AF_INET,
			&subtlvs) == NULL);
	adjs[0].nlpids.count = 2;
	circuits[0].circ_type = CIRCUIT_T_BROADCAST;
	assert(adj_find(adj_list, id, IS_LEVEL_1, mt_set[0], AF_INET,
			&subtlvs) == NULL);
	circuits[0].circ_type = CIRCUIT_T_P2P;
	circuits[0].idx = 501;
	assert(adj_find(adj_list, id, IS_LEVEL_1, mt_set[0], AF_INET,
			&subtlvs) == NULL);
	subtlvs.local_llri = 501;
	assert(adj_find(adj_list, id, IS_LEVEL_1, mt_set[0], AF_INET,
			&subtlvs) == &adjs[0]);
	circuits[0].idx = 0;
	subtlvs.local_llri = 0;
	assert(adj_find(adj_list, id, IS_LEVEL_1, mt_set[0], AF_INET,
			&subtlvs) == &adjs[0]);
	subtlvs.status = EXT_DISABLE;
	assert(adj_find(adj_list, id, IS_LEVEL_1, mt_set[0], AF_INET,
			&subtlvs) == &adjs[2]);
	list_delete(&adj_list);
}

static void test_p2p_link_id_advertisement(void)
{
	uint16_t mt_set[] = {ISIS_MT_IPV4_UNICAST, ISIS_MT_IPV6_UNICAST};
	uint8_t id[ISIS_SYS_ID_LEN + 1] = {0, 0, 0, 0, 0, 1, 0};
	struct isis_area area = {.circuit_list = list_new()};
	struct isis_adjacency adj = {
		.mt_set = mt_set,
		.mt_count = array_size(mt_set),
	};
	struct isis_circuit circuit = {
		.area = &area,
		.circ_type = CIRCUIT_T_P2P,
		.u.p2p.neighbor = &adj,
	};
	struct isis_ext_subtlvs original = {.status = EXT_ADM_GRP, .adm_group = 42};
	const struct {
		int local;
		uint32_t remote;
	} ids[] = {
		{0, 0}, {0, 6}, {0, 7}, {0, 0},
		{101, 0}, {101, 6}, {101, 7}, {101, 0},
	};

	/* Production ext sub-TLVs always carry an initialized bitmap. */
	admin_group_init(&original.ext_admin_group);
	area_mt_init(&area);
	for (unsigned int mt = 0; mt < 2; mt++) {
		area_get_mt_setting(&area, ISIS_MT_IPV6_UNICAST)->enabled = mt;
		for (unsigned int te = 0; te < 2; te++) {
			circuit.ext = te ? &original : NULL;
			for (size_t i = 0; i < array_size(ids); i++) {
				struct isis_tlvs *tlvs = isis_alloc_tlvs();

				circuit.idx = ids[i].local;
				adj.ext_circuit_id = ids[i].remote;
				tlvs_add_mt_p2p(tlvs, &circuit, id, 12000);
				for (unsigned int f = 0; f < 1 + mt; f++) {
					struct isis_item_list *items = f
						? isis_get_mt_items(&tlvs->mt_reach, mt_set[f])
						: &tlvs->extended_reach;
					struct isis_extended_reach *reach =
						(struct isis_extended_reach *)items->head;

					assert(items->count == 1);
					assert(reach->metric == 12000);
					assert(reach->subtlvs);
					assert(IS_SUBTLV(reach->subtlvs, EXT_LLRI));
					assert(reach->subtlvs->local_llri == (uint32_t)circuit.idx);
					assert(reach->subtlvs->remote_llri == ids[i].remote);
					assert(reach->subtlvs != circuit.ext);
					if (te) {
						assert(IS_SUBTLV(reach->subtlvs, EXT_ADM_GRP));
						assert(reach->subtlvs->adm_group == 42);
					}
				}
				assert(original.status == EXT_ADM_GRP);
				assert(original.local_llri == 0);
				assert(original.remote_llri == 0);
				assert(circuit.ext == (te ? &original : NULL));
				isis_free_tlvs(tlvs);
			}
		}
	}
	area_mt_finish(&area);
	list_delete(&area.circuit_list);
	admin_group_term(&original.ext_admin_group);
}

static unsigned int link_id_log_count;
static char link_id_log[256];

static void capture_spf_log(struct zlog_target *target,
			    struct zlog_msg *msgs[], size_t count)
{
	for (size_t i = 0; i < count; i++) {
		size_t len;
		const char *text;

		if (zlog_msg_prio(msgs[i]) > target->prio_min)
			continue;
		assert(zlog_msg_prio(msgs[i]) == LOG_DEBUG);
		text = zlog_msg_text(msgs[i], &len);
		assert(memmem(text, len, "LLRI local ID", sizeof("LLRI local ID") - 1));
		assert(len < sizeof(link_id_log));
		memcpy(link_id_log, text, len);
		link_id_log[len] = '\0';
		link_id_log_count++;
	}
}

static void test_spf_adj_link_id_diagnostic(void)
{
	const struct {
		uint32_t metric;
		bool quiet, bad_address, no_address, broadcast, pseudonode;
		bool narrow, oldmetric, link_id, bad_link_id, zero_link_id;
	} cases[] = {
		{.metric = 9000},
		{.metric = 12000},
		{.metric = 9000, .quiet = true},
		{.metric = 12000, .bad_address = true},
		{.metric = 9000, .no_address = true},
		{.metric = 9000, .broadcast = true},
		{.metric = 9000, .pseudonode = true},
		{.metric = 9, .narrow = true, .oldmetric = true},
		{.metric = 10, .narrow = true, .oldmetric = true},
		{.metric = 10, .narrow = true},
		{.metric = 9, .narrow = true},
		{.metric = 9000, .link_id = true, .bad_address = true},
		{.metric = 12000, .link_id = true},
		{.metric = 9000, .link_id = true, .quiet = true},
		{.metric = 9000, .link_id = true, .bad_link_id = true},
		{.metric = 9000, .link_id = true, .bad_link_id = true, .pseudonode = true},
		{.metric = 12000, .link_id = true, .zero_link_id = true},
		{.metric = 9000, .link_id = true, .bad_link_id = true, .quiet = true},
	};
	static struct zlog_target target = {
		.prio_min = LOG_DEBUG,
		.logfn = capture_spf_log,
	};
	const int families[] = {AF_INET, AF_INET6};
	uint16_t mt_set[] = {ISIS_MT_IPV4_UNICAST, ISIS_MT_IPV6_UNICAST};
	const uint8_t desig_id[ISIS_SYS_ID_LEN + 1] = {0, 0, 0, 0, 0, 2, 1};
	unsigned long saved_debug = debug_spf_events;

	zlog_aux_init("isis-link-id-test: ", ZLOG_DISABLED);
	zlog_set_immediate(true);
	zlog_target_replace(NULL, &target);
	for (int level = IS_LEVEL_1; level <= IS_LEVEL_2; level++) {
		for (size_t f = 0; f < array_size(families); f++) {
			for (size_t i = 0; i < array_size(cases); i++) {
				struct isis_area area = {.oldmetric = cases[i].narrow};
				struct interface ifp = {.name = "test0"};
				struct isis_circuit circuit = {
					.area = &area,
					.interface = &ifp,
					.idx = cases[i].zero_link_id ? 0 : 101,
					.circ_type = cases[i].broadcast
							     ? CIRCUIT_T_BROADCAST
							     : CIRCUIT_T_P2P,
					.metric = {10, 11},
					.te_metric = {12000, 14000},
				};
				struct in_addr ipv4;
				struct in6_addr ipv6;
				struct isis_adjacency adj = {
					.sysid = {0, 0, 0, 0, 0, 1},
					.level = level,
					.adj_state = ISIS_ADJ_UP,
					.circuit = &circuit,
					.mt_set = mt_set,
					.mt_count = array_size(mt_set),
					.nlpids = {.count = 2,
						   .nlpids = {NLPID_IP, NLPID_IPV6}},
					.ipv4_addresses = &ipv4,
					.ipv4_address_count = 1,
					.global_ipv6_addrs = &ipv6,
					.global_ipv6_count = 1,
				};
				struct isis_ext_subtlvs subtlvs = {0};
				struct isis_lsp lsp = {0};
				struct lspdb_head lspdb;
				struct isis_spftree tree = {
					.level = level,
					.family = families[f],
					.mtid = mt_set[f],
					.lspdb = &lspdb,
					.sadj_list = list_new(),
				};
				struct list *adj_list = list_new();
				uint32_t metric = cases[i].metric
					+ (level - 1) * (cases[i].narrow ? 1 : 2000);
				bool no_address = cases[i].no_address
					|| cases[i].broadcast || cases[i].oldmetric;

				assert(inet_pton(AF_INET, "192.0.2.1", &ipv4) == 1);
				assert(inet_pton(AF_INET6, "2001:db8::1", &ipv6) == 1);
				subtlvs.status = f ? EXT_NEIGH_ADDR6 : EXT_NEIGH_ADDR;
				if (!cases[i].bad_address) {
					subtlvs.neigh_addr = ipv4;
					subtlvs.neigh_addr6 = ipv6;
				}
				if (cases[i].link_id) {
					subtlvs.status |= EXT_LLRI;
					subtlvs.local_llri = cases[i].bad_link_id
						? 102 : (uint32_t)circuit.idx;
				}
				lsp.hdr.rem_lifetime = 1200;
				memcpy(lsp.hdr.lsp_id, adj.sysid, ISIS_SYS_ID_LEN);
				lsp_db_init(&lspdb);
				lspdb_add(&lspdb, &lsp);
				isis_spf_node_list_init(&tree.adj_nodes);
				tree.sadj_list->del = isis_spf_adj_free;
				listnode_add(adj_list, &adj);
				debug_spf_events = cases[i].quiet ? 0 : DEBUG_SPF_EVENTS;
				link_id_log_count = 0;
				link_id_log[0] = '\0';

				spf_adj_list_parse_tlv(
					&tree, adj_list, lsp.hdr.lsp_id,
					cases[i].pseudonode ? desig_id : NULL,
					8000, metric, cases[i].oldmetric,
					no_address ? NULL : &subtlvs);
				if (!cases[i].pseudonode && cases[i].bad_link_id) {
					assert(listcount(tree.sadj_list) == 0);
					assert(listcount(adj_list) == 1);
				} else {
					struct isis_spf_adj *sadj = listnode_head(tree.sadj_list);

					assert(listcount(tree.sadj_list) == 1);
					assert(listcount(adj_list) == 0);
					assert(sadj->adj == &adj);
					assert(sadj->metric == (cases[i].pseudonode ? 8000 : metric));
					assert(isis_spf_node_find(&tree.adj_nodes, adj.sysid)
						       ->best_metric == sadj->metric);
				}
				bool link_log = cases[i].link_id && !cases[i].quiet
					&& !cases[i].pseudonode;

				assert(link_id_log_count == (unsigned int)link_log);
				if (link_log) {
					char expected[128];

					snprintf(expected, sizeof(expected),
						 "LLRI local ID %u, circuit idx %u: %s",
						 subtlvs.local_llri, (uint32_t)circuit.idx,
						 cases[i].bad_link_id ? "mismatch" : "matched");
					assert(strstr(link_id_log, expected));
					snprintf(expected, sizeof(expected), "L%d", level);
					assert(strstr(link_id_log, expected));
					assert(strstr(link_id_log, "test0"));
				}
				isis_spf_node_list_clear(&tree.adj_nodes);
				list_delete(&tree.sadj_list);
				list_delete(&adj_list);
				lspdb_del(&lspdb, &lsp);
				lsp_db_fini(&lspdb);
			}
		}
	}
	debug_spf_events = saved_debug;
	zlog_target_replace(&target, NULL);
	zlog_set_immediate(false);
}

int main(int argc, char **argv)
{
	setup_test_vertices();
	test_ordered();
	cleanup_test_vertices();
	test_adj_find_without_link_id();
	test_adj_find_link_id();
	test_p2p_link_id_advertisement();
	test_spf_adj_link_id_diagnostic();

	return 0;
}
