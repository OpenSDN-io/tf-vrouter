/*
 * qosmap.c -- utility to set and get qos mappings
 *
 * Copyright (c) 2016, Juniper Networks, Inc.
 * Copyright Contributors to the OpenSDN project
 * All rights reserved
 * Copyright Contributors to the OpenSDN project
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdbool.h>
#include <stdarg.h>

#include <sys/types.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/mman.h>
#if defined(__linux__)
#include <asm/types.h>

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if_ether.h>
#include <linux/dcbnl.h>
#endif

#include <net/if.h>
#if defined(__linux__)
#include <netinet/ether.h>
#endif

#include <json-c/json.h>

#include "vr_types.h"
#include "vr_qos.h"
#include "vr_flow.h"
#include "vr_mirror.h"
#include "vr_genetlink.h"
#include "nl_util.h"
#include "vr_os.h"
#include "ini_parser.h"
#include "vr_packet.h"

#define DCBX_MODE_CEE       1
#define DCBX_MODE_IEEE      2


static bool dump_pending = false;
static int marker = -1;

static unsigned int help_set, dump_fc_set, dump_qos_set;
static unsigned int get_fc_set, set_fc_set, fc_set;
static unsigned int get_qos_set, set_qos_set, delete_qos_set;
static unsigned int dscp_set, mpls_qos_set, dotonep_set, queue_set;
static unsigned int set_queue_set, pg_set, pg_bw_set, strict_set;
static unsigned int get_queue_set, tc_set, dcbx_set, default_tc;

static uint8_t dotonep, dscp, mpls_qos, fc, queue;
static uint8_t dcbx_mode, dcb_enable;
static unsigned int qos_index, if_index;
static uint8_t ifname[IFNAMSIZ];

struct priority priority_map;
struct nl_client *cl;

static int json_set = 0;
static json_object *json_root = NULL;
static json_object *json_rows = NULL;

#define if_printf(cond, ...) \
    ((cond) ? printf(__VA_ARGS__) : 0)

static void
flush_json(void)
{
    printf("\n\n%s\n\n",
            json_object_to_json_string_ext(json_root,
                JSON_C_TO_STRING_PRETTY | JSON_C_TO_STRING_NOSLASHESCAPE));
    json_object_put(json_root);
}

static json_object *
json_new_string_or_null(const char *str)
{
    return str ? json_object_new_string(str) : NULL;
}

/* In the JSON output, the messages about a failure go to "Error" */
static void
json_add_error(const char *fmt, ...)
{
    char msg[256];
    va_list args;

    va_start(args, fmt);
    vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);

    json_object_object_add(json_root, "Error", json_object_new_string(msg));
}

/* Puts one map (FC or QoS) into the JSON output: an object for --get-*,
 * an array element for --dump-* */
static void
qos_add_to_json(const char *table_name, json_object *json_obj)
{
    if (json_rows)
        json_object_array_add(json_rows, json_obj);
    else
        json_object_object_add(json_root, table_name, json_obj);
}

static const char *
dcbx_mode_str(void)
{
    if (dcbx_mode & DCB_CAP_DCBX_VER_IEEE)
        return "IEEE";
    else if (dcbx_mode & DCB_CAP_DCBX_VER_CEE)
        return "CEE";

    return "Unknown DCBX mode";
}

/* {"<prefix>0": values[0], "<prefix>1": values[1], ...} */
static json_object *
json_new_indexed_values(const char *prefix, uint8_t *values, unsigned int count)
{
    unsigned int i;
    char key[16];
    json_object *json_obj = json_object_new_object();

    for (i = 0; i < count; i++) {
        snprintf(key, sizeof(key), "%s%u", prefix, i);
        json_object_object_add(json_obj, key, json_object_new_int(values[i]));
    }

    return json_obj;
}

static void
dump_priority(void)
{
    unsigned int i;
    unsigned char ifname[IF_NAMESIZE];
    const char *dcbx_str;

    if_printf(!json_set, "Priority Operation\n");
    if_printf(!json_set, "Interface:                  %5s\n", if_indextoname(if_index, ifname));
    dcbx_str = dcbx_mode_str();

    if_printf(!json_set, "DCBX:                       %5s\n", dcbx_str);
    if_printf(!json_set, "DCB State:                  %5s\n", dcb_enable ? "Enabled" : "Disabled");

    if_printf(!json_set, "\n");
    if_printf(!json_set, "                            ");
    for (i = 0; i < NUM_TC; i++) {
        if_printf(!json_set, "   P%u", i);
    }
    if_printf(!json_set, "\n");
    if_printf(!json_set, "Traffic Class:              ");
    for (i = 0; i < NUM_TC; i++) {
        if_printf(!json_set, "%5u", priority_map.prio_to_tc[i]);
    }
    if_printf(!json_set, "\n");

    if_printf(!json_set, "\n");
    if_printf(!json_set, "                            ");
    for (i = 0; i < NUM_TC; i++) {
        if_printf(!json_set, "  TC%u", i);
    }
    if_printf(!json_set, "\n");

    if_printf(!json_set, "Priority Group:             ");
    for (i = 0; i < NUM_PG; i++) {
        if_printf(!json_set, "%5u", priority_map.tc_to_group[i]);
    }
    if_printf(!json_set, "\n");

    if_printf(!json_set, "\n");
    if_printf(!json_set, "                            ");
    for (i = 0; i < NUM_PG; i++) {
        if_printf(!json_set, "  PG%u", i);
    }
    if_printf(!json_set, "\n");
    if_printf(!json_set, "Priority Group Bandwidth:   ");
    for (i = 0; i < NUM_PG; i++) {
        if_printf(!json_set, "%5u", priority_map.prio_group_bw[i]);
    }
    if_printf(!json_set, "\n");
    if_printf(!json_set, "Strictness:                 ");
    for (i = 0; i < NUM_TC; i++) {
        if_printf(!json_set, "%5u", (priority_map.tc_strictness & (1 << i)) ? 1 : 0);
    }
    if_printf(!json_set, "\n");

    return;
}

/* JSON counterpart of dump_priority() */
static void
dump_priority_json(void)
{
    unsigned int i;
    unsigned char ifname[IF_NAMESIZE];
    uint8_t strictness[NUM_TC];
    json_object *json_prio = json_object_new_object();

    for (i = 0; i < NUM_TC; i++)
        strictness[i] = (priority_map.tc_strictness & (1 << i)) ? 1 : 0;

    json_object_object_add(json_prio, "Interface",
            json_new_string_or_null(if_indextoname(if_index, ifname)));
    json_object_object_add(json_prio, "DCBX",
            json_object_new_string(dcbx_mode_str()));
    json_object_object_add(json_prio, "DCB State",
            json_object_new_string(dcb_enable ? "Enabled" : "Disabled"));
    json_object_object_add(json_prio, "Traffic Class",
            json_new_indexed_values("P", priority_map.prio_to_tc, NUM_TC));
    json_object_object_add(json_prio, "Priority Group",
            json_new_indexed_values("TC", priority_map.tc_to_group, NUM_PG));
    json_object_object_add(json_prio, "Priority Group Bandwidth",
            json_new_indexed_values("PG", priority_map.prio_group_bw, NUM_PG));
    json_object_object_add(json_prio, "Strictness",
            json_new_indexed_values("TC", strictness, NUM_TC));

    json_object_object_add(json_root, "Priority Operation", json_prio);

    return;
}

static void
fc_map_req_process(void *s)
{
    unsigned int i;
    vr_fc_map_req *req = (vr_fc_map_req *)s;

    if (marker == -1) {
        if (json_set)
            json_object_object_add(json_root, "Forwarding Class Map",
                    json_object_new_int(req->fmr_rid));
        if_printf(!json_set, "Forwarding Class Map %d\n", req->fmr_rid);
        if_printf(!json_set, " FC            DSCP  EXP  .1p    Queue\n");
    }

    for (i = 0; i < req->fmr_id_size; i++) {
        if_printf(!json_set, "%3u        %8u  %3u  %3u %8u\n",
                req->fmr_id[i], req->fmr_dscp[i], req->fmr_mpls_qos[i],
                req->fmr_dotonep[i], req->fmr_queue_id[i]);
    }

    if (json_set) {
        json_object *json_fc;
        unsigned int j;

        for (j = 0; j < req->fmr_id_size; j++) {
            json_fc = json_object_new_object();
            json_object_object_add(json_fc, "FC",
                    json_object_new_int(req->fmr_id[j]));
            json_object_object_add(json_fc, "DSCP",
                    json_object_new_int(req->fmr_dscp[j]));
            json_object_object_add(json_fc, "EXP",
                    json_object_new_int(req->fmr_mpls_qos[j]));
            json_object_object_add(json_fc, ".1p",
                    json_object_new_int(req->fmr_dotonep[j]));
            json_object_object_add(json_fc, "Queue",
                    json_object_new_int(req->fmr_queue_id[j]));
            qos_add_to_json("fc", json_fc);
        }
    }

    if (i > 0) {
        marker = (unsigned int)(req->fmr_id[i - 1]);
    }

    return;
}

/* One "<header>  FC" section of a QoS map: only the mapped entries */
static void
qos_map_print_section(const char *header, int8_t *values, int8_t *fc_ids,
        unsigned int size)
{
    unsigned int i;

    if (!size)
        return;

    if_printf(!json_set, "%s", header);
    for (i = 0; i < size; i++) {
        if (fc_ids[i])
            if_printf(!json_set, "%8u        %8u\n", values[i], fc_ids[i]);
    }
    if_printf(!json_set, "\n");

    return;
}

/* JSON counterpart of qos_map_print_section() */
static json_object *
qos_map_section_json(const char *key, int8_t *values, int8_t *fc_ids,
        unsigned int size)
{
    unsigned int i;
    json_object *json_entry, *json_section = json_object_new_array();

    for (i = 0; i < size; i++) {
        if (!fc_ids[i])
            continue;

        json_entry = json_object_new_object();
        json_object_object_add(json_entry, key,
                json_object_new_int(values[i]));
        json_object_object_add(json_entry, "FC",
                json_object_new_int(fc_ids[i]));
        json_object_array_add(json_section, json_entry);
    }

    return json_section;
}

static void
qos_map_req_process(void *s)
{
    vr_qos_map_req *req = (vr_qos_map_req *)s;
    json_object *json_qos;

    if_printf(!json_set, "QOS Map %d/%d\n", req->qmr_rid, req->qmr_id);
    qos_map_print_section("    DSCP              FC\n", req->qmr_dscp,
            req->qmr_dscp_fc_id, req->qmr_dscp_size);
    qos_map_print_section("     EXP              FC\n", req->qmr_mpls_qos,
            req->qmr_mpls_qos_fc_id, req->qmr_mpls_qos_size);
    qos_map_print_section(" DOTONEP              FC\n", req->qmr_dotonep,
            req->qmr_dotonep_fc_id, req->qmr_dotonep_size);

    if_printf(!json_set, "\n");
    marker = req->qmr_id;

    if (json_set) {
        json_qos = json_object_new_object();
        json_object_object_add(json_qos, "Rid", json_object_new_int(req->qmr_rid));
        json_object_object_add(json_qos, "Id", json_object_new_int(req->qmr_id));
        json_object_object_add(json_qos, "DSCP",
                qos_map_section_json("DSCP", req->qmr_dscp,
                    req->qmr_dscp_fc_id, req->qmr_dscp_size));
        json_object_object_add(json_qos, "EXP",
                qos_map_section_json("EXP", req->qmr_mpls_qos,
                    req->qmr_mpls_qos_fc_id, req->qmr_mpls_qos_size));
        json_object_object_add(json_qos, "DOTONEP",
                qos_map_section_json("DOTONEP", req->qmr_dotonep,
                    req->qmr_dotonep_fc_id, req->qmr_dotonep_size));
        qos_add_to_json("qos", json_qos);
    }

    return;
}

static void
response_process(void *s)
{
    vr_response_common_process((vr_response *)s, &dump_pending);
    return;
}

static void
qosmap_fill_nl_callbacks()
{
    nl_cb.vr_fc_map_req_process = fc_map_req_process;
    nl_cb.vr_qos_map_req_process = qos_map_req_process;
    nl_cb.vr_response_process = response_process;
}

static int
vr_qos_map_op(void)
{
    int ret;
    unsigned int num_dscp, num_mpls_qos, num_dotonep;
    bool dump = false;

op_retry:
    num_dscp = num_mpls_qos = num_dotonep = 0;

    if (get_fc_set) {
        ret = vr_send_fc_map_get(cl, 0, qos_index);
    } else if (set_fc_set) {
        ret = vr_send_fc_map_add(cl, 0, (int16_t *)&qos_index, 1,
                &dscp, &mpls_qos, &dotonep, &queue);
    } else if (dump_fc_set) {
        dump = true;
        ret = vr_send_fc_map_dump(cl, 0, marker);
    } else if (get_qos_set) {
        ret = vr_send_qos_map_get(cl, 0, qos_index);
    } else if (set_qos_set) {
        if (dscp_set)
            num_dscp = 1;
        if (mpls_qos_set)
            num_mpls_qos = 1;
        if (dotonep_set)
            num_dotonep = 1;

        ret = vr_send_qos_map_add(cl, 0, qos_index,
                &dscp, num_dscp, &fc,
                &mpls_qos, num_mpls_qos, &fc,
                &dotonep, num_dotonep, &fc);
    } else if (dump_qos_set) {
        ret = vr_send_qos_map_dump(cl, 0, marker);
        dump = true;
    } else if (delete_qos_set) {
        ret = vr_send_qos_map_delete(cl, 0, qos_index);
    } else {
        ret = -EINVAL;
    }


    if (ret < 0)
        return ret;

    ret = vr_recvmsg(cl, dump);
    if (ret <= 0)
        return ret;

    if (dump_pending)
        goto op_retry;

    return ret;
}

static int
interface_queue_get(void)
{
    int ret;

    ret = vr_send_get_dcbx(cl, ifname);
    if (ret < 0) {
        if_printf(!json_set, "vRouter: GET of DCBX mode failed\n");
        if (json_set)
            json_add_error("vRouter: GET of DCBX mode failed");
        return ret;
    }
    dcbx_mode = ret;

    if (dcbx_mode & DCB_CAP_DCBX_VER_CEE) {
        ret = vr_send_get_dcb_state(cl, ifname);
        if (ret < 0) {
            if_printf(!json_set, "vRouter: GET of DCB state failed\n");
            if (json_set)
                json_add_error("vRouter: GET of DCB state failed");
            return ret;
        }

        dcb_enable = ret;

        memset(&priority_map, 0, sizeof(priority_map));
        ret = vr_send_get_priority_config(cl, ifname, &priority_map);
    } else if (dcbx_mode & DCB_CAP_DCBX_VER_IEEE) {
        ret = vr_send_get_ieee_ets(cl, ifname, &priority_map);
    } else {
        if_printf(!json_set, "vRouter: Unknown DCBX mode %x\n", dcbx_mode);
        if (json_set)
            json_add_error("vRouter: Unknown DCBX mode %x", dcbx_mode);
        return 0;
    }

    if (ret < 0) {
        if_printf(!json_set, "GET Priority Config failed on interface %s\n", ifname);
        if (json_set)
            json_add_error("GET Priority Config failed on interface %s", ifname);
        return ret;
    }

    dump_priority();
    if (json_set)
        dump_priority_json();

    return 0;
}

static int
interface_queue_set(void)
{
    int ret, i;

    ret = vr_send_set_dcbx(cl, ifname, dcbx_mode | DCB_CAP_DCBX_HOST);
    if (ret < 0)
        return ret;

    if (dcbx_mode == DCB_CAP_DCBX_VER_CEE) {
        ret = vr_send_set_dcb_state(cl, ifname, 1);
        if (ret < 0)
            return ret;

        ret = vr_send_set_priority_config(cl, ifname, &priority_map);
        if (ret < 0)
            return ret;

        ret = vr_send_set_dcb_all(cl, ifname);
        if (ret < 0)
            return ret;
    } else if (dcbx_mode == DCB_CAP_DCBX_VER_IEEE) {
        for (i = 0; i < 8; i++)
            priority_map.tc_to_group[i] = i;

        ret = vr_send_set_ieee_ets(cl, ifname, &priority_map);
        if (ret < 0)
            return ret;
    }

    return 0;
}

static int
qos_map_op(void)
{
    int ret;

    if (set_queue_set) {
        ret = interface_queue_set();
    } else if (get_queue_set) {
        ret = interface_queue_get();
    } else {
        ret = vr_qos_map_op();
    }

    return ret;
}

enum opt_qos_index {
    DCBX_MODE_OPT_INDEX,
    DELETE_QOS_MAP_OPT_INDEX,
    DUMP_FC_OPT_INDEX,
    DUMP_QOS_MAP_OPT_INDEX,
    DOTONEP_OPT_INDEX,
    DSCP_OPT_INDEX,
    MPLS_QOS_OPT_INDEX,
    FC_OPT_INDEX,
    GET_FC_OPT_INDEX,
    GET_QOS_MAP_OPT_INDEX,
    GET_QUEUE_OPT_INDEX,
    PRIORITY_GROUP_OPT_INDEX,
    PRIORITY_GROUP_BW_OPT_INDEX,
    QUEUE_ID_OPT_INDEX,
    SET_FC_OPT_INDEX,
    SET_QOS_MAP_OPT_INDEX,
    SET_QUEUE_OPT_INDEX,
    STRICT_OPT_INDEX,
    TC_OPT_INDEX,
    HELP_OPT_INDEX,
    JSON_OPT_INDEX,
    MAX_OPT_INDEX
};


static int
extract_priority_to_tc_map(char *up2tc)
{
    char *tok;
    uint8_t *prio_to_tc = priority_map.prio_to_tc;
    unsigned int length, offset = 0, i = 0;
    unsigned long tc;

    length = strlen(up2tc);
    do {
        tok = vr_extract_token(up2tc + offset, ',');
        if (tok) {
            errno = 0;
            tc = strtoul(tok, NULL, 0);
            if (errno || tc > 7) {
                printf("Invalid value in the priority to tc mapping\n");
                return EINVAL;
            }
            prio_to_tc[i] = tc;
        }

        offset += strlen(tok) + 1;
    } while (tok && (++i < NUM_PRIO) && (offset < length));

    return 0;
}

static int
extract_strictness_map(char *strictness)
{
    unsigned int i;

    if (strlen(strictness) > NUM_TC) {
        printf("Invalid value in strictness\n");
        return EINVAL;
    }

    for (i = 0; i < NUM_TC; i++) {
        if (strictness[i] != '0') {
            if (strictness[i] != '1') {
                printf("Invalid value in strictness\n");
                return EINVAL;
            }
            priority_map.tc_strictness |= (1 << i);
        }
    }

    return 0;
}


static int
extract_priority_group_bandwidth(char *pgbw_string)
{
    char *tok;
    uint8_t *priority_group_bw = priority_map.prio_group_bw;
    unsigned int length, offset = 0, i = 0;
    unsigned long bandwidth;

    length = strlen(pgbw_string);
    do {
        tok = vr_extract_token(pgbw_string + offset, ',');
        if (tok) {
            errno = 0;
            bandwidth = strtoul(tok, NULL, 0);
            if (errno || (bandwidth > 100)) {
                printf("Invalid value in the priority group bandwidth\n");
                return EINVAL;
            }
            priority_group_bw[i] = bandwidth;
        }

        offset += strlen(tok) + 1;
    } while (tok && (++i < NUM_PG) && (offset < length));

    return 0;
}

static int
extract_priority_groups(char *pg_string)
{
    char *tok;
    uint8_t *tc_to_group = priority_map.tc_to_group;
    unsigned int length, offset = 0, i = 0;
    unsigned long group;

    length = strlen(pg_string);
    do {
        tok = vr_extract_token(pg_string + offset, ',');
        if (tok) {
            errno = 0;
            group = strtoul(tok, NULL, 0);
            if (errno) {
                printf("Invalid value in the priority groups\n");
                return EINVAL;
            }
            tc_to_group[i] = group;
        }

        offset += strlen(tok) + 1;
    } while (tok && (++i < NUM_TC) && (offset < length));

    return 0;
}

static int
get_dcbx_mode(char *mode)
{
    unsigned int len, op_mode = -EINVAL;

    len = strlen(mode);
    if (!len || len < 3 || len > 4)
        return op_mode;

    if (!strncmp(mode, "cee", strlen("cee")))
        op_mode = DCB_CAP_DCBX_VER_CEE;
    else if (!strncmp(mode, "ieee", strlen("ieee")))
        op_mode = DCB_CAP_DCBX_VER_IEEE;

    return op_mode;
}

static struct option long_options[] = {
    [DCBX_MODE_OPT_INDEX]           = {"dcbx",          required_argument,  &dcbx_set,          1},
    [DELETE_QOS_MAP_OPT_INDEX]      = {"delete-qos",    required_argument,  &delete_qos_set,    1},
    [DUMP_FC_OPT_INDEX]             = {"dump-fc",       no_argument,        &dump_fc_set,       1},
    [DUMP_QOS_MAP_OPT_INDEX]        = {"dump-qos",      no_argument,        &dump_qos_set,      1},
    [DOTONEP_OPT_INDEX]             = {"dotonep",       required_argument,  &dotonep_set,       1},
    [DSCP_OPT_INDEX]                = {"dscp",          required_argument,  &dscp_set,          1},
    [MPLS_QOS_OPT_INDEX]            = {"mpls_qos",      required_argument,  &mpls_qos_set,      1},
    [FC_OPT_INDEX]                  = {"fc",            required_argument,  &fc_set,            1},
    [GET_FC_OPT_INDEX]              = {"get-fc",        required_argument,  &get_fc_set,        1},
    [GET_QOS_MAP_OPT_INDEX]         = {"get-qos",       required_argument,  &get_qos_set,       1},
    [GET_QUEUE_OPT_INDEX]           = {"get-queue",     required_argument,  &get_queue_set,     1},
    [PRIORITY_GROUP_OPT_INDEX]      = {"pg",            required_argument,  &pg_set,            1},
    [PRIORITY_GROUP_BW_OPT_INDEX]   = {"bw",            required_argument,  &pg_bw_set,         1},
    [QUEUE_ID_OPT_INDEX]            = {"queue",         required_argument,  &queue_set,         1},
    [SET_FC_OPT_INDEX]              = {"set-fc",        required_argument,  &set_fc_set,        1},
    [SET_QOS_MAP_OPT_INDEX]         = {"set-qos",       required_argument,  &set_qos_set,       1},
    [SET_QUEUE_OPT_INDEX]           = {"set-queue",     required_argument,  &set_queue_set,     1},
    [STRICT_OPT_INDEX]              = {"strict",        required_argument,  &strict_set,        1},
    [TC_OPT_INDEX]                  = {"tc",            required_argument,  &tc_set,            1},
    [HELP_OPT_INDEX]                = {"help",          no_argument,        &help_set,          1},
    [JSON_OPT_INDEX]                = {"json",          no_argument,        &json_set,          1},
    [MAX_OPT_INDEX]                 = { NULL,           0,                  0,                  0}
};


static void
Usage(void)
{
    printf("qosmap --get-fc <fc-id>\n");
    printf("       --set-fc <fc-id> <--dscp | --mpls_qos | --dotonep | --queue> <value>\n");
    printf("       --get-qos <index>\n");
    printf("       --set-qos <index> <--dscp | --mpls_qos | --dotonep> <value> --fc <fc-id>\n");
    printf("       --set-queue <ifname> --dcbx <cee | ieee> --pg 0,1,2.. --bw 10,20,.. --strict 101..\n");
    printf("       --get-queue <ifname>\n");
    printf("       --dump-fc\n");
    printf("       --dump-qos\n");
    printf("       --delete-qos <index>\n");
    printf("\n");
    printf("--json Formats the output as a JSON (only with --get-fc, --get-qos,\n");
    printf("       --get-queue, --dump-fc and --dump-qos)\n");

    exit(EINVAL);

    return;
}

static void
build_default_priority_to_tc_map(void)
{
    unsigned int i;
    if (dcbx_mode == DCB_CAP_DCBX_VER_IEEE) {
        for (i = 0; i < NUM_TC; i++) {
            priority_map.prio_to_tc[i] = i;
        }
        default_tc = 1;
    } else if (dcbx_mode == DCB_CAP_DCBX_VER_CEE) {
        for (i = 0; i < NUM_TC; i++) {
            priority_map.prio_to_tc[i] = priority_map.tc_to_group[i];
        }
        default_tc = 1;
    } else {
        printf("Incorrect mode \n");
        Usage();
        return;
    }

    return;
}

static void
validate_options(void)
{
    bool strict_bw_specified = false;

    unsigned int i, aggregate_bw = 0;
    unsigned int set = dotonep_set + mpls_qos_set + dscp_set + queue_set;
    unsigned int op_set = get_fc_set + get_qos_set + set_fc_set +
        set_qos_set + dump_fc_set + dump_qos_set + delete_qos_set + get_queue_set;

    if (set_queue_set && tc_set != 1) {
        build_default_priority_to_tc_map();
    }

    unsigned int prio_opt_set = dcbx_set + set_queue_set + pg_set + pg_bw_set + strict_set + tc_set + default_tc;

    if ((prio_opt_set || get_queue_set) &&
            (get_platform() != LINUX_PLATFORM)) {
        printf("Queue options are valid only for kernel based vRouter\n");
        exit(EINVAL);
    }

    if (op_set) {
        if (op_set != 1 || prio_opt_set) {
            goto exit_options;
        }
    } else if (prio_opt_set) {
        if (dcbx_mode & DCB_CAP_DCBX_VER_IEEE) {
            if (pg_set) {
                printf("--pg option is not accepted for IEEE mode\n");
                goto exit_options;
            }

            if (prio_opt_set != 5)
                goto exit_options;
        } else {
            if (prio_opt_set != 6) {
                goto exit_options;
            }
        }
    } else {
        goto exit_options;
    }

    if (get_fc_set) {
        if (fc_set || set) {
            printf("Invalid arguments for --get-fc\n");
            goto exit_options;
        }
    } else if (get_qos_set) {
        if (fc_set || set) {
            printf("Invalid arguments to --get-qos\n");
            goto exit_options;
        }
    } else if (set_fc_set) {
        if (fc_set || (set != 4)) {
            printf("Invalid options to --set-fc\n");
            goto exit_options;
        }
    } else if (set_qos_set) {
        if (set != 1 || !fc_set) {
            printf("Invalid options to --set-qos\n");
            goto exit_options;
        }
    } else if (dump_fc_set || dump_qos_set || delete_qos_set) {
        if (set) {
            printf("Invalid options\n");
            goto exit_options;
        }
    } else if (prio_opt_set) {
        if (set_queue_set) {
            for (i = 0; i < NUM_PG; i++) {
                if ((priority_map.tc_strictness & (1 << i)) &&
                        (priority_map.prio_group_bw[i])) {
                    if (!strict_bw_specified) {
                        strict_bw_specified = true;
                        printf("NOTE: Bandwidth specification does not work ");
                        printf("with strict priority\n");
                    }
                    priority_map.prio_group_bw[i] = 0;
                }

                aggregate_bw += priority_map.prio_group_bw[i];
                if (aggregate_bw > 100) {
                    printf("Aggregate bandwidth is greater than 100\n");
                    goto exit_options;
                }
            }
        }

        dump_priority();
    } else if (get_queue_set) {
        if (set) {
            printf("Invalid options\n");
            goto exit_options;
        }
    }

    return;

exit_options:
    Usage();
    return;
}

static void
parse_long_opts(int opt_index, char *opt_arg)
{
    unsigned int i;

    errno = 0;

    switch (opt_index) {
    case DCBX_MODE_OPT_INDEX:
        dcbx_mode = get_dcbx_mode(opt_arg);
        if (dcbx_mode < 0) {
            Usage();
        }

        if (dcbx_mode == DCB_CAP_DCBX_VER_IEEE) {
            for (i = 0; i < NUM_TC; i++) {
                priority_map.tc_to_group[i] = i;
            }
        }

        break;

    case DOTONEP_OPT_INDEX:
        dotonep = strtoul(opt_arg, NULL, 0);
        break;

    case DSCP_OPT_INDEX:
        dscp = strtoul(opt_arg, NULL, 0);
        break;

    case DUMP_FC_OPT_INDEX:
    case DUMP_QOS_MAP_OPT_INDEX:
    case JSON_OPT_INDEX:
        break;

    case PRIORITY_GROUP_OPT_INDEX:
        if (extract_priority_groups(optarg)) {
            Usage();
        }
        break;

    case PRIORITY_GROUP_BW_OPT_INDEX:
        if (extract_priority_group_bandwidth(optarg)) {
            Usage();
        }
        break;

    case MPLS_QOS_OPT_INDEX:
        mpls_qos = strtoul(opt_arg, NULL, 0);
        break;

    case FC_OPT_INDEX:
        fc = strtoul(opt_arg, NULL, 0);
        break;

    case QUEUE_ID_OPT_INDEX:
        queue = strtoul(opt_arg, NULL, 0);
        break;

    case DELETE_QOS_MAP_OPT_INDEX:
    case GET_QOS_MAP_OPT_INDEX:
    case GET_FC_OPT_INDEX:
    case SET_FC_OPT_INDEX:
    case SET_QOS_MAP_OPT_INDEX:
        qos_index = strtoul(opt_arg, NULL, 0);
        break;

    case GET_QUEUE_OPT_INDEX:
    case SET_QUEUE_OPT_INDEX:
        if_index = if_nametoindex(opt_arg);
        if (!if_index) {
            printf("%s: No such interface exist in the system\n", opt_arg);
            exit(EINVAL);
        }

        strncpy(ifname, opt_arg, IFNAMSIZ - 1);
        ifname[IFNAMSIZ - 1] = '\0';

        break;

    case STRICT_OPT_INDEX:
        if (extract_strictness_map(optarg)) {
            Usage();
        }
        break;

    case TC_OPT_INDEX:
        if (extract_priority_to_tc_map(optarg)) {
            Usage();
        }
        break;

    case HELP_OPT_INDEX:
    default:
        Usage();
        break;
    }

    if (errno) {
        perror("parse_long_opts");
        Usage();
    }

    return;
}

int
main(int argc, char *argv[])
{
    char opt;
    int ret, option_index;
    unsigned int sock_proto;

    qosmap_fill_nl_callbacks();

    while ((opt = getopt_long(argc, argv, "j", long_options,
                    &option_index)) >= 0) {
        switch (opt) {
        case 0:
            parse_long_opts(option_index, optarg);
            break;

        case 'j':
            json_set = 1;
            break;

        default:
            Usage();
        }
    }

    /* --json is valid only with the get and dump options */
    if (json_set && !(get_fc_set || get_qos_set || get_queue_set ||
                dump_fc_set || dump_qos_set))
        Usage();

    validate_options();

    if (json_set) {
        json_root = json_object_new_object();
        if (dump_fc_set || dump_qos_set) {
            json_rows = json_object_new_array();
            json_object_object_add(json_root, dump_fc_set ? "fc" : "qos",
                    json_rows);
        }

        if (atexit(flush_json)) {
            printf ("Failed to set JSON flush function\n");
        }
    }

    if (set_queue_set || get_queue_set) {
        sock_proto = NETLINK_ROUTE;
    } else {
        sock_proto = VR_NETLINK_PROTO_DEFAULT;
    }

    cl = vr_get_nl_client(sock_proto);
    if (!cl)
        exit(1);

    ret = qos_map_op();
    if (ret) {
        return ret;
    }

    return 0;
}
