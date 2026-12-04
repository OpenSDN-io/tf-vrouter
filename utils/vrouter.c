/*
 *  vrouter.c -- print vrouter information
 *
 *  Copyright (c) 2015 Juniper Networks, Inc. All rights reserved.
 *  Copyright Contributors to the OpenSDN project
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>
#include <getopt.h>
#include <stdbool.h>
#include <assert.h>
#include <stddef.h>

#include <sys/types.h>
#include <sys/socket.h>

#include <net/if.h>

#include "vr_types.h"
#include "nl_util.h"
#include "vr_os.h"
#include "ini_parser.h"
#include "vrouter.h"

#include <json-c/json.h>

#define BUILD_VERSION_STRING    "\"build-version\":"
#define BUILD_USER_STRING       "\"build-user\":"
#define BUILD_HOST_NAME_STRING  "\"build-hostname\":"
#define BUILD_TIME_STRING       "\"build-time\":"

enum opt_vrouter_index {
    INFO_OPT_INDEX,
    HELP_OPT_INDEX,
    GET_LOG_LEVEL_INDEX,
    SET_LOG_LEVEL_INDEX,
    LOG_ENABLE_INDEX,
    LOG_DISABLE_INDEX,
    GET_ENABLED_LOGS_INDEX,
    SET_PERFR_INDEX,
    SET_PERFS_INDEX,
    SET_FROM_VM_MSS_ADJ_INDEX,
    SET_TO_VM_MSS_ADJ_INDEX,
    SET_PERFR1_INDEX,
    SET_PERFR2_INDEX,
    SET_PERFR3_INDEX,
    SET_PERFP_INDEX,
    SET_PERFQ1_INDEX,
    SET_PERFQ2_INDEX,
    SET_PERFQ3_INDEX,
    SET_UDP_COFF_INDEX,
    SET_FLOW_HOLD_LIMIT_INDEX,
    SET_MUDP_INDEX,
    SET_BURST_TOKENS_INDEX,
    SET_BURST_INTERVAL_INDEX,
    SET_BURST_STEP_INDEX,
    SET_PRIORITY_TAGGING_INDEX,
    SET_PACKET_DUMP_INDEX,
    DUMP_OPT_INDEX,
    JSON_OPT_INDEX,
    MAX_OPT_INDEX
};

/* TODO: Change to dynamic handling (8 is current max supported by DPDK) */
#define MAX_LOG_TYPES 8

typedef struct log_types {
    unsigned int size;
    unsigned int types[MAX_LOG_TYPES];
} log_types_t;

typedef struct name_id_pair {
    char *name;
    unsigned int id;
} log_type_name_id_t;

typedef struct name_id_pair log_level_name_id_t;

static struct nl_client *cl;

static int opt[MAX_OPT_INDEX];

static int write_options[] = {
    SET_LOG_LEVEL_INDEX,
    LOG_ENABLE_INDEX,
    LOG_DISABLE_INDEX,
    -1
};

static int read_options[] = {
    INFO_OPT_INDEX,
    GET_LOG_LEVEL_INDEX,
    GET_ENABLED_LOGS_INDEX,
    -1
};

static log_level_name_id_t log_levels[] = {
    {"emergency",   VR_LOG_EMERG},
    {"alert",       VR_LOG_ALERT},
    {"critical",    VR_LOG_CRIT},
    {"error",       VR_LOG_ERR},
    {"warning",     VR_LOG_WARNING},
    {"notice",      VR_LOG_NOTICE},
    {"info",        VR_LOG_INFO},
    {"debug",       VR_LOG_DEBUG},

    {"", 0} /* Must be the last entry */
};

static log_type_name_id_t log_types[] = {
    {"vrouter",     VR_LOGTYPE_VROUTER},
    {"usock",       VR_LOGTYPE_USOCK},
    {"uvhost",      VR_LOGTYPE_UVHOST},
    {"dpcore",      VR_LOGTYPE_DPCORE},

    {"", 0} /* Must be the last entry */
};

static log_types_t log_types_to_enable;
static log_types_t log_types_to_disable;
static unsigned int log_level;

/* Runtime parameters */
static int perfr = -1, perfs = -1, from_vm_mss_adj = -1, to_vm_mss_adj = -1;
static int perfr1 = -1, perfr2 = -1, perfr3 = -1, perfp = -1, perfq1 = -1;
static int perfq2 = -1, perfq3 = -1, udp_coff = -1, flow_hold_limit = -1;
static int mudp = -1, burst_tokens = -1, burst_interval = -1, burst_step = -1;
static unsigned int priority_tagging = 0;
static int packet_dump = -1;

static int platform, vrouter_op = -1;

static int json_set = 0;
static json_object *json_root = NULL;
const char *table_name = "vrouter";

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

static bool
vrouter_read_op(void)
{
    int i;

    for (i = 0; read_options[i] != -1; ++i)
        if (opt[read_options[i]])
            return true;

    return false;
}

static bool
vrouter_write_op(void)
{
    int i;

    for (i = 0; write_options[i] != -1; ++i)
        if (opt[write_options[i]])
            return true;

    return false;
}

static unsigned int
log_type_name_to_id(const char *name)
{
    int i;

    for (i = 0; log_types[i].id != 0; ++i) {
        if (strcmp(log_types[i].name, name) == 0)
            return log_types[i].id;
    }

    return 0;
}

static char *
log_type_id_to_name(unsigned int id)
{
    int i;

    for (i = 0; log_types[i].id != 0; ++i) {
        if (log_types[i].id == id)
            return log_types[i].name;
    }

    return NULL;
}

static unsigned int
log_level_name_to_id(const char *name)
{
    int i;

    for (i = 0; log_levels[i].id != 0; ++i) {
        if (strcmp(log_levels[i].name, name) == 0)
            return log_levels[i].id;
    }

    return 0;
}

static char *
log_level_id_to_name(unsigned int id)
{
    int i;

    for (i = 0; log_levels[i].id != 0; ++i) {
        if (log_levels[i].id == id)
            return log_levels[i].name;
    }

    return NULL;
}

/*
 * Returns (malloc'ed) the value that follows key in buildinfo, the way it
 * used to be printed: leading spaces and quotes are skipped, the value ends
 * at the next quote. NULL if there is no such key or value.
 */
static char *
build_info_field(char *buildinfo, const char *key)
{
    char *start, *end, *value;
    size_t len = 0;

    end = buildinfo + strlen(buildinfo);

    start = strstr(buildinfo, key);
    if (!start)
        return NULL;

    start += strlen(key);
    if (start >= end)
        return NULL;

    while (((*start == ' ') || (*start == '"')) && (start < end))
        start++;

    value = malloc(end - start + 1);
    if (!value)
        return NULL;

    do {
        value[len++] = *start++;
    } while ((start < end) && (*start != '"'));
    value[len] = '\0';

    return value;
}

static const char *
build_version_label(void)
{
    return (platform != DPDK_PLATFORM) ? "vRouter module version" :
        "vRouter/DPDK version";
}

void
print_build_info(char *buildinfo)
{
    char *version = NULL, *user = NULL, *host = NULL, *time = NULL;

    if (platform != DPDK_PLATFORM)
        if_printf(!json_set, "vRouter module version      ");
    else
        if_printf(!json_set, "vRouter/DPDK version        ");

    version = build_info_field(buildinfo, BUILD_VERSION_STRING);
    if (!version)
        return;

    if_printf(!json_set, " %s", version);

    user = build_info_field(buildinfo, BUILD_USER_STRING);
    if (!user)
        goto free_fields;

    if_printf(!json_set, " (Built by %s", user);

    host = build_info_field(buildinfo, BUILD_HOST_NAME_STRING);
    if (!host)
        goto close_string;

    if_printf(!json_set, "@%s", host);

    if_printf(!json_set, " on");
    time = build_info_field(buildinfo, BUILD_TIME_STRING);
    if (!time)
        goto close_string;

    if_printf(!json_set, " %s", time);

close_string:
    if_printf(!json_set, ")\n\n");
free_fields:
    free(version);
    free(user);
    free(host);
    free(time);
    return;
}

/* JSON counterpart of print_build_info(): missing fields are null */
static void
build_info_json(char *buildinfo, json_object *json_obj)
{
    char *version = NULL, *user = NULL, *host = NULL, *time = NULL;

    if (buildinfo) {
        version = build_info_field(buildinfo, BUILD_VERSION_STRING);
        user = build_info_field(buildinfo, BUILD_USER_STRING);
        host = build_info_field(buildinfo, BUILD_HOST_NAME_STRING);
        time = build_info_field(buildinfo, BUILD_TIME_STRING);
    }

    json_object_object_add(json_obj, build_version_label(),
            json_new_string_or_null(version));
    json_object_object_add(json_obj, "Built by", json_new_string_or_null(user));
    json_object_object_add(json_obj, "Build Host", json_new_string_or_null(host));
    json_object_object_add(json_obj, "Build Time", json_new_string_or_null(time));

    free(version);
    free(user);
    free(host);
    free(time);
    return;
}

/*
 * vRouter parameters, in the order they are printed: the same table is used
 * by the text (print_vrouter_parameters) and JSON (vrouter_parameters_json)
 * output. The text of a field is its printf() format, the key is its label.
 */
enum vr_param_kind {
    VR_PARAM_KIND_SECTION,
    VR_PARAM_KIND_GROUP,
    VR_PARAM_KIND_FIELD,
    VR_PARAM_KIND_END,
};

enum vr_param_type {
    VR_PARAM_I32,
    VR_PARAM_U32,
    VR_PARAM_BYTE,
};

struct vr_param_desc {
    enum vr_param_kind vpd_kind;
    const char *vpd_text;
    const char *vpd_key;
    size_t vpd_offset;
    enum vr_param_type vpd_type;
};

#define VR_PARAM_SECTION(text, key) \
    { VR_PARAM_KIND_SECTION, text, key, 0, VR_PARAM_I32 }
#define VR_PARAM_GROUP(text, key) \
    { VR_PARAM_KIND_GROUP, text, key, 0, VR_PARAM_I32 }
#define VR_PARAM_FIELD(text, key, field, type) \
    { VR_PARAM_KIND_FIELD, text, key, offsetof(vrouter_ops, field), type }
#define VR_PARAM_END(text) \
    { VR_PARAM_KIND_END, text, NULL, 0, VR_PARAM_I32 }

static const struct vr_param_desc vr_params_desc[] = {
    VR_PARAM_SECTION("Startup parameters\n", "Startup parameters"),
    VR_PARAM_FIELD("    Interfaces limit                     %u\n", "Interfaces limit", vo_interfaces, VR_PARAM_I32),
    VR_PARAM_FIELD("    VRF tables limit                     %u\n", "VRF tables limit", vo_vrfs, VR_PARAM_I32),
    VR_PARAM_FIELD("    NextHops limit                       %u\n", "NextHops limit", vo_nexthops, VR_PARAM_I32),
    VR_PARAM_FIELD("    MPLS Labels limit                    %u\n", "MPLS Labels limit", vo_mpls_labels, VR_PARAM_I32),
    VR_PARAM_FIELD("    Bridge Table limit                   %u\n", "Bridge Table limit", vo_bridge_entries, VR_PARAM_I32),
    VR_PARAM_FIELD("    Bridge Table Overflow limit          %u\n", "Bridge Table Overflow limit", vo_oflow_bridge_entries, VR_PARAM_I32),
    VR_PARAM_FIELD("    Flow Table limit                     %u\n", "Flow Table limit", vo_flow_entries, VR_PARAM_I32),
    VR_PARAM_FIELD("    Flow Table overflow limit            %u\n", "Flow Table overflow limit", vo_oflow_entries, VR_PARAM_I32),
    VR_PARAM_FIELD("    Mirror entries limit                 %u\n", "Mirror entries limit", vo_mirror_entries, VR_PARAM_I32),
    VR_PARAM_FIELD("    Memory Allocation Checks             %u\n", "Memory Allocation Checks", vo_memory_alloc_checks, VR_PARAM_I32),
    VR_PARAM_FIELD("    Vif Bridge Table limit               %u\n", "Vif Bridge Table limit", vo_vif_bridge_entries, VR_PARAM_I32),
    VR_PARAM_FIELD("    Vif Bridge Table Overflow limit      %u\n", "Vif Bridge Table Overflow limit", vo_vif_oflow_bridge_entries, VR_PARAM_I32),
    VR_PARAM_FIELD("    Vrouter pkt drop log buf size   \t  %u\n", "Vrouter pkt drop log buf size", vo_pkt_droplog_bufsz, VR_PARAM_I32),
    VR_PARAM_FIELD("    En/Dis pkt drop debug log infra      %u\n", "En/Dis pkt drop debug log infra", vo_pkt_droplog_buf_en, VR_PARAM_BYTE),
    VR_PARAM_END("\n"),
    VR_PARAM_SECTION("Runtime parameters\n", "Runtime parameters"),
    VR_PARAM_GROUP("  Performance tweaks\n", "Performance tweaks"),
    VR_PARAM_FIELD("    GRO                                  %d\n", "GRO", vo_perfr, VR_PARAM_I32),
    VR_PARAM_FIELD("    Segmentation in software             %d\n", "Segmentation in software", vo_perfs, VR_PARAM_I32),
    VR_PARAM_GROUP("  TCP MSS adjust settings\n", "TCP MSS adjust settings"),
    VR_PARAM_FIELD("    TCP MSS on packets from VM           %d\n", "TCP MSS on packets from VM", vo_from_vm_mss_adj, VR_PARAM_I32),
    VR_PARAM_FIELD("    TCP MSS on packet sent to VM         %d\n", "TCP MSS on packet sent to VM", vo_to_vm_mss_adj, VR_PARAM_I32),
    VR_PARAM_GROUP("  RPS settings\n", "RPS settings"),
    VR_PARAM_FIELD("    RPS after pulling inner hdr (perfr1) %d\n", "RPS after pulling inner hdr (perfr1)", vo_perfr1, VR_PARAM_I32),
    VR_PARAM_FIELD("    RPS after GRO on pkt1 (perfr2)       %d\n", "RPS after GRO on pkt1 (perfr2)", vo_perfr2, VR_PARAM_I32),
    VR_PARAM_FIELD("    RPS from phys rx handler (perfr3)    %d\n", "RPS from phys rx handler (perfr3)", vo_perfr3, VR_PARAM_I32),
    VR_PARAM_FIELD("    Pull inner header (faster version)   %d\n", "Pull inner header (faster version)", vo_perfp, VR_PARAM_I32),
    VR_PARAM_FIELD("    CPU to send pkts to, if perfr1 set   %d\n", "CPU to send pkts to, if perfr1 set", vo_perfq1, VR_PARAM_I32),
    VR_PARAM_FIELD("    CPU to send pkts to, if perfr2 set   %d\n", "CPU to send pkts to, if perfr2 set", vo_perfq2, VR_PARAM_I32),
    VR_PARAM_FIELD("    CPU to send pkts to, if perfr3 set   %d\n", "CPU to send pkts to, if perfr3 set", vo_perfq3, VR_PARAM_I32),
    VR_PARAM_GROUP("  Other settings\n", "Other settings"),
    VR_PARAM_FIELD("    NIC cksum offload for outer UDP hdr  %d\n", "NIC cksum offload for outer UDP hdr", vo_udp_coff, VR_PARAM_I32),
    VR_PARAM_FIELD("    Flow hold limit:                     %u\n", "Flow hold limit", vo_flow_hold_limit, VR_PARAM_I32),
    VR_PARAM_FIELD("    MPLS over UDP globally               %d\n", "MPLS over UDP globally", vo_mudp, VR_PARAM_I32),
    VR_PARAM_FIELD("    Used Flow entries                    %u\n", "Used Flow entries", vo_flow_used_entries, VR_PARAM_U32),
    VR_PARAM_FIELD("    Used Over Flow entries               %u\n", "Used Over Flow entries", vo_flow_used_oentries, VR_PARAM_U32),
    VR_PARAM_FIELD("    Used Bridge entries                  %u\n", "Used Bridge entries", vo_bridge_used_entries, VR_PARAM_U32),
    VR_PARAM_FIELD("    Used Over Flow bridge entries        %u\n", "Used Over Flow bridge entries", vo_bridge_used_oentries, VR_PARAM_U32),
    VR_PARAM_FIELD("    Burst Total Tokens                   %u\n", "Burst Total Tokens", vo_burst_tokens, VR_PARAM_I32),
    VR_PARAM_FIELD("    Burst Interval                       %u\n", "Burst Interval", vo_burst_interval, VR_PARAM_I32),
    VR_PARAM_FIELD("    Burst Step                           %u\n", "Burst Step", vo_burst_step, VR_PARAM_I32),
    VR_PARAM_FIELD("    NIC Priority Tagging                 %u\n", "NIC Priority Tagging", vo_priority_tagging, VR_PARAM_U32),
    VR_PARAM_FIELD("    Packet dump                          %u\n", "Packet dump", vo_packet_dump, VR_PARAM_I32),
    VR_PARAM_FIELD("    Vrouter packet drop log enable       %u\n", "Vrouter packet drop log enable", vo_pkt_droplog_en, VR_PARAM_BYTE),
    VR_PARAM_FIELD("    Vrouter Packet drop log minimum enable %u\n", "Vrouter Packet drop log minimum enable", vo_pkt_droplog_min_en, VR_PARAM_BYTE),
    VR_PARAM_FIELD("    Unconditional closure of Flow on TCP RST   %u\n", "Unconditional closure of Flow on TCP RST", vo_uncond_close_flow_on_tcp_rst, VR_PARAM_BYTE),
    VR_PARAM_END("\n"),
};

#define VR_PARAMS_DESC_SIZE \
    (sizeof(vr_params_desc) / sizeof(vr_params_desc[0]))

static void
print_vrouter_parameters(vrouter_ops *req)
{
    unsigned int i;
    const struct vr_param_desc *desc;
    char *field;

    for (i = 0; i < VR_PARAMS_DESC_SIZE; i++) {
        desc = &vr_params_desc[i];
        if (desc->vpd_kind != VR_PARAM_KIND_FIELD) {
            if_printf(!json_set, "%s", desc->vpd_text);
            continue;
        }

        field = (char *)req + desc->vpd_offset;
        switch (desc->vpd_type) {
        case VR_PARAM_I32:
            if_printf(!json_set, desc->vpd_text, *(int32_t *)field);
            break;
        case VR_PARAM_U32:
            if_printf(!json_set, desc->vpd_text, *(uint32_t *)field);
            break;
        case VR_PARAM_BYTE:
            if_printf(!json_set, desc->vpd_text, *(int8_t *)field);
            break;
        }
    }

    return;
}

/* JSON counterpart of print_vrouter_parameters() */
static void
vrouter_parameters_json(vrouter_ops *req, json_object *json_obj)
{
    unsigned int i;
    const struct vr_param_desc *desc;
    char *field;
    json_object *json_section = NULL, *json_group = NULL, *json_value = NULL;

    for (i = 0; i < VR_PARAMS_DESC_SIZE; i++) {
        desc = &vr_params_desc[i];
        switch (desc->vpd_kind) {
        case VR_PARAM_KIND_SECTION:
            json_section = json_object_new_object();
            json_object_object_add(json_obj, desc->vpd_key, json_section);
            json_group = NULL;
            break;

        case VR_PARAM_KIND_GROUP:
            json_group = json_object_new_object();
            json_object_object_add(json_section, desc->vpd_key, json_group);
            break;

        case VR_PARAM_KIND_FIELD:
            field = (char *)req + desc->vpd_offset;
            switch (desc->vpd_type) {
            case VR_PARAM_I32:
                json_value = json_object_new_int(*(int32_t *)field);
                break;
            case VR_PARAM_U32:
                json_value = json_object_new_int64(*(uint32_t *)field);
                break;
            case VR_PARAM_BYTE:
                json_value = json_object_new_int(*(int8_t *)field);
                break;
            }
            json_object_object_add(json_group ? json_group : json_section,
                    desc->vpd_key, json_value);
            break;

        case VR_PARAM_KIND_END:
            json_section = json_group = NULL;
            break;
        }
    }

    return;
}

static void
print_log_level(vrouter_ops *req)
{
    char *str = log_level_id_to_name(req->vo_log_level);

    if (platform != DPDK_PLATFORM)
        return;

    if_printf(!json_set, "Current log level                        ");
    if (str != NULL)
        if_printf(!json_set, "%s\n", str);
    else
        if_printf(!json_set, "UNKNOWN\n");

    return;
}

static void
print_enabled_log_types(vrouter_ops *req)
{
    int i;

    if (platform != DPDK_PLATFORM)
        return;

    if_printf(!json_set, "Enabled log types                        ");
    if (!req->vo_log_type_enable_size)
        if_printf(!json_set, "none\n");

    for (i = 0; i < req->vo_log_type_enable_size; ++i) {
        if_printf(!json_set, "%s ", log_type_id_to_name(req->vo_log_type_enable[i]));
    }

    if_printf(!json_set, "\n");
    return;
}

/* JSON counterpart of print_log_level(): shown only on DPDK, null otherwise */
static void
log_level_json(vrouter_ops *req, json_object *json_obj)
{
    char *str = log_level_id_to_name(req->vo_log_level);

    json_object_object_add(json_obj, "Current log level",
            (platform != DPDK_PLATFORM) ? NULL :
            json_object_new_string(str ? str : "UNKNOWN"));
}

/* JSON counterpart of print_enabled_log_types(): "none" is an empty list */
static void
enabled_log_types_json(vrouter_ops *req, json_object *json_obj)
{
    int i;
    json_object *json_types = json_object_new_array();

    if (platform == DPDK_PLATFORM) {
        for (i = 0; i < req->vo_log_type_enable_size; ++i)
            json_object_array_add(json_types, json_new_string_or_null(
                        log_type_id_to_name(req->vo_log_type_enable[i])));
    }

    json_object_object_add(json_obj, "Enabled log types", json_types);
}

static void
_vrouter_ops_process(void *s_req)
{
    vrouter_ops *req = (vrouter_ops *)s_req;

    if (opt[INFO_OPT_INDEX]) {
        if (req->vo_build_info)
            print_build_info(req->vo_build_info);

        print_vrouter_parameters(req);

        print_log_level(req);
        print_enabled_log_types(req);
    } else {
        if (opt[GET_LOG_LEVEL_INDEX])
            print_log_level(req);

        if (opt[GET_ENABLED_LOGS_INDEX])
            print_enabled_log_types(req);
    }

    if (json_set) {
        json_object *json_vr = json_object_new_object();

        if (opt[INFO_OPT_INDEX]) {
            build_info_json(req->vo_build_info, json_vr);
            vrouter_parameters_json(req, json_vr);
            log_level_json(req, json_vr);
            enabled_log_types_json(req, json_vr);
        } else {
            if (opt[GET_LOG_LEVEL_INDEX])
                log_level_json(req, json_vr);

            if (opt[GET_ENABLED_LOGS_INDEX])
                enabled_log_types_json(req, json_vr);
        }

        json_object_object_add(json_root, table_name, json_vr);
    }

    return;
}

static void
_response_process(void *s)
{
    vr_response_common_process((vr_response *)s, NULL);
    return;
}

static void
vrouter_fill_nl_callbacks()
{
    nl_cb.vrouter_ops_process = _vrouter_ops_process;
    nl_cb.vr_response_process = _response_process;
}

static int
vr_vrouter_op(struct nl_client *cl)
{
    int ret = 0;

    switch (vrouter_op) {
    case SANDESH_OP_GET:
        ret = vr_send_vrouter_get(cl, 0);
        break;

    case SANDESH_OP_ADD:
        if (opt[SET_LOG_LEVEL_INDEX] || opt[LOG_ENABLE_INDEX]) {
            ret = vr_send_vrouter_set_logging(cl, 0, log_level,
                    log_types_to_enable.types, log_types_to_enable.size,
                    log_types_to_disable.types, log_types_to_disable.size);
        } else {
            ret = vr_send_vrouter_set_runtime_opts(cl, 0,
                    perfr, perfs, from_vm_mss_adj, to_vm_mss_adj,
                    perfr1, perfr2, perfr3, perfp, perfq1,
                    perfq2, perfq3, udp_coff, flow_hold_limit,
                    mudp, burst_tokens, burst_interval, burst_step,
                    priority_tagging, packet_dump);
        }
        break;

    default:
        ret = -EINVAL;
        break;
    }

    if (ret < 0)
        return ret;

    return vr_recvmsg(cl, false);
}

static struct option long_options[] = {
    [INFO_OPT_INDEX] = {
        "info", no_argument, &opt[INFO_OPT_INDEX], 1
    },
    [HELP_OPT_INDEX] = {
        "help", no_argument, &opt[HELP_OPT_INDEX], 1
    },
    [GET_LOG_LEVEL_INDEX] = {
        "get-log-level", no_argument, &opt[GET_LOG_LEVEL_INDEX], 1
    },
    [SET_LOG_LEVEL_INDEX] = {
        "set-log-level", required_argument, &opt[SET_LOG_LEVEL_INDEX], 1
    },
    [LOG_ENABLE_INDEX] = {
        "enable-log-type", required_argument, &opt[LOG_ENABLE_INDEX], 1
    },
    [LOG_DISABLE_INDEX] = {
        "disable-log-type", required_argument, &opt[LOG_DISABLE_INDEX], 1
    },
    [GET_ENABLED_LOGS_INDEX] = {
        "get-enabled-log-types", no_argument, &opt[GET_ENABLED_LOGS_INDEX], 1
    },
    [SET_PERFR_INDEX] = {
        "perfr", required_argument, &opt[SET_PERFR_INDEX], 1
    },
    [SET_PERFS_INDEX] = {
        "perfs", required_argument, &opt[SET_PERFS_INDEX], 1
    },
    [SET_FROM_VM_MSS_ADJ_INDEX] = {
        "from_vm_mss_adj", required_argument, &opt[SET_FROM_VM_MSS_ADJ_INDEX], 1
    },
    [SET_TO_VM_MSS_ADJ_INDEX] = {
        "to_vm_mss_adj", required_argument, &opt[SET_TO_VM_MSS_ADJ_INDEX], 1
    },
    [SET_PERFR1_INDEX] = {
        "perfr1", required_argument, &opt[SET_PERFR1_INDEX], 1
    },
    [SET_PERFR2_INDEX] = {
        "perfr2", required_argument, &opt[SET_PERFR2_INDEX], 1
    },
    [SET_PERFR3_INDEX] = {
        "perfr3", required_argument, &opt[SET_PERFR3_INDEX], 1
    },
    [SET_PERFP_INDEX] = {
        "perfp", required_argument, &opt[SET_PERFP_INDEX], 1
    },
    [SET_PERFQ1_INDEX] = {
        "perfq1", required_argument, &opt[SET_PERFQ1_INDEX], 1
    },
    [SET_PERFQ2_INDEX] = {
        "perfq2", required_argument, &opt[SET_PERFQ2_INDEX], 1
    },
    [SET_PERFQ3_INDEX] = {
        "perfq3", required_argument, &opt[SET_PERFQ3_INDEX], 1
    },
    [SET_UDP_COFF_INDEX] = {
        "udp_coff", required_argument, &opt[SET_UDP_COFF_INDEX], 1
    },
    [SET_FLOW_HOLD_LIMIT_INDEX] = {
        "flow_hold_limit", required_argument, &opt[SET_FLOW_HOLD_LIMIT_INDEX], 1
    },
    [SET_MUDP_INDEX] = {
        "mudp", required_argument, &opt[SET_MUDP_INDEX], 1
    },
    [SET_BURST_TOKENS_INDEX] = {
        "burst_tokens", required_argument, &opt[SET_BURST_TOKENS_INDEX], 1
    },
    [SET_BURST_INTERVAL_INDEX] = {
        "burst_interval", required_argument, &opt[SET_BURST_INTERVAL_INDEX], 1
    },
    [SET_BURST_STEP_INDEX] = {
        "burst_step", required_argument, &opt[SET_BURST_STEP_INDEX], 1
    },
    [SET_PRIORITY_TAGGING_INDEX] = {
        "set-priority-tagging", required_argument, &opt[SET_PRIORITY_TAGGING_INDEX], 1
    },
    [SET_PACKET_DUMP_INDEX] = {
        "packet-dump", required_argument, &opt[SET_PACKET_DUMP_INDEX], 1
    },
    /* --dump is an alias of --info: it sets the same option */
    [DUMP_OPT_INDEX] = {
        "dump", no_argument, &opt[INFO_OPT_INDEX], 1
    },
    [JSON_OPT_INDEX] = {
        "json", no_argument, &opt[JSON_OPT_INDEX], 1
    },
    [MAX_OPT_INDEX] = {NULL, 0, 0, 0}
};

static void
Usage(void)
{
    switch (platform) {
    case DPDK_PLATFORM:
        printf("Usage:\n"
               "vrouter ([--info|--dump] [--get-log-level] [--get-enabled-log-types])"
               " [--json] | --help\n"
               "vrouter ([--set-log-level <level>] [--enable-log-type <type>]...\n"
               "         [--disable-log-type <type>]...)\n"
               "vrouter ([--set-mudp <0|1>] [--from_vm_mss_adj <0|1>]...\n"
               "         [--flow_hold_limit <0|1>]...)\n"
               "vrouter ([--burst_tokens <int>>] [--burst_interval<int>]...\n"
               "         [--burst_step<int>]...)\n\n"
               "Options:\n"
               "--info Dumps information about vrouter\n"
               "--dump Same as --info\n"
               "--json Formats the output as a JSON (only with --info, --dump,\n"
               "       --get-log-level and --get-enabled-log-types)\n"
               "--get-log-level Prints current log level\n"
               "--get-enabled-log-types Prints enabled log types\n"
               "--set-log-level <level> Sets logging level\n"
               "--enable-log-type <type> Enable given log type\n"
               "--disable-log-type <type> Disable given log type\n"
               "--from_vm_mss_adj <0|1> Turn on|off TCP MSS on packets from VM\n"
               "--flow_hold_limit <0|1> Turn on|off flow hold limit\n"
               "--mudp <0|1> Turn on|off MPLS over UDP globally\n"
               "--burst_tokens <int> total burst tokens \n"
               "--burst_interval <int> timer interval of burst tokens in ms\n"
               "--burst_step <int> burst tokens to add at every interval\n"
               "--help Prints this message\n\n"
               "<type> is one of:\n"
               "    vrouter\n"
               "    usock\n"
               "    uvhost\n"
               "    dpcore\n\n"
               "<level> is one of:\n"
               "    emergency\n"
               "    alert\n"
               "    critical\n"
               "    error\n"
               "    warning\n"
               "    notice\n"
               "    info\n"
               "    debug\n"
               "\n");
        break;

    default:
        printf("Usage:\n"
               "vrouter --info|--dump [--json] | --help\n"
               "vrouter ([--set-mudp <0|1>] [--from_vm_mss_adj <0|1>]...\n"
               "         [--flow_hold_limit <0|1>]...)\n"
               "vrouter ([--burst_tokens <int>>] [--burst_interval<int>]...\n"
               "         [--burst_step<int>]...)\n\n"
               "--info Dumps information about vrouter\n"
               "--dump Same as --info\n"
               "--json Formats the output as a JSON (only with --info and --dump)\n"
               "--perfr <0|1> Turn on|off GRO\n"
               "--perfs <0|1> Turn on|off segmentation in software\n"
               "--from_vm_mss_adj <0|1> Turn on|off TCP MSS on packets from VM\n"
               "--to_vm_mss_adj <0|1> Turn on|off TCP MSS on packets to VM\n"
               "--perfr1 <0|1> RPS after pulling inner hdr\n"
               "--perfr2 <0|1> RPS after GRO on pkt1\n"
               "--perfr3 <0|1> RPS from phys rx handler\n"
               "--perfp <0|1>  Pull inner hdr (faster version)\n"
               "--perfq1 <cpu> CPU to send pkts to if perfr1 set\n"
               "--perfq2 <cpu> CPU to send pkts to if perfr2 set\n"
               "--perfq3 <cpu> CPU to send pkts to if perfr3 set\n"
               "--udp_coff <0|1> NIC cksum offload for outer UDP hdr\n"
               "--flow_hold_limit <0|1> Turn on|off flow hold limit\n"
               "--mudp <0|1> Turn on|off MPLS over UDP globally\n"
               "--burst_tokens <int> total burst tokens \n"
               "--burst_interval <int> timer interval of burst tokens in ms\n"
               "--burst_step <int> burst tokens to add at every interval\n"
               "--set-priority-tagging <1 | 0> priority tagging on the NIC\n"
               "--packet-dump <1 | 0> dumps packets\n"
               "--help Prints this message\n"
               "\n");
        break;
    }

    exit(1);
}

static bool
log_types_add(log_types_t *types, const char *name)
{
    int i;

    int log_type_id = log_type_name_to_id(name);
    if (log_type_id < 0)
        return false;

    /* Check if already in the table */
    for (i = 0; i < types->size; ++i)
        if (types->types[i] == log_type_id)
            return true;

    /* TODO: Dynamic types' number handling */
    assert(types->size <= MAX_LOG_TYPES);

    types->types[types->size++] = log_type_id;

    return true;
}

static void
log_types_print(log_types_t *types)
{
    int i;

    printf("Types:\n");
    for (i = 0; i < types->size; ++i) {
        printf("%u\n", types->types[i]);
    }
}

static void
assert_platform_for_option(int required_platform, int opt_index)
{
    if (platform != required_platform) {
        printf("Error: %s option not supported on %s platform\n",
                long_options[opt_index].name, get_platform_str());
        Usage();
    }
}

static void
parse_long_opts(int opt_index, char *opt_arg)
{
    bool ret;

    errno = 0;
    switch (opt_index) {
    case INFO_OPT_INDEX:
    case DUMP_OPT_INDEX:
        vrouter_op = SANDESH_OP_GET;
        break;

    case JSON_OPT_INDEX:
        break;

    case GET_LOG_LEVEL_INDEX:
        assert_platform_for_option(DPDK_PLATFORM, opt_index);
        vrouter_op = SANDESH_OP_GET;
        break;

    case SET_LOG_LEVEL_INDEX:
        assert_platform_for_option(DPDK_PLATFORM, opt_index);
        vrouter_op = SANDESH_OP_ADD;
        log_level = log_level_name_to_id(opt_arg);
        if (log_level == 0) {
            printf("vrouter: Invalid log level: '%s'\n\n", opt_arg);
            Usage();
        }
        break;

    case LOG_ENABLE_INDEX:
        assert_platform_for_option(DPDK_PLATFORM, opt_index);
        vrouter_op = SANDESH_OP_ADD;
        ret = log_types_add(&log_types_to_enable, opt_arg);
        if (!ret) {
            printf("vrouter: Invalid log type: '%s'\n\n", opt_arg);
            Usage();
        }
        break;

    case LOG_DISABLE_INDEX:
        assert_platform_for_option(DPDK_PLATFORM, opt_index);
        vrouter_op = SANDESH_OP_ADD;
        ret = log_types_add(&log_types_to_disable, opt_arg);
        if (!ret) {
            printf("vrouter: Invalid log type: '%s'\n\n", opt_arg);
            Usage();
        }
        break;

    case GET_ENABLED_LOGS_INDEX:
        assert_platform_for_option(DPDK_PLATFORM, opt_index);
        vrouter_op = SANDESH_OP_GET;
        break;

    case SET_PERFR_INDEX:
        assert_platform_for_option(LINUX_PLATFORM, opt_index);
        vrouter_op = SANDESH_OP_ADD;
        perfr = (int)strtol(opt_arg, NULL, 0);
        perfr = (perfr>=1) ? 1 : 0;
        if (errno != 0) {
            printf("vrouter: Error parsing perfr: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_PERFS_INDEX:
        assert_platform_for_option(LINUX_PLATFORM, opt_index);
        vrouter_op = SANDESH_OP_ADD;
        perfs = (int)strtol(opt_arg, NULL, 0);
        perfs = (perfs>=1) ? 1 : 0;
        if (errno != 0) {
            printf("vrouter: Error parsing perfs: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_FROM_VM_MSS_ADJ_INDEX:
        vrouter_op = SANDESH_OP_ADD;
        from_vm_mss_adj = (int)strtol(opt_arg, NULL, 0);
        from_vm_mss_adj = (from_vm_mss_adj>=1) ? 1 : 0;
        if (errno != 0) {
            printf("vrouter: Error parsing from_vm_mss_adj: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_TO_VM_MSS_ADJ_INDEX:
        vrouter_op = SANDESH_OP_ADD;
        to_vm_mss_adj = (int)strtol(opt_arg, NULL, 0);
        to_vm_mss_adj = (to_vm_mss_adj>=1) ? 1 : 0;
        if (errno != 0) {
            printf("vrouter: Error parsing to_vm_mss_adj: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;
    
    case SET_PERFR1_INDEX:
        assert_platform_for_option(LINUX_PLATFORM, opt_index);
        vrouter_op = SANDESH_OP_ADD;
        perfr1 = (int)strtol(opt_arg, NULL, 0);
        perfr1 = (perfr1>=1) ? 1 : 0;
        if (errno != 0) {
            printf("vrouter: Error parsing perfr1: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_PERFR2_INDEX:
        assert_platform_for_option(LINUX_PLATFORM, opt_index);
        vrouter_op = SANDESH_OP_ADD;
        perfr2 = (int)strtol(opt_arg, NULL, 0);
        perfr2 = (perfr2>=1) ? 1 : 0;
        if (errno != 0) {
            printf("vrouter: Error parsing perfr2: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_PERFR3_INDEX:
        assert_platform_for_option(LINUX_PLATFORM, opt_index);
        vrouter_op = SANDESH_OP_ADD;
        perfr3 = (int)strtol(opt_arg, NULL, 0);
        perfr3 = (perfr3>=1) ? 1 : 0;
        if (errno != 0) {
            printf("vrouter: Error parsing perfr3: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_PERFP_INDEX:
        assert_platform_for_option(LINUX_PLATFORM, opt_index);
        vrouter_op = SANDESH_OP_ADD;
        perfp = (int)strtol(opt_arg, NULL, 0);
        perfp = (perfp>=1) ? 1 : 0;
        if (errno != 0) {
            printf("vrouter: Error parsing perfp: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_PERFQ1_INDEX:
        assert_platform_for_option(LINUX_PLATFORM, opt_index);
        vrouter_op = SANDESH_OP_ADD;
        perfq1 = (int)strtol(opt_arg, NULL, 0);
        if (errno != 0) {
            printf("vrouter: Error parsing perfq1: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_PERFQ2_INDEX:
        assert_platform_for_option(LINUX_PLATFORM, opt_index);
        vrouter_op = SANDESH_OP_ADD;
        perfq2 = (int)strtol(opt_arg, NULL, 0);
        if (errno != 0) {
            printf("vrouter: Error parsing perfq2: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_PERFQ3_INDEX:
        assert_platform_for_option(LINUX_PLATFORM, opt_index);
        vrouter_op = SANDESH_OP_ADD;
        perfq3 = (int)strtol(opt_arg, NULL, 0);
        if (errno != 0) {
            printf("vrouter: Error parsing perfq3: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_UDP_COFF_INDEX:
        assert_platform_for_option(LINUX_PLATFORM, opt_index);
        vrouter_op = SANDESH_OP_ADD;
        udp_coff = (int)strtol(opt_arg, NULL, 0);
        udp_coff = (udp_coff>=1) ? 1 : 0;
        if (errno != 0) {
            printf("vrouter: Error parsing udp_coff: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_FLOW_HOLD_LIMIT_INDEX:
        vrouter_op = SANDESH_OP_ADD;
        flow_hold_limit = (int)strtol(opt_arg, NULL, 0);
        flow_hold_limit = (flow_hold_limit>=1) ? 1 : 0;
        if (errno != 0) {
            printf("vrouter: Error parsing flow_hold_limit: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_MUDP_INDEX:
        vrouter_op = SANDESH_OP_ADD;
        mudp = (int)strtol(opt_arg, NULL, 0);
        mudp = (mudp>=1) ? 1 : 0;
        if (errno != 0) {
            printf("vrouter: Error parsing mudp: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_BURST_TOKENS_INDEX:
        vrouter_op = SANDESH_OP_ADD;
        burst_tokens = (int)strtol(opt_arg, NULL, 0);
        if (errno != 0) {
            printf("vrouter: Error parsing burst_tokens: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_BURST_INTERVAL_INDEX:
        vrouter_op = SANDESH_OP_ADD;
        burst_interval = (int)strtol(opt_arg, NULL, 0);
        if (errno != 0) {
            printf("vrouter: Error parsing burst_interval: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_BURST_STEP_INDEX:
        vrouter_op = SANDESH_OP_ADD;
        burst_step = (int)strtol(opt_arg, NULL, 0);
        if (errno != 0) {
            printf("vrouter: Error parsing burst_step: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case SET_PRIORITY_TAGGING_INDEX:
        vrouter_op = SANDESH_OP_ADD;
        priority_tagging = strtoul(opt_arg, NULL, 0);
        priority_tagging = (priority_tagging>=1) ? 1 : 0;
        if (errno != 0) {
            printf("vrouter: Error parsing priority tagging configuration");
            Usage();
        }

        break;

    case SET_PACKET_DUMP_INDEX:
        vrouter_op = SANDESH_OP_ADD;
        packet_dump = (int)strtol(opt_arg, NULL, 0);
        if (errno != 0) {
            printf("vrouter: Error parsing packet_dump: %s: %s (%d)\n", opt_arg,
                    strerror(errno), errno);
            Usage();
        }
        break;

    case HELP_OPT_INDEX:
    default:
        Usage();
        break;
    }

    return;
}

/* main() has a local "opt" that hides the opt[] array */
static void
opt_json_set(void)
{
    opt[JSON_OPT_INDEX] = 1;
}

static bool
opt_json_get(void)
{
    return opt[JSON_OPT_INDEX] != 0;
}

static void
validate_options(void)
{
    if (vrouter_read_op() && vrouter_write_op()) {
        printf("vrouter: Can not use both get AND set options together\n");
        Usage();
    }

    /* --json is valid only with the get options */
    if (json_set && (vrouter_op != SANDESH_OP_GET))
        Usage();

    return;
}

int
main(int argc, char *argv[])
{
    int ret, opt, option_index;
    vrouter_ops req;

    vrouter_fill_nl_callbacks();

    parse_ini_file();
    platform = get_platform();

    if (argc == 1) {
        Usage();
    }

    while ((opt = getopt_long(argc, argv, "j",
                    long_options, &option_index)) >= 0) {
        switch (opt) {
        case 0:
            parse_long_opts(option_index, optarg);
            break;

        case 'j':
            opt_json_set();
            break;

        case '?':
        default:
            Usage();
            break;
        }
    }

    if (opt_json_get())
        json_set = 1;

    validate_options();

    if (json_set) {
        json_root = json_object_new_object();

        if (atexit(flush_json)) {
            printf ("Failed to set JSON flush function\n");
        }
    }

    cl = vr_get_nl_client(VR_NETLINK_PROTO_DEFAULT);
    if (!cl) {
        exit(1);
    }

    vr_vrouter_op(cl);

    return 0;
}
