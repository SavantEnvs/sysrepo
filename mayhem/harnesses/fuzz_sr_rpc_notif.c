/* What sysrepocfg --rpc / --notification do with an operation file: parse it with the same
 * libyang flags as src/executables/sysrepocfg.c, then sr_rpc_send_tree() or sr_notif_send_tree()
 * through sysrepo's SHM event path to in-process subscribers (tests/files/ops.yang RPCs, actions
 * and notifications). This reaches op validation, shm_sub.c event (de)serialization and the
 * subscriber dispatch in subscr.c.
 *
 * Input: byte 0 = flags (bit0 JSON instead of XML, bit1 notification instead of RPC), the rest =
 * the operation. State: the subscriptions are read-only setup; RPC callbacks return no output and
 * keep nothing, notification replay is off, so nothing an input sends is stored. */
#include <stdint.h>
#include <string.h>

#include "fuzz_sr_setup.h"

static sr_subscription_ctx_t *sub;

static int
rpc_cb(sr_session_ctx_t *session, uint32_t sub_id, const char *op_path, const struct lyd_node *input,
        sr_event_t event, uint32_t request_id, struct lyd_node *output, void *private_data)
{
    char *str = NULL;

    (void)session; (void)sub_id; (void)op_path; (void)event; (void)request_id; (void)output; (void)private_data;
    lyd_print_mem(&str, input, LYD_XML, 0);
    free(str);
    return SR_ERR_OK;
}

static void
notif_cb(sr_session_ctx_t *session, uint32_t sub_id, const sr_ev_notif_type_t notif_type,
        const struct lyd_node *notif, struct timespec *timestamp, void *private_data)
{
    char *str = NULL;

    (void)session; (void)sub_id; (void)notif_type; (void)timestamp; (void)private_data;
    if (notif) {
        lyd_print_mem(&str, notif, LYD_XML, 0);
        free(str);
    }
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    const char *ops[] = {"/ops:rpc1", "/ops:rpc2", "/ops:rpc3", "/ops:cont/list1/cont2/act1",
            "/ops:cont/list1/cont2/act11", NULL};  /* act2 needs feature feat1, not enabled */
    int i;

    (void)argc; (void)argv;
    fuzz_sr_setup();
    for (i = 0; ops[i]; ++i) {
        if (sr_rpc_subscribe_tree(sess, ops[i], rpc_cb, NULL, 0, 0, &sub)) {
            fprintf(stderr, "fuzz harness: subscribing %s failed\n", ops[i]);
            abort();
        }
    }
    if (sr_notif_subscribe_tree(sess, "ops", NULL, NULL, NULL, notif_cb, NULL, 0, &sub)) {
        fprintf(stderr, "fuzz harness: notification subscription failed\n");
        abort();
    }
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const struct ly_ctx *ctx;
    struct lyd_node *tree = NULL;
    struct ly_in *in = NULL;
    LYD_FORMAT fmt;
    char *buf;
    int notif;

    if (size < 1) {
        return 0;
    }
    fmt = (data[0] & 1) ? LYD_JSON : LYD_XML;
    notif = data[0] & 2;
    buf = malloc(size);
    memcpy(buf, data + 1, size - 1);
    buf[size - 1] = '\0';

    ctx = sr_acquire_context(conn);
    if (!ly_in_new_memory(buf, &in) && !lyd_parse_op(ctx, NULL, in, fmt, notif ? LYD_TYPE_NOTIF_YANG :
            LYD_TYPE_RPC_YANG, LYD_PARSE_STRICT, &tree, NULL)) {
        if (notif) {
            sr_notif_send_tree(sess, tree, 0, 1);
        } else {
            sr_data_t *output = NULL;

            sr_rpc_send_tree(sess, tree, 0, &output);
            sr_release_data(output);
        }
    }
    lyd_free_all(tree);
    ly_in_free(in, 0);
    sr_release_context(conn);
    free(buf);
    return 0;
}
