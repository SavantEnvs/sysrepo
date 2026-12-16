/* Shared setup for the sysrepo notification harnesses: a libyang context with sysrepo's
 * YANG-Push notification modules and a small test module, built the same way as
 * tests/test_udp_notif.c does it. SR_SRC_DIR is the source tree (read-only at run time). */
#ifndef FUZZ_COMMON_H
#define FUZZ_COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <libyang/libyang.h>
#include <sysrepo.h>

static struct ly_ctx *
fuzz_notif_ctx(void)
{
    struct ly_ctx *ctx = NULL;
    const char *mod = "module t {yang-version 1.1; namespace urn:t; prefix t; notification notif {leaf leaf "
            "{type string;} leaf num {type uint8;}} container c {notification nested {leaf leaf {type string;}}}"
            " list l {key k; leaf k {type string;} notification ln {leaf-list v {type int32;}}}}";
    const char *ypn_feats[] = {"hostname-sequence-number", NULL};
    char search_dirs[2048];

    sr_log_stderr(SR_LL_NONE);
    ly_log_options(0);
    snprintf(search_dirs, sizeof search_dirs, "%s/modules/subscribed_notifications:%s/modules:%s", SR_SRC_DIR,
            SR_SRC_DIR, ly_yang_module_dir());
    if (ly_ctx_new(search_dirs, LY_CTX_NO_YANGLIBRARY, &ctx) || lys_parse_mem(ctx, mod, LYS_IN_YANG, NULL) ||
            !ly_ctx_load_module(ctx, "ietf-yp-notification", NULL, ypn_feats)) {
        fprintf(stderr, "fuzz harness: failed to create the libyang context\n");
        abort();
    }
    return ctx;
}

#endif
