/* What sysrepocfg --import / --edit do with a data file: parse it with the same libyang flags as
 * src/executables/sysrepocfg.c, then sr_replace_config() (import) or sr_edit_batch() +
 * sr_apply_changes() (edit) on the running datastore of a real sysrepo connection with a set of
 * upstream test modules installed. This replaces the legacy `sysrepocfg -C @@` CLI target, which
 * had no module installed and so never got past libyang's parser.
 *
 * Input: byte 0 = flags (bit0 JSON instead of XML, bit1 edit instead of import, bits2-3 the edit
 * default operation, bit4 opaque nodes allowed for the edit), the rest = the data file.
 *
 * State: the repository and SHM files live in a fresh directory under $TMPDIR per process. After
 * every input running is reset from startup (which no input can change), so each input starts
 * from the same datastore content. */
#include <stdint.h>
#include <string.h>

#include "fuzz_sr_setup.h"

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    fuzz_sr_setup();
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char *ops[] = {"merge", "replace", "none", "merge"};
    const struct ly_ctx *ctx;
    struct lyd_node *tree = NULL;
    LYD_FORMAT fmt;
    uint32_t flags;
    char *buf;
    int edit;

    if (size < 1) {
        return 0;
    }
    fmt = (data[0] & 1) ? LYD_JSON : LYD_XML;
    edit = data[0] & 2;
    buf = malloc(size);
    memcpy(buf, data + 1, size - 1);
    buf[size - 1] = '\0';

    ctx = sr_acquire_context(conn);
    if (edit) {
        flags = LYD_PARSE_NO_STATE | LYD_PARSE_ONLY | LYD_PARSE_STORE_ONLY |
                ((data[0] & 0x10) ? LYD_PARSE_OPAQ : LYD_PARSE_STRICT);
    } else {
        flags = LYD_PARSE_NO_STATE | LYD_PARSE_ONLY | LYD_PARSE_STORE_ONLY | LYD_PARSE_STRICT;
    }
    if (lyd_parse_data_mem(ctx, buf, fmt, flags, 0, &tree) == LY_SUCCESS) {
        if (edit) {
            if (sr_edit_batch(sess, tree, ops[(data[0] >> 2) & 3]) == SR_ERR_OK) {
                sr_apply_changes(sess, 0);
            }
            sr_discard_changes(sess);
            lyd_free_all(tree);
        } else {
            /* takes ownership of the tree */
            sr_replace_config(sess, NULL, tree, 0);
        }
    }
    sr_release_context(conn);
    free(buf);

    fuzz_sr_reset();
    return 0;
}
