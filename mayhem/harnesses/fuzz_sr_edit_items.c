/* Session edit/get API with fuzzed paths and values (sysrepo.h): sr_set_item_str, sr_delete_item,
 * sr_move_item, sr_get_items (+ sr_print_val_mem) and sr_get_data on the running datastore, then
 * sr_apply_changes / sr_discard_changes. This is the path/predicate handling in edit_diff.c and
 * the xpath -> module resolution and value conversion in common.c / values.c.
 *
 * Input: up to 32 newline-separated commands "<op><opt><path>[\t<value>[\t<keys>]]":
 *   op  s=set  d=delete  m=move  g=get_items  G=get_data  a=apply  x=discard
 *   opt low bits = SR_EDIT_* options / move position / get_data max depth.
 * State: shared connection set up once; each input ends with discard + running reset from startup. */
#include <stdint.h>
#include <string.h>

#include <sysrepo/values.h>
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
    char *buf, *line, *next;
    int n = 0;

    buf = malloc(size + 1);
    memcpy(buf, data, size);
    buf[size] = '\0';

    for (line = buf; line && (n < 32); line = next, ++n) {
        char *path, *value = NULL, *keys = NULL, *tab;
        uint8_t opt;

        next = strchr(line, '\n');
        if (next) {
            *next++ = '\0';
        }
        if (strlen(line) < 2) {
            continue;
        }
        opt = (uint8_t)line[1];
        path = line + 2;
        if ((tab = strchr(path, '\t'))) {
            *tab = '\0';
            value = tab + 1;
            if ((tab = strchr(value, '\t'))) {
                *tab = '\0';
                keys = tab + 1;
            }
        }

        if (!*path && (line[0] != 'a') && (line[0] != 'x')) {
            /* the API takes a path identifier (sysrepo.h "Paths"); "" is none. sr_delete_item("")
             * reads path[-1] (sysrepo.c, path[strlen(path) - 1]), reported separately */
            continue;
        }
        switch (line[0]) {
        case 's':
            sr_set_item_str(sess, path, value, NULL, opt & 0x7);
            break;
        case 'd':
            sr_delete_item(sess, path, opt & 0x7);
            break;
        case 'm':
            sr_move_item(sess, path, (sr_move_position_t)(opt & 0x3), keys, value, NULL, (opt >> 2) & 0x7);
            break;
        case 'g': {
            sr_val_t *vals = NULL;
            size_t cnt = 0, i;

            if (sr_get_items(sess, path, 0, SR_OPER_DEFAULT, &vals, &cnt) == SR_ERR_OK) {
                for (i = 0; i < cnt; ++i) {
                    char *str = NULL;

                    sr_print_val_mem(&str, &vals[i]);
                    free(str);
                }
                sr_free_values(vals, cnt);
            }
            break;
        }
        case 'G': {
            sr_data_t *d = NULL;

            if ((sr_get_data(sess, path, opt & 0x7, 0, SR_OPER_DEFAULT, &d) == SR_ERR_OK) && d) {
                char *str = NULL;

                lyd_print_mem(&str, d->tree, LYD_XML, LYD_PRINT_SIBLINGS);
                free(str);
                sr_release_data(d);
            }
            break;
        }
        case 'a':
            sr_apply_changes(sess, 0);
            break;
        case 'x':
            sr_discard_changes(sess);
            break;
        default:
            break;
        }
    }

    free(buf);
    fuzz_sr_reset();
    return 0;
}
