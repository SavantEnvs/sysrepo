/* Legacy mayhemheroes target, extended: sysrepo's public logging + value-formatting API.
 *
 * The input drives a sequence of operations: sr_log_syslog() with a fuzzed application name and
 * level (opening/closing syslog), the stderr/callback level setters, sr_strerror() with a fuzzed
 * code, and building an sr_val_t of a fuzzed type from fuzzed strings, then formatting it with
 * sr_val_to_str()/sr_print_val_mem() (values.c) — the code that prints caller-supplied values. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>

#include <fuzzer/FuzzedDataProvider.h>
#include "sysrepo.h"
#include "sysrepo/values.h"

static void
log_cb(sr_log_level_t level, const char *message)
{
    (void)level;
    (void)message;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider provider(data, size);
    int ops = 0;

    while (provider.remaining_bytes() && (ops++ < 32)) {
        switch (provider.ConsumeIntegralInRange<int>(0, 4)) {
        case 0: {
            std::string name = provider.ConsumeRandomLengthString(64);
            sr_log_level_t ll = (sr_log_level_t)provider.ConsumeIntegralInRange<int>(SR_LL_NONE, SR_LL_DBG);
            sr_log_syslog(name.empty() ? NULL : name.c_str(), ll);
            if (sr_log_get_syslog() != ll) {
                abort();
            }
            break;
        }
        case 1:
            sr_log_stderr(SR_LL_NONE);
            sr_log_set_cb(provider.ConsumeBool() ? log_cb : NULL);
            sr_log_set_cb_level((sr_log_level_t)provider.ConsumeIntegralInRange<int>(SR_LL_NONE, SR_LL_DBG));
            break;
        case 2: {
            const char *msg = sr_strerror(provider.ConsumeIntegral<int>());
            if (!msg) {
                abort();
            }
            break;
        }
        default: {
            std::string xpath = provider.ConsumeRandomLengthString(256);
            std::string str = provider.ConsumeRandomLengthString(256);
            sr_val_type_t type = (sr_val_type_t)provider.ConsumeIntegralInRange<int>(SR_UNKNOWN_T, SR_ANYDATA_T);
            sr_val_t *val = NULL;

            if (sr_new_val(xpath.c_str(), &val) != SR_ERR_OK) {
                break;
            }
            if ((type == SR_ANYXML_T) || (type == SR_ANYDATA_T)) {
                /* string-valued, but not settable through sr_val_set_str_data() */
                val->type = type;
                val->data.anyxml_val = strdup(str.c_str());
            } else if (sr_val_set_str_data(val, type, str.c_str()) != SR_ERR_OK) {
                /* not a string type: fill the numeric/bool member from the input instead */
                val->type = type;
                val->dflt = provider.ConsumeBool();
                val->data.int64_val = provider.ConsumeIntegral<int64_t>();
            }
            char *s = sr_val_to_str(val);
            free(s);
            char *mem = NULL;
            sr_print_val_mem(&mem, val);
            free(mem);
            sr_free_val(val);
            break;
        }
        }
    }

    sr_log_syslog(NULL, SR_LL_NONE);
    sr_log_set_cb(NULL);
    return 0;
}
