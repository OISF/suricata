/* Copyright (C) 2018-2026 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

/**
 * \file
 *
 *  \author Victor Julien <victor@inliniac.net>
 *
 *  Implements the dataset keyword
 */

#include "suricata-common.h"
#include "decode.h"
#include "detect.h"
#include "threads.h"
#include "datasets.h"
#include "datasets-context-json.h"
#include "detect-dataset.h"

#include "detect-parse.h"
#include "detect-engine.h"
#include "detect-engine-buffer.h"
#include "detect-engine-mpm.h"
#include "detect-engine-state.h"

#include "util-debug.h"
#include "util-print.h"
#include "util-misc.h"
#include "util-path.h"
#include "util-conf.h"
#include "util-validate.h"

#define DETECT_DATASET_CMD_SET      0
#define DETECT_DATASET_CMD_UNSET    1
#define DETECT_DATASET_CMD_ISNOTSET 2
#define DETECT_DATASET_CMD_ISSET    3

#define DATASET_SUBDOMAIN_MAX_LOOKUPS 126

static int DetectDatasetSetup (DetectEngineCtx *, Signature *, const char *);
void DetectDatasetFree (DetectEngineCtx *, void *);
#ifdef UNITTESTS
static void DetectDatasetRegisterTests(void);
#endif

void DetectDatasetRegister (void)
{
    sigmatch_table[DETECT_DATASET].name = "dataset";
    sigmatch_table[DETECT_DATASET].desc = "match sticky buffer against datasets (experimental)";
    sigmatch_table[DETECT_DATASET].url = "/rules/datasets.html#dataset";
    sigmatch_table[DETECT_DATASET].Setup = DetectDatasetSetup;
    sigmatch_table[DETECT_DATASET].Free  = DetectDatasetFree;
    sigmatch_table[DETECT_DATASET].flags = SIGMATCH_SUPPORT_FIREWALL;
#ifdef UNITTESTS
    sigmatch_table[DETECT_DATASET].RegisterTests = DetectDatasetRegisterTests;
#endif
}

/** \brief walk up the domain hierarchy looking for a match in a JSON dataset */
static DataJsonResultType DatajsonLookupSubdomain(
        Dataset *set, const uint8_t *data, const uint32_t data_len)
{
    DataJsonResultType r = {
        .found = false, .json = { .value = NULL, .len = 0 }, .hashdata = NULL
    };
    int lookups = 0;
    for (uint32_t i = 1; i < data_len; i++) {
        if (data[i] == '.' && data[i - 1] != '.') {
            if (++lookups > DATASET_SUBDOMAIN_MAX_LOOKUPS)
                break;
            r = DatajsonLookup(set, data + i, data_len - i);
            if (r.found)
                return r;
        }
    }
    return r;
}

/*
    1 match
    0 no match
 */
static int DetectDatajsonBufferMatch(DetectEngineThreadCtx *det_ctx, const DetectDatasetData *sd,
        const uint8_t *data, const uint32_t data_len)
{
    if (data == NULL || data_len == 0)
        return 0;

    switch (sd->cmd) {
        case DETECT_DATASET_CMD_ISSET: {
            // PrintRawDataFp(stdout, data, data_len);
            DataJsonResultType r = DatajsonLookup(sd->set, data, data_len);
            SCLogDebug("r found: %d, len: %u", r.found, r.json.len);
            if (!r.found && sd->match_subdomain) {
                r = DatajsonLookupSubdomain(sd->set, data, data_len);
            }
            if (!r.found)
                return 0;
            if (r.json.len > 0) {
                /* we need to add 3 on length check for the added quotes and colon when
                building the json string */
                if (r.json.len + strlen(sd->json_key) + 3 < SIG_JSON_CONTENT_ITEM_LEN) {
                    if (DetectEngineThreadCtxGetJsonContext(det_ctx) < 0) {
                        DatajsonUnlockElt(&r);
                        return 0;
                    }
                    snprintf(det_ctx->json_content[det_ctx->json_content_len].json_content,
                            SIG_JSON_CONTENT_ITEM_LEN, "\"%s\":%s", sd->json_key, r.json.value);
                    det_ctx->json_content[det_ctx->json_content_len].id = sd->id;
                    det_ctx->json_content_len++;
                    SCLogDebug("Added json content %u (alloc length %u)", det_ctx->json_content_len,
                            det_ctx->json_content_capacity);
                }
            }
            DatajsonUnlockElt(&r);
            return 1;
        }
        case DETECT_DATASET_CMD_ISNOTSET: {
            // PrintRawDataFp(stdout, data, data_len);
            DataJsonResultType r = DatajsonLookup(sd->set, data, data_len);
            SCLogDebug("r found: %d, len: %u", r.found, r.json.len);
            if (!r.found && sd->match_subdomain) {
                r = DatajsonLookupSubdomain(sd->set, data, data_len);
            }
            if (r.found) {
                DatajsonUnlockElt(&r);
                return 0;
            }
            return 1;
        }
        default:
            DEBUG_VALIDATE_BUG_ON("unknown dataset with json command");
    }
    return 0;
}

/** \brief walk up the domain hierarchy looking for a match in a dataset */
static int DatasetLookupSubdomain(Dataset *set, const uint8_t *data, const uint32_t data_len)
{
    int lookups = 0;
    for (uint32_t i = 1; i < data_len; i++) {
        if (data[i] == '.' && data[i - 1] != '.') {
            if (++lookups > DATASET_SUBDOMAIN_MAX_LOOKUPS)
                break;
            int r = DatasetLookup(set, data + i, data_len - i);
            if (r == 1)
                return 1;
        }
    }
    return 0;
}

/*
    1 match
    0 no match
 */
int DetectDatasetBufferMatch(DetectEngineThreadCtx *det_ctx,
    const DetectDatasetData *sd,
    const uint8_t *data, const uint32_t data_len)
{
    if (data == NULL || data_len == 0)
        return 0;

    if ((sd->format == DATASET_FORMAT_JSON) || (sd->format == DATASET_FORMAT_NDJSON)) {
        return DetectDatajsonBufferMatch(det_ctx, sd, data, data_len);
    }

    switch (sd->cmd) {
        case DETECT_DATASET_CMD_ISSET: {
            //PrintRawDataFp(stdout, data, data_len);
            int r = DatasetLookup(sd->set, data, data_len);
            if (r != 1 && sd->match_subdomain) {
                r = DatasetLookupSubdomain(sd->set, data, data_len);
            }
            SCLogDebug("r %d", r);
            if (r == 1)
                return 1;
            break;
        }
        case DETECT_DATASET_CMD_ISNOTSET: {
            //PrintRawDataFp(stdout, data, data_len);
            int r = DatasetLookup(sd->set, data, data_len);
            if (r != 1 && sd->match_subdomain) {
                r = DatasetLookupSubdomain(sd->set, data, data_len);
            }
            SCLogDebug("r %d", r);
            if (r < 1)
                return 1;
            break;
        }
        case DETECT_DATASET_CMD_SET: {
            //PrintRawDataFp(stdout, data, data_len);
            int r = SCDatasetAdd(sd->set, data, data_len);
            if (r == 1)
                return 1;
            break;
        }
        case DETECT_DATASET_CMD_UNSET: {
            int r = DatasetRemove(sd->set, data, data_len);
            if (r == 1)
                return 1;
            break;
        }
        default:
            DEBUG_VALIDATE_BUG_ON("unknown dataset command");
    }
    return 0;
}

static int DetectDatasetParse(const char *str, char *cmd, int cmd_len, char *name, int name_len,
        enum DatasetTypes *type, char *load, size_t load_size, char *save, size_t save_size,
        uint64_t *memcap, uint32_t *hashsize, DatasetFormats *format, char *value_key,
        size_t value_key_size, char *array_key, size_t array_key_size, char *enrichment_key,
        size_t enrichment_key_size, bool *remove_key, bool *match_subdomain)
{
    bool cmd_set = false;
    bool name_set = false;
    bool load_set = false;
    bool save_set = false;
    bool state_set = false;
    bool format_set = false;

    char copy[strlen(str)+1];
    strlcpy(copy, str, sizeof(copy));
    char *xsaveptr = NULL;
    char *key = strtok_r(copy, ",", &xsaveptr);

    while (key != NULL) {
        while (*key != '\0' && isblank(*key)) {
            key++;
        }
        char *val = strchr(key, ' ');
        if (val != NULL) {
            *val++ = '\0';
            while (*val != '\0' && isblank(*val)) {
                val++;
                SCLogDebug("cmd %s val %s", key, val);
            }
        } else {
            SCLogDebug("cmd %s", key);
        }

        if (strlen(key) == 0) {
            goto next;
        }

        if (!cmd_set) {
            if (val && strlen(val) != 0) {
                return -1;
            }
            strlcpy(cmd, key, cmd_len);
            cmd_set = true;
        } else if (!name_set) {
            if (val && strlen(val) != 0) {
                return -1;
            }
            strlcpy(name, key, name_len);
            name_set = true;
        } else {
            if (val == NULL) {
                /* only non fixed place option without value is remove_key */
                if (strcmp(key, "remove_key") == 0) {
                    *remove_key = true;
                } else
                    return -1;
            } else if (strcmp(key, "match") == 0) {
                if (strcmp(val, "subdomain") == 0) {
                    *match_subdomain = true;
                } else {
                    SCLogError("unknown match mode '%s'", val);
                    return -1;
                }
            } else if (strcmp(key, "type") == 0) {
                SCLogDebug("type %s", val);

                if (strcmp(val, "md5") == 0) {
                    *type = DATASET_TYPE_MD5;
                } else if (strcmp(val, "sha256") == 0) {
                    *type = DATASET_TYPE_SHA256;
                } else if (strcmp(val, "string") == 0) {
                    *type = DATASET_TYPE_STRING;
                } else if (strcmp(val, "ipv4") == 0) {
                    *type = DATASET_TYPE_IPV4;
                } else if (strcmp(val, "ipv6") == 0) {
                    *type = DATASET_TYPE_IPV6;
                } else if (strcmp(val, "ip") == 0) {
                    *type = DATASET_TYPE_IPV6;
                } else if (strcmp(val, "cidr") == 0) {
                    *type = DATASET_TYPE_CIDR;
                } else {
                    SCLogError("bad type %s", val);
                    return -1;
                }

            } else if (strcmp(key, "save") == 0) {
                if (save_set) {
                    SCLogError("'save' can only appear once");
                    return -1;
                }
                SCLogDebug("save %s", val);
                strlcpy(save, val, save_size);
                save_set = true;
            } else if (strcmp(key, "load") == 0) {
                if (load_set) {
                    SCLogError("'load' can only appear once");
                    return -1;
                }
                SCLogDebug("load %s", val);
                strlcpy(load, val, load_size);
                load_set = true;
            } else if (strcmp(key, "state") == 0) {
                if (state_set) {
                    SCLogError("'state' can only appear once");
                    return -1;
                }
                SCLogDebug("state %s", val);
                strlcpy(load, val, load_size);
                strlcpy(save, val, save_size);
                state_set = true;
            } else if (strcmp(key, "format") == 0) {
                if (format_set) {
                    SCLogError("'format' can only appear once");
                    return -1;
                }
                SCLogDebug("format %s", val);
                if (strcmp(val, "csv") == 0) {
                    *format = DATASET_FORMAT_CSV;
                } else if (strcmp(val, "ndjson") == 0) {
                    *format = DATASET_FORMAT_NDJSON;
                } else if (strcmp(val, "json") == 0) {
                    *format = DATASET_FORMAT_JSON;
                } else {
                    SCLogError("unknown format %s", val);
                    return -1;
                }
                format_set = true;
            } else if (strcmp(key, "value_key") == 0) {
                if (strlen(val) > value_key_size) {
                    SCLogError("'key' value too long (limit is %zu)", value_key_size);
                    return -1;
                }
                strlcpy(value_key, val, value_key_size);
            } else if (strcmp(key, "array_key") == 0) {
                if (strlen(val) > array_key_size) {
                    SCLogError("'key' value too long (limit is %zu)", array_key_size);
                    return -1;
                }
                strlcpy(array_key, val, array_key_size);
            } else if (strcmp(key, "context_key") == 0) {
                for (size_t i = 0; i < strlen(val); i++) {
                    if (!isalnum(val[i]) && val[i] != '_') {
                        SCLogError("context_key can only contain alphanumeric characters and "
                                   "underscores");
                        return -1;
                    }
                }
                if (strlen(val) > enrichment_key_size) {
                    SCLogError("'key' value too long (limit is %zu)", enrichment_key_size);
                    return -1;
                }
                strlcpy(enrichment_key, val, enrichment_key_size);
            }

            if (strcmp(key, "memcap") == 0) {
                if (ParseSizeStringU64(val, memcap) < 0) {
                    SCLogWarning("invalid value for memcap: %s,"
                                 " resetting to default",
                            val);
                    *memcap = 0;
                }
            }
            if (strcmp(key, "hashsize") == 0) {
                if (ParseSizeStringU32(val, hashsize) < 0) {
                    SCLogWarning("invalid value for hashsize: %s,"
                                 " resetting to default",
                            val);
                    *hashsize = 0;
                }
            }
        }

        SCLogDebug("key: %s, value: %s", key, val);

    next:
        key = strtok_r(NULL, ",", &xsaveptr);
    }

    if ((load_set || save_set) && state_set) {
        SCLogError("'state' can not be mixed with 'load' and 'save'");
        return -1;
    }

    /* Trim trailing whitespace. */
    while (strlen(name) > 0 && isblank(name[strlen(name) - 1])) {
        name[strlen(name) - 1] = '\0';
    }

    /* Validate name, spaces are not allowed. */
    for (size_t i = 0; i < strlen(name); i++) {
        if (isblank(name[i])) {
            SCLogError("spaces not allowed in dataset names");
            return 0;
        }
    }

    return 1;
}

/** \brief wrapper around dirname that does leave input untouched */
static void GetDirName(const char *in, char *out, size_t outs)
{
    if (strlen(in) == 0) {
        return;
    }

    size_t size = strlen(in) + 1;
    char tmp[size];
    strlcpy(tmp, in, size);

    char *dir = dirname(tmp);
    BUG_ON(dir == NULL);
    strlcpy(out, dir, outs);
}

static int SetupLoadPath(const DetectEngineCtx *de_ctx,
        char *load, size_t load_size)
{
    SCLogDebug("load %s", load);

    if (PathIsAbsolute(load)) {
        return 0;
    }

    bool done = false;
#ifdef HAVE_LIBGEN_H
    BUG_ON(de_ctx->rule_file == NULL);

    char dir[PATH_MAX] = "";
    GetDirName(de_ctx->rule_file, dir, sizeof(dir));

    SCLogDebug("rule_file %s dir %s", de_ctx->rule_file, dir);
    char path[PATH_MAX];
    if (PathMerge(path, sizeof(path), dir, load) < 0)
        return -1;

    if (SCPathExists(path)) {
        done = true;
        strlcpy(load, path, load_size);
        SCLogDebug("using path '%s' (HAVE_LIBGEN_H)", load);
    }
#endif
    if (!done) {
        char *loadp = DetectLoadCompleteSigPath(de_ctx, load);
        if (loadp == NULL) {
            return -1;
        }
        SCLogDebug("loadp %s", loadp);

        if (SCPathExists(loadp)) {
            strlcpy(load, loadp, load_size);
            SCLogDebug("using path '%s' (non-HAVE_LIBGEN_H)", load);
        }
        SCFree(loadp);
    }
    return 0;
}

static int SetupSavePath(const DetectEngineCtx *de_ctx,
        char *save, size_t save_size)
{
    SCLogDebug("save %s", save);

    int allow_save = 1;
    if (SCConfGetBool("datasets.rules.allow-write", &allow_save)) {
        if (!allow_save) {
            SCLogError("Rules containing save/state datasets have been disabled");
            return -1;
        }
    }

    int allow_absolute = 0;
    (void)SCConfGetBool("datasets.rules.allow-absolute-filenames", &allow_absolute);
    if (allow_absolute) {
        SCLogNotice("Allowing absolute filename for dataset rule: %s", save);
    } else {
        if (PathIsAbsolute(save)) {
            SCLogError("Absolute paths not allowed: %s", save);
            return -1;
        }

        if (SCPathContainsTraversal(save)) {
            SCLogError("Directory traversals not allowed: %s", save);
            return -1;
        }
    }

    // data dir
    const char *dir = ConfigGetDataDirectory();
    BUG_ON(dir == NULL); // should not be able to fail
    if (!PathIsAbsolute(save)) {
        char path[PATH_MAX];
        if (PathMerge(path, sizeof(path), dir, save) < 0)
            return -1;

        /* TODO check if location exists and is writable */

        strlcpy(save, path, save_size);
    }

    return 0;
}

/**
 * \brief Check the restrictions on a rule that uses a CIDR dataset.
 *
 * CIDR datasets accept only isset and isnotset from rules, have no save or
 * state file, and take their address from the ip.src or ip.dst buffer.
 *
 * \retval 0 the rule is allowed
 * \retval -1 the rule is rejected; an error has been logged
 */
static int DetectDatasetCheckCIDR(uint8_t cmd, const char *save, int list)
{
    if (cmd == DETECT_DATASET_CMD_SET || cmd == DETECT_DATASET_CMD_UNSET) {
        SCLogError("'set'/'unset' is not supported for CIDR datasets; "
                   "use the dataset-add and dataset-remove unix-socket commands");
        return -1;
    }
    if (strlen(save) != 0) {
        SCLogError("save/state is not supported for CIDR datasets");
        return -1;
    }
    if (list != DetectBufferTypeGetByName("ip.src") &&
            list != DetectBufferTypeGetByName("ip.dst")) {
        SCLogError("CIDR datasets require the ip.src or ip.dst sticky buffer");
        return -1;
    }
    return 0;
}

int DetectDatasetSetup (DetectEngineCtx *de_ctx, Signature *s, const char *rawstr)
{
    DetectDatasetData *cd = NULL;
    uint8_t cmd = 0;
    uint64_t memcap = 0;
    uint32_t hashsize = 0;
    char cmd_str[16] = "", name[DATASET_NAME_MAX_LEN + 1] = "";
    enum DatasetTypes type = DATASET_TYPE_NOTSET;
    char load[PATH_MAX] = "";
    char save[PATH_MAX] = "";
    DatasetFormats format = DATASET_FORMAT_CSV;
    char value_key[SIG_JSON_CONTENT_KEY_LEN] = "";
    char array_key[SIG_JSON_CONTENT_KEY_LEN] = "";
    char enrichment_key[SIG_JSON_CONTENT_KEY_LEN] = "";
    bool remove_key = false;
    bool match_subdomain = false;

    if (DetectBufferGetActiveList(de_ctx, s) == -1) {
        SCLogError("datasets are only supported for sticky buffers");
        SCReturnInt(-1);
    }

    int list = s->init_data->list;
    if (list == DETECT_SM_LIST_NOTSET) {
        SCLogError("datasets are only supported for sticky buffers");
        SCReturnInt(-1);
    }

    if (DetectDatasetParse(rawstr, cmd_str, sizeof(cmd_str), name, sizeof(name), &type, load,
                sizeof(load), save, sizeof(save), &memcap, &hashsize, &format, value_key,
                sizeof(value_key), array_key, sizeof(array_key), enrichment_key,
                sizeof(enrichment_key), &remove_key, &match_subdomain) != 1) {
        return -1;
    }

    if (strcmp(cmd_str,"isset") == 0) {
        cmd = DETECT_DATASET_CMD_ISSET;
    } else if (strcmp(cmd_str,"isnotset") == 0) {
        cmd = DETECT_DATASET_CMD_ISNOTSET;
    } else if (strcmp(cmd_str,"set") == 0) {
        if ((format == DATASET_FORMAT_JSON) || (format == DATASET_FORMAT_NDJSON)) {
            SCLogError("json format is not supported for 'set' command");
            return -1;
        }
        cmd = DETECT_DATASET_CMD_SET;
    } else if (strcmp(cmd_str,"unset") == 0) {
        if ((format == DATASET_FORMAT_JSON) || (format == DATASET_FORMAT_NDJSON)) {
            SCLogError("json format is not supported for 'unset' command");
            return -1;
        }
        cmd = DETECT_DATASET_CMD_UNSET;
    } else {
        SCLogError("dataset action \"%s\" is not supported.", cmd_str);
        return -1;
    }

    if (match_subdomain) {
        if (cmd != DETECT_DATASET_CMD_ISSET && cmd != DETECT_DATASET_CMD_ISNOTSET) {
            SCLogError("'match subdomain' only supports isset/isnotset commands");
            return -1;
        }
        if (type != DATASET_TYPE_STRING) {
            SCLogError("'match subdomain' only supports type string");
            return -1;
        }
    }

    if (type == DATASET_TYPE_CIDR && DetectDatasetCheckCIDR(cmd, save, list) < 0) {
        return -1;
    }

    if ((format == DATASET_FORMAT_JSON) || (format == DATASET_FORMAT_NDJSON)) {
        if (strlen(save) != 0) {
            SCLogError("json format is not supported with 'save' or 'state' option");
            return -1;
        }
        if (strlen(enrichment_key) == 0) {
            SCLogError("json format needs a 'context_key' parameter");
            return -1;
        }
        if (strlen(value_key) == 0) {
            SCLogError("json format needs a 'value_key' parameter");
            return -1;
        }
    }

    /* if just 'load' is set, we load data from the same dir as the
     * rule file. If load+save is used, we use data dir */
    if (strlen(save) == 0 && strlen(load) != 0) {
        if (SetupLoadPath(de_ctx, load, sizeof(load)) != 0)
            return -1;
    /* if just 'save' is set, we use either full path or the
     * data-dir */
    } else if (strlen(save) != 0 && strlen(load) == 0) {
        if (SetupSavePath(de_ctx, save, sizeof(save)) != 0)
            return -1;
    /* use 'save' logic for 'state', but put the resulting
     * path into 'load' as well. */
    } else if (strlen(save) != 0 && strlen(load) != 0 &&
            strcmp(save, load) == 0) {
        if (SetupSavePath(de_ctx, save, sizeof(save)) != 0)
            return -1;
        strlcpy(load, save, sizeof(load));
    } else if (strlen(save) != 0 && strlen(load) != 0) {
        /* both 'load' and 'save' set with different paths: resolve each
         * independently. */
        if (SetupSavePath(de_ctx, save, sizeof(save)) != 0)
            return -1;
        if (SetupLoadPath(de_ctx, load, sizeof(load)) != 0)
            return -1;
    }

    SCLogDebug("name '%s' load '%s' save '%s'", name, load, save);
    Dataset *set = NULL;

    if (format == DATASET_FORMAT_JSON) {
        set = DatajsonGet(name, type, load, memcap, hashsize, value_key, array_key,
                DATASET_FORMAT_JSON, remove_key);
    } else if (format == DATASET_FORMAT_NDJSON) {
        set = DatajsonGet(name, type, load, memcap, hashsize, value_key, NULL,
                DATASET_FORMAT_NDJSON, remove_key);
    } else {
        set = DatasetGet(name, type, save, load, memcap, hashsize);
    }
    if (set == NULL) {
        SCLogError("failed to set up dataset '%s'.", name);
        return -1;
    }
    /* the rule may omit 'type' and still resolve to a CIDR set defined
     * in suricata.yaml or by an earlier rule */
    if (set->type == DATASET_TYPE_CIDR && type != DATASET_TYPE_CIDR &&
            DetectDatasetCheckCIDR(cmd, save, list) < 0) {
        return -1;
    }

    cd = SCCalloc(1, sizeof(DetectDatasetData));
    if (unlikely(cd == NULL))
        goto error;

    cd->set = set;
    cd->cmd = cmd;
    cd->format = format;
    cd->match_subdomain = match_subdomain;
    if ((format == DATASET_FORMAT_JSON) || (format == DATASET_FORMAT_NDJSON)) {
        strlcpy(cd->json_key, enrichment_key, sizeof(cd->json_key));
    }
    cd->id = s;

    SCLogDebug("cmd %s, name %s",
        cmd_str, strlen(name) ? name : "(none)");

    /* Okay so far so good, lets get this into a SigMatch
     * and put it in the Signature. */

    if (SCSigMatchAppendSMToList(de_ctx, s, DETECT_DATASET, (SigMatchCtx *)cd, list) == NULL) {
        goto error;
    }
    return 0;

error:
    if (cd != NULL)
        SCFree(cd);
    return -1;
}

void DetectDatasetFree (DetectEngineCtx *de_ctx, void *ptr)
{
    DetectDatasetData *fd = (DetectDatasetData *)ptr;
    if (fd == NULL)
        return;

    SCFree(fd);
}

#ifdef UNITTESTS
#include "util-unittest.h"
#include "conf-yaml-loader.h"
#include "runmode-unix-socket.h"
#include "tm-threads.h"

typedef struct DetectDatasetTestResult_ {
    uint64_t memcap;
    uint64_t memuse;
    bool loaded;
} DetectDatasetTestResult;

/* String dataset file holding "foo" and "bar". */
static const char ut_string_file[] = "Zm9v\nYmFy\n";
/* ndjson file holding "foo" and "bar" under the "ua" key. */
static const char ut_ndjson_file[] = "{\"ua\":\"foo\"}\n{\"ua\":\"bar\"}\n";

/* Create a temporary file in the current directory and write 'data' to
 * it. 'path' receives the absolute path of the file. Returns false on
 * error. */
static bool DetectDatasetTestWriteFile(char *path, size_t size, const char *data)
{
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == NULL)
        return false;
    if ((size_t)snprintf(path, size, "%s/suricata-ut-dataset-XXXXXX", cwd) >= size)
        return false;
    int fd = mkstemp(path);
    if (fd < 0)
        return false;
    size_t len = strlen(data);
    bool written = write(fd, data, len) == (ssize_t)len;
    close(fd);
    if (!written)
        unlink(path);
    return written;
}

/* Set up the dataset 'name' and return its memcap and memory use.
 *
 * If 'yaml' is not NULL, it is loaded as the configuration first. If
 * 'file_data' is not NULL, it is written to a temporary file, and 'rule'
 * takes the path of that file as its only format argument. If 'rule' is
 * NULL, the dataset is set up from the yaml by DatasetsInit. Otherwise
 * 'rule' is loaded, then 'extra_rule' if it is not NULL. 'loaded' is set
 * if the dataset holds "foo" and "bar". */
static DetectDatasetTestResult DetectDatasetTestSetup(const char *yaml, const char *file_data,
        const char *rule, const char *extra_rule, const char *name)
{
    DetectDatasetTestResult res = { 0, 0, false };
    DetectEngineCtx *de_ctx = NULL;
    char path[PATH_MAX] = "";
    bool have_file = false;
    bool ok = false;

    if (yaml != NULL) {
        SCConfCreateContextBackup();
        SCConfInit();
        SCConfYamlLoadString(yaml, strlen(yaml));
    }
    if (file_data != NULL) {
        if (!DetectDatasetTestWriteFile(path, sizeof(path), file_data))
            goto out;
        have_file = true;
    }

    if (rule == NULL) {
        ok = DatasetsInit() == 0;
    } else {
        de_ctx = DetectEngineCtxInit();
        if (de_ctx != NULL) {
            char sig[PATH_MAX + 256];
            snprintf(sig, sizeof(sig), rule, path);
            ok = DetectEngineAppendSig(de_ctx, sig) != NULL &&
                 (extra_rule == NULL || DetectEngineAppendSig(de_ctx, extra_rule) != NULL);
        }
    }
    if (ok) {
        DatasetLock();
        Dataset *set = DatasetSearchByName(name);
        DatasetUnlock();
        if (set != NULL && set->hash != NULL) {
            res.memcap = SC_ATOMIC_GET(set->hash->config.memcap);
            res.memuse = SC_ATOMIC_GET(set->hash->memuse);
            res.loaded = DatasetLookup(set, (const uint8_t *)"foo", 3) == 1 &&
                         DatasetLookup(set, (const uint8_t *)"bar", 3) == 1;
        }
    }
    if (de_ctx != NULL)
        DetectEngineCtxFree(de_ctx);
    DatasetsDestroy();
out:
    if (have_file)
        unlink(path);
    if (yaml != NULL) {
        SCConfDeInit();
        SCConfRestoreContextBackup();
    }
    return res;
}

/* A 'set' rule with no memcap and no load file keeps the default memcap,
 * so that old entries are recycled once it is reached. */
static int DetectDatasetTestSetNoMemcap(void)
{
    DetectDatasetTestResult res = DetectDatasetTestSetup(NULL, NULL,
            "alert http any any -> any any (http.user_agent; dataset:set,ut-set-no-memcap,type "
            "string; sid:1;)",
            NULL, "ut-set-no-memcap");
    FAIL_IF_NOT(res.memcap == THASH_DEFAULT_MEMCAP);
    PASS;
}

/* A set with only 'save' has no file to load and keeps the default memcap. */
static int DetectDatasetTestSaveNoMemcap(void)
{
    DetectDatasetTestResult res = DetectDatasetTestSetup(NULL, NULL,
            "alert http any any -> any any (http.user_agent; dataset:set,ut-save-no-memcap,type "
            "string,save ut-save-no-memcap.lst; "
            "sid:1;)",
            NULL, "ut-save-no-memcap");
    FAIL_IF_NOT(res.memcap == THASH_DEFAULT_MEMCAP);
    PASS;
}

/* A datarep rule with no load file keeps the default memcap. */
static int DetectDatasetTestDatarepNoMemcap(void)
{
    DetectDatasetTestResult res = DetectDatasetTestSetup(NULL, NULL,
            "alert http any any -> any any (http.user_agent; datarep:ut-datarep-no-memcap,>,1,type "
            "string; sid:1;)",
            NULL, "ut-datarep-no-memcap");
    FAIL_IF_NOT(res.memcap == THASH_DEFAULT_MEMCAP);
    PASS;
}

/* A memcap given in the rule is used as is. */
static int DetectDatasetTestRuleSetsMemcap(void)
{
    DetectDatasetTestResult res = DetectDatasetTestSetup(NULL, NULL,
            "alert http any any -> any any (http.user_agent; dataset:set,ut-rule-memcap,type "
            "string,memcap 4mb; sid:1;)",
            NULL, "ut-rule-memcap");
    FAIL_IF_NOT(res.memcap == 4 * 1024 * 1024);
    PASS;
}

/* datasets.defaults.memcap is used when the rule has no memcap. */
static int DetectDatasetTestDefaultsMemcap(void)
{
    DetectDatasetTestResult res = DetectDatasetTestSetup("%YAML 1.1\n"
                                                         "---\n"
                                                         "datasets:\n"
                                                         "  defaults:\n"
                                                         "    memcap: 4mb\n",
            NULL,
            "alert http any any -> any any (http.user_agent; dataset:set,ut-defaults-memcap,type "
            "string; sid:1;)",
            NULL, "ut-defaults-memcap");
    FAIL_IF_NOT(res.memcap == 4 * 1024 * 1024);
    PASS;
}

/* A set defined in the yaml with no memcap and no load file keeps the
 * default memcap. */
static int DetectDatasetTestYamlNoMemcap(void)
{
    DetectDatasetTestResult res = DetectDatasetTestSetup("%YAML 1.1\n"
                                                         "---\n"
                                                         "datasets:\n"
                                                         "  ut-yaml-no-memcap:\n"
                                                         "    type: string\n",
            NULL, NULL, NULL, "ut-yaml-no-memcap");
    FAIL_IF_NOT(res.memcap == THASH_DEFAULT_MEMCAP);
    PASS;
}

/* Datasets of every type with no memcap and no load file keep the
 * default memcap. */
static int DetectDatasetTestTypesNoMemcap(void)
{
    static const char *rules[] = {
        "alert http any any -> any any (http.user_agent; dataset:set,ut-md5-no-memcap,type md5; "
        "sid:1;)",
        "alert http any any -> any any (http.user_agent; dataset:set,ut-sha256-no-memcap,type "
        "sha256; sid:1;)",
        "alert http any any -> any any (http.user_agent; dataset:set,ut-ipv4-no-memcap,type ipv4; "
        "sid:1;)",
        "alert http any any -> any any (http.user_agent; dataset:set,ut-ip-no-memcap,type ip; "
        "sid:1;)",
    };
    static const char *names[] = { "ut-md5-no-memcap", "ut-sha256-no-memcap", "ut-ipv4-no-memcap",
        "ut-ip-no-memcap" };
    for (size_t i = 0; i < ARRAY_SIZE(rules); i++) {
        DetectDatasetTestResult res = DetectDatasetTestSetup(NULL, NULL, rules[i], NULL, names[i]);
        FAIL_IF_NOT(res.memcap == THASH_DEFAULT_MEMCAP);
    }
    PASS;
}

/* 'memcap 0' in a rule means no memcap was set, so the default is used. */
static int DetectDatasetTestRuleMemcapZero(void)
{
    DetectDatasetTestResult res = DetectDatasetTestSetup(NULL, NULL,
            "alert http any any -> any any (http.user_agent; dataset:set,ut-memcap-zero,type "
            "string,memcap 0; sid:1;)",
            NULL, "ut-memcap-zero");
    FAIL_IF_NOT(res.memcap == THASH_DEFAULT_MEMCAP);
    PASS;
}

/* An invalid memcap in a rule is ignored with a warning, so the default
 * is used. */
static int DetectDatasetTestRuleMemcapInvalid(void)
{
    DetectDatasetTestResult res = DetectDatasetTestSetup(NULL, NULL,
            "alert http any any -> any any (http.user_agent; dataset:set,ut-memcap-invalid,type "
            "string,memcap bogus; sid:1;)",
            NULL, "ut-memcap-invalid");
    FAIL_IF_NOT(res.memcap == THASH_DEFAULT_MEMCAP);
    PASS;
}

/* An invalid datasets.defaults.memcap is ignored with a warning, so the
 * default is used. */
static int DetectDatasetTestDefaultsMemcapInvalid(void)
{
    DetectDatasetTestResult res = DetectDatasetTestSetup("%YAML 1.1\n"
                                                         "---\n"
                                                         "datasets:\n"
                                                         "  defaults:\n"
                                                         "    memcap: bogus\n",
            NULL,
            "alert http any any -> any any (http.user_agent; dataset:set,ut-defaults-invalid,type "
            "string; sid:1;)",
            NULL, "ut-defaults-invalid");
    FAIL_IF_NOT(res.memcap == THASH_DEFAULT_MEMCAP);
    PASS;
}

#define UT_VALUE_LEN 16384
#define UT_VALUES    2200

/* Once a set with no memcap reaches the default memcap, adding more
 * values recycles existing ones: some of the values added are gone. */
static int DetectDatasetTestSetRecycles(void)
{
    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    FAIL_IF_NULL(DetectEngineAppendSig(de_ctx, "alert http any any -> any any (http.user_agent; "
                                               "dataset:set,ut-recycle,type string; sid:1;)"));
    Dataset *set = DatasetFind("ut-recycle", DATASET_TYPE_STRING);
    FAIL_IF_NULL(set);

    uint8_t *value = SCMalloc(UT_VALUE_LEN);
    FAIL_IF_NULL(value);
    memset(value, 'A', UT_VALUE_LEN);
    for (int i = 0; i < UT_VALUES; i++) {
        snprintf((char *)value, 16, "v%06d", i);
        SCDatasetAdd(set, value, UT_VALUE_LEN);
    }
    int found = 0;
    for (int i = 0; i < UT_VALUES; i++) {
        snprintf((char *)value, 16, "v%06d", i);
        if (DatasetLookup(set, value, UT_VALUE_LEN) == 1)
            found++;
    }
    bool reached = SC_ATOMIC_GET(set->hash->memcap_reached);
    uint64_t memcap = SC_ATOMIC_GET(set->hash->config.memcap);
    SCFree(value);
    DetectEngineCtxFree(de_ctx);
    DatasetsDestroy();

    FAIL_IF_NOT(memcap == THASH_DEFAULT_MEMCAP);
    FAIL_IF_NOT(reached);
    FAIL_IF_NOT(found > 0 && found < UT_VALUES);
    PASS;
}

/* After loading a small file with no memcap set, the memcap is the
 * default memcap, and the loaded entries are present. */
static int DetectDatasetTestLoadNoMemcap(void)
{
    DetectDatasetTestResult res = DetectDatasetTestSetup(NULL, ut_string_file,
            "alert http any any -> any any (http.user_agent; dataset:set,ut-load-no-memcap,type "
            "string,load %s; sid:1;)",
            NULL, "ut-load-no-memcap");
    FAIL_IF_NOT(res.loaded);
    FAIL_IF_NOT(res.memcap == THASH_DEFAULT_MEMCAP);
    PASS;
}

/* A 'state' file is loaded the same way as a 'load' file. */
static int DetectDatasetTestStateNoMemcap(void)
{
    DetectDatasetTestResult res = DetectDatasetTestSetup("%YAML 1.1\n"
                                                         "---\n"
                                                         "datasets:\n"
                                                         "  rules:\n"
                                                         "    allow-absolute-filenames: yes\n",
            ut_string_file,
            "alert http any any -> any any (http.user_agent; dataset:set,ut-state-no-memcap,type "
            "string,state %s; sid:1;)",
            NULL, "ut-state-no-memcap");
    FAIL_IF_NOT(res.loaded);
    FAIL_IF_NOT(res.memcap == THASH_DEFAULT_MEMCAP);
    PASS;
}

/* A memcap given in the rule is kept after loading a file. */
static int DetectDatasetTestLoadRuleSetsMemcap(void)
{
    DetectDatasetTestResult res = DetectDatasetTestSetup(NULL, ut_string_file,
            "alert http any any -> any any (http.user_agent; dataset:set,ut-load-rule-memcap,type "
            "string,load %s,memcap 4mb; sid:1;)",
            NULL, "ut-load-rule-memcap");
    FAIL_IF_NOT(res.loaded);
    FAIL_IF_NOT(res.memcap == 4 * 1024 * 1024);
    PASS;
}

/* A json dataset loaded with no memcap set is limited the same way as
 * other datasets that load a file. */
static int DetectDatasetTestJsonLoadNoMemcap(void)
{
    DetectDatasetTestResult res = DetectDatasetTestSetup(NULL, ut_ndjson_file,
            "alert http any any -> any any (http.user_agent; dataset:isset,ut-json-load,type "
            "string,load %s,format ndjson,"
            "context_key ctx,value_key ua; sid:1;)",
            NULL, "ut-json-load");
    FAIL_IF_NOT(res.loaded);
    FAIL_IF_NOT(res.memcap == THASH_DEFAULT_MEMCAP);
    PASS;
}

/* A 'set' rule can name a json dataset, and then adds values to it from
 * traffic. After the load, the memcap of that dataset is limited. */
static int DetectDatasetTestJsonLoadSharedWithSet(void)
{
    DetectDatasetTestResult res = DetectDatasetTestSetup(NULL, ut_ndjson_file,
            "alert http any any -> any any (http.user_agent; dataset:isset,ut-json-load-set,type "
            "string,load %s,format ndjson,"
            "context_key ctx,value_key ua; sid:1;)",
            "alert http any any -> any any (http.user_agent; dataset:set,ut-json-load-set,type "
            "string; sid:2;)",
            "ut-json-load-set");
    FAIL_IF_NOT(res.loaded);
    FAIL_IF_NOT(res.memcap == THASH_DEFAULT_MEMCAP);
    PASS;
}

/* A load file larger than the default memcap is loaded in full when no
 * memcap is set, and the memcap is then set to the memory in use. */
static int DetectDatasetTestLoadLargeFile(void)
{
    /* 2200 lines of 21848 base64 characters, each decoding to a distinct
     * value of 16386 bytes: about 34 MiB of data. */
    const size_t line_len = 21848;
    const int lines = 2200;
    char *data = SCMalloc((line_len + 1) * lines + 1);
    FAIL_IF_NULL(data);
    char *p = data;
    for (int i = 0; i < lines; i++) {
        memset(p, 'A', line_len);
        char prefix[8];
        snprintf(prefix, sizeof(prefix), "%06d", i);
        memcpy(p, prefix, 6);
        p[line_len] = '\n';
        p += line_len + 1;
    }
    *p = '\0';

    DetectDatasetTestResult res = DetectDatasetTestSetup(NULL, data,
            "alert http any any -> any any (http.user_agent; dataset:isset,ut-load-large,type "
            "string,load %s; sid:1;)",
            NULL, "ut-load-large");
    SCFree(data);

    FAIL_IF_NOT(res.memuse > THASH_DEFAULT_MEMCAP);
    FAIL_IF_NOT(res.memcap == res.memuse);
    PASS;
}

/* A json dataset with no load file, shared with a 'set' rule, keeps the
 * default memcap. */
static int DetectDatasetTestJsonNoLoadSharedWithSet(void)
{
    DetectDatasetTestResult res = DetectDatasetTestSetup(NULL, NULL,
            "alert http any any -> any any (http.user_agent; dataset:isset,ut-json-no-load,type "
            "string,format ndjson,"
            "context_key ctx,value_key ua; sid:1;)",
            "alert http any any -> any any (http.user_agent; dataset:set,ut-json-no-load,type "
            "string; sid:2;)",
            "ut-json-no-load");
    FAIL_IF_NOT(res.memcap == THASH_DEFAULT_MEMCAP);
    PASS;
}

/* json datasets of every type with no load file keep the default memcap. */
static int DetectDatasetTestJsonTypesNoLoad(void)
{
    static const char *types[] = { "string", "md5", "sha256", "ipv4", "ip" };
    for (size_t i = 0; i < ARRAY_SIZE(types); i++) {
        char rule[256];
        char name[32];
        snprintf(name, sizeof(name), "ut-json-%s", types[i]);
        snprintf(rule, sizeof(rule),
                "alert http any any -> any any (http.user_agent; dataset:isset,%s,type %s,format "
                "ndjson,context_key ctx,"
                "value_key ua; sid:1;)",
                name, types[i]);
        DetectDatasetTestResult res = DetectDatasetTestSetup(NULL, NULL, rule, NULL, name);
        FAIL_IF_NOT(res.memcap == THASH_DEFAULT_MEMCAP);
    }
    PASS;
}

/* Load the 'state' file at 'path' into a set with no memcap, optionally
 * add short values to it until the memcap is reached, then save it.
 * Returns the memcap and memory use after the load. */
static DetectDatasetTestResult DetectDatasetTestStateRound(const char *path, bool fill)
{
    DetectDatasetTestResult res = { 0, 0, false };
    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    if (de_ctx == NULL)
        return res;
    char sig[PATH_MAX + 256];
    snprintf(sig, sizeof(sig),
            "alert http any any -> any any (http.user_agent; dataset:set,ut-state-reload,type "
            "string,state %s; sid:1;)",
            path);
    Dataset *set = NULL;
    if (DetectEngineAppendSig(de_ctx, sig) != NULL)
        set = DatasetFind("ut-state-reload", DATASET_TYPE_STRING);
    if (set != NULL) {
        res.memcap = SC_ATOMIC_GET(set->hash->config.memcap);
        res.memuse = SC_ATOMIC_GET(set->hash->memuse);
        res.loaded = true;
        char value[16];
        for (int i = 0; fill && i < 1000000 && !SC_ATOMIC_GET(set->hash->memcap_reached); i++) {
            int len = snprintf(value, sizeof(value), "v%08d", i);
            SCDatasetAdd(set, (const uint8_t *)value, (uint32_t)len);
        }
        DatasetsSave();
    }
    DetectEngineCtxFree(de_ctx);
    DatasetsDestroy();
    return res;
}

/* A 'state' set with no memcap that is filled up and saved does not get
 * a larger memcap when the saved file is loaded again. */
static int DetectDatasetTestStateReloadKeepsMemcap(void)
{
    static const char yaml[] = "%YAML 1.1\n"
                               "---\n"
                               "datasets:\n"
                               "  rules:\n"
                               "    allow-absolute-filenames: yes\n";
    char path[PATH_MAX] = "";
    FAIL_IF_NOT(DetectDatasetTestWriteFile(path, sizeof(path), ut_string_file));
    SCConfCreateContextBackup();
    SCConfInit();
    SCConfYamlLoadString(yaml, strlen(yaml));

    DetectDatasetTestResult first = DetectDatasetTestStateRound(path, true);
    DetectDatasetTestResult second = DetectDatasetTestStateRound(path, false);

    SCConfDeInit();
    SCConfRestoreContextBackup();
    unlink(path);

    FAIL_IF_NOT(first.loaded && second.loaded);
    FAIL_IF_NOT(first.memcap == THASH_DEFAULT_MEMCAP);
    /* the values added in the first round were saved and loaded again */
    FAIL_IF_NOT(second.memuse > THASH_DEFAULT_MEMCAP / 2);
    FAIL_IF_NOT(second.memcap <= first.memcap);
    PASS;
}

#ifdef BUILD_UNIX_SOCKET
typedef struct DetectDatasetTestCommand {
    TmEcode (*func)(json_t *cmd, json_t *answer, void *data); /* NULL: reload cleanup */
    const char *set_name;
    const char *expect;
    SC_ATOMIC_DECLARE(int, state); /* 1: started, 2: finished */
    bool as_expected;
} DetectDatasetTestCommand;

static void *DetectDatasetTestCommandThread(void *arg)
{
    DetectDatasetTestCommand *t = arg;
    SC_ATOMIC_SET(t->state, 1);
    if (t->func == NULL) {
        DatasetPostReloadCleanup();
        t->as_expected = true;
    } else {
        json_t *cmd = json_pack("{s:s,s:s,s:s,s:s}", "setname", t->set_name, "settype", "string",
                "datavalue", "YWFh", "datajson", "{");
        json_t *answer = json_object();
        t->func(cmd, answer, NULL);
        const char *msg = json_string_value(json_object_get(answer, "message"));
        t->as_expected = msg != NULL && strcmp(msg, t->expect) == 0;
        json_decref(cmd);
        json_decref(answer);
    }
    SC_ATOMIC_SET(t->state, 2);
    return NULL;
}

/** \test unix-socket commands on a set, and the cleanup that frees sets after
 *        a rule reload, wait for each other */
static int DetectDatasetTestCommandLock(void)
{
#define UT_MISSING "set not found or wrong type"
    DetectDatasetTestCommand tests[] = {
        { .func = UnixSocketDatasetAdd, .set_name = "ut-command", .expect = "data added" },
        { .func = UnixSocketDatasetLookup,
                .set_name = "ut-command",
                .expect = "item found in set" },
        { .func = UnixSocketDatasetRemove, .set_name = "ut-command", .expect = "data removed" },
        { .func = UnixSocketDatasetClear, .set_name = "ut-command", .expect = "dataset cleared" },
        /* the JSON value is malformed */
        { .func = UnixSocketDatajsonAdd, .set_name = "ut-command", .expect = "failed to add data" },
        { .func = UnixSocketDatasetAdd, .set_name = "ut-missing", .expect = UT_MISSING },
        { .func = UnixSocketDatasetLookup, .set_name = "ut-missing", .expect = UT_MISSING },
        { .func = UnixSocketDatasetRemove, .set_name = "ut-missing", .expect = UT_MISSING },
        { .func = UnixSocketDatasetClear, .set_name = "ut-missing", .expect = UT_MISSING },
        { .func = UnixSocketDatajsonAdd, .set_name = "ut-missing", .expect = UT_MISSING },
        { .func = NULL },
    };
#undef UT_MISSING
    char path[PATH_MAX] = "";
    FAIL_IF_NOT(DetectDatasetTestWriteFile(path, sizeof(path), ut_string_file));
    Dataset *set = DatasetGet("ut-command", DATASET_TYPE_STRING, "", path, 0, 0);
    unlink(path);
    FAIL_IF_NULL(set);

    for (size_t i = 0; i < ARRAY_SIZE(tests); i++) {
        DetectDatasetTestCommand *t = &tests[i];
        SC_ATOMIC_INIT(t->state);
        if (t->func == NULL)
            DatasetReload();
        DatasetCommandLock();
        pthread_t thread;
        FAIL_IF_NOT(pthread_create(&thread, NULL, DetectDatasetTestCommandThread, t) == 0);
        while (SC_ATOMIC_GET(t->state) == 0)
            SleepUsec(100);
        SleepMsec(20);
        const int state = SC_ATOMIC_GET(t->state);
        DatasetCommandUnlock();
        pthread_join(thread, NULL);
        FAIL_IF_NOT(state == 1);
        FAIL_IF_NOT(t->as_expected);
    }
    DatasetsDestroy();
    PASS;
}
#endif /* BUILD_UNIX_SOCKET */

static void DetectDatasetRegisterTests(void)
{
#ifdef BUILD_UNIX_SOCKET
    UtRegisterTest("DetectDatasetTestCommandLock", DetectDatasetTestCommandLock);
#endif
    UtRegisterTest("DetectDatasetTestSetNoMemcap", DetectDatasetTestSetNoMemcap);
    UtRegisterTest("DetectDatasetTestSaveNoMemcap", DetectDatasetTestSaveNoMemcap);
    UtRegisterTest("DetectDatasetTestDatarepNoMemcap", DetectDatasetTestDatarepNoMemcap);
    UtRegisterTest("DetectDatasetTestRuleSetsMemcap", DetectDatasetTestRuleSetsMemcap);
    UtRegisterTest("DetectDatasetTestDefaultsMemcap", DetectDatasetTestDefaultsMemcap);
    UtRegisterTest("DetectDatasetTestYamlNoMemcap", DetectDatasetTestYamlNoMemcap);
    UtRegisterTest("DetectDatasetTestTypesNoMemcap", DetectDatasetTestTypesNoMemcap);
    UtRegisterTest("DetectDatasetTestRuleMemcapZero", DetectDatasetTestRuleMemcapZero);
    UtRegisterTest("DetectDatasetTestRuleMemcapInvalid", DetectDatasetTestRuleMemcapInvalid);
    UtRegisterTest(
            "DetectDatasetTestDefaultsMemcapInvalid", DetectDatasetTestDefaultsMemcapInvalid);
    UtRegisterTest("DetectDatasetTestSetRecycles", DetectDatasetTestSetRecycles);
    UtRegisterTest("DetectDatasetTestLoadNoMemcap", DetectDatasetTestLoadNoMemcap);
    UtRegisterTest("DetectDatasetTestStateNoMemcap", DetectDatasetTestStateNoMemcap);
    UtRegisterTest("DetectDatasetTestLoadRuleSetsMemcap", DetectDatasetTestLoadRuleSetsMemcap);
    UtRegisterTest("DetectDatasetTestJsonLoadNoMemcap", DetectDatasetTestJsonLoadNoMemcap);
    UtRegisterTest(
            "DetectDatasetTestJsonLoadSharedWithSet", DetectDatasetTestJsonLoadSharedWithSet);
    UtRegisterTest("DetectDatasetTestLoadLargeFile", DetectDatasetTestLoadLargeFile);
    UtRegisterTest(
            "DetectDatasetTestStateReloadKeepsMemcap", DetectDatasetTestStateReloadKeepsMemcap);
    UtRegisterTest(
            "DetectDatasetTestJsonNoLoadSharedWithSet", DetectDatasetTestJsonNoLoadSharedWithSet);
    UtRegisterTest("DetectDatasetTestJsonTypesNoLoad", DetectDatasetTestJsonTypesNoLoad);
}
#endif /* UNITTESTS */
