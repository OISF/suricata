/* Copyright (C) 2007-2026 Open Information Security Foundation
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
 * \author Anoop Saldanha <anoopsaldanha@gmail.com>
 */

#include "suricata-common.h"

#include "app-layer-detect-proto.h"
#include "app-layer-protos.h"
#include "app-layer-parser.h"
#include "app-layer-frames.h"
#include "app-layer-events.h"
#include "app-layer-smtp.h"

#include "util-enum.h"
#include "util-mpm.h"
#include "util-debug.h"
#include "util-byte.h"
#include "util-unittest-helper.h"
#include "util-memcmp.h"

#include "detect-engine-state.h"

#include "conf.h"

#include "util-misc.h"
#include "util-validate.h"
#include "detect.h"
#include "flow.h"
#include "rust.h"
#include "stream-tcp-reassemble.h"
#include "util-prefilter.h"

/* content-limit default value */
#define FILEDATA_CONTENT_LIMIT 100000
/* content-inspect-min-size default value */
#define FILEDATA_CONTENT_INSPECT_MIN_SIZE 32768
/* content-inspect-window default value */
#define FILEDATA_CONTENT_INSPECT_WINDOW 4096

/* raw extraction default value */
#define SMTP_RAW_EXTRACTION_DEFAULT_VALUE false

#define SMTP_COMMAND_BUFFER_STEPS 5

/* we are in process of parsing a fresh command.  Just a placeholder.  If we
 * are not in STATE_COMMAND_DATA_MODE, we have to be in this mode */
// unused #define SMTP_PARSER_STATE_COMMAND_MODE            0x00
/* we are in mode of parsing a command's data.  Used when we are parsing tls
 * or accepting the rfc 2822 mail after DATA command */
#define SMTP_PARSER_STATE_COMMAND_DATA_MODE 0x01
/* Used to indicate that the parser has seen the first reply */
#define SMTP_PARSER_STATE_FIRST_REPLY_SEEN        0x04
/* Used to indicate that the parser is parsing a multiline reply */
#define SMTP_PARSER_STATE_PARSING_MULTILINE_REPLY 0x08
/* Used to indicate that the server supports pipelining */
#define SMTP_PARSER_STATE_PIPELINING_SERVER        0x10

/* Various SMTP commands
 * We currently have var-ified just STARTTLS and DATA, since we need to them
 * for state transitions.  The rest are just indicate as OTHER_CMD.  Other
 * commands would be introduced as and when needed */
#define SMTP_COMMAND_STARTTLS  1
#define SMTP_COMMAND_DATA      2
#define SMTP_COMMAND_BDAT      3
/* not an actual command per se, but the mode where we accept the mail after
 * DATA has it's own reply code for completion, from the server.  We give this
 * stage a pseudo command of it's own, so that we can add this to the command
 * buffer to match with the reply */
#define SMTP_COMMAND_DATA_MODE 4
/* All other commands are represented by this var */
#define SMTP_COMMAND_OTHER_CMD 5
#define SMTP_COMMAND_RSET      6
#define SMTP_COMMAND_QUIT      7
/* Pseudo command used to match the final BDAT reply to its transaction. */
#define SMTP_COMMAND_BDAT_LAST 8

#define SMTP_DEFAULT_MAX_TX 256
#define SMTP_DEFAULT_MAX_RCPT_SIZE (64 * 1024)
#define SMTP_DEFAULT_MAX_RCPT      1000
/* 1GB: well past any chunking sender (chunk sizes sit in the MB range) while
 * still bounding the stuck-in-data-mode case of an absurd declared length */
#define SMTP_DEFAULT_MAX_BDAT_CHUNK_LEN (1024u * 1024u * 1024u)

/* command buffer tx id for commands with no owning transaction */
#define SMTP_NO_TX_ID UINT64_MAX

typedef struct SMTPInput_ {
    /* current input that is being parsed */
    const uint8_t *buf;
    int32_t len;

    /* original length of an input */
    int32_t orig_len;

    /* Consumed bytes till current line */
    int32_t consumed;
} SMTPInput;

typedef struct SMTPLine_ {
    /** current line extracted by the parser from the call to SMTPGetline() */
    const uint8_t *buf;
    /** length of the line in current_line.  Doesn't include the delimiter */
    int32_t len;
    uint8_t delim_len;
    bool lf_found;
} SMTPLine;

SCEnumCharMap smtp_decoder_event_table[] = {
    { "INVALID_REPLY", SMTP_DECODER_EVENT_INVALID_REPLY },
    { "UNABLE_TO_MATCH_REPLY_WITH_REQUEST", SMTP_DECODER_EVENT_UNABLE_TO_MATCH_REPLY_WITH_REQUEST },
    { "MAX_COMMAND_LINE_LEN_EXCEEDED", SMTP_DECODER_EVENT_MAX_COMMAND_LINE_LEN_EXCEEDED },
    { "MAX_REPLY_LINE_LEN_EXCEEDED", SMTP_DECODER_EVENT_MAX_REPLY_LINE_LEN_EXCEEDED },
    { "INVALID_PIPELINED_SEQUENCE", SMTP_DECODER_EVENT_INVALID_PIPELINED_SEQUENCE },
    { "BDAT_CHUNK_LEN_EXCEEDED", SMTP_DECODER_EVENT_BDAT_CHUNK_LEN_EXCEEDED },
    { "INVALID_BDAT", SMTP_DECODER_EVENT_INVALID_BDAT },
    { "NO_SERVER_WELCOME_MESSAGE", SMTP_DECODER_EVENT_NO_SERVER_WELCOME_MESSAGE },
    { "TLS_REJECTED", SMTP_DECODER_EVENT_TLS_REJECTED },
    { "DATA_COMMAND_REJECTED", SMTP_DECODER_EVENT_DATA_COMMAND_REJECTED },
    { "FAILED_PROTOCOL_CHANGE", SMTP_DECODER_EVENT_FAILED_PROTOCOL_CHANGE },

    /* MIME Events */
    { "MIME_PARSE_FAILED", SMTP_DECODER_EVENT_MIME_PARSE_FAILED },
    { "MIME_INVALID_BASE64", SMTP_DECODER_EVENT_MIME_INVALID_BASE64 },
    { "MIME_INVALID_QP", SMTP_DECODER_EVENT_MIME_INVALID_QP },
    { "MIME_LONG_LINE", SMTP_DECODER_EVENT_MIME_LONG_LINE },
    { "MIME_LONG_ENC_LINE", SMTP_DECODER_EVENT_MIME_LONG_ENC_LINE },
    { "MIME_LONG_HEADER_NAME", SMTP_DECODER_EVENT_MIME_LONG_HEADER_NAME },
    { "MIME_LONG_HEADER_VALUE", SMTP_DECODER_EVENT_MIME_LONG_HEADER_VALUE },
    { "MIME_LONG_BOUNDARY", SMTP_DECODER_EVENT_MIME_BOUNDARY_TOO_LONG },
    { "MIME_LONG_FILENAME", SMTP_DECODER_EVENT_MIME_LONG_FILENAME },

    /* Invalid behavior or content */
    { "DUPLICATE_FIELDS", SMTP_DECODER_EVENT_DUPLICATE_FIELDS },
    { "UNPARSABLE_CONTENT", SMTP_DECODER_EVENT_UNPARSABLE_CONTENT },
    { "TRUNCATED_LINE", SMTP_DECODER_EVENT_TRUNCATED_LINE },
    { "MAX_RCPT_SIZE_EXCEEDED", SMTP_DECODER_EVENT_MAX_RCPT_SIZE_EXCEEDED },
    { "TOO_MANY_RECIPIENTS", SMTP_DECODER_EVENT_TOO_MANY_RECIPIENTS },
    { "MIME_MAX_HEADERS", SMTP_DECODER_EVENT_MIME_MAX_HEADERS },
    { "MIME_MAX_URLS", SMTP_DECODER_EVENT_MIME_MAX_URLS },
    { "MIME_MAX_BOUNDARIES", SMTP_DECODER_EVENT_MIME_MAX_BOUNDARIES },
    { "MIME_MAX_ATTACHMENTS", SMTP_DECODER_EVENT_MIME_MAX_ATTACHMENTS },
    { "MIME_TRUNCATED_HEADER_VALUE", SMTP_DECODER_EVENT_MIME_TRUNCATED_HEADER_VALUE },
    { "BDAT_LAST_MISSING", SMTP_DECODER_EVENT_BDAT_LAST_MISSING },
    { "BDAT_INCOMPLETE_CHUNK", SMTP_DECODER_EVENT_BDAT_INCOMPLETE_CHUNK },
    { "BDAT_MAX_CHUNK_LEN_EXCEEDED", SMTP_DECODER_EVENT_BDAT_MAX_CHUNK_LEN_EXCEEDED },
    { NULL, -1 },
};

enum SMTPFrameTypes {
    SMTP_FRAME_COMMAND_LINE,
    SMTP_FRAME_DATA,
    SMTP_FRAME_RESPONSE_LINE,
};

SCEnumCharMap smtp_frame_table[] = {
    {
            "command_line",
            SMTP_FRAME_COMMAND_LINE,
    },
    {
            "data",
            SMTP_FRAME_DATA,
    },
    {
            "response_line",
            SMTP_FRAME_RESPONSE_LINE,
    },
    { NULL, -1 },
};

static int SMTPGetFrameIdByName(const char *frame_name)
{
    int id = SCMapEnumNameToValue(frame_name, smtp_frame_table);
    if (id < 0) {
        return -1;
    }
    return id;
}

static const char *SMTPGetFrameNameById(const uint8_t frame_id)
{
    const char *name = SCMapEnumValueToName(frame_id, smtp_frame_table);
    return name;
}

static SCEnumCharMap smtp_state_client_table[] = {
    { "request_started", SMTP_REQUEST_STARTED },
    { "request_data", SMTP_REQUEST_DATA },
    { "request_complete", SMTP_REQUEST_COMPLETE },
    { NULL, -1 },
};

static SCEnumCharMap smtp_state_server_table[] = {
    { "response_started", SMTP_RESPONSE_STARTED },
    { "response_data", SMTP_RESPONSE_DATA },
    { "response_complete", SMTP_RESPONSE_COMPLETE },
    { NULL, -1 },
};

static int SMTPStateGetStateIdByName(const char *name, const uint8_t direction)
{
    SCEnumCharMap *map =
            direction == STREAM_TOSERVER ? smtp_state_client_table : smtp_state_server_table;
    int id = SCMapEnumNameToValue(name, map);
    if (id < 0) {
        return -1;
    }
    return id;
}

static const char *SMTPStateGetStateNameById(const int id, const uint8_t direction)
{
    SCEnumCharMap *map =
            direction == STREAM_TOSERVER ? smtp_state_client_table : smtp_state_server_table;
    return SCMapEnumValueToName(id, map);
}

static inline void SMTPSetProgressTS(SMTPTransaction *tx, uint8_t progress)
{
    if (tx != NULL && tx->progress_ts < progress) {
        tx->progress_ts = progress;
    }
}

static inline void SMTPSetProgressTC(SMTPTransaction *tx, uint8_t progress)
{
    if (tx != NULL && tx->progress_tc < progress) {
        tx->progress_tc = progress;
        tx->tx_data.updated_tc = true;
    }
}

static inline void SMTPTransactionCompleteTS(SMTPTransaction *tx)
{
    DEBUG_VALIDATE_BUG_ON(tx == NULL);
    if (tx) {
        SMTPSetProgressTS(tx, SMTP_REQUEST_COMPLETE);
        SCLogDebug("marked tx as ts complete");
    }
}

static inline void SMTPTransactionCompleteTC(SMTPTransaction *tx)
{
    DEBUG_VALIDATE_BUG_ON(tx == NULL);
    if (tx) {
        SMTPSetProgressTC(tx, SMTP_RESPONSE_COMPLETE);
        SCLogDebug("marked tx as tc complete");
    }
}

static bool SMTPTransactionRequestIsComplete(const SMTPTransaction *tx)
{
    return tx && tx->progress_ts == SMTP_REQUEST_COMPLETE;
}

typedef struct SMTPThreadCtx_ {
    MpmThreadCtx *smtp_mpm_thread_ctx;
    PrefilterRuleStore *pmq;
} SMTPThreadCtx;

#define SMTP_MPM mpm_default_matcher

static MpmCtx *smtp_mpm_ctx = NULL;

/* smtp reply codes.  If an entry is made here, please make a simultaneous
 * entry in smtp_reply_map */
enum SMTPCode {
    SMTP_REPLY_211,
    SMTP_REPLY_214,
    SMTP_REPLY_220,
    SMTP_REPLY_221,
    SMTP_REPLY_235,
    SMTP_REPLY_250,
    SMTP_REPLY_251,
    SMTP_REPLY_252,

    SMTP_REPLY_334,
    SMTP_REPLY_354,

    SMTP_REPLY_401, // Unauthorized
    SMTP_REPLY_402, // Command not implemented
    SMTP_REPLY_421,
    SMTP_REPLY_435, // Your account has not yet been verified
    SMTP_REPLY_450,
    SMTP_REPLY_451,
    SMTP_REPLY_452,
    SMTP_REPLY_454, // Temporary authentication failure
    SMTP_REPLY_455,

    SMTP_REPLY_500,
    SMTP_REPLY_501,
    SMTP_REPLY_502,
    SMTP_REPLY_503,
    SMTP_REPLY_504,
    SMTP_REPLY_511, // Bad email address
    SMTP_REPLY_521, // Server does not accept mail
    SMTP_REPLY_522, // Recipient has exceeded mailbox limit
    SMTP_REPLY_525, // User Account Disabled
    SMTP_REPLY_530, // Authentication required
    SMTP_REPLY_534, // Authentication mechanism is too weak
    SMTP_REPLY_535, // Authentication credentials invalid
    SMTP_REPLY_541, // No response from host
    SMTP_REPLY_543, // Routing server failure. No available route
    SMTP_REPLY_550,
    SMTP_REPLY_551,
    SMTP_REPLY_552,
    SMTP_REPLY_553,
    SMTP_REPLY_554,
    SMTP_REPLY_555,
};

SCEnumCharMap smtp_reply_map[] = {
    { "211", SMTP_REPLY_211 },
    { "214", SMTP_REPLY_214 },
    { "220", SMTP_REPLY_220 },
    { "221", SMTP_REPLY_221 },
    { "235", SMTP_REPLY_235 },
    { "250", SMTP_REPLY_250 },
    { "251", SMTP_REPLY_251 },
    { "252", SMTP_REPLY_252 },

    { "334", SMTP_REPLY_334 },
    { "354", SMTP_REPLY_354 },

    { "401", SMTP_REPLY_401 },
    { "402", SMTP_REPLY_402 },
    { "421", SMTP_REPLY_421 },
    { "435", SMTP_REPLY_435 },
    { "450", SMTP_REPLY_450 },
    { "451", SMTP_REPLY_451 },
    { "452", SMTP_REPLY_452 },
    { "454", SMTP_REPLY_454 },
    // { "4.7.0", SMTP_REPLY_454 }, // rfc4954
    { "455", SMTP_REPLY_455 },

    { "500", SMTP_REPLY_500 },
    { "501", SMTP_REPLY_501 },
    { "502", SMTP_REPLY_502 },
    { "503", SMTP_REPLY_503 },
    { "504", SMTP_REPLY_504 },
    { "511", SMTP_REPLY_511 },
    { "521", SMTP_REPLY_521 },
    { "522", SMTP_REPLY_522 },
    { "525", SMTP_REPLY_525 },
    { "530", SMTP_REPLY_530 },
    { "534", SMTP_REPLY_534 },
    { "535", SMTP_REPLY_535 },
    { "541", SMTP_REPLY_541 },
    { "543", SMTP_REPLY_543 },
    { "550", SMTP_REPLY_550 },
    { "551", SMTP_REPLY_551 },
    { "552", SMTP_REPLY_552 },
    { "553", SMTP_REPLY_553 },
    { "554", SMTP_REPLY_554 },
    { "555", SMTP_REPLY_555 },
    { NULL, -1 },
};

/* Create SMTP config structure */
SMTPConfig smtp_config = {
    .decode_mime = true,
    .content_limit = FILEDATA_CONTENT_LIMIT,
    .content_inspect_min_size = FILEDATA_CONTENT_INSPECT_MIN_SIZE,
    .content_inspect_window = FILEDATA_CONTENT_INSPECT_WINDOW,
    .max_rcpt_size = SMTP_DEFAULT_MAX_RCPT_SIZE,
    .raw_extraction = SMTP_RAW_EXTRACTION_DEFAULT_VALUE,
    .max_rcpt = SMTP_DEFAULT_MAX_RCPT,
    STREAMING_BUFFER_CONFIG_INITIALIZER,
};

static SMTPString *SMTPStringAlloc(void);

/** \brief bytes one recipient counts against max-rcpt-size */
static inline uint32_t SMTPStringSize(uint16_t len)
{
    return (uint32_t)sizeof(SMTPString) + len;
}

#define SCHEME_SUFFIX_LEN 3

/**
 * \brief Configure SMTP Mime Decoder by parsing out mime section of YAML
 * config file
 *
 * \return none
 */
static void SMTPConfigure(void) {

    SCEnter();
    intmax_t imval;
    uint32_t content_limit = 0;
    uint32_t content_inspect_min_size = 0;
    uint32_t content_inspect_window = 0;

    SCConfNode *config = SCConfGetNode("app-layer.protocols.smtp.mime");
    if (config != NULL) {
        SCConfNode *extract_urls_schemes = NULL;

        int val;
        int ret = SCConfGetChildValueBool(config, "decode-mime", &val);
        if (ret) {
            smtp_config.decode_mime = val;
        }

        ret = SCConfGetChildValueBool(config, "decode-base64", &val);
        if (ret) {
            SCMimeSmtpConfigDecodeBase64(val);
        }

        ret = SCConfGetChildValueBool(config, "decode-quoted-printable", &val);
        if (ret) {
            SCMimeSmtpConfigDecodeQuoted(val);
        }

        ret = SCConfGetChildValueInt(config, "header-value-depth", &imval);
        if (ret) {
            if (imval < 0 || imval > UINT32_MAX) {
                FatalError("Invalid value for header-value-depth");
            }
            SCMimeSmtpConfigHeaderValueDepth((uint32_t)imval);
        }

        ret = SCConfGetChildValueBool(config, "extract-urls", &val);
        if (ret) {
            SCMimeSmtpConfigExtractUrls(val);
        }

        /* Parse extract-urls-schemes from mime config, add '://' suffix to found schemes,
         * and provide a default value of 'http' for the schemes to be extracted
         * if no schemes are found in the config */
        extract_urls_schemes = SCConfNodeLookupChild(config, "extract-urls-schemes");
        if (extract_urls_schemes) {
            SCConfNode *scheme = NULL;

            TAILQ_FOREACH (scheme, &extract_urls_schemes->head, next) {
                size_t scheme_len = strlen(scheme->val);
                if (scheme_len > UINT8_MAX - SCHEME_SUFFIX_LEN) {
                    FatalError("extract-urls-schemes entry '%s' is too long", scheme->val);
                }
                if (scheme->val[scheme_len - 1] != '/') {
                    scheme_len += SCHEME_SUFFIX_LEN;
                    char tmp[256];
                    int r = snprintf(tmp, sizeof(tmp), "%s://", scheme->val);
                    if (r != (int)scheme_len) {
                        FatalError("snprintf failure for SMTP url extraction scheme.");
                    }
                    char *new_val = SCStrdup(tmp);
                    if (unlikely(new_val == NULL)) {
                        FatalError("extract-urls-schemes entry SCStrdup failure.");
                    }
                    SCFree(scheme->val);
                    scheme->val = new_val;
                }
                int r = SCMimeSmtpConfigExtractUrlsSchemeAdd(scheme->val);
                if (r < 0) {
                    FatalError("Failed to add smtp extract url scheme");
                }
            }
        } else {
            /* Add default extract url scheme 'http' since
             * extract-urls-schemes wasn't found in the config */
            SCMimeSmtpConfigExtractUrlsSchemeAdd("http://");
        }

        ret = SCConfGetChildValueBool(config, "log-url-scheme", &val);
        if (ret) {
            SCMimeSmtpConfigLogUrlScheme(val);
        }

        // default (if value is absent) is auto : do not set anything
        const char *strval;
        if (SCConfGetChildValue(config, "body-md5", &strval) == 1) {
            if (SCConfValIsFalse(strval)) {
                SCMimeSmtpConfigBodyMd5(false);
            } else if (SCConfValIsTrue(strval)) {
                SCMimeSmtpConfigBodyMd5(true);
            } else if (strcmp(strval, "auto") != 0) {
                SCLogWarning("Unknown value for body-md5: %s", strval);
            }
        }
    }

    SCConfNode *t = SCConfGetNode("app-layer.protocols.smtp.inspected-tracker");
    SCConfNode *p = NULL;

    if (t != NULL) {
        TAILQ_FOREACH(p, &t->head, next) {
            if (strcasecmp("content-limit", p->name) == 0) {
                if (ParseSizeStringU32(p->val, &content_limit) < 0) {
                    SCLogWarning("parsing content-limit %s failed", p->val);
                    content_limit = FILEDATA_CONTENT_LIMIT;
                }
                smtp_config.content_limit = content_limit;
            }

            if (strcasecmp("content-inspect-min-size", p->name) == 0) {
                if (ParseSizeStringU32(p->val, &content_inspect_min_size) < 0) {
                    SCLogWarning("parsing content-inspect-min-size %s failed", p->val);
                    content_inspect_min_size = FILEDATA_CONTENT_INSPECT_MIN_SIZE;
                }
                smtp_config.content_inspect_min_size = content_inspect_min_size;
            }

            if (strcasecmp("content-inspect-window", p->name) == 0) {
                if (ParseSizeStringU32(p->val, &content_inspect_window) < 0) {
                    SCLogWarning("parsing content-inspect-window %s failed", p->val);
                    content_inspect_window = FILEDATA_CONTENT_INSPECT_WINDOW;
                }
                smtp_config.content_inspect_window = content_inspect_window;
            }
        }
    }

    smtp_config.sbcfg.buf_size = content_limit ? content_limit : 256;

    if (SCConfGetBool("app-layer.protocols.smtp.raw-extraction",
                (int *)&smtp_config.raw_extraction) != 1) {
        smtp_config.raw_extraction = SMTP_RAW_EXTRACTION_DEFAULT_VALUE;
    }
    if (smtp_config.raw_extraction && smtp_config.decode_mime) {
        SCLogError("\"decode-mime\" and \"raw-extraction\" "
                   "options can't be enabled at the same time, "
                   "disabling raw extraction");
        smtp_config.raw_extraction = 0;
    }

    uint64_t value = SMTP_DEFAULT_MAX_TX;
    smtp_config.max_tx = SMTP_DEFAULT_MAX_TX;
    const char *str = NULL;
    if (SCConfGetNonNull("app-layer.protocols.smtp.max-tx", &str) == 1) {
        if (ParseSizeStringU64(str, &value) < 0) {
            SCLogWarning("max-tx value cannot be deduced: %s,"
                         " keeping default",
                    str);
        }
        smtp_config.max_tx = value;
    }

    smtp_config.max_rcpt_size = SMTP_DEFAULT_MAX_RCPT_SIZE;
    if (SCConfGetNonNull("app-layer.protocols.smtp.max-rcpt-size", &str) == 1) {
        uint32_t max_rcpt_size = 0;
        if (ParseSizeStringU32(str, &max_rcpt_size) < 0) {
            SCLogWarning("max-rcpt-size value cannot be deduced: %s,"
                         " keeping default",
                    str);
        } else {
            smtp_config.max_rcpt_size = max_rcpt_size;
        }
    }

    smtp_config.max_rcpt = SMTP_DEFAULT_MAX_RCPT;
    if (SCConfGetNonNull("app-layer.protocols.smtp.max-rcpt", &str) == 1) {
        uint16_t max_rcpt = 0;
        if (StringParseUint16(&max_rcpt, 10, 0, str) <= 0) {
            SCLogWarning("max-rcpt value cannot be deduced: %s,"
                         " keeping default",
                    str);
        } else {
            smtp_config.max_rcpt = max_rcpt;
        }
    }

    smtp_config.max_bdat_chunk_len = SMTP_DEFAULT_MAX_BDAT_CHUNK_LEN;
    if (SCConfGetNonNull("app-layer.protocols.smtp.max-bdat-chunk-len", &str) == 1) {
        uint32_t v = 0;
        if (ParseSizeStringU32(str, &v) < 0) {
            SCLogWarning("max-bdat-chunk-len value cannot be deduced: %s,"
                         " keeping default",
                    str);
        } else {
            smtp_config.max_bdat_chunk_len = v;
        }
    }

    SCReturn;
}

static void SMTPSetEvent(SMTPState *s, uint8_t e)
{
    SCLogDebug("setting event %u", e);

    if (s->curr_tx != NULL) {
        SCAppLayerDecoderEventsSetEventRaw(&s->curr_tx->tx_data.events, e);
        //        s->events++;
        return;
    }
    SCLogDebug("couldn't set event %u", e);
}

static SMTPTransaction *SMTPTransactionCreate(SMTPState *state)
{
    if (state->nb_live_tx >= smtp_config.max_tx) {
        return NULL;
    }
    SMTPTransaction *tx = SCCalloc(1, sizeof(*tx));
    if (tx == NULL) {
        return NULL;
    }

    TAILQ_INIT(&tx->rcpt_to_list);
    tx->tx_data.file_tx = STREAM_TOSERVER; // can xfer files
    return tx;
}

static SMTPTransaction *SMTPStateGetTxById(SMTPState *state, uint64_t tx_id)
{
    SMTPTransaction *tx = NULL;
    TAILQ_FOREACH (tx, &state->tx_list, next) {
        if (tx->tx_id == tx_id) {
            return tx;
        }
        if (tx->tx_id > tx_id) {
            break;
        }
    }
    return NULL;
}

static void SMTPRollbackTransactions(SMTPState *state);

static SMTPTransaction *SMTPGetReplyTx(SMTPState *state)
{
    if (state->cmds_idx >= state->cmds_cnt) {
        return state->curr_tx;
    }

    /* a command with no owning tx, or whose tx is gone, must not resolve
     * to another tx */
    if (state->cmds_tx_ids[state->cmds_idx] == SMTP_NO_TX_ID) {
        return NULL;
    }
    return SMTPStateGetTxById(state, state->cmds_tx_ids[state->cmds_idx]);
}

static void FlagDetectStateNewFile(SMTPTransaction *tx)
{
    if (tx && tx->tx_data.de_state) {
        SCLogDebug("DETECT_ENGINE_STATE_FLAG_FILE_NEW set");
        tx->tx_data.de_state->dir_state[0].flags |= DETECT_ENGINE_STATE_FLAG_FILE_NEW;
    } else if (tx == NULL) {
        SCLogDebug("DETECT_ENGINE_STATE_FLAG_FILE_NEW NOT set, no TX");
    } else if (tx->tx_data.de_state == NULL) {
        SCLogDebug("DETECT_ENGINE_STATE_FLAG_FILE_NEW NOT set, no TX DESTATE");
    }
}

static void SMTPNewFile(SMTPTransaction *tx, File *file)
{
    DEBUG_VALIDATE_BUG_ON(tx == NULL);
    DEBUG_VALIDATE_BUG_ON(file == NULL);
#ifdef UNITTESTS
    if (RunmodeIsUnittests()) {
        if (tx == NULL || file == NULL) {
            return;
        }
    }
#endif
    FlagDetectStateNewFile(tx);
    tx->tx_data.files_opened++;

    /* set inspect sizes used in file pruning logic.
     * TODO consider moving this to the file.data code that
     * would actually have use for this. */
    FileSetInspectSizes(file, smtp_config.content_inspect_window,
            smtp_config.content_inspect_min_size);
}

/**
 * \internal
 * \brief Get the next line from input.  It doesn't do any length validation.
 *
 * \param state The smtp state.
 *
 * \retval  0 On success.
 * \retval -1 Either when we don't have any new lines to supply anymore or
 *            on failure.
 */
static AppLayerResult SMTPGetLine(Flow *f, StreamSlice *slice, SMTPState *state, SMTPInput *input,
        SMTPLine *line, uint16_t direction)
{
    SCEnter();

    /* we have run out of input */
    if (input->len <= 0)
        return APP_LAYER_ERROR;

    const uint8_t type = direction == 0 ? SMTP_FRAME_COMMAND_LINE : SMTP_FRAME_RESPONSE_LINE;
    Frame *frame = AppLayerFrameGetLastOpenByType(f, direction, type);
    if (frame == NULL) {
        if (direction == 0 &&
                !(state->current_command == SMTP_COMMAND_DATA &&
                        (state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE))) {
            frame = AppLayerFrameNewByPointer(
                    f, slice, input->buf + input->consumed, -1, 0, SMTP_FRAME_COMMAND_LINE);
            /* can't set tx id before (possibly) creating it */

        } else if (direction == 1) {
            frame = AppLayerFrameNewByPointer(
                    f, slice, input->buf + input->consumed, -1, 1, SMTP_FRAME_RESPONSE_LINE);
            SMTPTransaction *reply_tx = SMTPGetReplyTx(state);
            if (frame != NULL && reply_tx != NULL) {
                AppLayerFrameSetTxId(frame, reply_tx->tx_id);
            }
        }
    }
    SCLogDebug("frame %p", frame);

    const uint8_t *lf_idx = memchr(input->buf + input->consumed, 0x0a, input->len);
    bool discard_till_lf = (direction == 0) ? state->discard_till_lf_ts : state->discard_till_lf_tc;

    if (lf_idx == NULL) {
        if (!discard_till_lf && input->len >= SMTP_LINE_BUFFER_LIMIT) {
            line->buf = input->buf;
            line->len = SMTP_LINE_BUFFER_LIMIT;
            line->delim_len = 0;
            SCReturnStruct(APP_LAYER_OK);
        }
        SCReturnStruct(APP_LAYER_INCOMPLETE(input->consumed, input->len + 1));
    } else {
        /* There could be one chunk of command data that has LF but post the line limit
         * e.g. input_len = 5077
         *      lf_idx = 5010
         *      max_line_len = 4096 */
        uint32_t o_consumed = input->consumed;
        input->consumed = (uint32_t)(lf_idx - input->buf + 1);
        line->len = input->consumed - o_consumed;
        line->lf_found = true;
        DEBUG_VALIDATE_BUG_ON(line->len < 0);
        if (line->len < 0)
            SCReturnStruct(APP_LAYER_ERROR);
        input->len -= line->len;
        DEBUG_VALIDATE_BUG_ON((input->consumed + input->len) != input->orig_len);
        line->buf = input->buf + o_consumed;

        if (frame != NULL) {
            frame->len = (int64_t)line->len;
        }

        if (line->len >= SMTP_LINE_BUFFER_LIMIT) {
            line->len = SMTP_LINE_BUFFER_LIMIT;
            line->delim_len = 0;
            SCReturnStruct(APP_LAYER_OK);
        }
        if (discard_till_lf) {
            // Whatever came in with first LF should also get discarded
            if (direction == 0) {
                state->discard_till_lf_ts = false;
            } else {
                state->discard_till_lf_tc = false;
            }
            line->len = 0;
            line->delim_len = 0;
            SCReturnStruct(APP_LAYER_OK);
        }
        if (input->consumed >= 2 && input->buf[input->consumed - 2] == 0x0D) {
            line->delim_len = 2;
            line->len -= 2;
        } else {
            line->delim_len = 1;
            line->len -= 1;
        }
        SCReturnStruct(APP_LAYER_OK);
    }
}

static int SMTPInsertCommandIntoCommandBuffer(
        SMTPState *state, uint8_t command, const SMTPTransaction *tx, uint8_t takeover)
{
    SCEnter();
    void *ptmp;

    if (state->cmds_cnt >= state->cmds_buffer_len) {
        int increment = SMTP_COMMAND_BUFFER_STEPS;
        if ((int)(state->cmds_buffer_len + SMTP_COMMAND_BUFFER_STEPS) > (int)USHRT_MAX) {
            increment = USHRT_MAX - state->cmds_buffer_len;
        }

        ptmp = SCRealloc(state->cmds,
                         sizeof(uint8_t) * (state->cmds_buffer_len + increment));
        if (ptmp == NULL) {
            SCFree(state->cmds);
            SCFree(state->cmds_tx_ids);
            SCFree(state->cmds_takeover);
            state->cmds = NULL;
            state->cmds_tx_ids = NULL;
            state->cmds_takeover = NULL;
            SCLogDebug("SCRealloc failure");
            return -1;
        }
        state->cmds = ptmp;

        ptmp = SCRealloc(
                state->cmds_tx_ids, sizeof(uint64_t) * (state->cmds_buffer_len + increment));
        if (ptmp == NULL) {
            SCFree(state->cmds);
            SCFree(state->cmds_tx_ids);
            SCFree(state->cmds_takeover);
            state->cmds = NULL;
            state->cmds_tx_ids = NULL;
            state->cmds_takeover = NULL;
            SCLogDebug("SCRealloc failure");
            return -1;
        }
        state->cmds_tx_ids = ptmp;

        ptmp = SCRealloc(
                state->cmds_takeover, sizeof(uint8_t) * (state->cmds_buffer_len + increment));
        if (ptmp == NULL) {
            SCFree(state->cmds);
            SCFree(state->cmds_tx_ids);
            SCFree(state->cmds_takeover);
            state->cmds = NULL;
            state->cmds_tx_ids = NULL;
            state->cmds_takeover = NULL;
            SCLogDebug("SCRealloc failure");
            return -1;
        }
        state->cmds_takeover = ptmp;

        state->cmds_buffer_len += increment;
    }
    if (state->cmds_cnt >= 1 &&
        ((state->cmds[state->cmds_cnt - 1] == SMTP_COMMAND_STARTTLS) ||
         (state->cmds[state->cmds_cnt - 1] == SMTP_COMMAND_DATA))) {
        /* decoder event */
        SMTPSetEvent(state, SMTP_DECODER_EVENT_INVALID_PIPELINED_SEQUENCE);
        /* we have to have EHLO, DATA, VRFY, EXPN, TURN, QUIT, NOOP,
         * STARTTLS as the last command in pipelined mode */
    }

    /** \todo decoder event */
    if ((int)(state->cmds_cnt + 1) > (int)USHRT_MAX) {
        SCLogDebug("command buffer overflow");
        return -1;
    }

    state->cmds[state->cmds_cnt] = command;
    state->cmds_tx_ids[state->cmds_cnt] = tx != NULL ? tx->tx_id : SMTP_NO_TX_ID;
    state->cmds_takeover[state->cmds_cnt] = takeover;
    state->cmds_cnt++;

    return 0;
}

/* is a chunked message still open, i.e. a BDAT chunk whose transaction has not
 * been closed by the "BDAT <n> LAST" that ends the message? */
static bool SMTPBdatMessageIsOpen(const SMTPState *state)
{
    /* The explicit flag is authoritative after rejection and completion; the
     * current command alone cannot resurrect a message that was just closed. */
    if (!state->bdat_message_open) {
        return false;
    }
    return state->curr_tx != NULL && !SMTPTransactionRequestIsComplete(state->curr_tx);
}

/* does the command drop a chunked message the way "BDAT <n> LAST" would end it?
 * RSET and QUIT are listed in RFC 3030 4.3 as ending the message, and a
 * mid-session HELO/EHLO resets the state as if a RSET had come (RFC 5321
 * 4.1.4). */
static bool SMTPCommandDropsBdatMessage(const SMTPLine *line)
{
    if (line->len < 4 || (line->len > 4 && line->buf[4] != ' ')) {
        return false;
    }
    return SCMemcmpLowercase("rset", line->buf, 4) == 0 ||
           SCMemcmpLowercase("quit", line->buf, 4) == 0 ||
           SCMemcmpLowercase("helo", line->buf, 4) == 0 ||
           SCMemcmpLowercase("ehlo", line->buf, 4) == 0;
}

static SMTPTransaction *SMTPBdatTransactionAfterReset(
        const SMTPState *state, int reset_idx, bool latest)
{
    uint64_t reset_tx_id = state->cmds_tx_ids[reset_idx];
    if (reset_tx_id == SMTP_NO_TX_ID) {
        reset_tx_id = state->bdat_verdict_message_tx_id;
    }

    SMTPTransaction *selected = NULL;
    SMTPTransaction *candidate = NULL;
    TAILQ_FOREACH (candidate, &state->tx_list, next) {
        if (candidate->tx_id == state->bdat_verdict_message_tx_id ||
                candidate->tx_id <= reset_tx_id || candidate->creation_cmd_idx <= reset_idx) {
            continue;
        }
        if (selected == NULL || (latest && candidate->tx_id > selected->tx_id)) {
            selected = candidate;
        }
        if (!latest) {
            break;
        }
    }
    return selected;
}

static bool SMTPBdatHasLaterReset(const SMTPState *state)
{
    for (int i = state->bdat_verdict_cmd_idx + 1; i < state->cmds_cnt; i++) {
        if (state->cmds_takeover[i] == 1 &&
                SMTPBdatTransactionAfterReset(state, i, false) != NULL) {
            return true;
        }
    }
    return false;
}

/* does the command leave the mail transaction state untouched? RFC 5321 4.1.1.1
 * calls these the commands that are not part of the transaction and allows them
 * at any time, so they neither end a chunked message nor open a transaction. */
static bool SMTPCommandKeepsBdatMessageOpen(const SMTPLine *line)
{
    if (line->len < 4 || (line->len > 4 && line->buf[4] != ' ')) {
        return false;
    }
    return SCMemcmpLowercase("noop", line->buf, 4) == 0 ||
           SCMemcmpLowercase("vrfy", line->buf, 4) == 0 ||
           SCMemcmpLowercase("expn", line->buf, 4) == 0 ||
           SCMemcmpLowercase("help", line->buf, 4) == 0;
}

/* 1 = a reset with a valid argument or no argument, 2 = HELO/EHLO without
 * an argument (likely refused), 0 = not a reset that can take over a verdict. */
static uint8_t SMTPCommandResetKind(const SMTPLine *line)
{
    if (line->len >= 4 && SCMemcmpLowercase("rset", line->buf, 4) == 0) {
        return (line->len == 4 || (line->len == 5 && line->buf[4] == ' ')) ? 1 : 0;
    }
    if (line->len >= 4 && (SCMemcmpLowercase("helo", line->buf, 4) == 0 ||
                                  SCMemcmpLowercase("ehlo", line->buf, 4) == 0)) {
        return line->len == 4 ? 2 : 1;
    }
    return 0;
}

static bool SMTPBdatResetAfterTransaction(const SMTPState *state, const SMTPTransaction *tx)
{
    for (int i = state->bdat_verdict_cmd_idx + 1; i < state->cmds_cnt; i++) {
        if (state->cmds_takeover[i] != 0 && tx->creation_cmd_idx <= i) {
            return true;
        }
    }
    return false;
}

static void SMTPBdatFeedMime(SMTPState *state, SMTPTransaction *tx, Flow *f, const uint8_t *buf,
        uint32_t len, bool unterminated_tail);
static void SMTPBdatMessageFinish(SMTPState *state, SMTPTransaction *tx, Flow *f, bool truncated);

static int SMTPProcessCommandBDAT(
        SMTPState *state, SMTPTransaction *tx, Flow *f, const SMTPLine *line)
{
    SCEnter();

    DEBUG_VALIDATE_BUG_ON(tx == NULL);

    if (line->len + line->delim_len > 0) {
        state->bdat_message_has_octets = true;
    }

    /* The DATA path refreshes the transaction file flags from the state on every message
     * line. A flow scoped "filestore" hit is recorded in the state, and reaches a file that
     * is already open through the transaction only, so the BDAT path has to do the same
     * before it hands octets to the extractor. */
    SCTxDataUpdateFileFlags(&tx->tx_data, state->state_data.file_flags);

    state->bdat_chunk_idx += (line->len + line->delim_len);
    if (state->bdat_chunk_idx > state->bdat_chunk_len) {
        state->parser_state &= ~SMTP_PARSER_STATE_COMMAND_DATA_MODE;
        /* decoder event */
        SMTPSetEvent(state, SMTP_DECODER_EVENT_BDAT_CHUNK_LEN_EXCEEDED);
        SCReturnInt(-1);
    }
    SMTPBdatFeedMime(state, tx, f, line->buf, (uint32_t)(line->len + line->delim_len), false);
    if (state->bdat_chunk_idx == state->bdat_chunk_len) {
        state->parser_state &= ~SMTP_PARSER_STATE_COMMAND_DATA_MODE;
        if (state->current_command == SMTP_COMMAND_BDAT_LAST) {
            SMTPBdatMessageFinish(state, tx, f, false);
            SMTPTransactionCompleteTS(tx);
        }
    }

    SCReturnInt(0);
}

static void SetMimeEvents(SMTPState *state, uint32_t events)
{
    if (events == 0) {
        return;
    }

    if (events & MIME_ANOM_INVALID_BASE64) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_MIME_INVALID_BASE64);
    }
    if (events & MIME_ANOM_INVALID_QP) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_MIME_INVALID_QP);
    }
    if (events & MIME_ANOM_LONG_LINE) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_MIME_LONG_LINE);
    }
    if (events & MIME_ANOM_LONG_ENC_LINE) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_MIME_LONG_ENC_LINE);
    }
    if (events & MIME_ANOM_LONG_HEADER_NAME) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_MIME_LONG_HEADER_NAME);
    }
    if (events & MIME_ANOM_LONG_HEADER_VALUE) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_MIME_LONG_HEADER_VALUE);
    }
    if (events & MIME_ANOM_LONG_BOUNDARY) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_MIME_BOUNDARY_TOO_LONG);
    }
    if (events & MIME_ANOM_LONG_FILENAME) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_MIME_LONG_FILENAME);
    }
    if (events & MIME_ANOM_MAX_HEADERS) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_MIME_MAX_HEADERS);
    }
    if (events & MIME_ANOM_MAX_URLS) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_MIME_MAX_URLS);
    }
    if (events & MIME_ANOM_MAX_BOUNDARIES) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_MIME_MAX_BOUNDARIES);
    }
    if (events & MIME_ANOM_MAX_ATTACHMENTS) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_MIME_MAX_ATTACHMENTS);
    }
    if (events & MIME_ANOM_TRUNCATED_HEADER_VALUE) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_MIME_TRUNCATED_HEADER_VALUE);
    }
}

/* Shared by the DATA and BDAT paths: opening, extending and closing the files the
 * MIME parser hands back, plus the reassembly inspect-depth bookkeeping that goes
 * with them. */
static void SMTPMimeHandleParserResult(
        SMTPState *state, SMTPTransaction *tx, Flow *f, MimeSmtpParserResult ret)
{
    uint16_t flags = FileFlowToFlags(f, STREAM_TOSERVER) | FILE_USE_DETECT;
    const uint8_t *filename = NULL;
    uint16_t filename_len = 0;
    uint32_t depth;

    switch (ret) {
        case MimeSmtpFileOpen:
            // get filename owned by mime state
            SCMimeSmtpGetFilename(state->curr_tx->mime_state, &filename, &filename_len);

            if (filename_len == 0) {
                // not an attachment
                break;
            }
            depth = (uint32_t)(smtp_config.content_inspect_min_size +
                               (state->toserver_data_count - state->toserver_last_data_stamp));
            SCLogDebug("StreamTcpReassemblySetMinInspectDepth STREAM_TOSERVER %" PRIu32, depth);
            StreamTcpReassemblySetMinInspectDepth(f->protoctx, STREAM_TOSERVER, depth);

            if (filename_len > SC_FILENAME_MAX) {
                filename_len = SC_FILENAME_MAX;
                SMTPSetEvent(state, SMTP_DECODER_EVENT_MIME_LONG_FILENAME);
            }
            if (FileOpenFileWithId(&tx->files_ts, &smtp_config.sbcfg, state->file_track_id++,
                        filename, filename_len, NULL, 0, flags) != 0) {
                SCLogDebug("FileOpenFile() failed");
            } else {
                SMTPNewFile(state->curr_tx, tx->files_ts.tail);
            }
            break;
        case MimeSmtpFileChunk:
            // rust already run FileAppendData
            if (tx->files_ts.tail && tx->files_ts.tail->content_inspected == 0 &&
                    tx->files_ts.tail->size >= smtp_config.content_inspect_min_size) {
                depth = (uint32_t)(smtp_config.content_inspect_min_size +
                                   (state->toserver_data_count - state->toserver_last_data_stamp));
                SCAppLayerParserTriggerRawStreamInspection(f, STREAM_TOSERVER);
                SCLogDebug("StreamTcpReassemblySetMinInspectDepth STREAM_TOSERVER %u", depth);
                StreamTcpReassemblySetMinInspectDepth(f->protoctx, STREAM_TOSERVER, depth);
                /* after the start of the body inspection, disable the depth logic */
            } else if (tx->files_ts.tail && tx->files_ts.tail->content_inspected > 0) {
                StreamTcpReassemblySetMinInspectDepth(f->protoctx, STREAM_TOSERVER, 0);
                /* expand the limit as long as we get file data, as the file data is bigger
                 * on the wire due to base64 */
            } else {
                depth = (uint32_t)(smtp_config.content_inspect_min_size +
                                   (state->toserver_data_count - state->toserver_last_data_stamp));
                SCLogDebug("StreamTcpReassemblySetMinInspectDepth STREAM_TOSERVER %" PRIu32, depth);
                StreamTcpReassemblySetMinInspectDepth(f->protoctx, STREAM_TOSERVER, depth);
            }
            break;
        case MimeSmtpFileClose:
            if (tx->files_ts.tail && tx->files_ts.tail->state == FILE_STATE_OPENED) {
                if (FileCloseFile(&tx->files_ts, &smtp_config.sbcfg, NULL, 0, flags) != 0) {
                    SCLogDebug("FileCloseFile() failed: %d", ret);
                }
            } else {
                SCLogDebug("File already closed");
            }
            depth = (uint32_t)(state->toserver_data_count - state->toserver_last_data_stamp);
            SCAppLayerParserTriggerRawStreamInspection(f, STREAM_TOSERVER);
            SCLogDebug("StreamTcpReassemblySetMinInspectDepth STREAM_TOSERVER %u", depth);
            StreamTcpReassemblySetMinInspectDepth(f->protoctx, STREAM_TOSERVER, depth);
    }
}

static void SMTPMimeParseLine(SMTPState *state, SMTPTransaction *tx, Flow *f, const uint8_t *buf,
        uint32_t len, uint8_t delim_len, bool continuation)
{
    if (len == 0 && delim_len == 0) {
        return;
    }
    uint32_t events = 0;
    MimeSmtpParserResult ret =
            SCSmtpMimeParseLineEx(buf, len, delim_len, &events, tx->mime_state, continuation);
    SetMimeEvents(state, events);
    SMTPMimeHandleParserResult(state, tx, f, ret);
}

static void SMTPBdatFlushLine(SMTPState *state, SMTPTransaction *tx, Flow *f, bool unterminated)
{
    if (tx->bdat_line_len == 0) {
        return;
    }
    uint32_t len = tx->bdat_line_len;
    uint8_t delim = 0;
    if (!unterminated) {
        delim = (len >= 2 && tx->bdat_line[len - 2] == 0x0d) ? 2 : 1;
        len -= delim;
    }
    SMTPMimeParseLine(state, tx, f, tx->bdat_line, len, delim, tx->mime_line_continued);
    tx->bdat_line_len = 0;
}

/* BDAT carries the message as transparent octets: no dot-unescaping, no terminator, and a
 * MIME line may straddle a chunk or segment edge. Untailored octets are held on the tx
 * until the LF lands. As on the DATA path, the line limit only applies while the MIME parser is
 * still in header state: a header line past SMTP_LINE_BUFFER_LIMIT is handed over truncated,
 * reported and dropped up to its LF, while a body line is handed over in pieces uncapped. */
static void SMTPBdatFlushCappedLine(SMTPState *state, SMTPTransaction *tx, Flow *f)
{
    SMTPBdatFlushLine(state, tx, f, true);
    if (tx->mime_state != NULL && SCMimeSmtpGetState(tx->mime_state) >= MimeSmtpBody) {
        tx->mime_line_continued = true;
        return; /* body lines are not capped on the DATA path either */
    }
    tx->mime_line_continued = false;
    SMTPSetEvent(state, SMTP_DECODER_EVENT_TRUNCATED_LINE);
    tx->bdat_discard = true;
}

static void SMTPBdatFeedMime(SMTPState *state, SMTPTransaction *tx, Flow *f, const uint8_t *buf,
        uint32_t len, bool unterminated_tail)
{
    if (!smtp_config.decode_mime || !tx->bdat_mime || tx->bdat_oversize) {
        return;
    }
    /* The LF search is resumable: octets only leave the slice from the front, so what was
     * looked at stays looked at. Searching the rest again on every round makes a run of n
     * octets without an LF cost n^2 / (2 * SMTP_LINE_BUFFER_LIMIT) byte comparisons. */
    const uint8_t *end = len > 0 ? buf + len : buf;
    const uint8_t *searched = buf; /* everything up to here has been looked at */
    const uint8_t *lf = NULL;      /* the next LF, if one is known already */
    while (len > 0) {
        if (lf == NULL || lf < buf) {
            /* nothing between `buf` and `searched` holds an LF that is still to be used */
            const uint8_t *from = searched > buf ? searched : buf;
            lf = from < end ? memchr(from, 0x0a, (size_t)(end - from)) : NULL;
            searched = lf != NULL ? lf + 1 : end;
        }
        if (tx->bdat_discard) {
            if (lf == NULL) {
                break;
            }
            uint32_t used = (uint32_t)(lf - buf) + 1;
            buf += used;
            len -= used;
            tx->bdat_discard = false;
            continue;
        }
        if (tx->bdat_line_len > 0) {
            uint32_t part = lf ? (uint32_t)(lf - buf) + 1 : len;
            uint32_t room = SMTP_LINE_BUFFER_LIMIT - tx->bdat_line_len;
            uint32_t n = MIN(part, room);
            uint8_t *nb = SCRealloc(tx->bdat_line, tx->bdat_line_len + n);
            if (nb == NULL) {
                tx->bdat_line_len = 0;
                return;
            }
            tx->bdat_line = nb;
            memcpy(tx->bdat_line + tx->bdat_line_len, buf, n);
            tx->bdat_line_len += n;
            buf += n;
            len -= n;
            if (lf != NULL && n == part) {
                SMTPBdatFlushLine(state, tx, f, false);
                tx->mime_line_continued = false;
            } else if (tx->bdat_line_len >= SMTP_LINE_BUFFER_LIMIT) {
                SMTPBdatFlushCappedLine(state, tx, f);
            }
            continue;
        }
        if (lf == NULL) {
            uint32_t n = MIN(len, SMTP_LINE_BUFFER_LIMIT);
            uint8_t *nb = SCRealloc(tx->bdat_line, n);
            if (nb == NULL) {
                return;
            }
            tx->bdat_line = nb;
            memcpy(tx->bdat_line, buf, n);
            tx->bdat_line_len = n;
            buf += n;
            len -= n;
            if (n >= SMTP_LINE_BUFFER_LIMIT) {
                SMTPBdatFlushCappedLine(state, tx, f);
            }
            continue;
        }
        uint32_t part = (uint32_t)(lf - buf) + 1;
        if (part > SMTP_LINE_BUFFER_LIMIT && tx->mime_state != NULL &&
                SCMimeSmtpGetState(tx->mime_state) < MimeSmtpBody) {
            /* A complete header line can arrive in one slice. Use the same
             * capped path as an assembled line instead of bypassing the cap.
             * Body lines must retain their original delivery and escape carry. */
            uint32_t n = SMTP_LINE_BUFFER_LIMIT;
            uint8_t *nb = SCRealloc(tx->bdat_line, n);
            if (nb == NULL) {
                tx->bdat_line_len = 0;
                return;
            }
            tx->bdat_line = nb;
            memcpy(tx->bdat_line, buf, n);
            tx->bdat_line_len = n;
            buf += n;
            len -= n;
            SMTPBdatFlushCappedLine(state, tx, f);
            continue;
        }
        uint8_t delim = (lf > buf && *(lf - 1) == 0x0d) ? 2 : 1;
        SMTPMimeParseLine(state, tx, f, buf, part - delim, delim, tx->mime_line_continued);
        tx->mime_line_continued = false;
        buf += part;
        len -= part;
    }
    if (unterminated_tail && !tx->bdat_discard) {
        SMTPBdatFlushLine(state, tx, f, true);
    }
}

/* the chunked message is over: finish the MIME parse and close what is still open. A message
 * that never delivered all its octets closes its file as truncated, like the DATA path. */
static void SMTPBdatMessageFinish(SMTPState *state, SMTPTransaction *tx, Flow *f, bool truncated)
{
    state->bdat_message_open = false;
    state->bdat_message_has_octets = false;
    if (tx == NULL) {
        return;
    }
    SMTPBdatFeedMime(state, tx, f, NULL, 0, true);
    tx->bdat_line_len = 0;
    tx->bdat_discard = false;
    tx->mime_line_continued = false;
    if (smtp_config.decode_mime && tx->bdat_mime) {
        /* the completion read can still drop a URL: its events are raised
         * here like the per-line ones */
        uint32_t events = 0;
        SCSmtpMimeComplete(tx->mime_state, &events);
        SetMimeEvents(state, events);
        if (tx->files_ts.tail && tx->files_ts.tail->state == FILE_STATE_OPENED) {
            const uint16_t flags = f != NULL ? FileFlowToFlags(f, STREAM_TOSERVER) : 0;
            FileCloseFile(&tx->files_ts, &smtp_config.sbcfg, NULL, 0,
                    flags | ((truncated || tx->bdat_oversize) ? FILE_TRUNCATED : 0));
        }
    }
    /* The skip flag belongs to the message that ended here, not to the transaction for good:
     * like the line scratch above, a following message on this transaction must not inherit it.
     * Every caller also completes the transaction, which is why nothing observable depended on
     * the reset; resetting it here is what keeps that from being an accident. */
    tx->bdat_oversize = false;
}

static inline void SMTPTransactionComplete(SMTPTransaction *tx)
{
    DEBUG_VALIDATE_BUG_ON(tx == NULL);
    if (tx) {
        SMTPSetProgressTS(tx, SMTP_REQUEST_COMPLETE);
        SMTPSetProgressTC(tx, SMTP_RESPONSE_COMPLETE);
    }
}

/**
 *  \retval 0 ok
 *  \retval -1 error
 */
static int SMTPProcessCommandDATA(
        SMTPState *state, SMTPTransaction *tx, Flow *f, const SMTPLine *line)
{
    SCEnter();
    DEBUG_VALIDATE_BUG_ON(tx == NULL);

    SCTxDataUpdateFileFlags(&tx->tx_data, state->state_data.file_flags);
    if (!(state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {
        /* looks like are still waiting for a confirmation from the server */
        return 0;
    }

    if (line->len == 1 && line->buf[0] == '.') {
        state->parser_state &= ~SMTP_PARSER_STATE_COMMAND_DATA_MODE;
        /* kinda like a hack.  The mail sent in DATA mode, would be
         * acknowledged with a reply.  We insert a dummy command to
         * the command buffer to be used by the reply handler to match
         * the reply received */
        SMTPInsertCommandIntoCommandBuffer(state, SMTP_COMMAND_DATA_MODE, tx, false);
        if (smtp_config.raw_extraction) {
            /* we use this as the signal that message data is complete. */
            FileCloseFile(&tx->files_ts, &smtp_config.sbcfg, NULL, 0, 0);
        } else if (smtp_config.decode_mime && tx->mime_state != NULL) {
            tx->mime_line_continued = false;
            /* Complete parsing task. The last line the decoder produced may
             * end without a newline, so the completion read can still drop a
             * URL: its events are raised here like the per-line ones. */
            uint32_t events = 0;
            SCSmtpMimeComplete(tx->mime_state, &events);
            SetMimeEvents(state, events);
            if (tx->files_ts.tail && tx->files_ts.tail->state == FILE_STATE_OPENED) {
                FileCloseFile(&tx->files_ts, &smtp_config.sbcfg, NULL, 0,
                        FileFlowToFlags(f, STREAM_TOSERVER));
            }
        }
        SMTPTransactionCompleteTS(tx);
    } else if (smtp_config.raw_extraction) {
        // message not over, store the line. This is a substitution of
        // ProcessDataChunk
        FileAppendData(&tx->files_ts, &smtp_config.sbcfg, line->buf, line->len + line->delim_len);
    }

    /* If DATA, then parse out a MIME message */
    if (state->current_command == SMTP_COMMAND_DATA &&
            (state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {

        if (smtp_config.decode_mime && tx->mime_state != NULL) {
            uint32_t events = 0;
            MimeSmtpParserResult ret = SCSmtpMimeParseLineEx(line->buf, line->len, line->delim_len,
                    &events, tx->mime_state, tx->mime_line_continued);
            tx->mime_line_continued = (line->delim_len == 0);
            SetMimeEvents(state, events);
            SMTPMimeHandleParserResult(state, tx, f, ret);
        }
    }

    return 0;
}

static inline bool IsReplyToCommand(const SMTPState *state, const uint8_t cmd)
{
    return (state->cmds_idx < state->cmds_cnt && state->cmds[state->cmds_idx] == cmd);
}

/* A BDAT the server rejects will not be followed by its advertised chunk, so
 * close the message instead of leaving it pending. A 4xx/5xx line that only
 * continues a multiline reply is not a rejection yet. */
static inline void SMTPBdatHandleRejection(
        SMTPState *state, SMTPTransaction *tx, Flow *f, const enum SMTPCode code)
{
    /* the reply enum is laid out by class: 2xx, 3xx, 4xx and 5xx. The queue test
     * keeps this to the command being replied to: for an earlier BDAT in a
     * pipelined group the later chunk is still arriving and must not be cut off. */
    if (tx != NULL && code >= SMTP_REPLY_401 && state->cmds_idx + 1 == state->cmds_cnt &&
            !(state->parser_state & SMTP_PARSER_STATE_PARSING_MULTILINE_REPLY)) {
        if (state->bdat_message_open && !state->bdat_message_has_octets) {
            /* No chunk octets arrived: the server rejected the command, not the
             * mail transaction. Keep the envelope open for a fallback DATA and
             * discard only the BDAT framing and its parser handover state. */
            state->bdat_message_open = false;
            state->bdat_chunk_idx = 0;
            state->bdat_chunk_len = 0;
            state->bdat_verdict_pending = false;
            tx->bdat_oversize = false;
            tx->bdat_line_len = 0;
            tx->bdat_discard = false;
            return;
        }
        SMTPBdatMessageFinish(state, tx, f, true);
        /* Complete both directions here: a transaction left request-complete
         * only would hang until the flow ends, holding one of the max_tx slots
         * for every rejected BDAT. */
        SMTPTransactionComplete(tx);
        state->bdat_verdict_pending = false;
    }
}

/* A DATA the server rejected will not be followed by its message, so drop the state the command
 * set up. A tx that stays flagged as carrying a DATA message hides the MIME parser from a later
 * BDAT on the same tx, so the chunked message goes uninspected. */
static inline void SMTPDataHandleRejection(SMTPTransaction *tx, Flow *f)
{
    /* no tx, or a message a pipelining client already sent in full: that one is logged as it is */
    if (tx == NULL || SMTPTransactionRequestIsComplete(tx)) {
        return;
    }
    tx->is_data = false;
    /* the parser may belong to a BDAT message still under way, and only a DATA one is ours to
     * free: nothing may hand a line to it again */
    if (!tx->bdat_mime && tx->mime_state != NULL) {
        SCMimeSmtpStateFree(tx->mime_state);
        tx->mime_state = NULL;
        tx->mime_line_continued = false;
    }
    if (tx->files_ts.tail && tx->files_ts.tail->state == FILE_STATE_OPENED) {
        const uint16_t flags =
                (f != NULL ? FileFlowToFlags(f, STREAM_TOSERVER) : 0) | FILE_TRUNCATED;
        FileCloseFile(&tx->files_ts, &smtp_config.sbcfg, NULL, 0, flags);
    }
}

static int SMTPProcessReply(
        SMTPState *state, Flow *f, SMTPThreadCtx *td, SMTPInput *input, const SMTPLine *line)
{
    SCEnter();

    /* Line with just LF */
    if (line->len == 0 && input->consumed == 1 && line->delim_len == 1) {
        return 0; // to continue processing further
    }

    SMTPTransaction *reply_tx = SMTPGetReplyTx(state);
    if (reply_tx != NULL) {
        reply_tx->tx_data.updated_tc = true;
    }
    /* the reply code has to contain at least 3 bytes, to hold the 3 digit
     * reply code */
    if (line->len < 3) {
        /* decoder event */
        SMTPSetEvent(state, SMTP_DECODER_EVENT_INVALID_REPLY);
        return -1;
    }

    if (line->len >= 4) {
        if (state->parser_state & SMTP_PARSER_STATE_PARSING_MULTILINE_REPLY) {
            if (line->buf[3] != '-') {
                state->parser_state &= ~SMTP_PARSER_STATE_PARSING_MULTILINE_REPLY;
            }
        } else {
            if (line->buf[3] == '-') {
                state->parser_state |= SMTP_PARSER_STATE_PARSING_MULTILINE_REPLY;
            }
        }
    } else {
        if (state->parser_state & SMTP_PARSER_STATE_PARSING_MULTILINE_REPLY) {
            state->parser_state &= ~SMTP_PARSER_STATE_PARSING_MULTILINE_REPLY;
        }
    }

    /* I don't like this pmq reset here.  We'll devise a method later, that
     * should make the use of the mpm very efficient */
    PmqReset(td->pmq);
    int mpm_cnt = mpm_table[SMTP_MPM].Search(
            smtp_mpm_ctx, td->smtp_mpm_thread_ctx, td->pmq, line->buf, 3);
    if (mpm_cnt == 0) {
        /* set decoder event - reply code invalid */
        SMTPSetEvent(state, SMTP_DECODER_EVENT_INVALID_REPLY);
        SCLogDebug("invalid reply code %02x %02x %02x", line->buf[0], line->buf[1], line->buf[2]);
        SCReturnInt(-1);
    }
    enum SMTPCode reply_code = smtp_reply_map[td->pmq->rule_id_array[0]].enum_value;
    SCLogDebug("REPLY: reply_code %u / %s", reply_code,
            smtp_reply_map[reply_code].enum_name);

    if (state->cmds_idx == state->cmds_cnt) {
        if (!(state->parser_state & SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
            /* the first server reply can be a multiline message. Let's
             * flag the fact that we have seen the first reply only at the end
             * of a multiline reply
             */
            if (!(state->parser_state & SMTP_PARSER_STATE_PARSING_MULTILINE_REPLY))
                state->parser_state |= SMTP_PARSER_STATE_FIRST_REPLY_SEEN;
            if (reply_code == SMTP_REPLY_220)
                SCReturnInt(0);
            else {
                SMTPSetEvent(state, SMTP_DECODER_EVENT_INVALID_REPLY);
                SCReturnInt(0);
            }
        } else {
            /* decoder event - unable to match reply with request */
            SCLogDebug("unable to match reply with request");
            SCReturnInt(0);
        }
    }

    /* The reply to the exact command that interrupted a delivered chunked
     * message decides whether it ends here or lives on. Earlier pipelined
     * replies must not consume that verdict. Only a final line counts. */
    if (state->bdat_verdict_pending && reply_tx != NULL &&
            state->cmds_idx == state->bdat_verdict_cmd_idx &&
            !(state->parser_state & SMTP_PARSER_STATE_PARSING_MULTILINE_REPLY)) {
        SMTPTransaction *message_tx = SMTPStateGetTxById(state, state->bdat_verdict_message_tx_id);
        if (message_tx != NULL) {
            bool accepted = reply_code < SMTP_REPLY_401;
            bool handoff = false;
            if (!accepted) {
                /* A refused reset moves the verdict to the next bare reset in
                 * the queue. Keep the first reset's verdict until its reply;
                 * only a refusal releases it to the next one. */
                for (int i = state->cmds_idx + 1; i < state->cmds_cnt; i++) {
                    if (state->cmds_takeover[i]) {
                        SMTPTransaction *candidate = NULL;
                        state->bdat_verdict_cmd_idx = i;
                        state->bdat_verdict_drop = true;
                        state->bdat_verdict_reset_kind = state->cmds_takeover[i];
                        state->bdat_verdict_new_tx_id = UINT64_MAX;
                        candidate = SMTPBdatTransactionAfterReset(state, i, false);
                        if (candidate != NULL) {
                            state->bdat_verdict_new_tx_id = candidate->tx_id;
                        }
                        handoff = true;
                        break;
                    }
                }
            }
            if (!handoff) {
                state->bdat_verdict_pending = false;
            }
            /* MIME completion and event insertion use curr_tx; point it at the
             * message owner while the old transaction is finalized. */
            if (!handoff) {
                state->curr_tx = message_tx;
            }
            if (accepted) {
                if (!state->bdat_verdict_drop) {
                    SMTPSetEvent(state, SMTP_DECODER_EVENT_BDAT_LAST_MISSING);
                }
                SMTPBdatMessageFinish(state, message_tx, f, true);
                SMTPTransactionComplete(message_tx);
                if (state->bdat_verdict_reset_kind != 0) {
                    SMTPTransaction *new_tx =
                            SMTPBdatTransactionAfterReset(state, state->cmds_idx, true);
                    if (new_tx != NULL) {
                        state->curr_tx = new_tx;
                    }
                } else if (state->bdat_verdict_new_tx_id != UINT64_MAX) {
                    SMTPTransaction *new_tx =
                            SMTPStateGetTxById(state, state->bdat_verdict_new_tx_id);
                    if (new_tx != NULL) {
                        state->curr_tx = new_tx;
                    }
                }
            } else if (!handoff) {
                /* A rejected pipelined command leaves the old message and its
                 * transaction intact. Discard only the new transaction sequence. */
                if (state->bdat_verdict_new_tx_id != UINT64_MAX) {
                    SMTPRollbackTransactions(state);
                }
                state->curr_tx = message_tx;
            }
            if (!state->bdat_verdict_pending) {
                state->bdat_verdict_new_tx_id = UINT64_MAX;
            }
        }
    }

    if (state->cmds_cnt == 0) {
        /* reply but not a command we have stored, fall through */
    } else if (IsReplyToCommand(state, SMTP_COMMAND_STARTTLS)) {
        if (reply_code == SMTP_REPLY_220) {
            /* we are entering STARTTLS data mode */
            state->parser_state |= SMTP_PARSER_STATE_COMMAND_DATA_MODE;
            if (!SCAppLayerRequestProtocolTLSUpgrade(f)) {
                SMTPSetEvent(state, SMTP_DECODER_EVENT_FAILED_PROTOCOL_CHANGE);
            }
            if (reply_tx) {
                SMTPTransactionComplete(reply_tx);
            }
        } else {
            /* decoder event */
            SMTPSetEvent(state, SMTP_DECODER_EVENT_TLS_REJECTED);
        }
    } else if (IsReplyToCommand(state, SMTP_COMMAND_DATA)) {
        if (reply_code == SMTP_REPLY_354) {
            SMTPSetProgressTC(reply_tx, SMTP_RESPONSE_DATA);
            /* Next comes the mail for the DATA command in toserver direction */
            state->parser_state |= SMTP_PARSER_STATE_COMMAND_DATA_MODE;
        } else {
            /* decoder event */
            if (state->parser_state & SMTP_PARSER_STATE_PIPELINING_SERVER) {
                // reset data mode if we had entered it prematurely
                state->parser_state &= ~SMTP_PARSER_STATE_COMMAND_DATA_MODE;
            }
            SMTPDataHandleRejection(reply_tx, f);
            SMTPSetEvent(state, SMTP_DECODER_EVENT_DATA_COMMAND_REJECTED);
        }
    } else if (IsReplyToCommand(state, SMTP_COMMAND_BDAT)) {
        if ((state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE) &&
                state->current_command == SMTP_COMMAND_BDAT &&
                state->cmds_idx + 1 == state->cmds_cnt) {
            // The server replied before receiving the entire chunk.
            state->parser_state &= ~SMTP_PARSER_STATE_COMMAND_DATA_MODE;
        }
        SMTPSetProgressTC(reply_tx, SMTP_RESPONSE_DATA);
        SMTPBdatHandleRejection(state, reply_tx, f, reply_code);
    } else if (IsReplyToCommand(state, SMTP_COMMAND_BDAT_LAST)) {
        if ((state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE) &&
                state->current_command == SMTP_COMMAND_BDAT_LAST &&
                state->cmds_idx + 1 == state->cmds_cnt) {
            // The server replied before receiving the entire chunk.
            state->parser_state &= ~SMTP_PARSER_STATE_COMMAND_DATA_MODE;
        }
        SMTPBdatHandleRejection(state, reply_tx, f, reply_code);
        if (reply_tx && !(state->parser_state & SMTP_PARSER_STATE_PARSING_MULTILINE_REPLY)) {
            SMTPTransactionCompleteTC(reply_tx);
        }
    } else if (IsReplyToCommand(state, SMTP_COMMAND_DATA_MODE)) {
        if (reply_tx && !(state->parser_state & SMTP_PARSER_STATE_PARSING_MULTILINE_REPLY)) {
            SMTPTransactionCompleteTC(reply_tx);
        }
    } else if (IsReplyToCommand(state, SMTP_COMMAND_RSET)) {
        if (reply_code == SMTP_REPLY_250 && reply_tx &&
                !(state->parser_state & SMTP_PARSER_STATE_PARSING_MULTILINE_REPLY)) {
            SMTPTransactionComplete(reply_tx);
        }
    } else if (IsReplyToCommand(state, SMTP_COMMAND_QUIT)) {
        if (reply_code == SMTP_REPLY_221 && reply_tx &&
                !(state->parser_state & SMTP_PARSER_STATE_PARSING_MULTILINE_REPLY)) {
            SMTPTransactionComplete(reply_tx);
        }
    } else {
        /* we don't care for any other command for now */
    }

    /* if it is a multi-line reply, we need to move the index only once for all
     * the line of the reply.  We unset the multiline flag on the last
     * line of the multiline reply, following which we increment the index */
    if (!(state->parser_state & SMTP_PARSER_STATE_PARSING_MULTILINE_REPLY)) {
        state->cmds_idx++;
    } else if (state->parser_state & SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        /* we check if the server is indicating pipelining support */
        if (reply_code == SMTP_REPLY_250 && line->len == 14 &&
                SCMemcmpLowercase("pipelining", line->buf + 4, 10) == 0) {
            state->parser_state |= SMTP_PARSER_STATE_PIPELINING_SERVER;
        }
    }

    /* if we have matched all the buffered commands, reset the cnt and index */
    if (state->cmds_idx == state->cmds_cnt) {
        state->cmds_cnt = 0;
        state->cmds_idx = 0;
    }
    SCAppLayerParserTriggerRawStreamInspection(f, STREAM_TOCLIENT);

    return 0;
}

static int SMTPParseCommandBDAT(SMTPState *state, const SMTPLine *line, bool *last)
{
    SCEnter();

    *last = false;

    int i = 4;
    while (i < line->len) {
        if (line->buf[i] != ' ') {
            break;
        }
        i++;
    }
    if (i == 4) {
        /* decoder event */
        return -1;
    }
    if (i == line->len) {
        /* decoder event */
        return -1;
    }
    // copy in temporary null-terminated buffer for conversion
    char strbuf[24];
    int len = 23;
    if (line->len - i < len) {
        len = line->len - i;
    }
    memcpy(strbuf, line->buf + i, len);
    strbuf[len] = '\0';
    int parsed = ByteExtractStringUint32(&state->bdat_chunk_len, 10, 0, strbuf);
    if (parsed < 0) {
        /* decoder event */
        return -1;
    }
    state->bdat_chunk_idx = 0;

    i += parsed;
    if (i < line->len && line->buf[i] != ' ') {
        return -1;
    }
    while (i < line->len && line->buf[i] == ' ') {
        i++;
    }
    if (line->len - i == 4 && SCMemcmpLowercase("last", line->buf + i, 4) == 0) {
        *last = true;
    } else if (i != line->len) {
        return -1;
    }

    /* The command line is valid, so the declaration can be judged. Doing it here
     * rather than next to the number matters: "BDAT 2000000000x" parses a length
     * over the limit and then fails as a syntax error, and the server will reject
     * the command instead of waiting for a chunk. The syntax error is the event to
     * report, and there is nothing to latch: no octets are coming. */
    if (smtp_config.max_bdat_chunk_len > 0 &&
            state->bdat_chunk_len > smtp_config.max_bdat_chunk_len) {
        /* Report the declaration, but keep it: the octets behind the command
         * are still the chunk the server waits for, so dropping out of data
         * mode here would read them as commands. They are counted and skipped,
         * and the MIME parser must not see them: on a declaration this big they
         * are arbitrary traffic, not a message. */
        SMTPSetEvent(state, SMTP_DECODER_EVENT_BDAT_MAX_CHUNK_LEN_EXCEEDED);
        state->curr_tx->bdat_oversize = true;
    }

    return 0;
}

static int SMTPParseCommandWithParam(SMTPState *state, const SMTPLine *line, uint8_t prefix_len,
        uint8_t **target, uint16_t *target_len)
{
    int i = prefix_len + 1;

    while (i < line->len) {
        if (line->buf[i] != ' ') {
            break;
        }
        i++;
    }

    /* rfc1870: with the size extension the mail from can be followed by an option.
       We use the space separator to detect it. */
    int spc_i = i;
    while (spc_i < line->len) {
        if (line->buf[spc_i] == ' ') {
            break;
        }
        spc_i++;
    }

    *target = SCMalloc(spc_i - i + 1);
    if (*target == NULL)
        return -1;
    memcpy(*target, line->buf + i, spc_i - i);
    (*target)[spc_i - i] = '\0';
    if (spc_i - i > UINT16_MAX) {
        *target_len = UINT16_MAX;
        SMTPSetEvent(state, SMTP_DECODER_EVENT_MAX_COMMAND_LINE_LEN_EXCEEDED);
    } else {
        *target_len = (uint16_t)(spc_i - i);
    }

    return 0;
}

static int SMTPParseCommandHELO(SMTPState *state, const SMTPLine *line)
{
    if (state->helo) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_DUPLICATE_FIELDS);
        return 0;
    }
    return SMTPParseCommandWithParam(state, line, 4, &state->helo, &state->helo_len);
}

static int SMTPParseCommandMAILFROM(SMTPState *state, const SMTPLine *line)
{
    if (state->curr_tx->mail_from) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_DUPLICATE_FIELDS);
        return 0;
    }
    return SMTPParseCommandWithParam(
            state, line, 9, &state->curr_tx->mail_from, &state->curr_tx->mail_from_len);
}

static int SMTPParseCommandRCPTTO(SMTPState *state, const SMTPLine *line)
{
    uint8_t *rcptto;
    uint16_t rcptto_len;

    if (state->curr_tx->rcpt_to_limit_reached) {
        return 0;
    }

    if (SMTPParseCommandWithParam(state, line, 7, &rcptto, &rcptto_len) == 0) {
        const uint32_t size = SMTPStringSize(rcptto_len);
        int event = -1;
        if (smtp_config.max_rcpt > 0 && state->rcpt_to_cnt >= smtp_config.max_rcpt) {
            event = SMTP_DECODER_EVENT_TOO_MANY_RECIPIENTS;
        } else if (smtp_config.max_rcpt_size > 0 &&
                   size > smtp_config.max_rcpt_size - state->rcpt_to_size) {
            event = SMTP_DECODER_EVENT_MAX_RCPT_SIZE_EXCEEDED;
        }
        if (event >= 0) {
            SCFree(rcptto);
            state->curr_tx->rcpt_to_limit_reached = true;
            SMTPSetEvent(state, (uint8_t)event);
            return 0;
        }
        SMTPString *rcptto_str = SMTPStringAlloc();
        if (rcptto_str) {
            rcptto_str->str = rcptto;
            rcptto_str->len = rcptto_len;
            TAILQ_INSERT_TAIL(&state->curr_tx->rcpt_to_list, rcptto_str, next);
            state->rcpt_to_size += size;
            state->rcpt_to_cnt++;
        } else {
            SCFree(rcptto);
            return -1;
        }
    } else {
        return -1;
    }
    return 0;
}

/* Commands that start a new mail transaction rather than continuing the
 * chunked message. BDAT itself continues the current message and is excluded. */
static bool SMTPCommandStartsNewMailTransaction(const SMTPLine *line)
{
    return (line->len >= 9 && SCMemcmpLowercase("mail from", line->buf, 9) == 0) ||
           (line->len >= 4 && SCMemcmpLowercase("data", line->buf, 4) == 0);
}

/* consider 'rset' and 'quit' to be part of the existing state */
static int NoNewTx(SMTPState *state, const SMTPLine *line)
{
    if (!(state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {
        if (line->len >= 4 && SCMemcmpLowercase("rset", line->buf, 4) == 0) {
            return 1;
        } else if (line->len >= 4 && SCMemcmpLowercase("quit", line->buf, 4) == 0) {
            return 1;
        }
    }
    return 0;
}

/* XXX have a better name */
#define rawmsgname "rawmsg"

/*
 * @brief Process an SMTP Request
 *
 * Parse and decide the current command and set appropriate variables on the state
 * accordingly. Create transactions if needed or update the current transaction
 * with the appropriate data/params. Pass the control to the respective command
 * parser in the end.
 *
 * @param state  Pointer to current SMTPState
 * @param f      Pointer to the current Flow
 * @param pstate Pointer to the current AppLayerParserState
 * @param input  Pointer to the current input data to SMTP parser
 * @param line   Pointer to the current line being parsed by the SMTP parser
 * @return  0 for success
 *         -1 for errors and inconsistent states
 *         -2 if MIME state could not be allocated
 * */
static int SMTPProcessRequest(
        SMTPState *state, Flow *f, SMTPInput *input, const SMTPLine *line, const StreamSlice *slice)
{
    SCEnter();
    SMTPTransaction *tx = state->curr_tx;

    Frame *frame = AppLayerFrameGetLastOpenByType(f, 0, SMTP_FRAME_COMMAND_LINE);
    if (frame) {
        frame->len = (int64_t)line->len;
    } else {
        if (!(state->current_command == SMTP_COMMAND_DATA &&
                    (state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE))) {
            frame = AppLayerFrameNewByPointer(
                    f, slice, line->buf, line->len, 0, SMTP_FRAME_COMMAND_LINE);
        }
    }

    /* If current input is to be discarded because it completes a long line,
     * line's length and delimiter len are reset to 0. Skip processing this line.
     * This line is only to get us out of the state where we should discard any
     * data till LF. */
    if (line->len == 0 && line->delim_len == 0) {
        return 0;
    }
    /* a chunked message is ended by "BDAT <n> LAST": another command once the
     * last chunk is delivered means that never happened. An under-delivered
     * chunk is only reported at the end of the stream, as the server may answer
     * a BDAT before all of its octets have arrived. */
    if (!(state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE) &&
            !SMTPCommandKeepsBdatMessageOpen(line) && SMTPBdatMessageIsOpen(state) &&
            state->bdat_chunk_idx >= state->bdat_chunk_len &&
            !(line->len >= 4 && SCMemcmpLowercase("bdat", line->buf, 4) == 0)) {
        if (!state->bdat_verdict_pending) {
            /* Bind the verdict to this command's future queue slot and to the
             * transaction that owns the message. A rejected command leaves the
             * message intact; an accepted non-drop command raises the anomaly
             * when its reply arrives. Later pipelined commands must not
             * independently finalize the old message. */
            state->bdat_verdict_pending = true;
            state->bdat_verdict_cmd_idx = state->cmds_cnt;
            state->bdat_verdict_message_tx_id = state->curr_tx->tx_id;
            state->bdat_verdict_new_tx_id = UINT64_MAX;
            state->bdat_verdict_drop = SMTPCommandDropsBdatMessage(line) &&
                                       !(line->len > 5 && line->buf[4] == ' ' &&
                                               SCMemcmpLowercase("rset", line->buf, 4) == 0);
            state->bdat_verdict_reset_kind = SMTPCommandResetKind(line);
            state->bdat_verdict_mail_from =
                    line->len >= 9 && SCMemcmpLowercase("mail from", line->buf, 9) == 0;
        }
    }

    if (state->bdat_verdict_pending &&
            (!state->bdat_verdict_drop || state->bdat_verdict_reset_kind == 2) &&
            !SMTPBdatHasLaterReset(state) && state->bdat_verdict_mail_from &&
            state->curr_tx != NULL && state->curr_tx->tx_id != state->bdat_verdict_message_tx_id &&
            line->len >= 4 && SCMemcmpLowercase("bdat", line->buf, 4) == 0) {
        /* A LAST chunk behind a pipelined MAIL belongs to the old message when
         * that MAIL is refused; do not let the new transaction consume it. */
        SMTPTransaction *message_tx = SMTPStateGetTxById(state, state->bdat_verdict_message_tx_id);
        if (message_tx != NULL) {
            state->curr_tx = message_tx;
            tx = message_tx;
        }
    }

    const bool no_new_tx = NoNewTx(state, line);
    const bool rejected_bdat_mail_from =
            state->curr_tx != NULL && state->current_command == SMTP_COMMAND_BDAT &&
            !state->bdat_message_open && state->bdat_chunk_len == 0 && line->len >= 9 &&
            SCMemcmpLowercase("mail from", line->buf, 9) == 0;
    if (rejected_bdat_mail_from) {
        /* A rejected declaration followed by a new envelope is a new message;
         * fallback DATA instead continues the rejected command's transaction. */
        SMTPTransactionComplete(state->curr_tx);
        state->bdat_message_has_octets = false;
    }
    const bool pending_new_tx =
            state->bdat_verdict_pending && state->curr_tx != NULL &&
            SMTPCommandStartsNewMailTransaction(line) &&
            (state->bdat_verdict_new_tx_id == UINT64_MAX ||
                    state->curr_tx->tx_id == state->bdat_verdict_message_tx_id ||
                    state->curr_tx->creation_cmd_idx <= state->bdat_verdict_cmd_idx ||
                    SMTPBdatResetAfterTransaction(state, state->curr_tx));
    if (pending_new_tx || (state->curr_tx == NULL && (state->tx_cnt == 0 || !no_new_tx)) ||
            (SMTPTransactionRequestIsComplete(state->curr_tx) && !no_new_tx)) {
        tx = SMTPTransactionCreate(state);
        if (tx == NULL)
            return -1;
        state->curr_tx = tx;
        TAILQ_INSERT_TAIL(&state->tx_list, tx, next);
        state->nb_live_tx++;
        tx->tx_id = state->tx_cnt++;
        tx->creation_cmd_idx = state->cmds_cnt;

        /* keep track of the start of the tx */
        state->toserver_last_data_stamp = state->toserver_data_count;
        StreamTcpReassemblySetMinInspectDepth(f->protoctx, STREAM_TOSERVER,
                smtp_config.content_inspect_min_size);
    }
    if (pending_new_tx && state->bdat_verdict_new_tx_id == UINT64_MAX) {
        state->bdat_verdict_new_tx_id = tx->tx_id;
    }
    if (frame != NULL && state->curr_tx) {
        AppLayerFrameSetTxId(frame, state->curr_tx->tx_id);
    }
    if (tx != NULL) {
        tx->tx_data.updated_ts = true;
    }

    state->toserver_data_count += (line->len + line->delim_len);

    if (!(state->parser_state & SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        SMTPSetEvent(state, SMTP_DECODER_EVENT_NO_SERVER_WELCOME_MESSAGE);
    }

    /* there are 2 commands that can push it into this COMMAND_DATA mode -
     * STARTTLS and DATA */
    if (!(state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {
        int r = 0;
        SCAppLayerParserTriggerRawStreamInspection(f, STREAM_TOSERVER);

        if (tx == NULL) {
            DEBUG_VALIDATE_BUG_ON(!no_new_tx);
            const bool is_rset = SCMemcmpLowercase("rset", line->buf, 4) == 0;
            if (is_rset) {
                state->bdat_chunk_idx = 0;
                state->bdat_message_open = false;
            }
            state->current_command = is_rset ? SMTP_COMMAND_RSET : SMTP_COMMAND_QUIT;
        } else if (line->len >= 8 && SCMemcmpLowercase("starttls", line->buf, 8) == 0) {
            state->current_command = SMTP_COMMAND_STARTTLS;
        } else if (line->len >= 4 && SCMemcmpLowercase("data", line->buf, 4) == 0) {
            state->current_command = SMTP_COMMAND_DATA;
            SMTPSetProgressTS(tx, SMTP_REQUEST_DATA);
            if (state->curr_tx->is_data) {
                // We did not receive a confirmation from server
                // And now client sends a next DATA
                SMTPSetEvent(state, SMTP_DECODER_EVENT_UNPARSABLE_CONTENT);
                SCReturnInt(0);
            } else if (smtp_config.raw_extraction) {
                if (FileOpenFileWithId(&tx->files_ts, &smtp_config.sbcfg, state->file_track_id++,
                            (uint8_t *)rawmsgname, strlen(rawmsgname), NULL, 0,
                            FILE_NOMD5 | FILE_NOMAGIC) == 0) {
                    SMTPNewFile(tx, tx->files_ts.tail);
                }
            } else if (smtp_config.decode_mime) {
                if (tx->bdat_mime) {
                    /* a BDAT that never delivered its message left its parser here, and a
                     * chunked message that was abandoned was already finished above */
                    SCMimeSmtpStateFree(tx->mime_state);
                    tx->mime_state = NULL;
                    tx->bdat_mime = false;
                    tx->bdat_line_len = 0;
                    tx->bdat_discard = false;
                }
                DEBUG_VALIDATE_BUG_ON(tx->mime_state);
                tx->mime_state = SCMimeSmtpStateInit(&tx->files_ts, &smtp_config.sbcfg);
                if (tx->mime_state == NULL) {
                    SCLogDebug("MimeDecInitParser() failed to "
                               "allocate data");
                    return -1;
                }
            }
            state->curr_tx->is_data = true;

            Frame *data_frame = AppLayerFrameNewByPointer(
                    f, slice, input->buf + input->consumed, -1, 0, SMTP_FRAME_DATA);
            if (data_frame == NULL) {
                SCLogDebug("data_frame %p - no data frame set up", data_frame);
            } else {
                AppLayerFrameSetTxId(data_frame, state->curr_tx->tx_id);
            }

            /* Enter immediately data mode without waiting for server reply */
            if (state->parser_state & SMTP_PARSER_STATE_PIPELINING_SERVER) {
                state->parser_state |= SMTP_PARSER_STATE_COMMAND_DATA_MODE;
            }
        } else if (line->len >= 4 && SCMemcmpLowercase("bdat", line->buf, 4) == 0) {
            bool last = false;
            r = SMTPParseCommandBDAT(state, line, &last);
            if (r == -1) {
                /* Invalid BDAT syntax is recoverable: the server rejects the
                 * command and the session continues. */
                SMTPSetEvent(state, SMTP_DECODER_EVENT_INVALID_BDAT);
                state->current_command = SMTP_COMMAND_OTHER_CMD;
                r = 0;
            } else {
                state->current_command = last ? SMTP_COMMAND_BDAT_LAST : SMTP_COMMAND_BDAT;
                SMTPSetProgressTS(tx, SMTP_REQUEST_DATA);
                if (state->bdat_chunk_len > 0) {
                    /* a tx that already carried a DATA message has a MIME parser on
                     * that message; feeding chunk octets into it would corrupt it */
                    if (smtp_config.decode_mime && !tx->is_data) {
                        if (tx->mime_state == NULL) {
                            if ((tx->mime_state = SCMimeSmtpStateInit(
                                         &tx->files_ts, &smtp_config.sbcfg)) == NULL) {
                                return -1;
                            }
                            tx->mime_line_continued = false;
                        }
                        tx->bdat_mime = true;
                    }
                    if (!state->bdat_message_open) {
                        state->bdat_message_has_octets = false;
                    }
                    state->bdat_message_open = true;
                    state->parser_state |= SMTP_PARSER_STATE_COMMAND_DATA_MODE;
                } else if (last) {
                    /* a zero length last chunk ends the message */
                    SMTPBdatMessageFinish(state, tx, f, false);
                    SMTPTransactionCompleteTS(tx);
                }
            }
        } else if (line->len >= 4 && ((SCMemcmpLowercase("helo", line->buf, 4) == 0) ||
                                             SCMemcmpLowercase("ehlo", line->buf, 4) == 0)) {
            r = SMTPParseCommandHELO(state, line);
            if (r == -1) {
                SCReturnInt(-1);
            }
            if (state->curr_tx->mail_from != NULL || !TAILQ_EMPTY(&state->curr_tx->rcpt_to_list) ||
                    state->curr_tx->rcpt_to_limit_reached ||
                    state->curr_tx->progress_ts != SMTP_REQUEST_STARTED) {
                /* Mid-session HELO/EHLO resets the state as if a RSET
                 * had been issued (RFC 5321 4.1.4). The progress check
                 * catches a transaction with no envelope but an attempted
                 * DATA or BDAT, such as a rejected envelope-less DATA. The
                 * limit check catches a transaction whose only recipient
                 * was not stored. */
                /* as below: a pending verdict decides the message's fate */
                if (!state->bdat_verdict_pending) {
                    state->bdat_chunk_idx = 0;
                    state->bdat_message_open = false;
                }
                state->current_command = SMTP_COMMAND_RSET;
            } else {
                state->current_command = SMTP_COMMAND_OTHER_CMD;
            }
        } else if (line->len >= 9 && SCMemcmpLowercase("mail from", line->buf, 9) == 0) {
            r = SMTPParseCommandMAILFROM(state, line);
            if (r == -1) {
                SCReturnInt(-1);
            }
            if (state->bdat_verdict_pending) {
                state->bdat_verdict_mail_from = true;
            }
            state->current_command = SMTP_COMMAND_OTHER_CMD;
        } else if (line->len >= 7 && SCMemcmpLowercase("rcpt to", line->buf, 7) == 0) {
            r = SMTPParseCommandRCPTTO(state, line);
            if (r == -1) {
                SCReturnInt(-1);
            }
            state->current_command = SMTP_COMMAND_OTHER_CMD;
        } else if (line->len >= 4 && SCMemcmpLowercase("rset", line->buf, 4) == 0) {
            /* a pending verdict owns the message: an accepted RSET ends it
             * through the verdict's finish, a rejected one leaves it open for
             * a later LAST, so do not drop it on the request side */
            if (!state->bdat_verdict_pending) {
                // Resets chunk index in case of connection reuse
                state->bdat_chunk_idx = 0;
                state->bdat_message_open = false;
            }
            state->current_command = SMTP_COMMAND_RSET;
        } else if (line->len >= 4 && SCMemcmpLowercase("quit", line->buf, 4) == 0) {
            state->current_command = SMTP_COMMAND_QUIT;
        } else {
            state->current_command = SMTP_COMMAND_OTHER_CMD;
        }

        /* Every command is inserted into a command buffer, to be matched
         * against reply(ies) sent by the server */
        if (SMTPInsertCommandIntoCommandBuffer(
                    state, state->current_command, tx, SMTPCommandResetKind(line)) == -1) {
            SCReturnInt(-1);
        }

        SCReturnInt(r);
    }

    switch (state->current_command) {
        case SMTP_COMMAND_DATA:
            return SMTPProcessCommandDATA(state, tx, f, line);

        case SMTP_COMMAND_BDAT:
        case SMTP_COMMAND_BDAT_LAST:
            return SMTPProcessCommandBDAT(state, tx, f, line);

        default:
            /* we have nothing to do with any other command at this instant.
             * Just let it go through */
            SCReturnInt(0);
    }
}

static inline void ResetLine(SMTPLine *line)
{
    if (line != NULL) {
        line->len = 0;
        line->delim_len = 0;
        line->buf = NULL;
    }
}

static int SMTPPreProcessCommandBDAT(
        SMTPState *state, Flow *f, StreamSlice *slice, SMTPInput *input, SMTPLine *line)
{
    if (state->bdat_chunk_idx >= state->bdat_chunk_len) {
        /* The BDAT chunk is already complete; data mode was set by another
         * command, such as a pipelined DATA reply. Leave data mode and let
         * the line parser handle the input as a new command. */
        state->parser_state &= ~SMTP_PARSER_STATE_COMMAND_DATA_MODE;
        return 1;
    }
    uint32_t remaining = state->bdat_chunk_len - state->bdat_chunk_idx;
    uint32_t consumed = MIN((uint32_t)input->len, remaining);
    line->buf = input->buf + input->consumed;
    line->len = consumed;
    input->consumed += consumed;
    input->len -= consumed;
    int ret = SMTPProcessRequest(state, f, input, line, slice);
    ResetLine(line);
    return ret;
}

/*
 * @brief Pre-process command data.
 *
 * If the command being processed is DATA, its data must be handled by this
 * function so the line limit used by GetLine is not applied. GetLine caps lines
 * at SMTP_LINE_BUFFER_LIMIT, which could truncate file data or parts of an
 * e-mail if a line were too long.
 *
 * BDAT data is octet-counted and must be consumed only up to the declared chunk
 * boundary.
 *
 * @param state  Pointer to the current SMTPState
 * @param f      Pointer to the current Flow
 * @param pstate Pointer to the current AppLayerParserState
 * @param input  Pointer to the current input data to SMTP parser
 * @param line   Pointer to the current line being parsed by the SMTP parser
 * @return  0 for success
 *          1 for handing control over to GetLine
 *         -1 for errors and inconsistent states
 * */
static int SMTPPreProcessCommands(
        SMTPState *state, Flow *f, StreamSlice *slice, SMTPInput *input, SMTPLine *line)
{
    DEBUG_VALIDATE_BUG_ON((state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE) == 0);
    DEBUG_VALIDATE_BUG_ON(line->len != 0);
    DEBUG_VALIDATE_BUG_ON(line->delim_len != 0);

    if (state->current_command == SMTP_COMMAND_BDAT ||
            state->current_command == SMTP_COMMAND_BDAT_LAST) {
        return SMTPPreProcessCommandBDAT(state, f, slice, input, line);
    }

    /* fall back to strict line parsing for mime header parsing */
    if (state->curr_tx && state->curr_tx->mime_state &&
            SCMimeSmtpGetState(state->curr_tx->mime_state) < MimeSmtpBody)
        return 1;

    bool line_complete = false;
    const int32_t input_len = input->len;
    const int32_t offset = input->consumed;
    for (int32_t i = 0; i < input_len; i++) {
        if (input->buf[offset + i] == 0x0d) {
            if (i < input_len - 1 && input->buf[offset + i + 1] == 0x0a) {
                i++;
                line->delim_len++;
            }
            /* Line is just ending in CR */
            line->delim_len++;
            line_complete = true;
        } else if (input->buf[offset + i] == 0x0a) {
            /* Line is just ending in LF */
            line->delim_len++;
            line_complete = true;
        }
        /* Either line is complete or fragmented */
        if (line_complete || (i == input_len - 1)) {
            DEBUG_VALIDATE_BUG_ON(input->consumed + input->len != input->orig_len);
            DEBUG_VALIDATE_BUG_ON(input->len == 0 && input_len != 0);
            /* state->input_len reflects data from start of the line in progress. */
            if ((input->len == 1 && input->buf[input->consumed] == '-') ||
                    (input->len > 1 && input->buf[input->consumed] == '-' &&
                            input->buf[input->consumed + 1] == '-')) {
                SCLogDebug("Possible boundary, yield to GetLine");
                return 1;
            }
            /* total_consumed should be input consumed so far + i + 1 */
            int32_t total_consumed = offset + i + 1;
            int32_t current_line_consumed = total_consumed - input->consumed;
            DEBUG_VALIDATE_BUG_ON(current_line_consumed < line->delim_len);
            line->buf = input->buf + input->consumed;
            line->len = current_line_consumed - line->delim_len;
            DEBUG_VALIDATE_BUG_ON(line->len < 0);
            if (line->len < 0) {
                return -1;
            }

            input->consumed = total_consumed;
            input->len -= current_line_consumed;
            DEBUG_VALIDATE_BUG_ON(input->consumed + input->len != input->orig_len);
            if (SMTPProcessRequest(state, f, input, line, slice) == -1) {
                return -1;
            }
            line_complete = false;
            line->buf = NULL;
            line->len = 0;
            line->delim_len = 0;

            /* bail if `SMTPProcessRequest` ended the data mode */
            if ((state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE) == 0) {
                Frame *data_frame = AppLayerFrameGetLastOpenByType(f, 0, SMTP_FRAME_DATA);
                if (data_frame) {
                    data_frame->len = (slice->offset + input->consumed) - data_frame->offset;
                }
                break;
            }
        }
    }
    return 0;
}

static AppLayerResult SMTPParse(uint8_t direction, Flow *f, SMTPState *state,
        AppLayerParserState *pstate, StreamSlice stream_slice, SMTPThreadCtx *thread_data)
{
    SCEnter();

    const uint8_t *input_buf = StreamSliceGetData(&stream_slice);
    uint32_t input_len = StreamSliceGetDataLen(&stream_slice);

    if (input_buf == NULL &&
            ((direction == 0 && SCAppLayerParserStateIssetFlag(pstate, APP_LAYER_PARSER_EOF_TS)) ||
                    (direction == 1 &&
                            SCAppLayerParserStateIssetFlag(pstate, APP_LAYER_PARSER_EOF_TC)))) {
        /* the sender ended the stream without completing the chunk it promised */
        if (direction == 0 && SMTPBdatMessageIsOpen(state)) {
            SMTPTransaction *eof_tx = state->curr_tx;
            if (state->bdat_verdict_pending) {
                eof_tx = SMTPStateGetTxById(state, state->bdat_verdict_message_tx_id);
            }
            if (eof_tx != NULL) {
                state->curr_tx = eof_tx;
                if (state->bdat_chunk_idx < state->bdat_chunk_len) {
                    SMTPSetEvent(state, SMTP_DECODER_EVENT_BDAT_INCOMPLETE_CHUNK);
                } else {
                    SMTPSetEvent(state, SMTP_DECODER_EVENT_BDAT_LAST_MISSING);
                }
                SMTPBdatMessageFinish(state, eof_tx, f, true);
            }
            /* the stream ended: a pending verdict can never arrive */
            state->bdat_verdict_pending = false;
            state->bdat_verdict_new_tx_id = UINT64_MAX;
        }
        SCReturnStruct(APP_LAYER_OK);
    } else if (input_buf == NULL || input_len == 0) {
        SCReturnStruct(APP_LAYER_OK);
    }

    SMTPInput input = { .buf = input_buf, .len = input_len, .orig_len = input_len, .consumed = 0 };
    SMTPLine line = { NULL, 0, 0, false };

    /* toserver */
    if (direction == 0) {
        if (((state->current_command == SMTP_COMMAND_DATA) ||
                    (state->current_command == SMTP_COMMAND_BDAT) ||
                    (state->current_command == SMTP_COMMAND_BDAT_LAST)) &&
                (state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {
            int ret = SMTPPreProcessCommands(state, f, &stream_slice, &input, &line);
            DEBUG_VALIDATE_BUG_ON(ret != 0 && ret != -1 && ret != 1);
            if (ret == 0 && input.consumed == input.orig_len) {
                SCReturnStruct(APP_LAYER_OK);
            } else if (ret < 0) {
                SCReturnStruct(APP_LAYER_ERROR);
            }
        }
        AppLayerResult res = SMTPGetLine(f, &stream_slice, state, &input, &line, direction);
        while (res.status == 0) {
            int retval = SMTPProcessRequest(state, f, &input, &line, &stream_slice);
            if (retval != 0)
                SCReturnStruct(APP_LAYER_ERROR);
            if (line.delim_len == 0 && line.len == SMTP_LINE_BUFFER_LIMIT) {
                if (!line.lf_found) {
                    state->discard_till_lf_ts = true;
                }
                input.consumed = input.len + 1; // For the newly found LF
                SMTPSetEvent(state, SMTP_DECODER_EVENT_TRUNCATED_LINE);
                break;
            }
            /* If request was successfully parsed, reset line as it has already been used
             * wherever it had to be */
            ResetLine(&line);

            /* If command data mode was entered in the middle of input parsing, first pass it to
             * SMTPPreProcessCommands so input limits are not applied to DATA bodies and BDAT data
             * is not consumed past its chunk boundary. SMTPPreProcessCommands should either
             * consume all remaining input or stop at a MIME or BDAT chunk boundary, after which
             * control is passed to SMTPGetLine. */
            if ((input.len > 0) &&
                    ((state->current_command == SMTP_COMMAND_DATA) ||
                            (state->current_command == SMTP_COMMAND_BDAT) ||
                            (state->current_command == SMTP_COMMAND_BDAT_LAST)) &&
                    (state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {
                int ret = SMTPPreProcessCommands(state, f, &stream_slice, &input, &line);
                DEBUG_VALIDATE_BUG_ON(ret != 0 && ret != -1 && ret != 1);
                if (ret == 0 && input.consumed == input.orig_len) {
                    SCReturnStruct(APP_LAYER_OK);
                } else if (ret < 0) {
                    SCReturnStruct(APP_LAYER_ERROR);
                }
            }
            res = SMTPGetLine(f, &stream_slice, state, &input, &line, direction);
        }
        if (res.status == 1)
            return res;
        /* toclient */
    } else {
        AppLayerResult res = SMTPGetLine(f, &stream_slice, state, &input, &line, direction);
        while (res.status == 0) {
            if (SMTPProcessReply(state, f, thread_data, &input, &line) != 0)
                SCReturnStruct(APP_LAYER_ERROR);
            if (line.delim_len == 0 && line.len == SMTP_LINE_BUFFER_LIMIT) {
                if (!line.lf_found) {
                    state->discard_till_lf_tc = true;
                }
                input.consumed = input.len + 1; // For the newly found LF
                SMTPSetEvent(state, SMTP_DECODER_EVENT_TRUNCATED_LINE);
                break;
            }
            res = SMTPGetLine(f, &stream_slice, state, &input, &line, direction);
        }
        if (res.status == 1)
            return res;
    }

    SCReturnStruct(APP_LAYER_OK);
}

static AppLayerResult SMTPParseClientRecord(Flow *f, void *alstate, AppLayerParserState *pstate,
        StreamSlice stream_slice, void *local_data)
{
    SCEnter();

    /* first arg 0 is toserver */
    return SMTPParse(0, f, alstate, pstate, stream_slice, local_data);
}

static AppLayerResult SMTPParseServerRecord(Flow *f, void *alstate, AppLayerParserState *pstate,
        StreamSlice stream_slice, void *local_data)
{
    SCEnter();

    /* first arg 1 is toclient */
    return SMTPParse(1, f, alstate, pstate, stream_slice, local_data);
}

/**
 * \internal
 * \brief Function to allocate SMTP state memory.
 */
void *SMTPStateAlloc(void *orig_state, AppProto proto_orig)
{
    SMTPState *smtp_state = SCCalloc(1, sizeof(SMTPState));
    if (unlikely(smtp_state == NULL))
        return NULL;

    smtp_state->cmds = SCMalloc(sizeof(uint8_t) *
                                SMTP_COMMAND_BUFFER_STEPS);
    if (smtp_state->cmds == NULL) {
        SCFree(smtp_state);
        return NULL;
    }
    smtp_state->cmds_tx_ids = SCMalloc(sizeof(uint64_t) * SMTP_COMMAND_BUFFER_STEPS);
    if (smtp_state->cmds_tx_ids == NULL) {
        SCFree(smtp_state->cmds);
        SCFree(smtp_state);
        return NULL;
    }
    smtp_state->cmds_takeover = SCMalloc(sizeof(uint8_t) * SMTP_COMMAND_BUFFER_STEPS);
    if (smtp_state->cmds_takeover == NULL) {
        SCFree(smtp_state->cmds);
        SCFree(smtp_state->cmds_tx_ids);
        SCFree(smtp_state);
        return NULL;
    }
    smtp_state->cmds_buffer_len = SMTP_COMMAND_BUFFER_STEPS;

    TAILQ_INIT(&smtp_state->tx_list);

    return smtp_state;
}

static SMTPString *SMTPStringAlloc(void)
{
    SMTPString *smtp_string = SCCalloc(1, sizeof(SMTPString));
    if (unlikely(smtp_string == NULL))
        return NULL;

    return smtp_string;
}


static void SMTPStringFree(SMTPString *str)
{
    if (str->str) {
        SCFree(str->str);
    }
    SCFree(str);
}

static void *SMTPLocalStorageAlloc(void)
{
    /* needed by the mpm */
    SMTPThreadCtx *td = SCCalloc(1, sizeof(*td));
    if (td == NULL) {
        exit(EXIT_FAILURE);
    }

    td->pmq = SCCalloc(1, sizeof(*td->pmq));
    if (td->pmq == NULL) {
        exit(EXIT_FAILURE);
    }
    PmqSetup(td->pmq);

    td->smtp_mpm_thread_ctx = SCCalloc(1, sizeof(MpmThreadCtx));
    if (unlikely(td->smtp_mpm_thread_ctx == NULL)) {
        exit(EXIT_FAILURE);
    }
    MpmInitThreadCtx(td->smtp_mpm_thread_ctx, smtp_mpm_ctx, SMTP_MPM);
    return td;
}

static void SMTPLocalStorageFree(void *ptr)
{
    SMTPThreadCtx *td = ptr;
    if (td != NULL) {
        if (td->pmq != NULL) {
            PmqFree(td->pmq);
            SCFree(td->pmq);
        }

        if (td->smtp_mpm_thread_ctx != NULL) {
            MpmDestroyThreadCtx(td->smtp_mpm_thread_ctx, SMTP_MPM);
            SCFree(td->smtp_mpm_thread_ctx);
        }

        SCFree(td);
    }
}

static void SMTPTransactionFree(SMTPTransaction *tx, SMTPState *state)
{
    SCFree(tx->bdat_line);
    tx->bdat_line = NULL;
    tx->bdat_line_len = 0;
    if (tx->mime_state != NULL) {
        SCMimeSmtpStateFree(tx->mime_state);
    }

    SCAppLayerTxDataCleanup(&tx->tx_data);

    if (tx->mail_from)
        SCFree(tx->mail_from);

    SMTPString *str = NULL;
    while ((str = TAILQ_FIRST(&tx->rcpt_to_list))) {
        TAILQ_REMOVE(&tx->rcpt_to_list, str, next);
        state->rcpt_to_size -= SMTPStringSize(str->len);
        state->rcpt_to_cnt--;
        SMTPStringFree(str);
    }
    FileContainerRecycle(&tx->files_ts, &smtp_config.sbcfg);

    SCFree(tx);
}

/* Drop transactions created for a pipelined command whose verdict was rejected.
 * The message-owning transaction has a lower id and is deliberately retained. */
static void SMTPRollbackTransactions(SMTPState *state)
{
    SMTPTransaction *tx = NULL;
    SMTPTransaction *next_tx = NULL;
    TAILQ_FOREACH_SAFE (tx, &state->tx_list, next, next_tx) {
        if (tx->tx_id <= state->bdat_verdict_message_tx_id ||
                tx->creation_cmd_idx > state->bdat_verdict_cmd_idx) {
            continue;
        }
        TAILQ_REMOVE(&state->tx_list, tx, next);
        if (state->curr_tx == tx) {
            state->curr_tx = NULL;
        }
        if (state->nb_live_tx > 0) {
            state->nb_live_tx--;
        }
        SMTPTransactionFree(tx, state);
    }
}

/**
 * \internal
 * \brief Function to free SMTP state memory.
 */
static void SMTPStateFree(void *p)
{
    SMTPState *smtp_state = (SMTPState *)p;

    if (smtp_state->cmds != NULL) {
        SCFree(smtp_state->cmds);
    }
    if (smtp_state->cmds_tx_ids != NULL) {
        SCFree(smtp_state->cmds_tx_ids);
    }
    if (smtp_state->cmds_takeover != NULL) {
        SCFree(smtp_state->cmds_takeover);
    }

    if (smtp_state->helo) {
        SCFree(smtp_state->helo);
    }

    SMTPTransaction *tx = NULL;
    while ((tx = TAILQ_FIRST(&smtp_state->tx_list))) {
        TAILQ_REMOVE(&smtp_state->tx_list, tx, next);
        SMTPTransactionFree(tx, smtp_state);
    }

    SCFree(smtp_state);
}

static void SMTPSetMpmState(void)
{
    smtp_mpm_ctx = SCCalloc(1, sizeof(MpmCtx));
    if (unlikely(smtp_mpm_ctx == NULL)) {
        exit(EXIT_FAILURE);
    }
    MpmInitCtx(smtp_mpm_ctx, SMTP_MPM);

    uint32_t i = 0;
    for (i = 0; i < sizeof(smtp_reply_map)/sizeof(SCEnumCharMap) - 1; i++) {
        SCEnumCharMap *map = &smtp_reply_map[i];
        /* The third argument is 3, because reply code is always 3 bytes. */
        SCMpmAddPatternCI(smtp_mpm_ctx, (uint8_t *)map->enum_name, 3, 0 /* defunct */,
                0 /* defunct */, i /* pattern id */, i /* rule id */, 0 /* no flags */);
    }

    mpm_table[SMTP_MPM].Prepare(NULL, smtp_mpm_ctx);
}

static void SMTPFreeMpmState(void)
{
    if (smtp_mpm_ctx != NULL) {
        mpm_table[SMTP_MPM].DestroyCtx(smtp_mpm_ctx);
        SCFree(smtp_mpm_ctx);
        smtp_mpm_ctx = NULL;
    }
}

static int SMTPStateGetEventInfo(
        const char *event_name, uint8_t *event_id, AppLayerEventType *event_type)
{
    if (SCAppLayerGetEventIdByName(event_name, smtp_decoder_event_table, event_id) == 0) {
        *event_type = APP_LAYER_EVENT_TYPE_TRANSACTION;
        return 0;
    }
    return -1;
}

static int SMTPStateGetEventInfoById(
        uint8_t event_id, const char **event_name, AppLayerEventType *event_type)
{
    *event_name = SCMapEnumValueToName(event_id, smtp_decoder_event_table);
    if (*event_name == NULL) {
        SCLogError("event \"%d\" not present in "
                   "smtp's enum map table.",
                event_id);
        /* yes this is fatal */
        return -1;
    }

    *event_type = APP_LAYER_EVENT_TYPE_TRANSACTION;

    return 0;
}

// This probing parser checks the port after ambiguous patterns
// that may be used by other protocols such as FTP
static AppProto SMTPClientProbingParserCheckPort(
        const Flow *f, uint8_t direction, const uint8_t *input, uint32_t len, uint8_t *rdir)
{
    if (AppLayerProtoDetectHasProbingParsers(IPPROTO_TCP, f->dp, ALPROTO_FTP)) {
        return ALPROTO_FAILED;
    }
    return ALPROTO_SMTP;
}

static AppProto SMTPServerProbingParser(
        const Flow *f, uint8_t direction, const uint8_t *input, uint32_t len, uint8_t *rdir)
{
    // another check for minimum length
    if (len < 5) {
        return ALPROTO_UNKNOWN;
    }
    // begins by 220
    if (input[0] != '2' || input[1] != '2' || input[2] != '0') {
        return ALPROTO_FAILED;
    }
    // followed by space or hypen
    if (input[3] != ' ' && input[3] != '-') {
        return ALPROTO_FAILED;
    }
    // If client side is SMTP, do not validate domain
    // so that server banner can be parsed first.
    if (f->alproto_ts == ALPROTO_SMTP) {
        if (memchr(input + 4, '\n', len - 4) != NULL) {
            return ALPROTO_SMTP;
        }
        return ALPROTO_UNKNOWN;
    }
    AppProto r = ALPROTO_UNKNOWN;
    if (f->todstbytecnt > 4 && (f->alproto_ts == ALPROTO_UNKNOWN || f->alproto_ts == ALPROTO_TLS)) {
        // Only validates SMTP if client side is unknown
        // despite having received bytes.
        r = ALPROTO_SMTP;
    }
    uint32_t offset = SCValidateDomain(input + 4, len - 4);
    if (offset == 0) {
        return ALPROTO_FAILED;
    }
    if (r != ALPROTO_UNKNOWN && memchr(input + 4, '\n', len - 4) != NULL) {
        return r;
    }
    // This should not go forever because of engine limiting probing parsers.
    return ALPROTO_UNKNOWN;
}

static int SMTPRegisterPatternsForProtocolDetection(void)
{
    if (SCAppLayerProtoDetectPMRegisterPatternCI(
                IPPROTO_TCP, ALPROTO_SMTP, "EHLO", 4, 0, STREAM_TOSERVER) < 0) {
        return -1;
    }
    if (SCAppLayerProtoDetectPMRegisterPatternCI(
                IPPROTO_TCP, ALPROTO_SMTP, "HELO", 4, 0, STREAM_TOSERVER) < 0) {
        return -1;
    }
    if (SCAppLayerProtoDetectPMRegisterPatternCIwPP(IPPROTO_TCP, ALPROTO_SMTP, "QUIT", 4, 0,
                STREAM_TOSERVER, SMTPClientProbingParserCheckPort, 4, 4) < 0) {
        return -1;
    }

    if (!SCAppLayerProtoDetectPPParseConfPorts(
                "tcp", IPPROTO_TCP, "smtp", ALPROTO_SMTP, 0, 5, NULL, SMTPServerProbingParser)) {
        // STREAM_TOSERVER means here use 25 as flow destination port
        SCAppLayerProtoDetectPPRegister(IPPROTO_TCP, "25,465", ALPROTO_SMTP, 0, 5, STREAM_TOSERVER,
                NULL, SMTPServerProbingParser);
    }

    return 0;
}

static void SMTPStateTransactionFree (void *state, uint64_t tx_id)
{
    SMTPState *smtp_state = state;
    SMTPTransaction *tx = NULL;
    TAILQ_FOREACH(tx, &smtp_state->tx_list, next) {
        if (tx_id < tx->tx_id)
            break;
        else if (tx_id > tx->tx_id)
            continue;

        if (tx == smtp_state->curr_tx)
            smtp_state->curr_tx = NULL;
        TAILQ_REMOVE(&smtp_state->tx_list, tx, next);
        smtp_state->nb_live_tx--;
        SMTPTransactionFree(tx, state);
        break;
    }


}

/** \retval cnt highest tx id */
static uint64_t SMTPStateGetTxCnt(void *state)
{
    uint64_t cnt = 0;
    SMTPState *smtp_state = state;
    if (smtp_state) {
        cnt = smtp_state->tx_cnt;
    }
    SCLogDebug("returning %"PRIu64, cnt);
    return cnt;
}

static void *SMTPStateGetTx(void *state, uint64_t id)
{
    SMTPState *smtp_state = state;
    if (smtp_state) {
        SMTPTransaction *tx = NULL;

        if (smtp_state->curr_tx == NULL)
            return NULL;
        if (smtp_state->curr_tx->tx_id == id)
            return smtp_state->curr_tx;

        TAILQ_FOREACH(tx, &smtp_state->tx_list, next) {
            if (tx->tx_id == id)
                return tx;
        }
    }
    return NULL;
}

static int SMTPStateGetAlstateProgress(void *vtx, uint8_t direction)
{
    SMTPTransaction *tx = vtx;
    if (direction & STREAM_TOSERVER) {
        return tx->progress_ts;
    }
    return tx->progress_tc;
}

static AppLayerGetFileState SMTPGetTxFiles(void *txv, uint8_t direction)
{
    AppLayerGetFileState files = { .fc = NULL, .cfg = &smtp_config.sbcfg };
    SMTPTransaction *tx = (SMTPTransaction *)txv;

    if (direction & STREAM_TOSERVER) {
        files.fc = &tx->files_ts;
    }
    return files;
}

static AppLayerTxData *SMTPGetTxData(void *vtx)
{
    SMTPTransaction *tx = (SMTPTransaction *)vtx;
    return &tx->tx_data;
}

static AppLayerStateData *SMTPGetStateData(void *vstate)
{
    SMTPState *state = (SMTPState *)vstate;
    return &state->state_data;
}

/** \brief SMTP tx iterator, specialized for its linked list
 *
 *  \retval txptr or NULL if no more txs in list
 */
static AppLayerGetTxIterTuple SMTPGetTxIterator(const uint8_t ipproto, const AppProto alproto,
        void *alstate, uint64_t min_tx_id, uint64_t max_tx_id, AppLayerGetTxIterState *state)
{
    SMTPState *smtp_state = (SMTPState *)alstate;
    AppLayerGetTxIterTuple no_tuple = { NULL, 0, false };
    if (smtp_state) {
        SMTPTransaction *tx_ptr;
        if (state->un.ptr == NULL) {
            tx_ptr = TAILQ_FIRST(&smtp_state->tx_list);
        } else {
            tx_ptr = (SMTPTransaction *)state->un.ptr;
        }
        if (tx_ptr) {
            while (tx_ptr->tx_id < min_tx_id) {
                tx_ptr = TAILQ_NEXT(tx_ptr, next);
                if (!tx_ptr) {
                    return no_tuple;
                }
            }
            if (tx_ptr->tx_id >= max_tx_id) {
                return no_tuple;
            }
            state->un.ptr = TAILQ_NEXT(tx_ptr, next);
            AppLayerGetTxIterTuple tuple = {
                .tx_ptr = tx_ptr,
                .tx_id = tx_ptr->tx_id,
                .has_next = (state->un.ptr != NULL),
            };
            return tuple;
        }
    }
    return no_tuple;
}

/**
 * \brief Register the SMTP Protocol parser.
 */
void RegisterSMTPParsers(void)
{
    const char *proto_name = "smtp";

    if (SCAppLayerProtoDetectConfProtoDetectionEnabled("tcp", proto_name)) {
        AppLayerProtoDetectRegisterProtocol(ALPROTO_SMTP, proto_name);
        if (SMTPRegisterPatternsForProtocolDetection() < 0 )
            return;
    } else {
        SCLogInfo("Protocol detection and parser disabled for %s protocol.",
                  proto_name);
        return;
    }

    if (SCAppLayerParserConfParserEnabled("tcp", proto_name)) {
        AppLayerParserRegisterStateFuncs(IPPROTO_TCP, ALPROTO_SMTP, SMTPStateAlloc, SMTPStateFree);

        AppLayerParserRegisterParser(IPPROTO_TCP, ALPROTO_SMTP, STREAM_TOSERVER,
                                     SMTPParseClientRecord);
        AppLayerParserRegisterParser(IPPROTO_TCP, ALPROTO_SMTP, STREAM_TOCLIENT,
                                     SMTPParseServerRecord);

        AppLayerParserRegisterGetEventInfo(IPPROTO_TCP, ALPROTO_SMTP, SMTPStateGetEventInfo);
        AppLayerParserRegisterGetEventInfoById(IPPROTO_TCP, ALPROTO_SMTP, SMTPStateGetEventInfoById);

        AppLayerParserRegisterLocalStorageFunc(IPPROTO_TCP, ALPROTO_SMTP, SMTPLocalStorageAlloc,
                                               SMTPLocalStorageFree);

        AppLayerParserRegisterTxFreeFunc(IPPROTO_TCP, ALPROTO_SMTP, SMTPStateTransactionFree);
        AppLayerParserRegisterGetTxFilesFunc(IPPROTO_TCP, ALPROTO_SMTP, SMTPGetTxFiles);
        AppLayerParserRegisterGetStateProgressFunc(IPPROTO_TCP, ALPROTO_SMTP, SMTPStateGetAlstateProgress);
        AppLayerParserRegisterGetTxCnt(IPPROTO_TCP, ALPROTO_SMTP, SMTPStateGetTxCnt);
        AppLayerParserRegisterGetTx(IPPROTO_TCP, ALPROTO_SMTP, SMTPStateGetTx);
        AppLayerParserRegisterGetTxIterator(IPPROTO_TCP, ALPROTO_SMTP, SMTPGetTxIterator);
        AppLayerParserRegisterTxDataFunc(IPPROTO_TCP, ALPROTO_SMTP, SMTPGetTxData);
        AppLayerParserRegisterStateDataFunc(IPPROTO_TCP, ALPROTO_SMTP, SMTPGetStateData);
        AppLayerParserRegisterStateProgressCompletionStatus(
                ALPROTO_SMTP, SMTP_REQUEST_COMPLETE, SMTP_RESPONSE_COMPLETE);
        AppLayerParserRegisterGetFrameFuncs(
                IPPROTO_TCP, ALPROTO_SMTP, SMTPGetFrameIdByName, SMTPGetFrameNameById);
        AppLayerParserRegisterGetStateFuncs(
                IPPROTO_TCP, ALPROTO_SMTP, SMTPStateGetStateIdByName, SMTPStateGetStateNameById);
    } else {
        SCLogInfo("Parser disabled for %s protocol. Protocol detection still on.", proto_name);
    }

    SMTPSetMpmState();

    SMTPConfigure();

#ifdef UNITTESTS
    AppLayerParserRegisterProtocolUnittests(IPPROTO_TCP, ALPROTO_SMTP, SMTPParserRegisterTests);
#endif
}

/**
 * \brief Free memory allocated for global SMTP parser state.
 */
void SMTPParserCleanup(void)
{
    SMTPFreeMpmState();
}

/***************************************Unittests******************************/

#ifdef UNITTESTS
#include "detect-engine-alert.h"
#include "counters.h"
#include "decode.h"
#include "detect-engine.h"
#include "detect-engine-build.h"
#include "detect-parse.h"
#include "flow-util.h"
#include "stream-tcp.h"
#include "suricata.h"

static void SMTPTestInitConfig(void)
{
    smtp_config.content_limit = FILEDATA_CONTENT_LIMIT;
    smtp_config.content_inspect_window = FILEDATA_CONTENT_INSPECT_WINDOW;
    smtp_config.content_inspect_min_size = FILEDATA_CONTENT_INSPECT_MIN_SIZE;

    smtp_config.max_tx = SMTP_DEFAULT_MAX_TX;
    smtp_config.max_rcpt_size = SMTP_DEFAULT_MAX_RCPT_SIZE;
    smtp_config.max_rcpt = SMTP_DEFAULT_MAX_RCPT;
    smtp_config.max_bdat_chunk_len = SMTP_DEFAULT_MAX_BDAT_CHUNK_LEN;

    smtp_config.sbcfg.buf_size = FILEDATA_CONTENT_INSPECT_WINDOW;
}

/*
 * \test Test STARTTLS.
 */
static int SMTPParserTest01(void)
{
    int result = 0;
    Flow f;
    int r = 0;

    /* 220 mx.google.com ESMTP d15sm986283wfl.6<CR><LF> */
    uint8_t welcome_reply[] = {
        0x32, 0x32, 0x30, 0x20, 0x6d, 0x78, 0x2e, 0x67,
        0x6f, 0x6f, 0x67, 0x6c, 0x65, 0x2e, 0x63, 0x6f,
        0x6d, 0x20, 0x45, 0x53, 0x4d, 0x54, 0x50, 0x20,
        0x64, 0x31, 0x35, 0x73, 0x6d, 0x39, 0x38, 0x36,
        0x32, 0x38, 0x33, 0x77, 0x66, 0x6c, 0x2e, 0x36,
        0x0d, 0x0a
    };
    uint32_t welcome_reply_len = sizeof(welcome_reply);

    /* EHLO [192.168.0.158]<CR><LF> */
    uint8_t request1[] = {
        0x45, 0x48, 0x4c, 0x4f, 0x20, 0x5b, 0x31, 0x39,
        0x32, 0x2e, 0x31, 0x36, 0x38, 0x2e, 0x30, 0x2e,
        0x31, 0x35, 0x38, 0x5d, 0x0d, 0x0a
    };
    uint32_t request1_len = sizeof(request1);
    /* 250-mx.google.com at your service, [117.198.115.50]<CR><LF>
     * 250-SIZE 35882577<CR><LF>
     * 250-8BITMIME<CR><LF>
     * 250-STARTTLS<CR><LF>
     * 250 ENHANCEDSTATUSCODES<CR><LF>
     */
    uint8_t reply1[] = {
        0x32, 0x35, 0x30, 0x2d, 0x6d, 0x78, 0x2e, 0x67,
        0x6f, 0x6f, 0x67, 0x6c, 0x65, 0x2e, 0x63, 0x6f,
        0x6d, 0x20, 0x61, 0x74, 0x20, 0x79, 0x6f, 0x75,
        0x72, 0x20, 0x73, 0x65, 0x72, 0x76, 0x69, 0x63,
        0x65, 0x2c, 0x20, 0x5b, 0x31, 0x31, 0x37, 0x2e,
        0x31, 0x39, 0x38, 0x2e, 0x31, 0x31, 0x35, 0x2e,
        0x35, 0x30, 0x5d, 0x0d, 0x0a, 0x32, 0x35, 0x30,
        0x2d, 0x53, 0x49, 0x5a, 0x45, 0x20, 0x33, 0x35,
        0x38, 0x38, 0x32, 0x35, 0x37, 0x37, 0x0d, 0x0a,
        0x32, 0x35, 0x30, 0x2d, 0x38, 0x42, 0x49, 0x54,
        0x4d, 0x49, 0x4d, 0x45, 0x0d, 0x0a, 0x32, 0x35,
        0x30, 0x2d, 0x53, 0x54, 0x41, 0x52, 0x54, 0x54,
        0x4c, 0x53, 0x0d, 0x0a, 0x32, 0x35, 0x30, 0x20,
        0x45, 0x4e, 0x48, 0x41, 0x4e, 0x43, 0x45, 0x44,
        0x53, 0x54, 0x41, 0x54, 0x55, 0x53, 0x43, 0x4f,
        0x44, 0x45, 0x53, 0x0d, 0x0a
    };
    uint32_t reply1_len = sizeof(reply1);

    /* STARTTLS<CR><LF> */
    uint8_t request2[] = {
        0x53, 0x54, 0x41, 0x52, 0x54, 0x54, 0x4c, 0x53,
        0x0d, 0x0a
    };
    uint32_t request2_len = sizeof(request2);
    /* 220 2.0.0 Ready to start TLS<CR><LF> */
    uint8_t reply2[] = {
        0x32, 0x32, 0x30, 0x20, 0x32, 0x2e, 0x30, 0x2e,
        0x30, 0x20, 0x52, 0x65, 0x61, 0x64, 0x79, 0x20,
        0x74, 0x6f, 0x20, 0x73, 0x74, 0x61, 0x72, 0x74,
        0x20, 0x54, 0x4c, 0x53, 0x0d, 0x0a
    };
    uint32_t reply2_len = sizeof(reply2);

    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, welcome_reply, welcome_reply_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    SMTPState *smtp_state = f.alstate;
    if (smtp_state == NULL) {
        printf("no smtp state: ");
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request1, request1_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply1, reply1_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request2, request2_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_STARTTLS ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply2, reply2_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    if (!FlowChangeProto(&f)) {
        goto end;
    }

    result = 1;
end:
    FLOW_DESTROY(&f);
    if (alp_tctx != NULL)
        AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    return result;
}

/**
 * \test Test multiple DATA commands(full mail transactions).
 */
static int SMTPParserTest02(void)
{
    int result = 0;
    Flow f;
    int r = 0;

    /* 220 mx.google.com ESMTP d15sm986283wfl.6<CR><LF> */
    uint8_t welcome_reply[] = {
        0x32, 0x32, 0x30, 0x20, 0x6d, 0x78, 0x2e, 0x67,
        0x6f, 0x6f, 0x67, 0x6c, 0x65, 0x2e, 0x63, 0x6f,
        0x6d, 0x20, 0x45, 0x53, 0x4d, 0x54, 0x50, 0x20,
        0x64, 0x31, 0x35, 0x73, 0x6d, 0x39, 0x38, 0x36,
        0x32, 0x38, 0x33, 0x77, 0x66, 0x6c, 0x2e, 0x36,
        0x0d, 0x0a
    };
    uint32_t welcome_reply_len = sizeof(welcome_reply);

    /* EHLO boo.com<CR><LF> */
    uint8_t request1[] = {
        0x45, 0x48, 0x4c, 0x4f, 0x20, 0x62, 0x6f, 0x6f,
        0x2e, 0x63, 0x6f, 0x6d, 0x0d, 0x0a
    };
    uint32_t request1_len = sizeof(request1);
    /* 250-mx.google.com at your service, [117.198.115.50]<CR><LF>
     * 250-SIZE 35882577<CR><LF>
     * 250-8BITMIME<CR><LF>
     * 250-STARTTLS<CR><LF>
     * 250 ENHANCEDSTATUSCODES<CR><LF>
     */
    uint8_t reply1[] = {
        0x32, 0x35, 0x30, 0x2d, 0x70, 0x6f, 0x6f, 0x6e,
        0x61, 0x5f, 0x73, 0x6c, 0x61, 0x63, 0x6b, 0x5f,
        0x76, 0x6d, 0x31, 0x2e, 0x6c, 0x6f, 0x63, 0x61,
        0x6c, 0x64, 0x6f, 0x6d, 0x61, 0x69, 0x6e, 0x0d,
        0x0a, 0x32, 0x35, 0x30, 0x2d, 0x53, 0x49, 0x5a,
        0x45, 0x20, 0x31, 0x30, 0x32, 0x34, 0x30, 0x30,
        0x30, 0x30, 0x0d, 0x0a, 0x32, 0x35, 0x30, 0x2d,
        0x56, 0x52, 0x46, 0x59, 0x0d, 0x0a, 0x32, 0x35,
        0x30, 0x2d, 0x45, 0x54, 0x52, 0x4e, 0x0d, 0x0a,
        0x32, 0x35, 0x30, 0x2d, 0x45, 0x4e, 0x48, 0x41,
        0x4e, 0x43, 0x45, 0x44, 0x53, 0x54, 0x41, 0x54,
        0x55, 0x53, 0x43, 0x4f, 0x44, 0x45, 0x53, 0x0d,
        0x0a, 0x32, 0x35, 0x30, 0x2d, 0x38, 0x42, 0x49,
        0x54, 0x4d, 0x49, 0x4d, 0x45, 0x0d, 0x0a, 0x32,
        0x35, 0x30, 0x20, 0x44, 0x53, 0x4e, 0x0d, 0x0a
    };
    uint32_t reply1_len = sizeof(reply1);

    /* MAIL FROM:asdff@asdf.com<CR><LF> */
    uint8_t request2[] = {
        0x4d, 0x41, 0x49, 0x4c, 0x20, 0x46, 0x52, 0x4f,
        0x4d, 0x3a, 0x61, 0x73, 0x64, 0x66, 0x66, 0x40,
        0x61, 0x73, 0x64, 0x66, 0x2e, 0x63, 0x6f, 0x6d,
        0x0d, 0x0a
    };
    uint32_t request2_len = sizeof(request2);
    /* 250 2.1.0 Ok<CR><LF> */
    uint8_t reply2[] = {
        0x32, 0x35, 0x30, 0x20, 0x32, 0x2e, 0x31, 0x2e,
        0x30, 0x20, 0x4f, 0x6b, 0x0d, 0x0a
    };
    uint32_t reply2_len = sizeof(reply2);

    /* RCPT TO:bimbs@gmail.com<CR><LF> */
    uint8_t request3[] = {
        0x52, 0x43, 0x50, 0x54, 0x20, 0x54, 0x4f, 0x3a,
        0x62, 0x69, 0x6d, 0x62, 0x73, 0x40, 0x67, 0x6d,
        0x61, 0x69, 0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x0d,
        0x0a
    };
    uint32_t request3_len = sizeof(request3);
    /* 250 2.1.5 Ok<CR><LF> */
    uint8_t reply3[] = {
        0x32, 0x35, 0x30, 0x20, 0x32, 0x2e, 0x31, 0x2e,
        0x35, 0x20, 0x4f, 0x6b, 0x0d, 0x0a
    };
    uint32_t reply3_len = sizeof(reply3);

    /* DATA<CR><LF> */
    uint8_t request4[] = {
        0x44, 0x41, 0x54, 0x41, 0x0d, 0x0a
    };
    uint32_t request4_len = sizeof(request4);
    /* 354 End data with <CR><LF>.<CR><LF>|<CR><LF>| */
    uint8_t reply4[] = {
        0x33, 0x35, 0x34, 0x20, 0x45, 0x6e, 0x64, 0x20,
        0x64, 0x61, 0x74, 0x61, 0x20, 0x77, 0x69, 0x74,
        0x68, 0x20, 0x3c, 0x43, 0x52, 0x3e, 0x3c, 0x4c,
        0x46, 0x3e, 0x2e, 0x3c, 0x43, 0x52, 0x3e, 0x3c,
        0x4c, 0x46, 0x3e, 0x0d, 0x0a
    };
    uint32_t reply4_len = sizeof(reply4);

    /* FROM:asdff@asdf.com<CR><LF> */
    uint8_t request5_1[] = {
        0x46, 0x52, 0x4f, 0x4d, 0x3a, 0x61, 0x73, 0x64,
        0x66, 0x66, 0x40, 0x61, 0x73, 0x64, 0x66, 0x2e,
        0x63, 0x6f, 0x6d, 0x0d, 0x0a
    };
    uint32_t request5_1_len = sizeof(request5_1);
    /* TO:bimbs@gmail.com<CR><LF> */
    uint8_t request5_2[] = {
        0x54, 0x4f, 0x3a, 0x62, 0x69, 0x6d, 0x62, 0x73,
        0x40, 0x67, 0x6d, 0x61, 0x69, 0x6c, 0x2e, 0x63,
        0x6f, 0x6d, 0x0d, 0x0a
    };
    uint32_t request5_2_len = sizeof(request5_2);
    /* <CR><LF> */
    uint8_t request5_3[] = {
        0x0d, 0x0a
    };
    uint32_t request5_3_len = sizeof(request5_3);
    /* this is test mail1<CR><LF> */
    uint8_t request5_4[] = {
        0x74, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20,
        0x74, 0x65, 0x73, 0x74, 0x20, 0x6d, 0x61, 0x69,
        0x6c, 0x31, 0x0d, 0x0a
    };
    uint32_t request5_4_len = sizeof(request5_4);
    /* .<CR><LF> */
    uint8_t request5_5[] = {
        0x2e, 0x0d, 0x0a
    };
    uint32_t request5_5_len = sizeof(request5_5);
    /* 250 2.0.0 Ok: queued as 6A1AF20BF2<CR><LF> */
    uint8_t reply5[] = {
        0x32, 0x35, 0x30, 0x20, 0x32, 0x2e, 0x30, 0x2e,
        0x30, 0x20, 0x4f, 0x6b, 0x3a, 0x20, 0x71, 0x75,
        0x65, 0x75, 0x65, 0x64, 0x20, 0x61, 0x73, 0x20,
        0x36, 0x41, 0x31, 0x41, 0x46, 0x32, 0x30, 0x42,
        0x46, 0x32, 0x0d, 0x0a
    };
    uint32_t reply5_len = sizeof(reply5);

    /* MAIL FROM:asdfg@asdf.com<CR><LF> */
    uint8_t request6[] = {
        0x4d, 0x41, 0x49, 0x4c, 0x20, 0x46, 0x52, 0x4f,
        0x4d, 0x3a, 0x61, 0x73, 0x64, 0x66, 0x67, 0x40,
        0x61, 0x73, 0x64, 0x66, 0x2e, 0x63, 0x6f, 0x6d,
        0x0d, 0x0a
    };
    uint32_t request6_len = sizeof(request6);
    /* 250 2.1.0 Ok<CR><LF> */
    uint8_t reply6[] = {
        0x32, 0x35, 0x30, 0x20, 0x32, 0x2e, 0x31, 0x2e,
        0x30, 0x20, 0x4f, 0x6b, 0x0d, 0x0a
    };
    uint32_t reply6_len = sizeof(reply6);

    /* RCPT TO:bimbs@gmail.com<CR><LF> */
    uint8_t request7[] = {
        0x52, 0x43, 0x50, 0x54, 0x20, 0x54, 0x4f, 0x3a,
        0x62, 0x69, 0x6d, 0x62, 0x73, 0x40, 0x67, 0x6d,
        0x61, 0x69, 0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x0d,
        0x0a
    };
    uint32_t request7_len = sizeof(request7);
    /* 250 2.1.5 Ok<CR><LF> */
    uint8_t reply7[] = {
        0x32, 0x35, 0x30, 0x20, 0x32, 0x2e, 0x31, 0x2e,
        0x35, 0x20, 0x4f, 0x6b, 0x0d, 0x0a
    };
    uint32_t reply7_len = sizeof(reply7);

    /* DATA<CR><LF> */
    uint8_t request8[] = {
        0x44, 0x41, 0x54, 0x41, 0x0d, 0x0a
    };
    uint32_t request8_len = sizeof(request8);
    /* 354 End data with <CR><LF>.<CR><LF>|<CR><LF>| */
    uint8_t reply8[] = {
        0x33, 0x35, 0x34, 0x20, 0x45, 0x6e, 0x64, 0x20,
        0x64, 0x61, 0x74, 0x61, 0x20, 0x77, 0x69, 0x74,
        0x68, 0x20, 0x3c, 0x43, 0x52, 0x3e, 0x3c, 0x4c,
        0x46, 0x3e, 0x2e, 0x3c, 0x43, 0x52, 0x3e, 0x3c,
        0x4c, 0x46, 0x3e, 0x0d, 0x0a
    };
    uint32_t reply8_len = sizeof(reply8);

    /* FROM:asdfg@gmail.com<CR><LF> */
    uint8_t request9_1[] = {
        0x46, 0x52, 0x4f, 0x4d, 0x3a, 0x61, 0x73, 0x64,
        0x66, 0x67, 0x40, 0x67, 0x6d, 0x61, 0x69, 0x6c,
        0x2e, 0x63, 0x6f, 0x6d, 0x0d, 0x0a
    };
    uint32_t request9_1_len = sizeof(request9_1);
    /* TO:bimbs@gmail.com<CR><LF> */
    uint8_t request9_2[] = {
        0x54, 0x4f, 0x3a, 0x62, 0x69, 0x6d, 0x62, 0x73,
        0x40, 0x67, 0x6d, 0x61, 0x69, 0x6c, 0x2e, 0x63,
        0x6f, 0x6d, 0x0d, 0x0a
    };
    uint32_t request9_2_len = sizeof(request9_2);
    /* <CR><LF> */
    uint8_t request9_3[] = {
        0x0d, 0x0a
    };
    uint32_t request9_3_len = sizeof(request9_3);
    /* this is test mail2<CR><LF> */
    uint8_t request9_4[] = {
        0x74, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20,
        0x74, 0x65, 0x73, 0x74, 0x20, 0x6d, 0x61, 0x69,
        0x6c, 0x32, 0x0d, 0x0a
    };
    uint32_t request9_4_len = sizeof(request9_4);
    /* .<CR><LF> */
    uint8_t request9_5[] = {
        0x2e, 0x0d, 0x0a
    };
    uint32_t request9_5_len = sizeof(request9_5);
    /* 250 2.0.0 Ok: queued as 28CFF20BF2<CR><LF> */
    uint8_t reply9[] = {
        0x32, 0x35, 0x30, 0x20, 0x32, 0x2e, 0x30, 0x2e,
        0x30, 0x20, 0x4f, 0x6b, 0x3a, 0x20, 0x71, 0x75,
        0x65, 0x75, 0x65, 0x64, 0x20, 0x61, 0x73, 0x20,
        0x32, 0x38, 0x43, 0x46, 0x46, 0x32, 0x30, 0x42,
        0x46, 0x32, 0x0d, 0x0a
    };
    uint32_t reply9_len = sizeof(reply9);

    /* QUIT<CR><LF> */
    uint8_t request10[] = {
        0x51, 0x55, 0x49, 0x54, 0x0d, 0x0a
    };
    uint32_t request10_len = sizeof(request10);
    /* 221 2.0.0 Bye<CR><LF> */
    uint8_t reply10[] = {
        0x32, 0x32, 0x31, 0x20, 0x32, 0x2e, 0x30, 0x2e,
        0x30, 0x20, 0x42, 0x79, 0x65, 0x0d, 0x0a
    };
    uint32_t reply10_len = sizeof(reply10);

    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, welcome_reply, welcome_reply_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    SMTPState *smtp_state = f.alstate;
    if (smtp_state == NULL) {
        printf("no smtp state: ");
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request1, request1_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply1, reply1_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request2, request2_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply2, reply2_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request3, request3_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply3, reply3_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request4, request4_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_DATA ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply4, reply4_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request5_1, request5_1_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {

        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request5_2, request5_2_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {

        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request5_3, request5_3_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {

        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request5_4, request5_4_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {

        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request5_5, request5_5_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_DATA_MODE ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply5, reply5_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request6, request6_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply6, reply6_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request7, request7_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply7, reply7_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request8, request8_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_DATA ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply8, reply8_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request9_1, request9_1_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {

        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request9_2, request9_2_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {

        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request9_3, request9_3_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {

        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request9_4, request9_4_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {

        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request9_5, request9_5_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_DATA_MODE ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply9, reply9_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request10, request10_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_QUIT ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply10, reply10_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    result = 1;
end:
    if (alp_tctx != NULL)
        AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    FLOW_DESTROY(&f);
    return result;
}

/**
 * \test Testing parsing pipelined commands.
 */
static int SMTPParserTest03(void)
{
    int result = 0;
    Flow f;
    int r = 0;

    /* 220 poona_slack_vm1.localdomain ESMTP Postfix<CR><LF> */
    uint8_t welcome_reply[] = {
        0x32, 0x32, 0x30, 0x20, 0x70, 0x6f, 0x6f, 0x6e,
        0x61, 0x5f, 0x73, 0x6c, 0x61, 0x63, 0x6b, 0x5f,
        0x76, 0x6d, 0x31, 0x2e, 0x6c, 0x6f, 0x63, 0x61,
        0x6c, 0x64, 0x6f, 0x6d, 0x61, 0x69, 0x6e, 0x20,
        0x45, 0x53, 0x4d, 0x54, 0x50, 0x20, 0x50, 0x6f,
        0x73, 0x74, 0x66, 0x69, 0x78, 0x0d, 0x0a
    };
    uint32_t welcome_reply_len = sizeof(welcome_reply);

    /* EHLO boo.com<CR><LF> */
    uint8_t request1[] = {
        0x45, 0x48, 0x4c, 0x4f, 0x20, 0x62, 0x6f, 0x6f,
        0x2e, 0x63, 0x6f, 0x6d, 0x0a
    };
    uint32_t request1_len = sizeof(request1);
    /* 250-poona_slack_vm1.localdomain<CR><LF>
     * 250-PIPELINING<CR><LF>
     * 250-SIZE 10240000<CR><LF>
     * 250-VRFY<CR><LF>
     * 250-ETRN<CR><LF>
     * 250-ENHANCEDSTATUSCODES<CR><LF>
     * 250-8BITMIME<CR><LF>
     * 250 DSN<CR><LF>
     */
    uint8_t reply1[] = {
        0x32, 0x35, 0x30, 0x2d, 0x70, 0x6f, 0x6f, 0x6e,
        0x61, 0x5f, 0x73, 0x6c, 0x61, 0x63, 0x6b, 0x5f,
        0x76, 0x6d, 0x31, 0x2e, 0x6c, 0x6f, 0x63, 0x61,
        0x6c, 0x64, 0x6f, 0x6d, 0x61, 0x69, 0x6e, 0x0d,
        0x0a, 0x32, 0x35, 0x30, 0x2d, 0x50, 0x49, 0x50,
        0x45, 0x4c, 0x49, 0x4e, 0x49, 0x4e, 0x47, 0x0d,
        0x0a, 0x32, 0x35, 0x30, 0x2d, 0x53, 0x49, 0x5a,
        0x45, 0x20, 0x31, 0x30, 0x32, 0x34, 0x30, 0x30,
        0x30, 0x30, 0x0d, 0x0a, 0x32, 0x35, 0x30, 0x2d,
        0x56, 0x52, 0x46, 0x59, 0x0d, 0x0a, 0x32, 0x35,
        0x30, 0x2d, 0x45, 0x54, 0x52, 0x4e, 0x0d, 0x0a,
        0x32, 0x35, 0x30, 0x2d, 0x45, 0x4e, 0x48, 0x41,
        0x4e, 0x43, 0x45, 0x44, 0x53, 0x54, 0x41, 0x54,
        0x55, 0x53, 0x43, 0x4f, 0x44, 0x45, 0x53, 0x0d,
        0x0a, 0x32, 0x35, 0x30, 0x2d, 0x38, 0x42, 0x49,
        0x54, 0x4d, 0x49, 0x4d, 0x45, 0x0d, 0x0a, 0x32,
        0x35, 0x30, 0x20, 0x44, 0x53, 0x4e, 0x0d, 0x0a
    };
    uint32_t reply1_len = sizeof(reply1);

    /* MAIL FROM:pbsf@asdfs.com<CR><LF>
     * RCPT TO:pbsf@asdfs.com<CR><LF>
     * DATA<CR><LF>
     * Immediate data
     */
    uint8_t request2[] = {
        0x4d, 0x41, 0x49, 0x4c, 0x20, 0x46, 0x52, 0x4f,
        0x4d, 0x3a, 0x70, 0x62, 0x73, 0x66, 0x40, 0x61,
        0x73, 0x64, 0x66, 0x73, 0x2e, 0x63, 0x6f, 0x6d,
        0x0d, 0x0a, 0x52, 0x43, 0x50, 0x54, 0x20, 0x54,
        0x4f, 0x3a, 0x70, 0x62, 0x73, 0x66, 0x40, 0x61,
        0x73, 0x64, 0x66, 0x73, 0x2e, 0x63, 0x6f, 0x6d,
        0x0d, 0x0a, 0x44, 0x41, 0x54, 0x41, 0x0d, 0x0a,
        0x49, 0x6d, 0x6d, 0x65, 0x64, 0x69, 0x61, 0x74,
        0x65, 0x20, 0x64, 0x61, 0x74, 0x61, 0x0d, 0x0a,
    };
    uint32_t request2_len = sizeof(request2);
    /* 250 2.1.0 Ok<CR><LF>
     * 250 2.1.5 Ok<CR><LF>
     * 354 End data with <CR><LF>.<CR><LF>|<CR><LF>|
     */
    uint8_t reply2[] = {
        0x32, 0x35, 0x30, 0x20, 0x32, 0x2e, 0x31, 0x2e,
        0x30, 0x20, 0x4f, 0x6b, 0x0d, 0x0a, 0x32, 0x35,
        0x30, 0x20, 0x32, 0x2e, 0x31, 0x2e, 0x35, 0x20,
        0x4f, 0x6b, 0x0d, 0x0a, 0x33, 0x35, 0x34, 0x20,
        0x45, 0x6e, 0x64, 0x20, 0x64, 0x61, 0x74, 0x61,
        0x20, 0x77, 0x69, 0x74, 0x68, 0x20, 0x3c, 0x43,
        0x52, 0x3e, 0x3c, 0x4c, 0x46, 0x3e, 0x2e, 0x3c,
        0x43, 0x52, 0x3e, 0x3c, 0x4c, 0x46, 0x3e, 0x0d,
        0x0a
    };
    uint32_t reply2_len = sizeof(reply2);

    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, welcome_reply, welcome_reply_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    SMTPState *smtp_state = f.alstate;
    if (smtp_state == NULL) {
        printf("no smtp state: ");
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request1, request1_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply1, reply1_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_PIPELINING_SERVER)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request2, request2_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 3 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->cmds[1] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->cmds[2] != SMTP_COMMAND_DATA ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE |
                            SMTP_PARSER_STATE_PIPELINING_SERVER)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply2, reply2_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE |
                            SMTP_PARSER_STATE_PIPELINING_SERVER)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    result = 1;
end:
    if (alp_tctx != NULL)
        AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    FLOW_DESTROY(&f);
    return result;
}

/*
 * \test Test smtp with just <LF> delimiter instead of <CR><LF>.
 */
static int SMTPParserTest04(void)
{
    int result = 0;
    Flow f;
    int r = 0;

    /* 220 poona_slack_vm1.localdomain ESMTP Postfix<CR><LF> */
    uint8_t welcome_reply[] = {
        0x32, 0x32, 0x30, 0x20, 0x70, 0x6f, 0x6f, 0x6e,
        0x61, 0x5f, 0x73, 0x6c, 0x61, 0x63, 0x6b, 0x5f,
        0x76, 0x6d, 0x31, 0x2e, 0x6c, 0x6f, 0x63, 0x61,
        0x6c, 0x64, 0x6f, 0x6d, 0x61, 0x69, 0x6e, 0x20,
        0x45, 0x53, 0x4d, 0x54, 0x50, 0x20, 0x50, 0x6f,
        0x73, 0x74, 0x66, 0x69, 0x78, 0x0d, 0x0a
    };
    uint32_t welcome_reply_len = sizeof(welcome_reply);

    /* EHLO boo.com<CR><LF> */
    uint8_t request1[] = {
        0x32, 0x32, 0x30, 0x20, 0x70, 0x6f, 0x6f, 0x6e,
        0x61, 0x5f, 0x73, 0x6c, 0x61, 0x63, 0x6b, 0x5f,
        0x76, 0x6d, 0x31, 0x2e, 0x6c, 0x6f, 0x63, 0x61,
        0x6c, 0x64, 0x6f, 0x6d, 0x61, 0x69, 0x6e, 0x20,
        0x45, 0x53, 0x4d, 0x54, 0x50, 0x20, 0x50, 0x6f,
        0x73, 0x74, 0x66, 0x69, 0x78, 0x0d, 0x0a
    };
    uint32_t request1_len = sizeof(request1);

    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, welcome_reply, welcome_reply_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    SMTPState *smtp_state = f.alstate;
    if (smtp_state == NULL) {
        printf("no smtp state: ");
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request1, request1_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    result = 1;
end:
    if (alp_tctx != NULL)
        AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    FLOW_DESTROY(&f);
    return result;
}

/*
 * \test Test STARTTLS fail.
 */
static int SMTPParserTest05(void)
{
    int result = 0;
    Flow f;
    int r = 0;

    /* 220 poona_slack_vm1.localdomain ESMTP Postfix<CR><LF> */
    uint8_t welcome_reply[] = {
        0x32, 0x32, 0x30, 0x20, 0x70, 0x6f, 0x6f, 0x6e,
        0x61, 0x5f, 0x73, 0x6c, 0x61, 0x63, 0x6b, 0x5f,
        0x76, 0x6d, 0x31, 0x2e, 0x6c, 0x6f, 0x63, 0x61,
        0x6c, 0x64, 0x6f, 0x6d, 0x61, 0x69, 0x6e, 0x20,
        0x45, 0x53, 0x4d, 0x54, 0x50, 0x20, 0x50, 0x6f,
        0x73, 0x74, 0x66, 0x69, 0x78, 0x0d, 0x0a
    };
    uint32_t welcome_reply_len = sizeof(welcome_reply);

    /* EHLO boo.com<CR><LF> */
    uint8_t request1[] = {
        0x45, 0x48, 0x4c, 0x4f, 0x20, 0x62, 0x6f, 0x6f,
        0x2e, 0x63, 0x6f, 0x6d, 0x0d, 0x0a
    };
    uint32_t request1_len = sizeof(request1);
    /* 250-poona_slack_vm1.localdomain<CR><LF>
     * 250-PIPELINING<CR><LF>
     * 250-SIZE 10240000<CR><LF>
     * 250-VRFY<CR><LF>
     * 250-ETRN<CR><LF>
     * 250-ENHANCEDSTATUSCODES<CR><LF>
     * 250-8BITMIME<CR><LF>
     * 250 DSN<CR><LF>
     */
    uint8_t reply1[] = {
        0x32, 0x35, 0x30, 0x2d, 0x70, 0x6f, 0x6f, 0x6e,
        0x61, 0x5f, 0x73, 0x6c, 0x61, 0x63, 0x6b, 0x5f,
        0x76, 0x6d, 0x31, 0x2e, 0x6c, 0x6f, 0x63, 0x61,
        0x6c, 0x64, 0x6f, 0x6d, 0x61, 0x69, 0x6e, 0x0d,
        0x0a, 0x32, 0x35, 0x30, 0x2d, 0x50, 0x49, 0x50,
        0x45, 0x4c, 0x49, 0x4e, 0x49, 0x4e, 0x47, 0x0d,
        0x0a, 0x32, 0x35, 0x30, 0x2d, 0x53, 0x49, 0x5a,
        0x45, 0x20, 0x31, 0x30, 0x32, 0x34, 0x30, 0x30,
        0x30, 0x30, 0x0d, 0x0a, 0x32, 0x35, 0x30, 0x2d,
        0x56, 0x52, 0x46, 0x59, 0x0d, 0x0a, 0x32, 0x35,
        0x30, 0x2d, 0x45, 0x54, 0x52, 0x4e, 0x0d, 0x0a,
        0x32, 0x35, 0x30, 0x2d, 0x45, 0x4e, 0x48, 0x41,
        0x4e, 0x43, 0x45, 0x44, 0x53, 0x54, 0x41, 0x54,
        0x55, 0x53, 0x43, 0x4f, 0x44, 0x45, 0x53, 0x0d,
        0x0a, 0x32, 0x35, 0x30, 0x2d, 0x38, 0x42, 0x49,
        0x54, 0x4d, 0x49, 0x4d, 0x45, 0x0d, 0x0a, 0x32,
        0x35, 0x30, 0x20, 0x44, 0x53, 0x4e, 0x0d, 0x0a
    };
    uint32_t reply1_len = sizeof(reply1);

    /* STARTTLS<CR><LF> */
    uint8_t request2[] = {
        0x53, 0x54, 0x41, 0x52, 0x54, 0x54, 0x4c, 0x53,
        0x0d, 0x0a
    };
    uint32_t request2_len = sizeof(request2);
    /* 502 5.5.2 Error: command not recognized<CR><LF> */
    uint8_t reply2[] = {
        0x35, 0x30, 0x32, 0x20, 0x35, 0x2e, 0x35, 0x2e,
        0x32, 0x20, 0x45, 0x72, 0x72, 0x6f, 0x72, 0x3a,
        0x20, 0x63, 0x6f, 0x6d, 0x6d, 0x61, 0x6e, 0x64,
        0x20, 0x6e, 0x6f, 0x74, 0x20, 0x72, 0x65, 0x63,
        0x6f, 0x67, 0x6e, 0x69, 0x7a, 0x65, 0x64, 0x0d,
        0x0a
    };
    uint32_t reply2_len = sizeof(reply2);

    /* QUIT<CR><LF> */
    uint8_t request3[] = {
        0x51, 0x55, 0x49, 0x54, 0x0d, 0x0a

    };
    uint32_t request3_len = sizeof(request3);
    /* 221 2.0.0 Bye<CR><LF> */
    uint8_t reply3[] = {
        0x32, 0x32, 0x31, 0x20, 0x32, 0x2e, 0x30, 0x2e,
        0x30, 0x20, 0x42, 0x79, 0x65, 0x0d, 0x0a
    };
    uint32_t reply3_len = sizeof(reply3);

    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, welcome_reply, welcome_reply_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    SMTPState *smtp_state = f.alstate;
    if (smtp_state == NULL) {
        printf("no smtp state: ");
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request1, request1_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply1, reply1_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_PIPELINING_SERVER)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request2, request2_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_STARTTLS ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_PIPELINING_SERVER)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply2, reply2_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_PIPELINING_SERVER)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    if ((f.flags & FLOW_NOPAYLOAD_INSPECTION) ||
        (ssn.flags & STREAMTCP_FLAG_APP_LAYER_DISABLED) ||
        (((TcpSession *)f.protoctx)->server.flags & STREAMTCP_STREAM_FLAG_NOREASSEMBLY) ||
        (((TcpSession *)f.protoctx)->client.flags & STREAMTCP_STREAM_FLAG_NOREASSEMBLY)) {
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request3, request3_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_QUIT ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_PIPELINING_SERVER)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply3, reply3_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_PIPELINING_SERVER)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    result = 1;
end:
    if (alp_tctx != NULL)
        AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    FLOW_DESTROY(&f);
    return result;
}

/**
 * \test Test multiple DATA commands(full mail transactions).
 */
static int SMTPParserTest06(void)
{
    int result = 0;
    Flow f;
    int r = 0;

    uint8_t welcome_reply[] = {
        0x32, 0x32, 0x30, 0x20, 0x62, 0x61, 0x79, 0x30,
        0x2d, 0x6d, 0x63, 0x36, 0x2d, 0x66, 0x31, 0x30,
        0x2e, 0x62, 0x61, 0x79, 0x30, 0x2e, 0x68, 0x6f,
        0x74, 0x6d, 0x61, 0x69, 0x6c, 0x2e, 0x63, 0x6f,
        0x6d, 0x20, 0x53, 0x65, 0x6e, 0x64, 0x69, 0x6e,
        0x67, 0x20, 0x75, 0x6e, 0x73, 0x6f, 0x6c, 0x69,
        0x63, 0x69, 0x74, 0x65, 0x64, 0x20, 0x63, 0x6f,
        0x6d, 0x6d, 0x65, 0x72, 0x63, 0x69, 0x61, 0x6c,
        0x20, 0x6f, 0x72, 0x20, 0x62, 0x75, 0x6c, 0x6b,
        0x20, 0x65, 0x2d, 0x6d, 0x61, 0x69, 0x6c, 0x20,
        0x74, 0x6f, 0x20, 0x4d, 0x69, 0x63, 0x72, 0x6f,
        0x73, 0x6f, 0x66, 0x74, 0x27, 0x73, 0x20, 0x63,
        0x6f, 0x6d, 0x70, 0x75, 0x74, 0x65, 0x72, 0x20,
        0x6e, 0x65, 0x74, 0x77, 0x6f, 0x72, 0x6b, 0x20,
        0x69, 0x73, 0x20, 0x70, 0x72, 0x6f, 0x68, 0x69,
        0x62, 0x69, 0x74, 0x65, 0x64, 0x2e, 0x20, 0x4f,
        0x74, 0x68, 0x65, 0x72, 0x20, 0x72, 0x65, 0x73,
        0x74, 0x72, 0x69, 0x63, 0x74, 0x69, 0x6f, 0x6e,
        0x73, 0x20, 0x61, 0x72, 0x65, 0x20, 0x66, 0x6f,
        0x75, 0x6e, 0x64, 0x20, 0x61, 0x74, 0x20, 0x68,
        0x74, 0x74, 0x70, 0x3a, 0x2f, 0x2f, 0x70, 0x72,
        0x69, 0x76, 0x61, 0x63, 0x79, 0x2e, 0x6d, 0x73,
        0x6e, 0x2e, 0x63, 0x6f, 0x6d, 0x2f, 0x41, 0x6e,
        0x74, 0x69, 0x2d, 0x73, 0x70, 0x61, 0x6d, 0x2f,
        0x2e, 0x20, 0x56, 0x69, 0x6f, 0x6c, 0x61, 0x74,
        0x69, 0x6f, 0x6e, 0x73, 0x20, 0x77, 0x69, 0x6c,
        0x6c, 0x20, 0x72, 0x65, 0x73, 0x75, 0x6c, 0x74,
        0x20, 0x69, 0x6e, 0x20, 0x75, 0x73, 0x65, 0x20,
        0x6f, 0x66, 0x20, 0x65, 0x71, 0x75, 0x69, 0x70,
        0x6d, 0x65, 0x6e, 0x74, 0x20, 0x6c, 0x6f, 0x63,
        0x61, 0x74, 0x65, 0x64, 0x20, 0x69, 0x6e, 0x20,
        0x43, 0x61, 0x6c, 0x69, 0x66, 0x6f, 0x72, 0x6e,
        0x69, 0x61, 0x20, 0x61, 0x6e, 0x64, 0x20, 0x6f,
        0x74, 0x68, 0x65, 0x72, 0x20, 0x73, 0x74, 0x61,
        0x74, 0x65, 0x73, 0x2e, 0x20, 0x46, 0x72, 0x69,
        0x2c, 0x20, 0x31, 0x36, 0x20, 0x46, 0x65, 0x62,
        0x20, 0x32, 0x30, 0x30, 0x37, 0x20, 0x30, 0x35,
        0x3a, 0x30, 0x33, 0x3a, 0x32, 0x33, 0x20, 0x2d,
        0x30, 0x38, 0x30, 0x30, 0x20, 0x0d, 0x0a
    };
    uint32_t welcome_reply_len = sizeof(welcome_reply);

    uint8_t request1[] = {
        0x45, 0x48, 0x4c, 0x4f, 0x20, 0x45, 0x58, 0x43,
        0x48, 0x41, 0x4e, 0x47, 0x45, 0x32, 0x2e, 0x63,
        0x67, 0x63, 0x65, 0x6e, 0x74, 0x2e, 0x6d, 0x69,
        0x61, 0x6d, 0x69, 0x2e, 0x65, 0x64, 0x75, 0x0d,
        0x0a
    };
    uint32_t request1_len = sizeof(request1);

    uint8_t reply1[] = {
        0x32, 0x35, 0x30, 0x2d, 0x62, 0x61, 0x79, 0x30,
        0x2d, 0x6d, 0x63, 0x36, 0x2d, 0x66, 0x31, 0x30,
        0x2e, 0x62, 0x61, 0x79, 0x30, 0x2e, 0x68, 0x6f,
        0x74, 0x6d, 0x61, 0x69, 0x6c, 0x2e, 0x63, 0x6f,
        0x6d, 0x20, 0x28, 0x33, 0x2e, 0x33, 0x2e, 0x31,
        0x2e, 0x34, 0x29, 0x20, 0x48, 0x65, 0x6c, 0x6c,
        0x6f, 0x20, 0x5b, 0x31, 0x32, 0x39, 0x2e, 0x31,
        0x37, 0x31, 0x2e, 0x33, 0x32, 0x2e, 0x35, 0x39,
        0x5d, 0x0d, 0x0a, 0x32, 0x35, 0x30, 0x2d, 0x53,
        0x49, 0x5a, 0x45, 0x20, 0x32, 0x39, 0x36, 0x39,
        0x36, 0x30, 0x30, 0x30, 0x0d, 0x0a, 0x32, 0x35,
        0x30, 0x2d, 0x38, 0x62, 0x69, 0x74, 0x6d, 0x69,
        0x6d, 0x65, 0x0d, 0x0a, 0x32, 0x35, 0x30, 0x2d,
        0x42, 0x49, 0x4e, 0x41, 0x52, 0x59, 0x4d, 0x49,
        0x4d, 0x45, 0x0d, 0x0a, 0x32, 0x35, 0x30, 0x2d,
        0x43, 0x48, 0x55, 0x4e, 0x4b, 0x49, 0x4e, 0x47,
        0x0d, 0x0a, 0x32, 0x35, 0x30, 0x2d, 0x41, 0x55,
        0x54, 0x48, 0x20, 0x4c, 0x4f, 0x47, 0x49, 0x4e,
        0x0d, 0x0a, 0x32, 0x35, 0x30, 0x2d, 0x41, 0x55,
        0x54, 0x48, 0x3d, 0x4c, 0x4f, 0x47, 0x49, 0x4e,
        0x0d, 0x0a, 0x32, 0x35, 0x30, 0x20, 0x4f, 0x4b,
        0x0d, 0x0a
    };
    uint32_t reply1_len = sizeof(reply1);

    /* MAIL FROM:asdff@asdf.com<CR><LF> */
    uint8_t request2[] = {
        0x4d, 0x41, 0x49, 0x4c, 0x20, 0x46, 0x52, 0x4f,
        0x4d, 0x3a, 0x61, 0x73, 0x64, 0x66, 0x66, 0x40,
        0x61, 0x73, 0x64, 0x66, 0x2e, 0x63, 0x6f, 0x6d,
        0x0d, 0x0a
    };
    uint32_t request2_len = sizeof(request2);
    /* 250 2.1.0 Ok<CR><LF> */
    uint8_t reply2[] = {
        0x32, 0x35, 0x30, 0x20, 0x32, 0x2e, 0x31, 0x2e,
        0x30, 0x20, 0x4f, 0x6b, 0x0d, 0x0a
    };
    uint32_t reply2_len = sizeof(reply2);

    /* RCPT TO:bimbs@gmail.com<CR><LF> */
    uint8_t request3[] = {
        0x52, 0x43, 0x50, 0x54, 0x20, 0x54, 0x4f, 0x3a,
        0x62, 0x69, 0x6d, 0x62, 0x73, 0x40, 0x67, 0x6d,
        0x61, 0x69, 0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x0d,
        0x0a
    };
    uint32_t request3_len = sizeof(request3);
    /* 250 2.1.5 Ok<CR><LF> */
    uint8_t reply3[] = {
        0x32, 0x35, 0x30, 0x20, 0x32, 0x2e, 0x31, 0x2e,
        0x35, 0x20, 0x4f, 0x6b, 0x0d, 0x0a
    };
    uint32_t reply3_len = sizeof(reply3);

    /* BDAT 51<CR><LF> */
    uint8_t request4[] = {
        0x42, 0x44, 0x41, 0x54, 0x20, 0x35, 0x31, 0x0d,
        0x0a,
    };
    uint32_t request4_len = sizeof(request4);

    uint8_t request5[] = {
        0x46, 0x52, 0x4f, 0x4d, 0x3a, 0x61, 0x73, 0x64,
        0x66, 0x66, 0x40, 0x61, 0x73, 0x64, 0x66, 0x2e,
        0x66, 0x66, 0x40, 0x61, 0x73, 0x64, 0x66, 0x2e,
        0x66, 0x66, 0x40, 0x61, 0x73, 0x64, 0x0d, 0x0a,
    };
    uint32_t request5_len = sizeof(request5);

    uint8_t request6[] = {
        0x46, 0x52, 0x4f, 0x4d, 0x3a, 0x61, 0x73, 0x64,
        0x66, 0x66, 0x40, 0x61, 0x73, 0x64, 0x66, 0x2e,
        0x66, 0x0d, 0x0a,
    };
    uint32_t request6_len = sizeof(request6);

    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, welcome_reply, welcome_reply_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    SMTPState *smtp_state = f.alstate;
    if (smtp_state == NULL) {
        printf("no smtp state: ");
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request1, request1_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply1, reply1_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request2, request2_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply2, reply2_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request3, request3_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply3, reply3_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request4, request4_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_BDAT ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE) ||
            smtp_state->bdat_chunk_len != 51 || smtp_state->bdat_chunk_idx != 0) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request5, request5_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE) ||
            smtp_state->bdat_chunk_len != 51 || smtp_state->bdat_chunk_idx != 32) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request6, request6_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN ||
            smtp_state->bdat_chunk_len != 51 || smtp_state->bdat_chunk_idx != 51) {
        printf("smtp parser in inconsistent state\n");
        goto end;
    }

    result = 1;
end:
    if (alp_tctx != NULL)
        AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    FLOW_DESTROY(&f);
    return result;
}

static int SMTPParserTest12(void)
{
    int result = 0;
    Signature *s = NULL;
    ThreadVars th_v;
    Packet *p = NULL;
    Flow f;
    TcpSession ssn;
    DetectEngineThreadCtx *det_ctx = NULL;
    DetectEngineCtx *de_ctx = NULL;
    SMTPState *smtp_state = NULL;
    int r = 0;

    /* EHLO boo.com<CR><LF> */
    uint8_t request1[] = {
        0x45, 0x48, 0x4c, 0x4f, 0x20, 0x62, 0x6f, 0x6f,
        0x2e, 0x63, 0x6f, 0x6d, 0x0d, 0x0a,
    };
    int32_t request1_len = sizeof(request1);

    /* 388<CR><LF>
     */
    uint8_t reply1[] = {
        0x31, 0x38, 0x38, 0x0d, 0x0a,
    };
    uint32_t reply1_len = sizeof(reply1);

    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();

    memset(&th_v, 0, sizeof(th_v));
    StatsThreadInit(&th_v.stats);
    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    p = UTHBuildPacket(NULL, 0, IPPROTO_TCP);

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;
    p->flow = &f;
    p->flowflags |= FLOW_PKT_TOSERVER;
    p->flowflags |= FLOW_PKT_ESTABLISHED;
    p->flags |= PKT_HAS_FLOW|PKT_STREAM_EST;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    de_ctx = DetectEngineCtxInit();
    if (de_ctx == NULL)
        goto end;

    de_ctx->flags |= DE_QUIET;

    s = DetectEngineAppendSig(de_ctx,"alert tcp any any -> any any "
                                   "(msg:\"SMTP event handling\"; "
                                   "app-layer-event: smtp.invalid_reply; "
                                   "sid:1;)");
    if (s == NULL)
        goto end;

    SigGroupBuild(de_ctx);
    DetectEngineThreadCtxInit(&th_v, (void *)de_ctx, (void *)&det_ctx);

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER | STREAM_START, request1,
                            request1_len);
    if (r != 0) {
        printf("AppLayerParse for smtp failed.  Returned %" PRId32, r);
        goto end;
    }

    smtp_state = f.alstate;
    if (smtp_state == NULL) {
        printf("no smtp state: ");
        goto end;
    }

    /* do detect */
    SigMatchSignatures(&th_v, de_ctx, det_ctx, p);

    if (PacketAlertCheck(p, 1)) {
        printf("sid 1 matched.  It shouldn't match: ");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT | STREAM_TOCLIENT, reply1,
                            reply1_len);
    if (r == 0) {
        printf("AppLayerParse for smtp failed.  Returned %" PRId32, r);
        goto end;
    }

    /* do detect */
    SigMatchSignatures(&th_v, de_ctx, det_ctx, p);

    if (!PacketAlertCheck(p, 1)) {
        printf("sid 1 didn't match.  Should have matched: ");
        goto end;
    }

    result = 1;

end:
    UTHFreePackets(&p, 1);
    FLOW_DESTROY(&f);
    if (alp_tctx != NULL)
        AppLayerParserThreadCtxFree(alp_tctx);
    DetectEngineThreadCtxDeinit(&th_v, (void *)det_ctx);
    DetectEngineCtxFree(de_ctx);
    StreamTcpFreeConfig(true);
    StatsThreadCleanup(&th_v.stats);
    return result;
}

static int SMTPParserTest13(void)
{
    int result = 0;
    Signature *s = NULL;
    ThreadVars th_v;
    Packet *p = NULL;
    Flow f;
    TcpSession ssn;
    DetectEngineThreadCtx *det_ctx = NULL;
    DetectEngineCtx *de_ctx = NULL;
    SMTPState *smtp_state = NULL;
    int r = 0;

    /* EHLO boo.com<CR><LF> */
    uint8_t request1[] = {
        0x45, 0x48, 0x4c, 0x4f, 0x20, 0x62, 0x6f, 0x6f,
        0x2e, 0x63, 0x6f, 0x6d, 0x0d, 0x0a,
    };
    int32_t request1_len = sizeof(request1);

    /* 250<CR><LF>
     */
    uint8_t reply1[] = {
        0x32, 0x35, 0x30, 0x0d, 0x0a,
    };
    uint32_t reply1_len = sizeof(reply1);

    /* MAIL FROM:pbsf@asdfs.com<CR><LF>
     * RCPT TO:pbsf@asdfs.com<CR><LF>
     * DATA<CR><LF>
     * STARTTLS<CR><LF>
     */
    uint8_t request2[] = {
        0x4d, 0x41, 0x49, 0x4c, 0x20, 0x46, 0x52, 0x4f,
        0x4d, 0x3a, 0x70, 0x62, 0x73, 0x66, 0x40, 0x61,
        0x73, 0x64, 0x66, 0x73, 0x2e, 0x63, 0x6f, 0x6d,
        0x0d, 0x0a, 0x52, 0x43, 0x50, 0x54, 0x20, 0x54,
        0x4f, 0x3a, 0x70, 0x62, 0x73, 0x66, 0x40, 0x61,
        0x73, 0x64, 0x66, 0x73, 0x2e, 0x63, 0x6f, 0x6d,
        0x0d, 0x0a, 0x44, 0x41, 0x54, 0x41, 0x0d, 0x0a,
        0x53, 0x54, 0x41, 0x52, 0x54, 0x54, 0x4c, 0x53,
        0x0d, 0x0a
    };
    uint32_t request2_len = sizeof(request2);

    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();

    memset(&th_v, 0, sizeof(th_v));
    StatsThreadInit(&th_v.stats);
    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    p = UTHBuildPacket(NULL, 0, IPPROTO_TCP);

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;
    p->flow = &f;
    p->flowflags |= FLOW_PKT_TOSERVER;
    p->flowflags |= FLOW_PKT_ESTABLISHED;
    p->flags |= PKT_HAS_FLOW|PKT_STREAM_EST;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    de_ctx = DetectEngineCtxInit();
    if (de_ctx == NULL)
        goto end;

    de_ctx->flags |= DE_QUIET;

    s = DetectEngineAppendSig(de_ctx, "alert tcp any any -> any any "
                              "(msg:\"SMTP event handling\"; "
                              "app-layer-event: "
                              "smtp.invalid_pipelined_sequence; "
                              "sid:1;)");
    if (s == NULL)
        goto end;

    SigGroupBuild(de_ctx);
    DetectEngineThreadCtxInit(&th_v, (void *)de_ctx, (void *)&det_ctx);

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER | STREAM_START, request1,
                            request1_len);
    if (r != 0) {
        printf("AppLayerParse for smtp failed.  Returned %" PRId32, r);
        goto end;
    }

    smtp_state = f.alstate;
    if (smtp_state == NULL) {
        printf("no smtp state: ");
        goto end;
    }

    /* do detect */
    SigMatchSignatures(&th_v, de_ctx, det_ctx, p);

    if (PacketAlertCheck(p, 1)) {
        printf("sid 1 matched.  It shouldn't match: ");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply1, reply1_len);
    if (r != 0) {
        printf("AppLayerParse for smtp failed.  Returned %" PRId32, r);
        goto end;
    }

    /* do detect */
    SigMatchSignatures(&th_v, de_ctx, det_ctx, p);

    if (PacketAlertCheck(p, 1)) {
        printf("sid 1 matched.  It shouldn't match: ");
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request2, request2_len);
    if (r != 0) {
        printf("AppLayerParse for smtp failed.  Returned %" PRId32, r);
        goto end;
    }

    /* do detect */
    SigMatchSignatures(&th_v, de_ctx, det_ctx, p);

    if (!PacketAlertCheck(p, 1)) {
        printf("sid 1 didn't match.  Should have matched: ");
        goto end;
    }

    result = 1;
end:
    UTHFreePackets(&p, 1);
    FLOW_DESTROY(&f);
    if (alp_tctx != NULL)
        AppLayerParserThreadCtxFree(alp_tctx);
    DetectEngineThreadCtxDeinit(&th_v, (void *)det_ctx);
    DetectEngineCtxFree(de_ctx);
    StreamTcpFreeConfig(true);
    StatsThreadCleanup(&th_v.stats);
    return result;
}

/**
 * \test Test DATA command w/MIME message.
 */
static int SMTPParserTest14(void)
{
    int result = 0;
    Flow f;
    int r = 0;

    /* 220 mx.google.com ESMTP d15sm986283wfl.6<CR><LF> */
    static uint8_t welcome_reply[] = {
            0x32, 0x32, 0x30, 0x20, 0x6d, 0x78, 0x2e, 0x67,
            0x6f, 0x6f, 0x67, 0x6c, 0x65, 0x2e, 0x63, 0x6f,
            0x6d, 0x20, 0x45, 0x53, 0x4d, 0x54, 0x50, 0x20,
            0x64, 0x31, 0x35, 0x73, 0x6d, 0x39, 0x38, 0x36,
            0x32, 0x38, 0x33, 0x77, 0x66, 0x6c, 0x2e, 0x36,
            0x0d, 0x0a
    };
    static uint32_t welcome_reply_len = sizeof(welcome_reply);

    /* EHLO boo.com<CR><LF> */
    static uint8_t request1[] = {
            0x45, 0x48, 0x4c, 0x4f, 0x20, 0x62, 0x6f, 0x6f,
            0x2e, 0x63, 0x6f, 0x6d, 0x0d, 0x0a
    };
    static uint32_t request1_len = sizeof(request1);
    /* 250-mx.google.com at your service, [117.198.115.50]<CR><LF>
     * 250-SIZE 35882577<CR><LF>
     * 250-8BITMIME<CR><LF>
     * 250-STARTTLS<CR><LF>
     * 250 ENHANCEDSTATUSCODES<CR><LF>
     */
    static uint8_t reply1[] = {
            0x32, 0x35, 0x30, 0x2d, 0x70, 0x6f, 0x6f, 0x6e,
            0x61, 0x5f, 0x73, 0x6c, 0x61, 0x63, 0x6b, 0x5f,
            0x76, 0x6d, 0x31, 0x2e, 0x6c, 0x6f, 0x63, 0x61,
            0x6c, 0x64, 0x6f, 0x6d, 0x61, 0x69, 0x6e, 0x0d,
            0x0a, 0x32, 0x35, 0x30, 0x2d, 0x53, 0x49, 0x5a,
            0x45, 0x20, 0x31, 0x30, 0x32, 0x34, 0x30, 0x30,
            0x30, 0x30, 0x0d, 0x0a, 0x32, 0x35, 0x30, 0x2d,
            0x56, 0x52, 0x46, 0x59, 0x0d, 0x0a, 0x32, 0x35,
            0x30, 0x2d, 0x45, 0x54, 0x52, 0x4e, 0x0d, 0x0a,
            0x32, 0x35, 0x30, 0x2d, 0x45, 0x4e, 0x48, 0x41,
            0x4e, 0x43, 0x45, 0x44, 0x53, 0x54, 0x41, 0x54,
            0x55, 0x53, 0x43, 0x4f, 0x44, 0x45, 0x53, 0x0d,
            0x0a, 0x32, 0x35, 0x30, 0x2d, 0x38, 0x42, 0x49,
            0x54, 0x4d, 0x49, 0x4d, 0x45, 0x0d, 0x0a, 0x32,
            0x35, 0x30, 0x20, 0x44, 0x53, 0x4e, 0x0d, 0x0a
    };
    static uint32_t reply1_len = sizeof(reply1);

    /* MAIL FROM:asdff@asdf.com<CR><LF> */
    static uint8_t request2[] = {
            0x4d, 0x41, 0x49, 0x4c, 0x20, 0x46, 0x52, 0x4f,
            0x4d, 0x3a, 0x61, 0x73, 0x64, 0x66, 0x66, 0x40,
            0x61, 0x73, 0x64, 0x66, 0x2e, 0x63, 0x6f, 0x6d,
            0x0d, 0x0a
    };
    static uint32_t request2_len = sizeof(request2);
    /* 250 2.1.0 Ok<CR><LF> */
    static uint8_t reply2[] = {
            0x32, 0x35, 0x30, 0x20, 0x32, 0x2e, 0x31, 0x2e,
            0x30, 0x20, 0x4f, 0x6b, 0x0d, 0x0a
    };
    static uint32_t reply2_len = sizeof(reply2);

    /* RCPT TO:bimbs@gmail.com<CR><LF> */
    static uint8_t request3[] = {
            0x52, 0x43, 0x50, 0x54, 0x20, 0x54, 0x4f, 0x3a,
            0x62, 0x69, 0x6d, 0x62, 0x73, 0x40, 0x67, 0x6d,
            0x61, 0x69, 0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x0d,
            0x0a
    };
    static uint32_t request3_len = sizeof(request3);
    /* 250 2.1.5 Ok<CR><LF> */
    static uint8_t reply3[] = {
            0x32, 0x35, 0x30, 0x20, 0x32, 0x2e, 0x31, 0x2e,
            0x35, 0x20, 0x4f, 0x6b, 0x0d, 0x0a
    };
    static uint32_t reply3_len = sizeof(reply3);

    /* DATA<CR><LF> */
    static uint8_t request4[] = {
            0x44, 0x41, 0x54, 0x41, 0x0d, 0x0a
    };
    static uint32_t request4_len = sizeof(request4);
    /* 354 End data with <CR><LF>.<CR><LF>|<CR><LF>| */
    static uint8_t reply4[] = {
            0x33, 0x35, 0x34, 0x20, 0x45, 0x6e, 0x64, 0x20,
            0x64, 0x61, 0x74, 0x61, 0x20, 0x77, 0x69, 0x74,
            0x68, 0x20, 0x3c, 0x43, 0x52, 0x3e, 0x3c, 0x4c,
            0x46, 0x3e, 0x2e, 0x3c, 0x43, 0x52, 0x3e, 0x3c,
            0x4c, 0x46, 0x3e, 0x0d, 0x0a
    };
    static uint32_t reply4_len = sizeof(reply4);

    /* MIME_MSG */
    static uint64_t filesize = 133;
    static uint8_t request4_msg[] = {
            0x4D, 0x49, 0x4D, 0x45, 0x2D, 0x56, 0x65, 0x72,
            0x73, 0x69, 0x6F, 0x6E, 0x3A, 0x20, 0x31, 0x2E,
            0x30, 0x0D, 0x0A, 0x43, 0x6F, 0x6E, 0x74, 0x65,
            0x6E, 0x74, 0x2D, 0x54, 0x79, 0x70, 0x65, 0x3A,
            0x20, 0x61, 0x70, 0x70, 0x6C, 0x69, 0x63, 0x61,
            0x74, 0x69, 0x6F, 0x6E, 0x2F, 0x6F, 0x63, 0x74,
            0x65, 0x74, 0x2D, 0x73, 0x74, 0x72, 0x65, 0x61,
            0x6D, 0x0D, 0x0A, 0x43, 0x6F, 0x6E, 0x74, 0x65,
            0x6E, 0x74, 0x2D, 0x54, 0x72, 0x61, 0x6E, 0x73,
            0x66, 0x65, 0x72, 0x2D, 0x45, 0x6E, 0x63, 0x6F,
            0x64, 0x69, 0x6E, 0x67, 0x3A, 0x20, 0x62, 0x61,
            0x73, 0x65, 0x36, 0x34, 0x0D, 0x0A, 0x43, 0x6F,
            0x6E, 0x74, 0x65, 0x6E, 0x74, 0x2D, 0x44, 0x69,
            0x73, 0x70, 0x6F, 0x73, 0x69, 0x74, 0x69, 0x6F,
            0x6E, 0x3A, 0x20, 0x61, 0x74, 0x74, 0x61, 0x63,
            0x68, 0x6D, 0x65, 0x6E, 0x74, 0x3B, 0x20, 0x66,
            0x69, 0x6C, 0x65, 0x6E, 0x61, 0x6D, 0x65, 0x3D,
            0x22, 0x74, 0x65, 0x73, 0x74, 0x2E, 0x65, 0x78,
            0x65, 0x22, 0x3B, 0x0D, 0x0A, 0x0D, 0x0A, 0x54,
            0x56, 0x6F, 0x41, 0x41, 0x46, 0x42, 0x46, 0x41,
            0x41, 0x42, 0x4D, 0x41, 0x51, 0x45, 0x41, 0x61,
            0x69, 0x70, 0x59, 0x77, 0x77, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x42,
            0x41, 0x41, 0x44, 0x41, 0x51, 0x73, 0x42, 0x43,
            0x41, 0x41, 0x42, 0x41, 0x41, 0x43, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x48, 0x6B, 0x41, 0x41,
            0x41, 0x41, 0x4D, 0x41, 0x41, 0x41, 0x41, 0x65,
            0x51, 0x41, 0x41, 0x41, 0x41, 0x77, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x45, 0x41, 0x41, 0x42,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x51, 0x41, 0x41,
            0x41, 0x42, 0x30, 0x41, 0x41, 0x41, 0x41, 0x49,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x51, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x42,
            0x41, 0x45, 0x41, 0x41, 0x49, 0x67, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x67, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x42, 0x63, 0x58, 0x44, 0x59, 0x32, 0x4C,
            0x6A, 0x6B, 0x7A, 0x4C, 0x6A, 0x59, 0x34, 0x4C,
            0x6A, 0x5A, 0x63, 0x65, 0x67, 0x41, 0x41, 0x4F,
            0x41, 0x3D, 0x3D, 0x0D,0x0A    };
    static uint32_t request4_msg_len = sizeof(request4_msg);

    /* DATA COMPLETED */
    static uint8_t request4_end[] = {
            0x0d, 0x0a, 0x2e, 0x0d, 0x0a
    };
    static uint32_t request4_end_len = sizeof(request4_end);
    /* 250 2.0.0 Ok: queued as 6A1AF20BF2<CR><LF> */
    static uint8_t reply4_end[] = {
            0x32, 0x35, 0x30, 0x20, 0x32, 0x2e, 0x30, 0x2e,
            0x30, 0x20, 0x4f, 0x6b, 0x3a, 0x20, 0x71, 0x75,
            0x65, 0x75, 0x65, 0x64, 0x20, 0x61, 0x73, 0x20,
            0x36, 0x41, 0x31, 0x41, 0x46, 0x32, 0x30, 0x42,
            0x46, 0x32, 0x0d, 0x0a
    };
    static uint32_t reply4_end_len = sizeof(reply4_end);

    /* QUIT<CR><LF> */
    static uint8_t request5[] = {
            0x51, 0x55, 0x49, 0x54, 0x0d, 0x0a
    };
    static uint32_t request5_len = sizeof(request5);
    /* 221 2.0.0 Bye<CR><LF> */
    static uint8_t reply5[] = {
            0x32, 0x32, 0x31, 0x20, 0x32, 0x2e, 0x30, 0x2e,
            0x30, 0x20, 0x42, 0x79, 0x65, 0x0d, 0x0a
    };
    static uint32_t reply5_len = sizeof(reply5);

    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    /* Welcome reply */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, welcome_reply, welcome_reply_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    SMTPState *smtp_state = f.alstate;
    if (smtp_state == NULL) {
        printf("no smtp state: ");
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state l.%d\n", __LINE__);
        goto end;
    }

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request1, request1_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state l.%d\n", __LINE__);
        goto end;
    }

    /* EHLO Reply */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply1, reply1_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }

    if ((smtp_state->helo_len != 7) || strncmp("boo.com", (char *)smtp_state->helo, 7)) {
        printf("incorrect parsing of HELO field '%s' (%d)\n", smtp_state->helo, smtp_state->helo_len);
        goto end;
    }

    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state l.%d\n", __LINE__);
        goto end;
    }

    /* MAIL FROM Request */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request2, request2_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state l.%d\n", __LINE__);
        goto end;
    }

    /* MAIL FROM Reply */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply2, reply2_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }

    if ((smtp_state->curr_tx->mail_from_len != 14) ||
        strncmp("asdff@asdf.com", (char *)smtp_state->curr_tx->mail_from, 14)) {
        printf("incorrect parsing of MAIL FROM field '%s' (%d)\n",
               smtp_state->curr_tx->mail_from,
               smtp_state->curr_tx->mail_from_len);
        goto end;
    }

    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state l.%d\n", __LINE__);
        goto end;
    }

    /* RCPT TO Request */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request3, request3_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_OTHER_CMD ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state l.%d\n", __LINE__);
        goto end;
    }

    /* RCPT TO Reply */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply3, reply3_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state l.%d\n", __LINE__);
        goto end;
    }

    /* Enable mime decoding */
    smtp_config.decode_mime = true;
    SCMimeSmtpConfigDecodeBase64(1);
    SCMimeSmtpConfigDecodeQuoted(1);

    /* DATA request */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request4, request4_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }

    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_DATA ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state l.%d\n", __LINE__);
        goto end;
    }

    /* Data reply */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply4, reply4_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {
        printf("smtp parser in inconsistent state l.%d\n", __LINE__);
        goto end;
    }

    /* DATA message */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request4_msg, request4_msg_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }

    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->curr_tx->mime_state == NULL ||
            smtp_state->parser_state !=
                    (SMTP_PARSER_STATE_FIRST_REPLY_SEEN | SMTP_PARSER_STATE_COMMAND_DATA_MODE)) {
        printf("smtp parser in inconsistent state l.%d\n", __LINE__);
        goto end;
    }

    /* DATA . request */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request4_end, request4_end_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }

    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_DATA_MODE ||
            smtp_state->curr_tx->mime_state == NULL ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state l.%d\n", __LINE__);
        goto end;
    }

    SMTPState *state = (SMTPState *) f.alstate;
    FAIL_IF_NULL(state);
    FAIL_IF_NULL(state->curr_tx);

    FileContainer *files = &state->curr_tx->files_ts;
    if (files != NULL && files->head != NULL) {
        File *file = files->head;

        if(strncmp((const char *)file->name, "test.exe", 8) != 0){
            printf("smtp-mime file name is incorrect");
            goto end;
        }
        if (FileTrackedSize(file) != filesize){
            printf("smtp-mime file size %"PRIu64" is incorrect", FileDataSize(file));
            goto end;
        }
        static uint8_t org_binary[] = {
                0x4D, 0x5A, 0x00, 0x00, 0x50, 0x45, 0x00, 0x00,
                0x4C, 0x01, 0x01, 0x00, 0x6A, 0x2A, 0x58, 0xC3,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x04, 0x00, 0x03, 0x01, 0x0B, 0x01, 0x08, 0x00,
                0x01, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00,
                0x79, 0x00, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x00,
                0x79, 0x00, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x40, 0x00, 0x04, 0x00, 0x00, 0x00,
                0x04, 0x00, 0x00, 0x00, 0x74, 0x00, 0x00, 0x00,
                0x20, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00,
                0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x5C, 0x5C, 0x36, 0x36,
                0x2E, 0x39, 0x33, 0x2E, 0x36, 0x38, 0x2E, 0x36,
                0x5C, 0x7A, 0x00, 0x00, 0x38,};

        if (StreamingBufferCompareRawData(file->sb,
                    org_binary, sizeof(org_binary)) != 1)
        {
            printf("smtp-mime file data incorrect\n");
            goto end;
        }
    }

    /* DATA . reply */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply4_end, reply4_end_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state l.%d\n", __LINE__);
        goto end;
    }

    /* QUIT Request */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOSERVER, request5, request5_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 1 || smtp_state->cmds_idx != 0 ||
            smtp_state->cmds[0] != SMTP_COMMAND_QUIT ||
            smtp_state->parser_state != SMTP_PARSER_STATE_FIRST_REPLY_SEEN) {
        printf("smtp parser in inconsistent state l.%d\n", __LINE__);
        goto end;
    }

    /* QUIT Reply */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP,
                            STREAM_TOCLIENT, reply5, reply5_len);
    if (r != 0) {
        printf("smtp check returned %" PRId32 ", expected 0: ", r);
        goto end;
    }
    if (smtp_state->cmds_cnt != 0 || smtp_state->cmds_idx != 0 ||
            smtp_state->parser_state != (SMTP_PARSER_STATE_FIRST_REPLY_SEEN)) {
        printf("smtp parser in inconsistent state l.%d\n", __LINE__);
        goto end;
    }

    result = 1;
end:
    FLOW_DESTROY(&f);
    if (alp_tctx != NULL)
        AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    return result;
}

static SMTPTransaction *SMTPTestNewTx(SMTPState *state)
{
    SMTPTransaction *tx = SMTPTransactionCreate(state);
    if (tx == NULL) {
        return NULL;
    }
    tx->tx_id = state->tx_cnt++;
    TAILQ_INSERT_TAIL(&state->tx_list, tx, next);
    state->nb_live_tx++;
    state->curr_tx = tx;
    return tx;
}

static int SMTPTestRcptCount(const SMTPTransaction *tx)
{
    int cnt = 0;
    const SMTPString *str = NULL;
    TAILQ_FOREACH (str, &tx->rcpt_to_list, next) {
        cnt++;
    }
    return cnt;
}

/**
 * \test The recipient limit covers all live transactions of a flow, and
 *       freeing a transaction returns its share.
 */
static int SMTPParserTest15(void)
{
    SMTPTestInitConfig();

    const char *cmd = "RCPT TO:<a@b.c>";
    const SMTPLine line = {
        .buf = (const uint8_t *)cmd, .len = (int32_t)strlen(cmd), .delim_len = 2, .lf_found = true
    };
    const uint32_t one = SMTPStringSize((uint16_t)strlen("<a@b.c>"));
    smtp_config.max_rcpt_size = 2 * one;

    SMTPState *state = SMTPStateAlloc(NULL, ALPROTO_UNKNOWN);
    FAIL_IF_NULL(state);

    /* the third recipient does not fit: it's not stored and the event is set */
    SMTPTransaction *tx0 = SMTPTestNewTx(state);
    FAIL_IF_NULL(tx0);
    FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &line) == 0);
    FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &line) == 0);
    FAIL_IF(tx0->rcpt_to_limit_reached);
    FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &line) == 0);
    FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &line) == 0);
    FAIL_IF_NOT(SMTPTestRcptCount(tx0) == 2);
    FAIL_IF_NOT(state->rcpt_to_size == 2 * one);
    FAIL_IF_NOT(tx0->rcpt_to_limit_reached);
    /* set once for the transaction, not for each recipient left out */
    FAIL_IF_NULL(tx0->tx_data.events);
    FAIL_IF_NOT(tx0->tx_data.events->cnt == 1);
    FAIL_IF_NOT(tx0->tx_data.events->events[0] == SMTP_DECODER_EVENT_MAX_RCPT_SIZE_EXCEEDED);

    /* a second live transaction shares the limit with the first */
    SMTPTransaction *tx1 = SMTPTestNewTx(state);
    FAIL_IF_NULL(tx1);
    FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &line) == 0);
    FAIL_IF_NOT(SMTPTestRcptCount(tx1) == 0);
    FAIL_IF_NOT(tx1->rcpt_to_limit_reached);

    /* freeing the first transaction returns its share to a later one */
    SMTPStateTransactionFree(state, tx0->tx_id);
    FAIL_IF_NOT(state->rcpt_to_size == 0);
    SMTPTransaction *tx2 = SMTPTestNewTx(state);
    FAIL_IF_NULL(tx2);
    FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &line) == 0);
    FAIL_IF_NOT(SMTPTestRcptCount(tx2) == 1);
    FAIL_IF(tx2->rcpt_to_limit_reached);

    /* 0 removes the limit */
    smtp_config.max_rcpt_size = 0;
    for (int i = 0; i < 8; i++) {
        FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &line) == 0);
    }
    FAIL_IF_NOT(SMTPTestRcptCount(tx2) == 9);
    FAIL_IF(tx2->rcpt_to_limit_reached);

    SMTPStateFree(state);
    SMTPTestInitConfig();
    PASS;
}

/**
 * \test The recipient count limit covers all live transactions of a flow,
 *       freeing a transaction returns its count, and 0 removes the limit.
 */
static int SMTPParserTest16(void)
{
    SMTPTestInitConfig();

    const char *cmd = "RCPT TO:<a@b.c>";
    const SMTPLine line = {
        .buf = (const uint8_t *)cmd, .len = (int32_t)strlen(cmd), .delim_len = 2, .lf_found = true
    };
    smtp_config.max_rcpt = 2;
    smtp_config.max_rcpt_size = 0;

    SMTPState *state = SMTPStateAlloc(NULL, ALPROTO_UNKNOWN);
    FAIL_IF_NULL(state);

    /* the third recipient is over the count: it's not stored and the event is set */
    SMTPTransaction *tx0 = SMTPTestNewTx(state);
    FAIL_IF_NULL(tx0);
    FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &line) == 0);
    FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &line) == 0);
    FAIL_IF(tx0->rcpt_to_limit_reached);
    FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &line) == 0);
    FAIL_IF_NOT(SMTPTestRcptCount(tx0) == 2);
    FAIL_IF_NOT(state->rcpt_to_cnt == 2);
    FAIL_IF_NOT(tx0->rcpt_to_limit_reached);
    FAIL_IF_NULL(tx0->tx_data.events);
    FAIL_IF_NOT(tx0->tx_data.events->cnt == 1);
    FAIL_IF_NOT(tx0->tx_data.events->events[0] == SMTP_DECODER_EVENT_TOO_MANY_RECIPIENTS);

    /* a second live transaction shares the count with the first */
    SMTPTransaction *tx1 = SMTPTestNewTx(state);
    FAIL_IF_NULL(tx1);
    FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &line) == 0);
    FAIL_IF_NOT(SMTPTestRcptCount(tx1) == 0);
    FAIL_IF_NOT(tx1->rcpt_to_limit_reached);

    /* freeing the first transaction returns its count to a later one */
    SMTPStateTransactionFree(state, tx0->tx_id);
    FAIL_IF_NOT(state->rcpt_to_cnt == 0);
    SMTPTransaction *tx2 = SMTPTestNewTx(state);
    FAIL_IF_NULL(tx2);
    FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &line) == 0);
    FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &line) == 0);
    FAIL_IF_NOT(SMTPTestRcptCount(tx2) == 2);
    FAIL_IF(tx2->rcpt_to_limit_reached);

    /* 0 removes the limit */
    smtp_config.max_rcpt = 0;
    for (int i = 0; i < 8; i++) {
        FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &line) == 0);
    }
    FAIL_IF_NOT(SMTPTestRcptCount(tx2) == 10);
    FAIL_IF(tx2->rcpt_to_limit_reached);

    SMTPStateFree(state);
    SMTPTestInitConfig();
    PASS;
}

/**
 * \test Once a recipient does not fit, later recipients of the same
 *       transaction are not stored, even ones that would fit.
 */
static int SMTPParserTest17(void)
{
    SMTPTestInitConfig();

    const char *small_cmd = "RCPT TO:<a@b.c>";
    const char *large_cmd = "RCPT TO:<aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@b.c>";
    const SMTPLine small = { .buf = (const uint8_t *)small_cmd,
        .len = (int32_t)strlen(small_cmd),
        .delim_len = 2,
        .lf_found = true };
    const SMTPLine large = { .buf = (const uint8_t *)large_cmd,
        .len = (int32_t)strlen(large_cmd),
        .delim_len = 2,
        .lf_found = true };
    const uint32_t one = SMTPStringSize((uint16_t)strlen("<a@b.c>"));
    smtp_config.max_rcpt_size = 2 * one;
    smtp_config.max_rcpt = 0;

    SMTPState *state = SMTPStateAlloc(NULL, ALPROTO_UNKNOWN);
    FAIL_IF_NULL(state);
    SMTPTransaction *tx = SMTPTestNewTx(state);
    FAIL_IF_NULL(tx);

    /* the small recipient fits, the large one does not */
    FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &small) == 0);
    FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &large) == 0);
    FAIL_IF_NOT(tx->rcpt_to_limit_reached);
    /* room is left for another small recipient, but it is not stored */
    FAIL_IF_NOT(SMTPParseCommandRCPTTO(state, &small) == 0);
    FAIL_IF_NOT(SMTPTestRcptCount(tx) == 1);
    FAIL_IF_NOT(state->rcpt_to_size == one);
    FAIL_IF_NULL(tx->tx_data.events);
    FAIL_IF_NOT(tx->tx_data.events->cnt == 1);
    FAIL_IF_NOT(tx->tx_data.events->events[0] == SMTP_DECODER_EVENT_MAX_RCPT_SIZE_EXCEEDED);

    SMTPStateFree(state);
    SMTPTestInitConfig();
    PASS;
}

/* greeting plus one envelope, the starting point of the BDAT tests below */
static int SMTPParserBdatSetup(Flow *f, SMTPState **smtp_state, AppLayerParserThreadCtx *alp_tctx)
{
    static uint8_t welcome[] = "220 mail.example.com ESMTP\r\n";
    static uint8_t mail[] = "MAIL FROM:<alice@example.com>\r\n";
    static uint8_t rcpt[] = "RCPT TO:<bob@example.com>\r\n";

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, f, ALPROTO_SMTP, STREAM_TOCLIENT, welcome,
                    sizeof(welcome) - 1) != 0);
    FAIL_IF(AppLayerParserParse(
                    NULL, alp_tctx, f, ALPROTO_SMTP, STREAM_TOSERVER, mail, sizeof(mail) - 1) != 0);
    FAIL_IF(AppLayerParserParse(
                    NULL, alp_tctx, f, ALPROTO_SMTP, STREAM_TOSERVER, rcpt, sizeof(rcpt) - 1) != 0);

    *smtp_state = f->alstate;
    FAIL_IF_NULL(*smtp_state);

    PASS;
}

/* how often the event was raised on the transaction */
static uint8_t SMTPParserEventCount(SMTPState *state, uint64_t tx_id, uint8_t event)
{
    SMTPTransaction *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_SMTP, state, tx_id);
    const AppLayerDecoderEvents *devents = tx != NULL ? tx->tx_data.events : NULL;
    uint8_t count = 0;
    for (uint8_t i = 0; devents != NULL && i < devents->cnt; i++) {
        count += devents->events[i] == event;
    }
    return count;
}

static bool SMTPParserHasEvent(SMTPState *state, uint64_t tx_id, uint8_t event)
{
    return SMTPParserEventCount(state, tx_id, event) > 0;
}

/* has the request side of the transaction been closed, i.e. is the message it
 * carries over? */
static bool SMTPParserRequestIsComplete(SMTPState *state, uint64_t tx_id)
{
    SMTPTransaction *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_SMTP, state, tx_id);
    return tx != NULL && SMTPTransactionRequestIsComplete(tx);
}

/* state of the first file the transaction extracted, FILE_STATE_NONE if it has
 * none yet: what an eve fileinfo record would report for it */
static FileState SMTPParserFileState(SMTPState *state, uint64_t tx_id)
{
    SMTPTransaction *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_SMTP, state, tx_id);
    if (tx == NULL || tx->files_ts.head == NULL) {
        return FILE_STATE_NONE;
    }
    return tx->files_ts.head->state;
}

/* the flags of the first file the transaction extracted: what the file API was told to
 * do with it, which is what decides storing and hashing */
static uint16_t SMTPParserFileFlags(SMTPState *state, uint64_t tx_id)
{
    SMTPTransaction *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_SMTP, state, tx_id);
    if (tx == NULL || tx->files_ts.head == NULL) {
        return 0;
    }
    return tx->files_ts.head->flags;
}
/* the size of the first file the transaction extracted, as an eve fileinfo
 * record would report it: what the extractor decoded, not what the chunks weighed */
static uint64_t SMTPParserFileSize(SMTPState *state, uint64_t tx_id)
{
    SMTPTransaction *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_SMTP, state, tx_id);
    if (tx == NULL || tx->files_ts.head == NULL) {
        return 0;
    }
    return tx->files_ts.head->size;
}

/* "BDAT <n>", with or without LAST, for a run of octets whose length the caller knows:
 * a hardcoded count would silently stop matching the payload it was written for */
static void SMTPParserBdatCommand(char *out, size_t size, size_t len, bool last)
{
    snprintf(out, size, "BDAT %zu%s\r\n", len, last ? " LAST" : "");
}

/**
 * \test Test that a chunked message which is never closed by "BDAT <n> LAST"
 *       is flagged and does not absorb the next message.
 */
static int SMTPParserTest18(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t bdat[] = "BDAT 6\r\n";
    static uint8_t chunk[] = "abcdef";
    static uint8_t mail2[] = "MAIL FROM:<carol@example.com>\r\n";
    static uint8_t ok[] = "250 2.1.0 Ok\r\n";

    /* drain the setup MAIL and RCPT replies */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat, sizeof(bdat) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, chunk, sizeof(chunk) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, mail2, sizeof(mail2) - 1);
    FAIL_IF(r != 0);

    /* the BDAT reply is not the interrupter's verdict; the MAIL FROM reply is */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(!SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    FAIL_IF(smtp_state->tx_cnt != 2);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that a chunk shorter than declared is flagged once the sender
 *       stops the stream.
 */
static int SMTPParserTest19(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t bdat[] = "BDAT 100\r\n";
    static uint8_t chunk[] = "0123456789";

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat, sizeof(bdat) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, chunk, sizeof(chunk) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER | STREAM_EOF, NULL, 0);
    FAIL_IF(r != 0);

    FAIL_IF(!SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_INCOMPLETE_CHUNK));

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that a declared chunk length above the configured limit is flagged
 *       and that the declared chunk still frames the stream.
 */
static int SMTPParserTest20(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    smtp_config.max_bdat_chunk_len = 100;
    static uint8_t bdat[] = "BDAT 4000000000\r\n";
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat, sizeof(bdat) - 1);
    smtp_config.max_bdat_chunk_len = SMTP_DEFAULT_MAX_BDAT_CHUNK_LEN;
    FAIL_IF(r != 0);

    FAIL_IF(!SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_MAX_CHUNK_LEN_EXCEEDED));

    /* the declaration stands: the octets behind it are still the chunk the
     * server waits for, so the parser must keep waiting for them */
    FAIL_IF(smtp_state->bdat_chunk_len != 4000000000u);
    FAIL_IF(!(smtp_state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE));

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that a BDAT command the server rejects does not read as a
 *       chunking anomaly: the client never sends the advertised chunk.
 */
static int SMTPParserTest21(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    static uint8_t bdat[] = "BDAT 1000\r\n";
    static uint8_t rejected[] = "552 5.3.4 Message size exceeds limit\r\n";
    static uint8_t mail2[] = "MAIL FROM:<carol@example.com>\r\n";

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat, sizeof(bdat) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(!(smtp_state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE));

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, rejected, sizeof(rejected) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(smtp_state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE);

    /* no octets arrived: the mail transaction stays open for fallback DATA */
    FAIL_IF(SMTPParserRequestIsComplete(smtp_state, 0));
    FAIL_IF(smtp_state->bdat_message_open);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, mail2, sizeof(mail2) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER | STREAM_EOF, NULL, 0);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_INCOMPLETE_CHUNK));

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that a chunked message dropped by RSET is not reported as a
 *       missing "BDAT <n> LAST" (RFC 3030 4.3).
 */
static int SMTPParserTest22(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    static uint8_t bdat[] = "BDAT 20\r\n";
    static uint8_t chunk[] = "01234567890123456789";
    static uint8_t rset[] = "RSET\r\n";

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat, sizeof(bdat) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, chunk, sizeof(chunk) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(smtp_state->parser_state & SMTP_PARSER_STATE_COMMAND_DATA_MODE);

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, rset, sizeof(rset) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    /* the message is over, and the RSET is still part of its transaction */
    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    FAIL_IF(smtp_state->tx_cnt != 1);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that a chunked message the server rejects with a 552, its chunk
 *       already delivered, is not reported as a missing "BDAT <n> LAST".
 */
static int SMTPParserTest23(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    static uint8_t bdat[] = "BDAT 20\r\n";
    static uint8_t chunk[] = "01234567890123456789";
    static uint8_t rejected[] = "552 5.3.4 Message size exceeds limit\r\n";
    static uint8_t quit[] = "QUIT\r\n";

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat, sizeof(bdat) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, chunk, sizeof(chunk) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, rejected, sizeof(rejected) - 1);
    FAIL_IF(r != 0);

    /* the rejected chunked message is over, and the QUIT is still part of it */
    FAIL_IF(!SMTPParserRequestIsComplete(smtp_state, 0));

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, quit, sizeof(quit) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    FAIL_IF(smtp_state->tx_cnt != 1);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that the octets behind a chunk declaration above the limit are
 *       still chunk data, not commands.
 */
static int SMTPParserTest24(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    smtp_config.max_bdat_chunk_len = 100;
    static uint8_t bdat[] = "BDAT 4000000000\r\n";
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat, sizeof(bdat) - 1);
    smtp_config.max_bdat_chunk_len = SMTP_DEFAULT_MAX_BDAT_CHUNK_LEN;
    FAIL_IF(r != 0);

    static uint8_t chunk[] = "MAIL FROM:<carol@example.com>\r\n";
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, chunk, sizeof(chunk) - 1);
    FAIL_IF(r != 0);

    /* the octets are chunk data: no second envelope, no new transaction and no
     * abandoned message, and the declaration is still flagged just once */
    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_DUPLICATE_FIELDS));

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    FAIL_IF(smtp_state->tx_cnt != 1);

    FAIL_IF(SMTPParserEventCount(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_MAX_CHUNK_LEN_EXCEEDED) !=
            1);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that a command which changes no mail transaction state leaves a
 *       chunked message alone: RFC 5321 4.1.1.1 allows NOOP at any time, so the
 *       chunks on both sides of it belong to one message and one transaction.
 */
static int SMTPParserTest45(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t bdat[] = "BDAT 6\r\n";
    static uint8_t chunk[] = "abcdef";
    static uint8_t noop[] = "NOOP\r\n";
    static uint8_t bdat_last[] = "BDAT 6 LAST\r\n";
    static uint8_t chunk_last[] = "ghijkl";
    static uint8_t mail2[] = "MAIL FROM:<carol@example.com>\r\n";

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat, sizeof(bdat) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, chunk, sizeof(chunk) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(!smtp_state->bdat_message_open);
    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, noop, sizeof(noop) - 1);
    FAIL_IF(r != 0);

    /* the message is not over, so neither is its transaction, and the command
     * line of the NOOP is not chunk octets */
    FAIL_IF(!smtp_state->bdat_message_open);
    FAIL_IF(smtp_state->tx_cnt != 1);
    FAIL_IF(smtp_state->bdat_chunk_idx != 6);
    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat_last, sizeof(bdat_last) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, chunk_last, sizeof(chunk_last) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(smtp_state->bdat_message_open);
    FAIL_IF(!SMTPParserRequestIsComplete(smtp_state, 0));
    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, mail2, sizeof(mail2) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(smtp_state->tx_cnt != 2);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that a chunked message which never got its "BDAT <n> LAST" is still
 *       reported once the stream ends after a state-neutral command.
 */
static int SMTPParserTest46(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t bdat[] = "BDAT 6\r\n";
    static uint8_t chunk[] = "abcdef";
    static uint8_t noop[] = "NOOP\r\n";

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat, sizeof(bdat) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, chunk, sizeof(chunk) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, noop, sizeof(noop) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(smtp_state->tx_cnt != 1);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER | STREAM_EOF, NULL, 0);
    FAIL_IF(r != 0);

    FAIL_IF(!SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));
    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_INCOMPLETE_CHUNK));

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that the octets behind a chunk declaration above the limit are
 *       counted and skipped as data, without ever reaching the MIME parser.
 */
static int SMTPParserTest25(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();
    smtp_config.decode_mime = true;

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    smtp_config.max_bdat_chunk_len = 100;
    static uint8_t bdat[] = "BDAT 4000000000\r\n";
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat, sizeof(bdat) - 1);
    smtp_config.max_bdat_chunk_len = SMTP_DEFAULT_MAX_BDAT_CHUNK_LEN;
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserEventCount(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_MAX_CHUNK_LEN_EXCEEDED) !=
            1);

    /* an attachment declaration and a command, all of it chunk data */
    static uint8_t chunk[] = "MIME-Version: 1.0\r\n"
                             "Content-Type: application/octet-stream\r\n"
                             "Content-Transfer-Encoding: base64\r\n"
                             "Content-Disposition: attachment; filename=\"oversize.exe\"\r\n"
                             "\r\n"
                             "MAIL FROM:<carol@example.com>\r\n"
                             "TVpUQUJBQk1BRUFhaXBZd3dBQUFBQUFBQUFCQUFEDQo=";
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, chunk, sizeof(chunk) - 1);
    FAIL_IF(r != 0);

    /* the octets are counted as chunk data and nothing else happens: they are not
     * read as commands, no transaction is opened for them and the MIME parser is
     * never handed any of them, so no file and no line truncation either */
    FAIL_IF(smtp_state->bdat_chunk_idx != (uint32_t)(sizeof(chunk) - 1));

    FAIL_IF(smtp_state->tx_cnt != 1);

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_DUPLICATE_FIELDS));

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_TRUNCATED_LINE));

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_MIME_LONG_FILENAME));

    SMTPTransaction *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_SMTP, smtp_state, 0);
    FAIL_IF_NULL(tx);

    FAIL_IF(tx->files_ts.head != NULL);

    /* the server answers the chunk it is not going to get in full, which lets the
     * next command be parsed again */
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(tx->files_ts.head != NULL);

    static uint8_t last[] = "BDAT 0 LAST\r\n";
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, last, sizeof(last) - 1);
    FAIL_IF(r != 0);

    /* the skipped chunk leaves nothing half parsed behind: the message is over as
     * far as the parser is concerned */
    FAIL_IF(!SMTPParserRequestIsComplete(smtp_state, 0));

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER | STREAM_EOF, NULL, 0);
    FAIL_IF(r != 0);

    FAIL_IF(tx->files_ts.head != NULL);

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_INCOMPLETE_CHUNK));

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    FAIL_IF(smtp_state->tx_cnt != 1);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that the file of a message with one chunk above max-bdat-chunk-len
 *       is reported truncated: a later declaration within the limit must not
 *       make the parser forget the octets it skipped in between.
 */
static int SMTPParserTest26(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();
    smtp_config.decode_mime = true;

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    static uint8_t bdat1[] = "BDAT 290\r\n";
    static uint8_t part1[] =
            "From: alice@example.com\r\n"
            "To: bob@example.com\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: multipart/mixed; boundary=\"ZZ\"\r\n"
            "\r\n"
            "--ZZ\r\n"
            "Content-Type: application/octet-stream; name=\"att.bin\"\r\n"
            "Content-Transfer-Encoding: base64\r\n"
            "\r\n"
            "TVIxNzQgdjYgYXR0YWNobWVudCBwYXlsb2FkLCBjaHVua2VkIG92ZXIgdGhyZWUgQkRBVCBkZWNs\r\n";
    static uint8_t bdat2[] = "BDAT 156\r\n";
    static uint8_t part2[] =
            "YXJhdGlvbnMuIE1SMTc0IHY2IGF0dGFjaG1lbnQgcGF5bG9hZCwgY2h1bmtlZCBvdmVyIHRocmVl\r\n"
            "IEJEQVQgZGVjbGFyYXRpb25zLiBNUjE3NCB2NiBhdHRhY2htZW50IHBheWxvYWQsIGNodW5rZWQg\r\n";
    static uint8_t bdat3[] = "BDAT 8 LAST\r\n";
    static uint8_t part3[] = "--ZZ--\r\n";

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    /* the first chunk is within the limit and opens the attachment */
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat1, sizeof(bdat1) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, part1, sizeof(part1) - 1);
    FAIL_IF(r != 0);
    FAIL_IF(smtp_state->bdat_chunk_idx != (uint32_t)(sizeof(part1) - 1));
    FAIL_IF(SMTPParserFileState(smtp_state, 0) != FILE_STATE_OPENED);

    /* the second one is over the limit: its octets are counted and skipped */
    smtp_config.max_bdat_chunk_len = 100;
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat2, sizeof(bdat2) - 1);
    smtp_config.max_bdat_chunk_len = SMTP_DEFAULT_MAX_BDAT_CHUNK_LEN;
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, part2, sizeof(part2) - 1);
    FAIL_IF(r != 0);
    FAIL_IF(smtp_state->bdat_chunk_idx != (uint32_t)(sizeof(part2) - 1));
    FAIL_IF(SMTPParserEventCount(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_MAX_CHUNK_LEN_EXCEEDED) !=
            1);

    /* the third is back within the limit and ends the message, but the skipped
     * octets are gone from the file it opened: it cannot be complete */
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat3, sizeof(bdat3) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, part3, sizeof(part3) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserFileState(smtp_state, 0) != FILE_STATE_TRUNCATED);

    FAIL_IF(!SMTPParserRequestIsComplete(smtp_state, 0));

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that a BDAT the server rejects closes the file its chunk opened as
 *       truncated: the rest of the message will never arrive.
 */
static int SMTPParserTest27(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();
    smtp_config.decode_mime = true;

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    static uint8_t bdat[] = "BDAT 212\r\n";
    static uint8_t part[] = "From: alice@example.com\r\n"
                            "To: bob@example.com\r\n"
                            "MIME-Version: 1.0\r\n"
                            "Content-Type: multipart/mixed; boundary=\"ZZ\"\r\n"
                            "\r\n"
                            "--ZZ\r\n"
                            "Content-Type: application/octet-stream; name=\"att.bin\"\r\n"
                            "Content-Transfer-Encoding: base64\r\n"
                            "\r\n";
    static uint8_t rejected[] = "552 5.3.4 Message size exceeds limit\r\n";

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat, sizeof(bdat) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, part, sizeof(part) - 1);
    FAIL_IF(r != 0);
    FAIL_IF(smtp_state->bdat_chunk_idx != (uint32_t)(sizeof(part) - 1));
    FAIL_IF(SMTPParserFileState(smtp_state, 0) != FILE_STATE_OPENED);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, rejected, sizeof(rejected) - 1);
    FAIL_IF(r != 0);

    /* the rejection ends the transaction, and with it the message: the file it
     * opened is closed, but not as a complete one */
    FAIL_IF(!SMTPParserRequestIsComplete(smtp_state, 0));

    FAIL_IF(SMTPParserFileState(smtp_state, 0) != FILE_STATE_TRUNCATED);

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    FAIL_IF(smtp_state->tx_cnt != 1);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that a BDAT on the transaction of a DATA the server rejected is still inspected.
 *       The rejection has to drop the state the command set up: a tx left marked as carrying a
 *       DATA message takes the chunk for the tail of a message that will never arrive, and the
 *       MIME parser is never handed a byte of it.
 */
static int SMTPParserTest28(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();
    smtp_config.decode_mime = true;

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    static uint8_t rejected[] = "501 5.5.2 Syntax error in parameters\r\n";
    static uint8_t data[] = "DATA syntax error\r\n";
    static uint8_t bdat[] = "BDAT 246 LAST\r\n";
    static uint8_t msg[] = "From: alice@example.com\r\n"
                           "To: bob@example.com\r\n"
                           "MIME-Version: 1.0\r\n"
                           "Content-Type: multipart/mixed; boundary=\"ZZ\"\r\n"
                           "\r\n"
                           "--ZZ\r\n"
                           "Content-Type: application/octet-stream; name=\"att.bin\"\r\n"
                           "Content-Transfer-Encoding: base64\r\n"
                           "\r\n"
                           "TVIxNzQgdjYgZmlsZSBkYXRh\r\n"
                           "--ZZ--\r\n";

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, data, sizeof(data) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, rejected, sizeof(rejected) - 1);
    FAIL_IF(r != 0);

    /* the command is refused, and the transaction is still open: it carries no message */
    FAIL_IF(SMTPParserEventCount(smtp_state, 0, SMTP_DECODER_EVENT_DATA_COMMAND_REJECTED) != 1);

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_UNPARSABLE_CONTENT));

    FAIL_IF(smtp_state->tx_cnt != 1);

    SMTPTransaction *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_SMTP, smtp_state, 0);
    FAIL_IF_NULL(tx);

    FAIL_IF(tx->files_ts.head != NULL);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat, sizeof(bdat) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, msg, sizeof(msg) - 1);
    FAIL_IF(r != 0);

    /* the chunk is the message of this transaction, so it is parsed as one: the attachment is
     * extracted and closed complete, not left invisible */
    FAIL_IF(SMTPParserFileState(smtp_state, 0) != FILE_STATE_CLOSED);

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    FAIL_IF(!SMTPParserRequestIsComplete(smtp_state, 0));

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER | STREAM_EOF, NULL, 0);
    FAIL_IF(r != 0);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that a DATA refused for its parameters can be retried on the same transaction:
 *       the rejection has to release the parser the first command allocated, or the retry is
 *       reported as unparsable content and its message is never decoded.
 */
static int SMTPParserTest29(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();
    smtp_config.decode_mime = true;

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    static uint8_t rejected[] = "501 5.5.2 Syntax error in parameters\r\n";
    static uint8_t data[] = "DATA syntax error\r\n";
    static uint8_t data2[] = "DATA\r\n";
    static uint8_t go[] = "354 go ahead\r\n";
    static uint8_t msg[] = "From: alice@example.com\r\n"
                           "To: bob@example.com\r\n"
                           "MIME-Version: 1.0\r\n"
                           "Content-Type: multipart/mixed; boundary=\"ZZ\"\r\n"
                           "\r\n"
                           "--ZZ\r\n"
                           "Content-Type: application/octet-stream; name=\"att.bin\"\r\n"
                           "Content-Transfer-Encoding: base64\r\n"
                           "\r\n"
                           "TVIxNzQgdjYgZmlsZSBkYXRh\r\n"
                           "--ZZ--\r\n"
                           ".\r\n";

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, data, sizeof(data) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, rejected, sizeof(rejected) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserEventCount(smtp_state, 0, SMTP_DECODER_EVENT_DATA_COMMAND_REJECTED) != 1);

    /* the client corrects its parameters and retries DATA on the same transaction, which the
     * server accepts: two DATA commands with no reply in between are the anomaly, a retry after
     * a rejection is not */
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, data2, sizeof(data2) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_UNPARSABLE_CONTENT));

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, go, sizeof(go) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, msg, sizeof(msg) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_UNPARSABLE_CONTENT));

    FAIL_IF(SMTPParserFileState(smtp_state, 0) != FILE_STATE_CLOSED);

    FAIL_IF(!SMTPParserRequestIsComplete(smtp_state, 0));

    FAIL_IF(smtp_state->tx_cnt != 1);

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER | STREAM_EOF, NULL, 0);
    FAIL_IF(r != 0);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that the store flags of the flow reach the FileCloseFile that ends a BDAT
 *       message. Those flags live above bit 8 (FILE_NOSTORE is bit 9), so a narrow local to
 *       hold them passes a truncated set to the file API: the close then handles a file the
 *       flow asked not to store as one that carries no such request.
 */
static int SMTPParserTest39(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();
    smtp_config.decode_mime = true;

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    static uint8_t bdat[] = "BDAT 212\r\n";
    static uint8_t part[] = "From: alice@example.com\r\n"
                            "To: bob@example.com\r\n"
                            "MIME-Version: 1.0\r\n"
                            "Content-Type: multipart/mixed; boundary=\"ZZ\"\r\n"
                            "\r\n"
                            "--ZZ\r\n"
                            "Content-Type: application/octet-stream; name=\"att.bin\"\r\n"
                            "Content-Transfer-Encoding: base64\r\n"
                            "\r\n";
    static uint8_t rejected[] = "552 5.3.4 Message size exceeds limit\r\n";

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat, sizeof(bdat) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, part, sizeof(part) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserFileState(smtp_state, 0) != FILE_STATE_OPENED);
    /* the file was opened while detect had not said anything about storing it */
    FAIL_IF((SMTPParserFileFlags(smtp_state, 0) & FILE_NOSTORE) != 0);

    /* what detect does for a flow whose rule group holds no filestore keyword */
    f.file_flags = FLOWFILE_NO_STORE_TS;

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, rejected, sizeof(rejected) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserFileState(smtp_state, 0) != FILE_STATE_TRUNCATED);

    FAIL_IF((SMTPParserFileFlags(smtp_state, 0) & FILE_NOSTORE) == 0);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test the same for the close of a DATA message the server rejected while its
 *       octets were still on the wire: a pipelining client starts the message before the
 *       reply lands, so the rejection does find an open file, and that file has to be
 *       closed with the flags the flow carries by then.
 */
static int SMTPParserTest40(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();
    smtp_config.decode_mime = true;

    static uint8_t welcome[] = "220 mail.example.com ESMTP\r\n";
    static uint8_t ehlo[] = "EHLO client.example.com\r\n";
    static uint8_t caps[] = "250-mail.example.com\r\n250-PIPELINING\r\n250 SIZE\r\n";
    static uint8_t mail[] = "MAIL FROM:<alice@example.com>\r\n";
    static uint8_t rcpt[] = "RCPT TO:<bob@example.com>\r\n";
    static uint8_t data[] = "DATA\r\n";
    static uint8_t part[] = "From: alice@example.com\r\n"
                            "To: bob@example.com\r\n"
                            "MIME-Version: 1.0\r\n"
                            "Content-Type: multipart/mixed; boundary=\"ZZ\"\r\n"
                            "\r\n"
                            "--ZZ\r\n"
                            "Content-Type: application/octet-stream; name=\"att.bin\"\r\n"
                            "Content-Transfer-Encoding: base64\r\n"
                            "\r\n";
    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    static uint8_t rejected[] = "552 5.3.4 Message size exceeds limit\r\n";

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, welcome, sizeof(welcome) - 1);
    FAIL_IF(r != 0);
    smtp_state = f.alstate;
    FAIL_IF_NULL(smtp_state);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, ehlo, sizeof(ehlo) - 1);
    FAIL_IF(r != 0);
    /* the server pipelines, so the client sends its message before the reply to DATA */
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, caps, sizeof(caps) - 1);
    FAIL_IF(r != 0);
    FAIL_IF((smtp_state->parser_state & SMTP_PARSER_STATE_PIPELINING_SERVER) == 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, mail, sizeof(mail) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, rcpt, sizeof(rcpt) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, data, sizeof(data) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, part, sizeof(part) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserFileState(smtp_state, 0) != FILE_STATE_OPENED);
    FAIL_IF((SMTPParserFileFlags(smtp_state, 0) & FILE_NOSTORE) != 0);

    f.file_flags = FLOWFILE_NO_STORE_TS;

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, rejected, sizeof(rejected) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserEventCount(smtp_state, 0, SMTP_DECODER_EVENT_DATA_COMMAND_REJECTED) != 1);

    FAIL_IF(SMTPParserFileState(smtp_state, 0) != FILE_STATE_TRUNCATED);

    FAIL_IF((SMTPParserFileFlags(smtp_state, 0) & FILE_NOSTORE) == 0);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that a BDAT which is both malformed and declares a chunk above
 *       max-bdat-chunk-len is reported as the syntax error it is, and that the transaction
 *       keeps its inspection. The command is rejected, so no chunk follows it: there is
 *       nothing to skip and nothing to latch. Latching it made every later BDAT message on
 *       the same transaction go uninspected, because no new transaction starts here.
 */
static int SMTPParserTest41(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();
    smtp_config.decode_mime = true;

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    static uint8_t rejected[] = "500 5.5.2 Syntax error in command argument\r\n";
    static uint8_t bad[] = "BDAT 2000000000x\r\n";
    static uint8_t msg[] = "From: alice@example.com\r\n"
                           "To: bob@example.com\r\n"
                           "MIME-Version: 1.0\r\n"
                           "Content-Type: multipart/mixed; boundary=\"ZZ\"\r\n"
                           "\r\n"
                           "--ZZ\r\n"
                           "Content-Type: application/octet-stream; name=\"att.bin\"\r\n"
                           "Content-Transfer-Encoding: base64\r\n"
                           "\r\n"
                           "TVIxNzQgdjYgZmlsZSBkYXRh\r\n"
                           "--ZZ--\r\n";

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    smtp_config.max_bdat_chunk_len = 100;
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bad, sizeof(bad) - 1);
    smtp_config.max_bdat_chunk_len = SMTP_DEFAULT_MAX_BDAT_CHUNK_LEN;
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, rejected, sizeof(rejected) - 1);
    FAIL_IF(r != 0);

    /* the syntax error is the event to report, not the length of a chunk that will
     * never be sent */
    FAIL_IF(SMTPParserEventCount(smtp_state, 0, SMTP_DECODER_EVENT_INVALID_BDAT) != 1);

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_MAX_CHUNK_LEN_EXCEEDED));

    SMTPTransaction *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_SMTP, smtp_state, 0);
    FAIL_IF_NULL(tx);

    FAIL_IF(tx->bdat_oversize);

    /* the command is refused without ending the transaction, and the client then sends
     * its message correctly: still the same transaction, so a flag left over from the
     * refused command would hide this one */
    char bdat[64];
    SMTPParserBdatCommand(bdat, sizeof(bdat), sizeof(msg) - 1, true);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, (const uint8_t *)bdat, strlen(bdat));
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, msg, sizeof(msg) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserFileState(smtp_state, 0) != FILE_STATE_CLOSED);

    FAIL_IF(!SMTPParserRequestIsComplete(smtp_state, 0));

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    FAIL_IF(smtp_state->tx_cnt != 1);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that the decision to skip a chunk ends with the message it was made for. The
 *       octets of a chunk above max-bdat-chunk-len are counted and skipped, and the file of
 *       that message closes as truncated, but the flag itself is a property of the message:
 *       like the line scratch, it may not be inherited by whatever comes next on this
 *       transaction.
 */
static int SMTPParserTest42(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();
    smtp_config.decode_mime = true;

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    uint8_t skipped[212];
    memset(skipped, 'A', sizeof(skipped));

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    char bdat[64];
    SMTPParserBdatCommand(bdat, sizeof(bdat), sizeof(skipped), true);
    smtp_config.max_bdat_chunk_len = 100;
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, (const uint8_t *)bdat, strlen(bdat));
    FAIL_IF(r != 0);

    /* the declaration is over the limit, so the chunk is skipped and reported */
    FAIL_IF(SMTPParserEventCount(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_MAX_CHUNK_LEN_EXCEEDED) !=
            1);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, skipped, sizeof(skipped));
    smtp_config.max_bdat_chunk_len = SMTP_DEFAULT_MAX_BDAT_CHUNK_LEN;
    FAIL_IF(r != 0);

    FAIL_IF(!SMTPParserRequestIsComplete(smtp_state, 0));

    SMTPTransaction *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_SMTP, smtp_state, 0);
    FAIL_IF_NULL(tx);

    FAIL_IF(tx->bdat_oversize);

    FAIL_IF(smtp_state->tx_cnt != 1);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that a flow scoped filestore applies to a file extracted from BDAT octets, as
 *       it does on the DATA path. The hit is recorded in the state and in the flow, and a
 *       file that is already open only learns about it through the transaction, which the
 *       parser has to refresh. Without that the BDAT files are stored as the extractor saw
 *       fit and the DATA files as the user asked.
 */
static int SMTPParserTest43(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();
    smtp_config.decode_mime = true;

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    static uint8_t head[] = "From: alice@example.com\r\n"
                            "To: bob@example.com\r\n"
                            "MIME-Version: 1.0\r\n"
                            "Content-Type: multipart/mixed; boundary=\"ZZ\"\r\n"
                            "\r\n"
                            "--ZZ\r\n"
                            "Content-Type: application/octet-stream; name=\"att.bin\"\r\n"
                            "Content-Transfer-Encoding: base64\r\n"
                            "\r\n"
                            "TVIxNzQgdjYgZmlsZSBkYXRhIG9uZQ\r\n";
    static uint8_t tail[] = "TVIxNzQgdjYgZmlsZSBkYXRhIHR3bw\r\n--ZZ--\r\n";

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    char bdat[64];
    SMTPParserBdatCommand(bdat, sizeof(bdat), sizeof(head) - 1, false);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, (const uint8_t *)bdat, strlen(bdat));
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, head, sizeof(head) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserFileState(smtp_state, 0) != FILE_STATE_OPENED);

    SMTPTransaction *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_SMTP, smtp_state, 0);
    FAIL_IF_NULL(tx);

    FAIL_IF((tx->tx_data.file_flags & FLOWFILE_STORE_TS) != 0);

    /* what a filestore:both,flow hit leaves behind: the flow and the state carry the
     * request, the open file does not know it yet */
    f.file_flags |= FLOWFILE_STORE_TS;
    smtp_state->state_data.file_flags |= FLOWFILE_STORE_TS;

    SMTPParserBdatCommand(bdat, sizeof(bdat), sizeof(tail) - 1, true);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, (const uint8_t *)bdat, strlen(bdat));
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, tail, sizeof(tail) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserFileState(smtp_state, 0) != FILE_STATE_CLOSED);

    /* the parser has to have passed the state flags on to the transaction, which is how
     * the filedata logger reaches the files of a transaction that were open already */
    FAIL_IF((tx->tx_data.file_flags & FLOWFILE_STORE_TS) == 0);

    FileApplyTxFlags(&tx->tx_data, STREAM_TOSERVER, tx->files_ts.head);

    FAIL_IF((tx->files_ts.head->flags & FILE_STORE) == 0);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test a BDAT chunk whose attachment body is one long run with no LF anywhere in it,
 *       handed to the parser as one slice whose last octet is not an LF either. The run is
 *       then handed to the MIME parser in SMTP_LINE_BUFFER_LIMIT pieces, and every piece
 *       needs the LF that ends it: the search has to pick up where the previous piece left
 *       off rather than look over the same octets again. The documented behaviour is what is
 *       asserted here, since body lines are not capped: nothing may be reported as a
 *       truncated line, and the base64 below has to decode to exactly three quarters of the
 *       run, which no octet lost or counted twice can survive.
 */
static int SMTPParserTest44(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();
    smtp_config.decode_mime = true;

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    static const char head[] = "From: alice@example.com\r\n"
                               "MIME-Version: 1.0\r\n"
                               "Content-Type: application/octet-stream; name=\"att.bin\"\r\n"
                               "Content-Transfer-Encoding: base64\r\n"
                               "\r\n";
    /* 32 pieces worth of base64, not one LF in it, and no line end to stop at either:
     * the LF that closes the run is the first octet of the following slice */
    const size_t run = 32 * SMTP_LINE_BUFFER_LIMIT;
    uint8_t *body = SCCalloc(1, sizeof(head) - 1 + run);
    FAIL_IF_NULL(body);
    memcpy(body, head, sizeof(head) - 1);
    memset(body + sizeof(head) - 1, 'A', run);

    char bdat[64];
    SMTPParserBdatCommand(bdat, sizeof(bdat), sizeof(head) - 1 + run + 2, true);

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, (const uint8_t *)bdat, strlen(bdat));
    FAIL_IF(r != 0);

    /* the whole run arrives as one slice, and it does not end on a line boundary */
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, body, sizeof(head) - 1 + run);
    SCFree(body);
    FAIL_IF(r != 0);

    static uint8_t tail[] = "\r\n";
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, tail, sizeof(tail) - 1);
    FAIL_IF(r != 0);

    /* a body line is not capped, so nothing here may be dropped as a truncated line */
    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_TRUNCATED_LINE));

    FAIL_IF(SMTPParserFileState(smtp_state, 0) != FILE_STATE_CLOSED);

    SMTPTransaction *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_SMTP, smtp_state, 0);
    FAIL_IF_NULL(tx);
    FAIL_IF_NULL(tx->files_ts.head);

    FAIL_IF(FileTrackedSize(tx->files_ts.head) != run / 4 * 3);

    FAIL_IF(!SMTPParserRequestIsComplete(smtp_state, 0));

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that the chunks of a message split around a state-neutral command
 *       are still one message: RFC 5321 4.1.1.1 allows NOOP at any time, so it
 *       may neither end the message nor move its MIME parser to a new one.
 */
static int SMTPParserTest47(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();
    smtp_config.decode_mime = true;

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t head[] = "From: alice@example.com\r\n"
                            "To: bob@example.com\r\n"
                            "MIME-Version: 1.0\r\n"
                            "Content-Type: multipart/mixed; boundary=\"ZZ\"\r\n"
                            "\r\n"
                            "--ZZ\r\n"
                            "Content-Type: application/octet-stream; name=\"att.bin\"\r\n"
                            "Content-Transfer-Encoding: base64\r\n"
                            "\r\n";
    static uint8_t body[] = "TVIxNzQgdjYgZmlsZSBkYXRh\r\n"
                            "--ZZ--\r\n";
    static uint8_t noop[] = "NOOP\r\n";
    char bdat[64];

    SMTPParserBdatCommand(bdat, sizeof(bdat), sizeof(head) - 1, false);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, (const uint8_t *)bdat, strlen(bdat));
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, head, sizeof(head) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, noop, sizeof(noop) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(!smtp_state->bdat_message_open);
    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    SMTPParserBdatCommand(bdat, sizeof(bdat), sizeof(body) - 1, true);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, (const uint8_t *)bdat, strlen(bdat));
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, body, sizeof(body) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(smtp_state->bdat_message_open);
    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));
    FAIL_IF(smtp_state->tx_cnt != 1);
    FAIL_IF(!SMTPParserRequestIsComplete(smtp_state, 0));

    /* one attachment, in one piece, from octets that arrived on both sides of the NOOP */
    FAIL_IF(SMTPParserFileState(smtp_state, 0) != FILE_STATE_CLOSED);
    FAIL_IF(SMTPParserFileSize(smtp_state, 0) != 18);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that an interrupting command the server rejects leaves a delivered
 *       chunked message open: a later "BDAT <n> LAST" still completes it as one
 *       message on one transaction. The verdict waits for the reply, so a
 *       rejected command cannot truncate the message.
 */
static int SMTPParserTest48(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    static uint8_t bdat[] = "BDAT 20\r\n";
    static uint8_t chunk[] = "01234567890123456789";
    static uint8_t rsetx[] = "RSET x\r\n";
    static uint8_t rejected[] = "500 5.5.2 Error: command unrecognized\r\n";
    static uint8_t bdat_last[] = "BDAT 3 LAST\r\n";
    static uint8_t chunk2[] = "abc";

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat, sizeof(bdat) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, chunk, sizeof(chunk) - 1);
    FAIL_IF(r != 0);

    /* a malformed RSET: the server rejects it, the message must survive */
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, rsetx, sizeof(rsetx) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, rejected, sizeof(rejected) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(!smtp_state->bdat_message_open);
    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    /* the sender completes the message with a LAST chunk */
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat_last, sizeof(bdat_last) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, chunk2, sizeof(chunk2) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));
    FAIL_IF(smtp_state->tx_cnt != 1);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER | STREAM_EOF, NULL, 0);
    FAIL_IF(r != 0);

    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_INCOMPLETE_CHUNK));

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

/**
 * \test Test that an interrupting command with no reply branch of its own (a
 *       mid-session HELO) still ends an abandoned chunked message through the
 *       verdict, without leaving the transaction hanging request-complete only.
 */
static int SMTPParserTest49(void)
{
    Flow f;
    TcpSession ssn;
    SMTPState *smtp_state = NULL;
    int r = 0;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.alproto = ALPROTO_SMTP;

    StreamTcpInitConfig(true);
    SMTPTestInitConfig();

    FAIL_IF_NOT(SMTPParserBdatSetup(&f, &smtp_state, alp_tctx));

    static uint8_t ok[] = "250 2.1.0 Ok\r\n";
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    static uint8_t bdat[] = "BDAT 20\r\n";
    static uint8_t chunk[] = "01234567890123456789";
    static uint8_t helo[] = "HELO example.com\r\n";

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, bdat, sizeof(bdat) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, chunk, sizeof(chunk) - 1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOSERVER, helo, sizeof(helo) - 1);
    FAIL_IF(r != 0);

    /* the verdict is still waiting for the HELO reply, not the earlier BDAT reply */
    FAIL_IF(!smtp_state->bdat_message_open);
    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);
    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_SMTP, STREAM_TOCLIENT, ok, sizeof(ok) - 1);
    FAIL_IF(r != 0);

    /* the accepted HELO drops the message without a missing-LAST report */
    FAIL_IF(SMTPParserHasEvent(smtp_state, 0, SMTP_DECODER_EVENT_BDAT_LAST_MISSING));
    FAIL_IF(smtp_state->bdat_message_open);
    FAIL_IF(smtp_state->tx_cnt != 1);

    FLOW_DESTROY(&f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
    PASS;
}

#endif /* UNITTESTS */

void SMTPParserRegisterTests(void)
{
#ifdef UNITTESTS
    UtRegisterTest("SMTPParserTest01", SMTPParserTest01);
    UtRegisterTest("SMTPParserTest02", SMTPParserTest02);
    UtRegisterTest("SMTPParserTest03", SMTPParserTest03);
    UtRegisterTest("SMTPParserTest04", SMTPParserTest04);
    UtRegisterTest("SMTPParserTest05", SMTPParserTest05);
    UtRegisterTest("SMTPParserTest06", SMTPParserTest06);
    UtRegisterTest("SMTPParserTest12", SMTPParserTest12);
    UtRegisterTest("SMTPParserTest13", SMTPParserTest13);
    UtRegisterTest("SMTPParserTest14", SMTPParserTest14);
    UtRegisterTest("SMTPParserTest15", SMTPParserTest15);
    UtRegisterTest("SMTPParserTest16", SMTPParserTest16);
    UtRegisterTest("SMTPParserTest17", SMTPParserTest17);
    UtRegisterTest("SMTPParserTest18", SMTPParserTest18);
    UtRegisterTest("SMTPParserTest19", SMTPParserTest19);
    UtRegisterTest("SMTPParserTest20", SMTPParserTest20);
    UtRegisterTest("SMTPParserTest21", SMTPParserTest21);
    UtRegisterTest("SMTPParserTest22", SMTPParserTest22);
    UtRegisterTest("SMTPParserTest23", SMTPParserTest23);
    UtRegisterTest("SMTPParserTest24", SMTPParserTest24);
    UtRegisterTest("SMTPParserTest45", SMTPParserTest45);
    UtRegisterTest("SMTPParserTest46", SMTPParserTest46);
    UtRegisterTest("SMTPParserTest25", SMTPParserTest25);
    UtRegisterTest("SMTPParserTest26", SMTPParserTest26);
    UtRegisterTest("SMTPParserTest27", SMTPParserTest27);
    UtRegisterTest("SMTPParserTest28", SMTPParserTest28);
    UtRegisterTest("SMTPParserTest29", SMTPParserTest29);
    UtRegisterTest("SMTPParserTest39", SMTPParserTest39);
    UtRegisterTest("SMTPParserTest40", SMTPParserTest40);
    UtRegisterTest("SMTPParserTest41", SMTPParserTest41);
    UtRegisterTest("SMTPParserTest42", SMTPParserTest42);
    UtRegisterTest("SMTPParserTest43", SMTPParserTest43);
    UtRegisterTest("SMTPParserTest44", SMTPParserTest44);
    UtRegisterTest("SMTPParserTest47", SMTPParserTest47);
    UtRegisterTest("SMTPParserTest48", SMTPParserTest48);
    UtRegisterTest("SMTPParserTest49", SMTPParserTest49);
#endif /* UNITTESTS */
}
