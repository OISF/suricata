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

#ifndef SURICATA_APP_LAYER_SMTP_H
#define SURICATA_APP_LAYER_SMTP_H

#include "rust.h"
#include "app-layer-parser.h"
#include "util-streaming-buffer.h"

/* Limit till the data would be buffered in current line */
#define SMTP_LINE_BUFFER_LIMIT 4096

enum {
    SMTP_DECODER_EVENT_INVALID_REPLY,
    SMTP_DECODER_EVENT_UNABLE_TO_MATCH_REPLY_WITH_REQUEST,
    SMTP_DECODER_EVENT_MAX_COMMAND_LINE_LEN_EXCEEDED,
    SMTP_DECODER_EVENT_MAX_REPLY_LINE_LEN_EXCEEDED,
    SMTP_DECODER_EVENT_INVALID_PIPELINED_SEQUENCE,
    SMTP_DECODER_EVENT_BDAT_CHUNK_LEN_EXCEEDED,
    SMTP_DECODER_EVENT_INVALID_BDAT,
    SMTP_DECODER_EVENT_NO_SERVER_WELCOME_MESSAGE,
    SMTP_DECODER_EVENT_TLS_REJECTED,
    SMTP_DECODER_EVENT_DATA_COMMAND_REJECTED,
    SMTP_DECODER_EVENT_FAILED_PROTOCOL_CHANGE,

    /* MIME Events */
    SMTP_DECODER_EVENT_MIME_PARSE_FAILED,
    SMTP_DECODER_EVENT_MIME_MALFORMED_MSG,
    SMTP_DECODER_EVENT_MIME_INVALID_BASE64,
    SMTP_DECODER_EVENT_MIME_INVALID_QP,
    SMTP_DECODER_EVENT_MIME_LONG_LINE,
    SMTP_DECODER_EVENT_MIME_LONG_ENC_LINE,
    SMTP_DECODER_EVENT_MIME_LONG_HEADER_NAME,
    SMTP_DECODER_EVENT_MIME_LONG_HEADER_VALUE,
    SMTP_DECODER_EVENT_MIME_BOUNDARY_TOO_LONG,
    SMTP_DECODER_EVENT_MIME_LONG_FILENAME,

    /* Invalid behavior or content */
    SMTP_DECODER_EVENT_DUPLICATE_FIELDS,
    SMTP_DECODER_EVENT_UNPARSABLE_CONTENT,
    /* For line >= 4KB */
    SMTP_DECODER_EVENT_TRUNCATED_LINE,
    SMTP_DECODER_EVENT_MAX_RCPT_SIZE_EXCEEDED,
    SMTP_DECODER_EVENT_TOO_MANY_RECIPIENTS,

    /* MIME storage limits */
    SMTP_DECODER_EVENT_MIME_MAX_HEADERS,
    SMTP_DECODER_EVENT_MIME_MAX_URLS,
    SMTP_DECODER_EVENT_MIME_MAX_BOUNDARIES,
    SMTP_DECODER_EVENT_MIME_MAX_ATTACHMENTS,
    SMTP_DECODER_EVENT_MIME_TRUNCATED_HEADER_VALUE,

    SMTP_DECODER_EVENT_BDAT_LAST_MISSING,
    SMTP_DECODER_EVENT_BDAT_INCOMPLETE_CHUNK,
    SMTP_DECODER_EVENT_BDAT_MAX_CHUNK_LEN_EXCEEDED,
};

typedef struct SMTPString_ {
    uint8_t *str;
    uint16_t len;

    TAILQ_ENTRY(SMTPString_) next;
} SMTPString;

enum SMTPRequestProgress {
    SMTP_REQUEST_STARTED = 0,
    SMTP_REQUEST_DATA = 1,
    SMTP_REQUEST_COMPLETE = 2,
};

enum SMTPResponseProgress {
    SMTP_RESPONSE_STARTED = 0,
    SMTP_RESPONSE_DATA = 1,
    SMTP_RESPONSE_COMPLETE = 2,
};

typedef struct SMTPTransaction_ {
    /** id of this tx, starting at 0 */
    uint64_t tx_id;

    /** command queue slot that created this transaction */
    uint16_t creation_cmd_idx;

    AppLayerTxData tx_data;

    /** to-server firewall progress state. */
    uint8_t progress_ts;
    /** to-client firewall progress state. */
    uint8_t progress_tc;
    /** the tx has seen a DATA command */
    // another DATA command within the same context
    // will trigger an app-layer event.
    bool is_data;
    /** a recipient did not fit max-rcpt-size or max-rcpt; later ones are not stored */
    bool rcpt_to_limit_reached;
    /** the mime decoding parser state */
    MimeStateSMTP *mime_state;
    /** the mime parser belongs to a BDAT message, not to a DATA one */
    bool bdat_mime;
    /** BDAT body line under assembly: chunk octets are not line delimited, so a MIME
     *  line can straddle a chunk or segment edge. Owned by the tx. */
    uint8_t *bdat_line;
    uint32_t bdat_line_len;
    bool bdat_discard; /* rest of a line past SMTP_LINE_BUFFER_LIMIT, dropped to its LF */
    /** whether the MIME parser has already seen a fragment of this logical line */
    bool mime_line_continued;
    /** a chunk of the current message declared more octets than max-bdat-chunk-len: its
     *  octets are counted and skipped as data, but never MIME parsed nor file extracted.
     *  Set for a command that parses, and ends with the message it was declared in. */
    bool bdat_oversize;

    /* MAIL FROM parameters */
    uint8_t *mail_from;
    uint16_t mail_from_len;

    TAILQ_HEAD(, SMTPString_) rcpt_to_list;  /**< rcpt to string list */

    FileContainer files_ts;

    TAILQ_ENTRY(SMTPTransaction_) next;
} SMTPTransaction;

/**
 * \brief Structure for containing configuration options
 *
 */

typedef struct SMTPConfig {

    bool decode_mime;
    uint32_t content_limit;
    uint32_t content_inspect_min_size;
    uint32_t content_inspect_window;
    uint64_t max_tx;
    /** limit on the memory used by recipients of a flow's live transactions, 0 for no limit */
    uint32_t max_rcpt_size;
    /** 0 means no limit on the octet count a BDAT command may declare */
    uint32_t max_bdat_chunk_len;

    bool raw_extraction;
    /** limit on the number of recipients of a flow's live transactions, 0 for no limit */
    uint16_t max_rcpt;

    StreamingBufferConfig sbcfg;
} SMTPConfig;

typedef struct SMTPState_ {
    AppLayerStateData state_data;
    SMTPTransaction *curr_tx;
    TAILQ_HEAD(, SMTPTransaction_) tx_list;  /**< transaction list */
    uint64_t nb_live_tx;
    uint64_t tx_cnt;
    uint64_t toserver_data_count;
    uint64_t toserver_last_data_stamp;

    /* If rest of the bytes should be discarded in case of long line w/o LF */
    bool discard_till_lf_ts;
    bool discard_till_lf_tc;

    /** var to indicate parser state */
    uint8_t parser_state;
    /** current command in progress */
    uint8_t current_command;
    /** bdat chunk len */
    uint32_t bdat_chunk_len;
    /** bdat chunk idx */
    uint32_t bdat_chunk_idx;
    /** memory used by the recipients of all live transactions */
    uint32_t rcpt_to_size;
    /** a chunked message is waiting for the "BDAT <n> LAST" that ends it. Not
     * derived from current_command: a command that changes no mail transaction
     * state (NOOP, VRFY, EXPN, HELP) overwrites that while leaving the message. */
    bool bdat_message_open;
    /** whether any chunk octet has arrived for the current message */
    bool bdat_message_has_octets;
    /** a command that drops the message (RSET, QUIT, HELO, EHLO) arrived after
     * a fully delivered chunk: the server's reply to that command decides. The
     * command ends the message once accepted; a rejected one leaves the
     * transaction and the message intact, and a later "BDAT <n> LAST" can
     * still complete it. */
    bool bdat_verdict_pending;
    /** queued command slot whose reply owns the pending verdict */
    uint16_t bdat_verdict_cmd_idx;
    /** transaction that owns the chunked message being decided */
    uint64_t bdat_verdict_message_tx_id;
    /** first new transaction created while that verdict is pending, if any */
    uint64_t bdat_verdict_new_tx_id;
    /** whether the pending command drops the message when accepted */
    bool bdat_verdict_drop;
    /** reset kind of the pending command: 1 = bare RSET, 2 = HELO/EHLO */
    uint8_t bdat_verdict_reset_kind;
    /** whether a MAIL FROM is among the commands waiting for the verdict */
    bool bdat_verdict_mail_from;

    /* the request commands are store here and the reply handler uses these
     * stored command in the buffer to match the reply(ies) with the command */
    /** the command buffer */
    uint8_t *cmds;
    /** tx id for each stored command */
    uint64_t *cmds_tx_ids;
    /** whether each stored command is a bare reset that can take over a verdict */
    uint8_t *cmds_takeover;
    /** the buffer length */
    uint16_t cmds_buffer_len;
    /** no of commands stored in the above buffer */
    uint16_t cmds_cnt;
    /** index of the command in the buffer, currently in inspection by reply
     *  handler */
    uint16_t cmds_idx;

    /* HELO of HELO message content */
    uint16_t helo_len;
    uint8_t *helo;

    /* SMTP Mime decoding and file extraction */
    /** the list of files sent to the server */
    uint32_t file_track_id;
    /** number of recipients of all live transactions */
    uint32_t rcpt_to_cnt;
} SMTPState;

/* Create SMTP config structure */
extern SMTPConfig smtp_config;

void *SMTPStateAlloc(void *orig_state, AppProto proto_orig);
void RegisterSMTPParsers(void);
void SMTPParserCleanup(void);
void SMTPParserRegisterTests(void);

#endif /* SURICATA_APP_LAYER_SMTP_H */
