/* Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "apr.h"
#include "apr_lib.h"
#include "apr_strings.h"

#define APR_WANT_STRFUNC
#include "apr_want.h"

#include "ap_config.h"
#include "httpd.h"
#include "ap_header_validate.h"

/* The 256 entry test_char_table gives O(1) character classification
 * for every byte of a header field, keeping the scan cost linear in the
 * field length with no per-byte function call.
 */
#include "test_char.h"

static APR_INLINE int value_byte_allowed(unsigned char c)
{
    /* RFC 7230 section 3.2: VCHAR, obs-text, SP and HT; every other C0
     * control character, including CR and LF, is flagged by T_HTTP_CTRLS.
     */
    return !TEST_CHAR(c, T_HTTP_CTRLS);
}

AP_DECLARE(ap_header_validity_e) ap_header_validate_name(const char *name,
                                                         int strict,
                                                         apr_size_t max_len,
                                                         apr_size_t *offset)
{
    const char *end;
    apr_size_t len;

    if (name[0] == '\0') {
        if (offset) {
            *offset = 0;
        }
        return AP_HDR_INVALID_NAME;
    }

    if (strict) {
        end = ap_scan_http_token(name);
    }
    else {
        end = ap_scan_vchar_obstext(name);
    }
    if (*end) {
        if (offset) {
            *offset = (apr_size_t)(end - name);
        }
        return AP_HDR_INVALID_NAME;
    }

    len = (apr_size_t)(end - name);
    if (max_len != AP_HDR_NO_LIMIT && len > max_len) {
        if (offset) {
            *offset = len;
        }
        return AP_HDR_TOO_LONG;
    }

    return AP_HDR_VALID;
}

AP_DECLARE(ap_header_validity_e) ap_header_validate_value(apr_pool_t *pool,
                                                          const char *value,
                                                          apr_size_t max_len,
                                                          const char **newval,
                                                          apr_size_t *offset)
{
    const char *pos = value;
    const char *end;
    char *dst = NULL;
    apr_size_t raw_len;
    apr_size_t out_len = 0;

    raw_len = strlen(value);

    while (*pos) {
        end = pos;
        while (value_byte_allowed((unsigned char)*end)) {
            ++end;
        }

        if (*end == '\0') {
            if (dst) {
                memcpy(dst, pos, (size_t)(end - pos));
                dst += end - pos;
                out_len += (apr_size_t)(end - pos);
            }
            break;
        }

        /* The only tolerated control sequence is an obs-fold, CRLF
         * followed by SP or HT (RFC 7230 section 3.2.4); bare CR, bare
         * LF and any other control byte split the response and fail.
         */
        if (end[0] != CR || end[1] != LF ||
            (end[2] != ' ' && end[2] != '\t')) {
            if (offset) {
                *offset = (apr_size_t)(end - value);
            }
            return AP_HDR_INVALID_VALUE;
        }

        if (!dst) {
            dst = apr_palloc(pool, raw_len + 1);
            *newval = dst;
        }
        memcpy(dst, pos, (size_t)(end - pos));
        dst += end - pos;
        out_len += (apr_size_t)(end - pos);

        /* Replace the fold, including the CRLF and all folding
         * whitespace, with a single space.
         */
        end += 3;
        while (*end == ' ' || *end == '\t') {
            ++end;
        }
        *dst++ = ' ';
        ++out_len;
        pos = end;
    }

    if (dst) {
        *dst = '\0';
        if (max_len != AP_HDR_NO_LIMIT && out_len > max_len) {
            if (offset) {
                *offset = out_len;
            }
            return AP_HDR_TOO_LONG;
        }
        return AP_HDR_NORMALIZED;
    }

    /* No folding occurred, so raw and wire lengths are identical. */
    if (max_len != AP_HDR_NO_LIMIT && raw_len > max_len) {
        if (offset) {
            *offset = raw_len;
        }
        return AP_HDR_TOO_LONG;
    }

    return AP_HDR_VALID;
}

AP_DECLARE(ap_header_validity_e) ap_header_validate_field(apr_pool_t *pool,
                                                          const char *name,
                                                          const char *value,
                                                          int strict,
                                                          apr_size_t max_name_len,
                                                          apr_size_t max_value_len,
                                                          const char **newval,
                                                          apr_size_t *offset)
{
    ap_header_validity_e verdict;

    verdict = ap_header_validate_name(name, strict, max_name_len, offset);
    if (verdict != AP_HDR_VALID) {
        return verdict;
    }

    return ap_header_validate_value(pool, value, max_value_len, newval,
                                    offset);
}
