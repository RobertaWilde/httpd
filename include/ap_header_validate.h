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

/**
 * @file ap_header_validate.h
 * @brief HTTP response header field validation
 *
 * @defgroup AP_HEADER_VALIDATE HTTP header field validation
 * @ingroup  APACHE_CORE
 * @{
 */

#ifndef AP_HEADER_VALIDATE_H
#define AP_HEADER_VALIDATE_H

#include "apr.h"
#include "apr_pools.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Verdict returned by the header field validation functions.
 */
typedef enum {
    /** Field conforms to the character whitelist and the length limit,
     *  and needed no modification. */
    AP_HDR_VALID = 0,
    /** Field conformed, but contained obs-fold line breaks which have
     *  been normalized to single spaces in the returned value. */
    AP_HDR_NORMALIZED,
    /** Field name contains a character outside the permitted set. */
    AP_HDR_INVALID_NAME,
    /** Field value contains a bare CR/LF or another control character
     *  outside the permitted set, allowing response splitting. */
    AP_HDR_INVALID_VALUE,
    /** Field exceeds the configured maximum length. */
    AP_HDR_TOO_LONG
} ap_header_validity_e;

/** Pass as the length limit to disable the length check. */
#define AP_HDR_NO_LIMIT ((apr_size_t)-1)

/**
 * Validate a response header field name against the HTTP token
 * (strict) or VCHAR/obs-text (lenient) character whitelist.
 * @param name    The header field name, NUL terminated.
 * @param strict  Non-zero to require RFC 7230 token characters; zero
 *                also permits VCHAR/obs-text as used with
 *                HttpProtocolOptions Unsafe.
 * @param max_len Maximum permitted name length in bytes, or
 *                AP_HDR_NO_LIMIT.
 * @param offset  On a non-successful verdict, set to the byte offset of
 *                the offending character, or to the string length when
 *                the limit was exceeded. May be NULL.
 * @return The validation verdict.
 */
AP_DECLARE(ap_header_validity_e) ap_header_validate_name(const char *name,
                                                         int strict,
                                                         apr_size_t max_len,
                                                         apr_size_t *offset);

/**
 * Validate a response header field value against the field content
 * whitelist (VCHAR, obs-text, SP and HT). A bare CR or LF is rejected;
 * an obs-fold (CRLF followed by SP or HT) is accepted and normalized
 * to a single space.
 * @param pool    Pool used to allocate the normalized value.
 * @param value   The header field value, NUL terminated.
 * @param max_len Maximum permitted value length in bytes (the
 *                normalized length is checked as well), or
 *                AP_HDR_NO_LIMIT.
 * @param newval  Set to the normalized value when AP_HDR_NORMALIZED is
 *                returned, otherwise left untouched. May be NULL.
 * @param offset  On a non-successful verdict, set to the byte offset of
 *                the offending character, or to the string length when
 *                the limit was exceeded. May be NULL.
 * @return The validation verdict.
 */
AP_DECLARE(ap_header_validity_e) ap_header_validate_value(apr_pool_t *pool,
                                                          const char *value,
                                                          apr_size_t max_len,
                                                          const char **newval,
                                                          apr_size_t *offset);

/**
 * Validate a complete response header field (name and value) in one
 * call. The name is judged first; on success the value is validated and
 * possibly normalized as described for ap_header_validate_value().
 * @param pool    Pool used to allocate the normalized value.
 * @param name    The header field name, NUL terminated.
 * @param value   The header field value, NUL terminated.
 * @param strict  Non-zero to require token characters in the name.
 * @param max_name_len Maximum permitted name length, or AP_HDR_NO_LIMIT.
 * @param max_value_len Maximum permitted value length, or AP_HDR_NO_LIMIT.
 * @param newval  Set to the normalized value when AP_HDR_NORMALIZED is
 *                returned, otherwise left untouched. May be NULL.
 * @param offset  On a non-successful verdict, set to the byte offset of
 *                the offending character or the exceeded length.
 *                May be NULL.
 * @return The validation verdict.
 */
AP_DECLARE(ap_header_validity_e) ap_header_validate_field(apr_pool_t *pool,
                                                          const char *name,
                                                          const char *value,
                                                          int strict,
                                                          apr_size_t max_name_len,
                                                          apr_size_t max_value_len,
                                                          const char **newval,
                                                          apr_size_t *offset);

#ifdef __cplusplus
}
#endif

#endif  /* !AP_HEADER_VALIDATE_H */
/** @} */
