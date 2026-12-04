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

#include "apr_strings.h"

#include "httpd.h"
#include "http_config.h"
#include "http_core.h"
#include "http_log.h"
#include "http_protocol.h"
#include "http_request.h"
#include "ws_auth_context.h"
#include "ws_auth_upgrade.h"

#undef APLOG_MODULE_INDEX
#define APLOG_MODULE_INDEX AP_CORE_MODULE_INDEX

static apr_uint64_t ws_auth_upgrade_sequence;

static void ws_auth_collect_permissions(request_rec *r,
                                        ap_ws_auth_context_t *context)
{
    APR_OPTIONAL_FN_TYPE(authz_requirement_list) *list_fn;
    apr_array_header_t *requirements;
    int i;

    list_fn = APR_RETRIEVE_OPTIONAL_FN(authz_requirement_list);
    if (list_fn == NULL) {
        return;
    }

    requirements = list_fn(r, r->pool);
    for (i = 0; i < requirements->nelts; i++) {
        const char *requirement = APR_ARRAY_IDX(requirements, i, const char *);
        ap_ws_auth_context_add_permission(context, requirement, "authz-core");
    }
}

static ap_ws_auth_context_t *ws_auth_capture(request_rec *r,
                                             apr_uint64_t sequence)
{
    ap_ws_auth_context_t *context =
        ap_ws_auth_context_create(r->pool, sequence);
    const char *auth_type = r->ap_auth_type ? r->ap_auth_type
                                            : ap_auth_type(r);
    const char *realm = ap_auth_name(r);

    ap_ws_auth_context_set_identity(context, r->user, auth_type, realm,
                                    apr_time_now(), 0);
    ws_auth_collect_permissions(r, context);
    return context;
}

static int ws_auth_default_recheck(request_rec *r,
                                  ap_ws_auth_context_t *before,
                                  ap_ws_auth_context_t **after_out)
{
    int status;

    status = ap_run_check_user_id(r);
    if (ap_is_HTTP_ERROR(status)) {
        return status;
    }

    status = ap_run_auth_checker(r);
    if (ap_is_HTTP_ERROR(status)) {
        return status;
    }

    *after_out = ws_auth_capture(r, before->sequence);
    return OK;
}

static int ws_auth_unauthorized_challenge(request_rec *r,
                                         ap_ws_auth_result_t result)
{
    if (ap_ws_auth_result_http_status(result) == HTTP_UNAUTHORIZED
        && ap_auth_type(r) != NULL) {
        ap_note_auth_failure(r);
    }
    return ap_ws_auth_result_http_status(result);
}

AP_DECLARE(int) ap_ws_auth_upgrade_check(request_rec *r, int enabled,
                                        int recheck,
                                        ap_ws_auth_handoff_t **handoff_out)
{
    ap_ws_auth_handoff_t *handoff;
    ap_ws_auth_context_t *before;
    ap_ws_auth_context_t *after = NULL;
    APR_OPTIONAL_FN_TYPE(ap_ws_auth_revalidate) *revalidate_fn;
    const char *provider_reason = NULL;
    ap_ws_auth_result_t result;
    apr_time_t now;
    int status;

    *handoff_out = NULL;
    if (!enabled) {
        return OK;
    }

    ws_auth_upgrade_sequence++;
    before = ws_auth_capture(
        r, ((apr_uint64_t) apr_time_now() << 1)
           | ws_auth_upgrade_sequence);

    handoff = apr_pcalloc(r->pool, sizeof(*handoff));
    handoff->before = before;

    revalidate_fn = APR_RETRIEVE_OPTIONAL_FN(ap_ws_auth_revalidate);
    if (recheck && revalidate_fn != NULL) {
        status = revalidate_fn((void *) r, before, &after,
                               &provider_reason);
        if (status != AP_WS_AUTH_OK) {
            result = (ap_ws_auth_result_t) status;
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10711)
                          "WebSocket upgrade authentication revalidation "
                          "failed for sequence %" APR_UINT64_T_FMT ": %s",
                          before->sequence,
                          provider_reason ? provider_reason
                                          : ap_ws_auth_result_reason(result));
            return ws_auth_unauthorized_challenge(r, result);
        }
    }

    if (after == NULL) {
        if (!recheck) {
            after = ap_ws_auth_context_dup(r->pool, before);
        }
        else {
            status = ws_auth_default_recheck(r, before, &after);
            if (ap_is_HTTP_ERROR(status)) {
                return status;
            }
        }
    }

    handoff->after = after;
    now = apr_time_now();
    result = ap_ws_auth_context_check_handoff(before, after, now);
    if (result != AP_WS_AUTH_OK) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, APLOGNO(10712)
                      "WebSocket upgrade denied for sequence %"
                      APR_UINT64_T_FMT " (subject %s): %s",
                      before->sequence,
                      before->subject ? before->subject : "(anonymous)",
                      ap_ws_auth_result_reason(result));
        return ws_auth_unauthorized_challenge(r, result);
    }

    ap_log_rerror(APLOG_MARK, APLOG_TRACE2, 0, r,
                  "WebSocket auth context inherited for sequence %"
                  APR_UINT64_T_FMT ": subject=%s permissions=%d",
                  before->sequence,
                  before->subject ? before->subject : "(anonymous)",
                  before->permissions ? before->permissions->nelts : 0);

    *handoff_out = handoff;
    return OK;
}
