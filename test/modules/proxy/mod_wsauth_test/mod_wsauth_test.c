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

#include <string.h>

#include "httpd.h"
#include "http_config.h"
#include "http_log.h"
#include "ws_auth_context.h"

module AP_MODULE_DECLARE_DATA wsauth_test_module;

AP_DECLARE(int) ap_ws_auth_revalidate(void *request,
                                     const ap_ws_auth_context_t *before,
                                     ap_ws_auth_context_t **after_out,
                                     const char **reason_out)
{
    request_rec *r = (request_rec *) request;
    const char *mode;
    ap_ws_auth_context_t *after;
    int i;

    mode = apr_table_get(r->headers_in, "X-WSAuth-Test-Mode");
    if (mode == NULL) {
        mode = "inherit";
    }

    if (strcmp(mode, "expired") == 0) {
        after = ap_ws_auth_context_dup(r->pool, before);
        after->expires_at = apr_time_now() - APR_USEC_PER_SEC;
        *after_out = after;
        if (reason_out != NULL) {
            *reason_out = "test authentication context is expired";
        }
        return AP_WS_AUTH_OK;
    }

    if (strcmp(mode, "revoked") == 0) {
        if (reason_out != NULL) {
            *reason_out = "test authorization provider revoked chat:write";
        }
        return AP_WS_AUTH_PERMISSION_REVOKED;
    }

    if (strcmp(mode, "revoked-set") == 0) {
        after = ap_ws_auth_context_create(r->pool, before->sequence);
        ap_ws_auth_context_set_identity(after, before->subject,
                                        before->auth_type, before->realm,
                                        apr_time_now(), 0);
        for (i = 0; i < before->permissions->nelts; i++) {
            ap_ws_auth_permission_t *permission =
                &APR_ARRAY_IDX(before->permissions, i,
                               ap_ws_auth_permission_t);
            if (i == 0) {
                continue;
            }
            ap_ws_auth_context_add_permission(after, permission->name,
                                              permission->source);
        }
        *after_out = after;
        return AP_WS_AUTH_OK;
    }

    if (strcmp(mode, "identity") == 0) {
        after = ap_ws_auth_context_create(r->pool, before->sequence);
        ap_ws_auth_context_set_identity(after, "intruder",
                                        before->auth_type, before->realm,
                                        apr_time_now(), 0);
        for (i = 0; i < before->permissions->nelts; i++) {
            ap_ws_auth_permission_t *permission =
                &APR_ARRAY_IDX(before->permissions, i,
                               ap_ws_auth_permission_t);
            ap_ws_auth_context_add_permission(after, permission->name,
                                              permission->source);
        }
        *after_out = after;
        return AP_WS_AUTH_OK;
    }

    if (strcmp(mode, "builtin") == 0) {
        *after_out = NULL;
        return AP_WS_AUTH_OK;
    }

    *after_out = ap_ws_auth_context_dup(r->pool, before);
    return AP_WS_AUTH_OK;
}

static void wsauth_test_register_hooks(apr_pool_t *p)
{
    APR_REGISTER_OPTIONAL_FN(ap_ws_auth_revalidate);
}

AP_DECLARE_MODULE(wsauth_test) = {
    STANDARD20_MODULE_STUFF,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    wsauth_test_register_hooks
};
