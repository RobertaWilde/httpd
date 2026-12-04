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
#include "http_protocol.h"
#include "ws_auth_context.h"

#define AP_WS_AUTH_INITIAL_PERMISSIONS 8

AP_DECLARE(ap_ws_auth_context_t *) ap_ws_auth_context_create(
    apr_pool_t *pool, apr_uint64_t sequence)
{
    ap_ws_auth_context_t *context;

    context = apr_pcalloc(pool, sizeof(*context));
    context->magic = AP_WS_AUTH_CONTEXT_MAGIC;
    context->version = AP_WS_AUTH_CONTEXT_VERSION;
    context->sequence = sequence;
    context->permissions = apr_array_make(pool,
                                          AP_WS_AUTH_INITIAL_PERMISSIONS,
                                          sizeof(ap_ws_auth_permission_t));
    return context;
}

AP_DECLARE(ap_ws_auth_context_t *) ap_ws_auth_context_dup(
    apr_pool_t *pool, const ap_ws_auth_context_t *context)
{
    ap_ws_auth_context_t *copy;
    int i;

    if (context == NULL) {
        return NULL;
    }

    copy = ap_ws_auth_context_create(pool, context->sequence);
    ap_ws_auth_context_set_identity(copy, context->subject,
                                   context->auth_type, context->realm,
                                   context->captured_at,
                                   context->expires_at);

    if (context->permissions != NULL) {
        for (i = 0; i < context->permissions->nelts; i++) {
            ap_ws_auth_permission_t *permission =
                &APR_ARRAY_IDX(context->permissions, i,
                               ap_ws_auth_permission_t);
            ap_ws_auth_context_add_permission(copy, permission->name,
                                              permission->source);
        }
    }

    return copy;
}

AP_DECLARE(void) ap_ws_auth_context_set_identity(
    ap_ws_auth_context_t *context, const char *subject,
    const char *auth_type, const char *realm,
    apr_time_t captured_at, apr_time_t expires_at)
{
    if (context == NULL) {
        return;
    }

    context->subject = subject ? apr_pstrdup(context->permissions->pool,
                                             subject) : NULL;
    context->auth_type = auth_type
        ? apr_pstrdup(context->permissions->pool, auth_type) : NULL;
    context->realm = realm
        ? apr_pstrdup(context->permissions->pool, realm) : NULL;
    context->captured_at = captured_at;
    context->expires_at = expires_at;
}

AP_DECLARE(ap_ws_auth_permission_t *) ap_ws_auth_context_add_permission(
    ap_ws_auth_context_t *context, const char *name, const char *source)
{
    ap_ws_auth_permission_t *permission;

    if (context == NULL || context->permissions == NULL || name == NULL) {
        return NULL;
    }

    permission = (ap_ws_auth_permission_t *)
        apr_array_push(context->permissions);
    permission->name = apr_pstrdup(context->permissions->pool, name);
    permission->source = source
        ? apr_pstrdup(context->permissions->pool, source) : NULL;
    return permission;
}

AP_DECLARE(int) ap_ws_auth_context_has_permission(
    const ap_ws_auth_context_t *context, const char *name)
{
    int i;

    if (context == NULL || context->permissions == NULL || name == NULL) {
        return 0;
    }

    for (i = 0; i < context->permissions->nelts; i++) {
        ap_ws_auth_permission_t *permission =
            &APR_ARRAY_IDX(context->permissions, i,
                           ap_ws_auth_permission_t);
        if (permission->name != NULL && strcmp(permission->name, name) == 0) {
            return 1;
        }
    }
    return 0;
}

AP_DECLARE(int) ap_ws_auth_context_is_expired(
    const ap_ws_auth_context_t *context, apr_time_t now)
{
    return context != NULL && context->expires_at != 0
           && now >= context->expires_at;
}

AP_DECLARE(ap_ws_auth_result_t) ap_ws_auth_context_check_handoff(
    const ap_ws_auth_context_t *before,
    const ap_ws_auth_context_t *after,
    apr_time_t now)
{
    int i;

    if (before == NULL || after == NULL) {
        return AP_WS_AUTH_MISSING_CONTEXT;
    }
    if (before->magic != AP_WS_AUTH_CONTEXT_MAGIC
        || before->version != AP_WS_AUTH_CONTEXT_VERSION
        || after->magic != AP_WS_AUTH_CONTEXT_MAGIC
        || after->version != AP_WS_AUTH_CONTEXT_VERSION) {
        return AP_WS_AUTH_INVALID_CONTEXT;
    }

    if (before->subject == NULL || before->subject[0] == '\0') {
        return AP_WS_AUTH_MISSING_SUBJECT;
    }
    if (ap_ws_auth_context_is_expired(before, now)
        || ap_ws_auth_context_is_expired(after, now)) {
        return AP_WS_AUTH_EXPIRED;
    }
    if (after->subject == NULL || after->subject[0] == '\0'
        || strcmp(before->subject, after->subject) != 0) {
        return AP_WS_AUTH_IDENTITY_CHANGED;
    }

    if (before->permissions != NULL) {
        for (i = 0; i < before->permissions->nelts; i++) {
            ap_ws_auth_permission_t *permission =
                &APR_ARRAY_IDX(before->permissions, i,
                               ap_ws_auth_permission_t);
            if (permission->name != NULL
                && !ap_ws_auth_context_has_permission(after,
                                                      permission->name)) {
                return AP_WS_AUTH_PERMISSION_REVOKED;
            }
        }
    }

    return AP_WS_AUTH_OK;
}

AP_DECLARE(int) ap_ws_auth_result_http_status(ap_ws_auth_result_t result)
{
    switch (result) {
    case AP_WS_AUTH_OK:
        return OK;
    case AP_WS_AUTH_INVALID_CONTEXT:
        return HTTP_BAD_REQUEST;
    case AP_WS_AUTH_MISSING_CONTEXT:
    case AP_WS_AUTH_MISSING_SUBJECT:
    case AP_WS_AUTH_EXPIRED:
        return HTTP_UNAUTHORIZED;
    case AP_WS_AUTH_IDENTITY_CHANGED:
    case AP_WS_AUTH_PERMISSION_REVOKED:
        return HTTP_FORBIDDEN;
    }
    return HTTP_INTERNAL_SERVER_ERROR;
}

AP_DECLARE(const char *) ap_ws_auth_result_reason(
    ap_ws_auth_result_t result)
{
    switch (result) {
    case AP_WS_AUTH_OK:
        return "WebSocket authentication context verified";
    case AP_WS_AUTH_INVALID_CONTEXT:
        return "invalid WebSocket authentication context";
    case AP_WS_AUTH_MISSING_CONTEXT:
        return "missing WebSocket authentication context";
    case AP_WS_AUTH_MISSING_SUBJECT:
        return "WebSocket upgrade has no authenticated subject";
    case AP_WS_AUTH_EXPIRED:
        return "WebSocket authentication context expired";
    case AP_WS_AUTH_IDENTITY_CHANGED:
        return "WebSocket authenticated subject changed during upgrade";
    case AP_WS_AUTH_PERMISSION_REVOKED:
        return "WebSocket permission was revoked before upgrade";
    }
    return "WebSocket authentication context check failed";
}
