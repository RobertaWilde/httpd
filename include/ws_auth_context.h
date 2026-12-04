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
 * @file ws_auth_context.h
 * @brief Explicit authentication context handed across a protocol upgrade.
 *
 * A WebSocket upgrade is one HTTP request, but the upgraded connection is
 * subsequently driven by the tunnel code.  The subject and the set of
 * permissions granted before the upgrade are therefore captured in a small
 * immutable-ish context, copied into the upgrade handoff, and checked again
 * at the upgrade point.  The structure is deliberately independent of
 * request_rec so that the transfer path can be measured and unit tested.
 */

#ifndef APACHE_WS_AUTH_CONTEXT_H
#define APACHE_WS_AUTH_CONTEXT_H

#include "ap_config.h"
#include "apr.h"
#include "apr_optional.h"
#include "apr_pools.h"
#include "apr_tables.h"
#include "apr_time.h"

#ifdef __cplusplus
extern "C" {
#endif

#define AP_WS_AUTH_CONTEXT_MAGIC    0x57534143u /* "WSAC" */
#define AP_WS_AUTH_CONTEXT_VERSION  1

/** One permission or authorization requirement visible to the upgrade. */
typedef struct ap_ws_auth_permission_t {
    /** Permission/requirement name, e.g. "Require user alice". */
    const char *name;
    /** Where the permission came from, e.g. "authz-core" or a provider. */
    const char *source;
} ap_ws_auth_permission_t;

/**
 * The authenticated principal and effective permission set at one side of
 * an upgrade.  Strings and the permission array are owned by @a pool.
 */
typedef struct ap_ws_auth_context_t {
    apr_uint32_t magic;
    int version;
    /** Unique id for this capture; repeated upgrade requests differ. */
    apr_uint64_t sequence;
    /** Authenticated user (request_rec.user), or NULL for anonymous. */
    const char *subject;
    /** Authentication mechanism actually used, e.g. "Basic". */
    const char *auth_type;
    /** Authentication realm/name, if configured. */
    const char *realm;
    /** Time at which this snapshot was taken. */
    apr_time_t captured_at;
    /** Time at which the credential/context expires; 0 means no expiry. */
    apr_time_t expires_at;
    /** Array of ap_ws_auth_permission_t. */
    apr_array_header_t *permissions;
} ap_ws_auth_context_t;

/**
 * Explicit before/after handoff carried from the HTTP upgrade request into
 * the upgraded tunnel/baton.  The two contexts are independently captured:
 * @a before is the pre-upgrade state and @a after is the revalidated state.
 */
typedef struct ap_ws_auth_handoff_t {
    ap_ws_auth_context_t *before;
    ap_ws_auth_context_t *after;
} ap_ws_auth_handoff_t;

/** Result of validating the pre/post-upgrade context handoff. */
typedef enum {
    AP_WS_AUTH_OK = 0,
    AP_WS_AUTH_INVALID_CONTEXT,
    AP_WS_AUTH_MISSING_CONTEXT,
    AP_WS_AUTH_MISSING_SUBJECT,
    AP_WS_AUTH_EXPIRED,
    AP_WS_AUTH_IDENTITY_CHANGED,
    AP_WS_AUTH_PERMISSION_REVOKED
} ap_ws_auth_result_t;

/** Create an empty context in @a pool. */
AP_DECLARE(ap_ws_auth_context_t *) ap_ws_auth_context_create(
    apr_pool_t *pool, apr_uint64_t sequence);

/** Deep-copy a context into @a pool, including all strings/permissions. */
AP_DECLARE(ap_ws_auth_context_t *) ap_ws_auth_context_dup(
    apr_pool_t *pool, const ap_ws_auth_context_t *context);

/** Set the principal fields.  NULL strings are preserved as NULL. */
AP_DECLARE(void) ap_ws_auth_context_set_identity(
    ap_ws_auth_context_t *context, const char *subject,
    const char *auth_type, const char *realm,
    apr_time_t captured_at, apr_time_t expires_at);

/** Append one permission, copying @a name and @a source into the pool. */
AP_DECLARE(ap_ws_auth_permission_t *) ap_ws_auth_context_add_permission(
    ap_ws_auth_context_t *context, const char *name, const char *source);

/** Return non-zero if @a context contains a permission named @a name. */
AP_DECLARE(int) ap_ws_auth_context_has_permission(
    const ap_ws_auth_context_t *context, const char *name);

/** Return non-zero if the context has an expiry and @a now is at/after it. */
AP_DECLARE(int) ap_ws_auth_context_is_expired(
    const ap_ws_auth_context_t *context, apr_time_t now);

/**
 * Validate the explicit before/after handoff at the upgrade point.
 *
 * @a before is the snapshot taken before the upgrade transition and @a after
 * is the fresh revalidation result.  Every permission in @a before must be
 * present in @a after; a missing permission represents revocation.
 */
AP_DECLARE(ap_ws_auth_result_t) ap_ws_auth_context_check_handoff(
    const ap_ws_auth_context_t *before,
    const ap_ws_auth_context_t *after,
    apr_time_t now);

/** Convert a validation result to the HTTP status the upgrade should use. */
AP_DECLARE(int) ap_ws_auth_result_http_status(ap_ws_auth_result_t result);

/** Human-readable, log-safe reason for a validation result. */
AP_DECLARE(const char *) ap_ws_auth_result_reason(
    ap_ws_auth_result_t result);

/**
 * Optional revalidation provider implemented by authentication/authorization
 * modules or test fixtures.  The callback receives the pre-upgrade snapshot
 * and returns a fresh @a after context.  Returning AP_WS_AUTH_OK with
 * @a *after == NULL asks the upgrade caller to use its built-in recheck.
 * Return any ap_ws_auth_result_t value other than AP_WS_AUTH_OK to reject.
 *
 * The @a request argument is a request_rec *; it is kept as void * here so
 * this low-level header does not need the full request declaration.
 */
APR_DECLARE_OPTIONAL_FN(int, ap_ws_auth_revalidate,
                        (void *request,
                         const ap_ws_auth_context_t *before,
                         ap_ws_auth_context_t **after,
                         const char **reason));

#ifdef __cplusplus
}
#endif

#endif /* APACHE_WS_AUTH_CONTEXT_H */
