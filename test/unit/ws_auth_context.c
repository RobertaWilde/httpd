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

#include "../httpdunit.h"

#include "apr_time.h"
#include "http_protocol.h"
#include "ws_auth_context.h"

#define WS_AUTH_PERF_ITERATIONS 10000
#define WS_AUTH_PERF_BUDGET_MS  100

static ap_ws_auth_context_t *make_context(apr_pool_t *pool,
                                           const char *subject,
                                           apr_time_t expires_at)
{
    ap_ws_auth_context_t *context = ap_ws_auth_context_create(pool, 1);

    ap_ws_auth_context_set_identity(context, subject, "Basic",
                                   "WebSocket Realm", apr_time_now(),
                                   expires_at);
    ap_ws_auth_context_add_permission(context, "Require user alice",
                                      "authz-core");
    ap_ws_auth_context_add_permission(context, "chat:read", "test-provider");
    ap_ws_auth_context_add_permission(context, "chat:write", "test-provider");
    return context;
}

START_TEST(test_ws_auth_context_dup_preserves_subject_and_permissions)
{
    apr_pool_t *pool;
    ap_ws_auth_context_t *original;
    ap_ws_auth_context_t *copy;

    apr_pool_create(&pool, NULL);
    original = make_context(pool, "alice", 0);
    copy = ap_ws_auth_context_dup(pool, original);

    ck_assert(copy != NULL);
    ck_assert_str_eq(copy->subject, "alice");
    ck_assert_str_eq(copy->auth_type, "Basic");
    ck_assert_str_eq(copy->realm, "WebSocket Realm");
    ck_assert_int_eq(copy->permissions->nelts, 3);
    ck_assert(ap_ws_auth_context_has_permission(copy, "chat:write"));
    ck_assert(!ap_ws_auth_context_has_permission(copy, "chat:admin"));

    apr_pool_destroy(pool);
}
END_TEST

START_TEST(test_ws_auth_context_rejects_missing_handoff)
{
    apr_pool_t *pool;
    ap_ws_auth_context_t *context;

    apr_pool_create(&pool, NULL);
    context = make_context(pool, "alice", 0);

    ck_assert_int_eq(ap_ws_auth_context_check_handoff(NULL, context,
                                                      apr_time_now()),
                    AP_WS_AUTH_MISSING_CONTEXT);
    ck_assert_int_eq(ap_ws_auth_context_check_handoff(context, NULL,
                                                      apr_time_now()),
                    AP_WS_AUTH_MISSING_CONTEXT);

    apr_pool_destroy(pool);
}
END_TEST

START_TEST(test_ws_auth_context_rejects_pre_upgrade_anonymous)
{
    apr_pool_t *pool;
    ap_ws_auth_context_t *before;
    ap_ws_auth_context_t *after;

    apr_pool_create(&pool, NULL);
    before = make_context(pool, NULL, 0);
    after = make_context(pool, "alice", 0);

    ck_assert_int_eq(ap_ws_auth_context_check_handoff(before, after,
                                                      apr_time_now()),
                    AP_WS_AUTH_MISSING_SUBJECT);
    ck_assert_int_eq(ap_ws_auth_result_http_status(
                         AP_WS_AUTH_MISSING_SUBJECT),
                     HTTP_UNAUTHORIZED);

    apr_pool_destroy(pool);
}
END_TEST

START_TEST(test_ws_auth_context_rejects_expired_credentials)
{
    apr_pool_t *pool;
    ap_ws_auth_context_t *before;
    ap_ws_auth_context_t *after;
    apr_time_t expired = apr_time_now() - APR_USEC_PER_SEC;

    apr_pool_create(&pool, NULL);
    before = make_context(pool, "alice", expired);
    after = ap_ws_auth_context_dup(pool, before);

    ck_assert(ap_ws_auth_context_is_expired(before, apr_time_now()));
    ck_assert_int_eq(ap_ws_auth_context_check_handoff(before, after,
                                                      apr_time_now()),
                    AP_WS_AUTH_EXPIRED);
    ck_assert_int_eq(ap_ws_auth_result_http_status(AP_WS_AUTH_EXPIRED),
                     HTTP_UNAUTHORIZED);

    apr_pool_destroy(pool);
}
END_TEST

START_TEST(test_ws_auth_context_rejects_changed_subject)
{
    apr_pool_t *pool;
    ap_ws_auth_context_t *before;
    ap_ws_auth_context_t *after;

    apr_pool_create(&pool, NULL);
    before = make_context(pool, "alice", 0);
    after = make_context(pool, "bob", 0);

    ck_assert_int_eq(ap_ws_auth_context_check_handoff(before, after,
                                                      apr_time_now()),
                    AP_WS_AUTH_IDENTITY_CHANGED);
    ck_assert_int_eq(ap_ws_auth_result_http_status(
                         AP_WS_AUTH_IDENTITY_CHANGED),
                     HTTP_FORBIDDEN);

    apr_pool_destroy(pool);
}
END_TEST

START_TEST(test_ws_auth_context_rejects_revoked_permission)
{
    apr_pool_t *pool;
    ap_ws_auth_context_t *before;
    ap_ws_auth_context_t *after;

    apr_pool_create(&pool, NULL);
    before = make_context(pool, "alice", 0);
    after = ap_ws_auth_context_create(pool, before->sequence);
    ap_ws_auth_context_set_identity(after, "alice", "Basic",
                                    "WebSocket Realm", apr_time_now(), 0);
    ap_ws_auth_context_add_permission(after, "Require user alice",
                                      "authz-core");
    ap_ws_auth_context_add_permission(after, "chat:read", "test-provider");

    ck_assert_int_eq(ap_ws_auth_context_check_handoff(before, after,
                                                      apr_time_now()),
                    AP_WS_AUTH_PERMISSION_REVOKED);
    ck_assert_int_eq(ap_ws_auth_result_http_status(
                         AP_WS_AUTH_PERMISSION_REVOKED),
                     HTTP_FORBIDDEN);

    apr_pool_destroy(pool);
}
END_TEST

START_TEST(test_ws_auth_context_accepts_unchanged_revalidated_set)
{
    apr_pool_t *pool;
    ap_ws_auth_context_t *before;
    ap_ws_auth_context_t *after;

    apr_pool_create(&pool, NULL);
    before = make_context(pool, "alice", 0);
    after = ap_ws_auth_context_dup(pool, before);

    ck_assert_int_eq(ap_ws_auth_context_check_handoff(before, after,
                                                      apr_time_now()),
                    AP_WS_AUTH_OK);
    ck_assert_int_eq(ap_ws_auth_result_http_status(AP_WS_AUTH_OK), OK);

    apr_pool_destroy(pool);
}
END_TEST

START_TEST(test_ws_auth_context_transfer_performance)
{
    apr_pool_t *pool;
    ap_ws_auth_context_t *base;
    ap_ws_auth_context_t *copy = NULL;
    apr_time_t start;
    apr_time_t end;
    long elapsed_ms;
    int i;

    apr_pool_create(&pool, NULL);
    base = make_context(pool, "alice", 0);

    start = apr_time_now();
    for (i = 0; i < WS_AUTH_PERF_ITERATIONS; i++) {
        copy = ap_ws_auth_context_dup(pool, base);
        ck_assert(copy != NULL);
    }
    end = apr_time_now();

    elapsed_ms = (long) ((end - start) / 1000);
    ck_assert_msg(elapsed_ms <= WS_AUTH_PERF_BUDGET_MS,
                  "10000 context transfers took %ld ms (budget %d ms)",
                  elapsed_ms, WS_AUTH_PERF_BUDGET_MS);

    apr_pool_destroy(pool);
}
END_TEST

/*
 * Test Case Boilerplate
 */
HTTPD_BEGIN_TEST_CASE(ws_auth_context)
#include "test/unit/ws_auth_context.tests"
HTTPD_END_TEST_CASE
