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

#include "httpd.h"
#include "apr_strings.h"
#include "ap_header_validate.h"

static apr_pool_t *g_pool;

static void header_validate_setup(void)
{
    if (apr_pool_create(&g_pool, NULL) != APR_SUCCESS) {
        exit(1);
    }
}

static void header_validate_teardown(void)
{
    apr_pool_destroy(g_pool);
}

/*
 * Header field name whitelist
 *  case[0]: name, case[1]: strict flag, case[2]: expected verdict
 */
struct name_case {
    const char *name;
    int strict;
    ap_header_validity_e expected;
};

static const struct name_case name_cases[] = {
    { "",            1, AP_HDR_INVALID_NAME },
    { "Good-Name",   1, AP_HDR_VALID },
    { "x!#$%&'*+~",  1, AP_HDR_VALID },
    { "Bad Name",    1, AP_HDR_INVALID_NAME },
    { "X(Y)",        1, AP_HDR_INVALID_NAME },
    { "X\x01Y",      1, AP_HDR_INVALID_NAME },
    { "X\rY",        1, AP_HDR_INVALID_NAME },
    /* lenient mode permits obs-text in a name */
    { "caf\xc3\xa9", 0, AP_HDR_VALID },
    { "caf\xc3\xa9", 1, AP_HDR_INVALID_NAME },
};
static const size_t name_cases_len = sizeof(name_cases) /
                                     sizeof(name_cases[0]);

HTTPD_START_LOOP_TEST(name_whitelist, name_cases_len)
{
    const struct name_case *c = &name_cases[_i];
    ap_header_validity_e verdict;

    verdict = ap_header_validate_name(c->name, c->strict,
                                      AP_HDR_NO_LIMIT, NULL);
    ck_assert_int_eq(verdict, (int)c->expected);
}
END_TEST

/*
 * Header field value whitelist, newline handling and folding
 *  case[0]: value, case[1]: expected verdict, case[2]: normalized form
 *           (NULL when no normalization is expected)
 */
struct value_case {
    const char *value;
    ap_header_validity_e expected;
    const char *normalized;
};

static const struct value_case value_cases[] = {
    { "plain value",             AP_HDR_VALID,      NULL },
    { "",                        AP_HDR_VALID,      NULL },
    { "tab\there",               AP_HDR_VALID,      NULL },
    { "a\tb  c",                 AP_HDR_VALID,      NULL },
    { "caf\xc3\xa9",             AP_HDR_VALID,      NULL },
    { "a\rbare-cr",              AP_HDR_INVALID_VALUE, NULL },
    { "a\nbare-lf",              AP_HDR_INVALID_VALUE, NULL },
    { "a\r\nsplit: x",           AP_HDR_INVALID_VALUE, NULL },
    { "a\n\r mixed",             AP_HDR_INVALID_VALUE, NULL },
    { "a\r\r\n mixed",           AP_HDR_INVALID_VALUE, NULL },
    { "trailing\r\n",            AP_HDR_INVALID_VALUE, NULL },
    { "ctrl\x01",                AP_HDR_INVALID_VALUE, NULL },
    { "del\x7f",                 AP_HDR_INVALID_VALUE, NULL },
    { "fold\r\n space",          AP_HDR_NORMALIZED, "fold space" },
    { "fold\r\n\ttab",           AP_HDR_NORMALIZED, "fold tab" },
    { "fold\r\n \t ws",          AP_HDR_NORMALIZED, "fold ws" },
    { "two\r\n folds\r\n\tok",   AP_HDR_NORMALIZED, "two folds ok" },
};
static const size_t value_cases_len = sizeof(value_cases) /
                                      sizeof(value_cases[0]);

HTTPD_START_LOOP_TEST(value_whitelist_and_newlines, value_cases_len)
{
    const struct value_case *c = &value_cases[_i];
    const char *newval = NULL;
    apr_size_t offset = 0;
    ap_header_validity_e verdict;

    verdict = ap_header_validate_value(g_pool, c->value, AP_HDR_NO_LIMIT,
                                       &newval, &offset);
    ck_assert_int_eq(verdict, (int)c->expected);
    if (verdict == AP_HDR_NORMALIZED) {
        ck_assert_str_eq(newval, c->normalized);
    }
    else {
        ck_assert(newval == NULL);
    }
}
END_TEST

START_TEST(field_judges_name_before_value)
{
    const char *newval = NULL;
    apr_size_t offset = 0;
    ap_header_validity_e verdict;

    verdict = ap_header_validate_field(g_pool, "Bad Name", "a\r\nX: y", 1,
                                       AP_HDR_NO_LIMIT, AP_HDR_NO_LIMIT,
                                       &newval, &offset);
    ck_assert_int_eq(verdict, (int)AP_HDR_INVALID_NAME);
    ck_assert(newval == NULL);
}
END_TEST

START_TEST(length_limits_enforced)
{
    const char *newval;
    apr_size_t offset = 0;
    ap_header_validity_e verdict;

    newval = NULL;
    verdict = ap_header_validate_value(g_pool, "abcd", 3, &newval, &offset);
    ck_assert_int_eq(verdict, (int)AP_HDR_TOO_LONG);
    ck_assert_uint_eq(offset, (unsigned)4);

    newval = NULL;
    verdict = ap_header_validate_value(g_pool, "abc", 3, &newval, &offset);
    ck_assert_int_eq(verdict, (int)AP_HDR_VALID);

    verdict = ap_header_validate_name("abcd", 1, 3, &offset);
    ck_assert_int_eq(verdict, (int)AP_HDR_TOO_LONG);

    /* a normalized value is also bounded by the length limit */
    newval = NULL;
    verdict = ap_header_validate_value(g_pool, "ab\r\n cd", 5,
                                       &newval, &offset);
    ck_assert_int_eq(verdict, (int)AP_HDR_NORMALIZED);
    ck_assert_str_eq(newval, "ab cd");

    newval = NULL;
    verdict = ap_header_validate_value(g_pool, "abc\r\n d", 4,
                                       &newval, &offset);
    ck_assert_int_eq(verdict, (int)AP_HDR_TOO_LONG);
}
END_TEST

/*
 * Test Case Boilerplate
 */
HTTPD_BEGIN_TEST_CASE_WITH_FIXTURE(header_validate,
                                   header_validate_setup,
                                   header_validate_teardown)
#include "test/unit/header_validate.tests"
HTTPD_END_TEST_CASE
