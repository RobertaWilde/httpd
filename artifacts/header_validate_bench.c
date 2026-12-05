/* Standalone micro-benchmark for the response header validation API.
 * Not part of the httpd build; compiled directly against the tree.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "apr.h"
#include "apr_pools.h"
#include "apr_general.h"

#include "ap_config.h"
#include "ap_header_validate.h"

#define ITERATIONS 10000
#define BUDGET_MS  100.0

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1.0e6;
}

int main(void)
{
    apr_pool_t *pool;
    const char *name = "X-Test-Header";
    const char *samples[] = {
        "no-cache, no-store, must-revalidate",
        "text/html; charset=utf-8",
        "Mon, 07 Dec 2026 12:34:56 GMT",
        "Apache/2.5.1-dev (Unix) OpenSSL/3.5.5",
    };
    const char *folded = "line1\r\n line2\r\n\tline3";
    double start, elapsed;
    int i, rc = 0;
    apr_size_t nsamples = sizeof(samples) / sizeof(samples[0]);

    apr_initialize();
    atexit(apr_terminate);
    apr_pool_create(&pool, NULL);

    /* Correctness gate: boundary cases must give the expected verdict. */
    if (ap_header_validate_name("", 1, AP_HDR_NO_LIMIT, NULL)
            != AP_HDR_INVALID_NAME) rc = 1;
    if (ap_header_validate_name("Good-Name", 1, AP_HDR_NO_LIMIT, NULL)
            != AP_HDR_VALID) rc = 1;
    if (ap_header_validate_value(pool, "a\rb", AP_HDR_NO_LIMIT,
                                 NULL, NULL) != AP_HDR_INVALID_VALUE) rc = 1;
    if (ap_header_validate_value(pool, "a\nb", AP_HDR_NO_LIMIT,
                                 NULL, NULL) != AP_HDR_INVALID_VALUE) rc = 1;
    if (ap_header_validate_value(pool, "a\r\nb", AP_HDR_NO_LIMIT,
                                 NULL, NULL) != AP_HDR_INVALID_VALUE) rc = 1;
    {
        const char *nv = NULL;
        if (ap_header_validate_value(pool, folded, AP_HDR_NO_LIMIT,
                                     &nv, NULL) != AP_HDR_NORMALIZED
                || strcmp(nv, "line1 line2 line3") != 0) rc = 1;
    }
    if (ap_header_validate_value(pool, "abcd", 3, NULL, NULL)
            != AP_HDR_TOO_LONG) rc = 1;
    if (rc) {
        printf("bench: correctness failure(s)\n");
        return 1;
    }

    /* Performance gate: ITERATIONS full field validations. */
    start = now_ms();
    for (i = 0; i < ITERATIONS; ++i) {
        const char *newval = NULL;
        apr_size_t off = 0;
        ap_header_validity_e v;
        v = ap_header_validate_field(pool, name, samples[i % nsamples], 1,
                                     AP_HDR_NO_LIMIT, AP_HDR_NO_LIMIT,
                                     &newval, &off);
        if (v != AP_HDR_VALID) rc = 1;
    }
    elapsed = now_ms() - start;

    printf("header validation benchmark: %d field checks in %.3f ms "
           "(budget %.0f ms) -> %s\n",
           ITERATIONS, elapsed, BUDGET_MS,
           elapsed <= BUDGET_MS ? "PASS" : "FAIL");
    if (elapsed > BUDGET_MS) rc = 1;

    apr_pool_destroy(pool);
    return rc;
}
