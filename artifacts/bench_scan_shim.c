/* Standalone shim providing the three character-class scanners that
 * header_validate.c uses, backed by the same generated 256-entry
 * test_char_table as the httpd build. Only used by the benchmark.
 */
#include "apr.h"
#include "httpd.h"
#include "test_char.h"

AP_DECLARE(const char *) ap_scan_http_field_content(const char *ptr)
{
    for ( ; !TEST_CHAR(*ptr, T_HTTP_CTRLS); ++ptr) ;
    return ptr;
}

AP_DECLARE(const char *) ap_scan_http_token(const char *ptr)
{
    for ( ; !TEST_CHAR(*ptr, T_HTTP_TOKEN_STOP); ++ptr) ;
    return ptr;
}

AP_DECLARE(const char *) ap_scan_vchar_obstext(const char *ptr)
{
    for ( ; TEST_CHAR(*ptr, T_VCHAR_OBSTEXT); ++ptr) ;
    return ptr;
}
