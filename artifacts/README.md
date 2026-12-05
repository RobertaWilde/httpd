# Header validation verification helpers

These files are verification tooling for the response header validation
change; they are not wired into the httpd build.

## Performance benchmark (`header_validate_bench.c`)

Runs 10,000 full `ap_header_validate_field()` checks and asserts the
100 ms budget, plus correctness cases for CR, LF, CRLF, folding and the
length limit. Build (from the source root, with the configured APR):

```
APR_CFLAGS=$($APR/bin/apr-1-config --cflags --includes)
gcc -std=c89 -O2 -D_GNU_SOURCE -DLINUX -D_REENTRANT \
    -I include -I server -I os/unix $APR_CFLAGS \
    -o hv_bench artifacts/header_validate_bench.c \
    server/header_validate.c artifacts/bench_scan_shim.c \
    $APR/lib/libapr-1.a -lpthread -luuid -lcrypt -lrt
./hv_bench
```

Observed result: 10,000 checks in ~0.1-0.5 ms (budget 100 ms), PASS.

`bench_scan_shim.c` supplies the three `ap_scan_http_*` character
classifiers backed by the same generated 256-entry `test_char_table`,
so the benchmark links without the rest of libmain.

## Unit tests (`test/unit/header_validate.c`)

The in-tree unit test follows the httpdunit/libcheck style and is built
by `make check-unittests` when libcheck is available. In this environment
libcheck could not be installed, so the test was additionally compiled
and run against a minimal Check-compatible shim (kept outside the tree);
all name/value/newline/fold/length cases pass there as well.
