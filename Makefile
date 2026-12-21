# dllpath's build: make, make check, make install PREFIX=...
#
# A mingw-w64 compiler builds a Windows program, whatever OS and environment
# it runs in: EXEEXT is .exe and UNICODE_FLAGS is -municode, either of which
# the command line or the environment overrides.  WERROR=1 makes every warning
# an error.
#
# SPDX-License-Identifier: Apache-2.0

CFLAGS ?= -O2
PREFIX ?= /usr/local

# The compiler's target says what it builds, not the OS variable, which a Nix
# build or a cross build leaves unset.  Every mingw-w64 GCC and clang has w64
# in its target (x86_64-w64-mingw32, x86_64-w64-windows-gnu,
# aarch64-w64-mingw32).
CC_TARGET := $(shell $(CC) $(CPPFLAGS) $(CFLAGS) -dumpmachine)
ifneq (,$(findstring -w64-,$(CC_TARGET)))
EXEEXT ?= .exe
# The program starts at wmain, which MinGW's startup code calls only with
# -municode.  Set UNICODE_FLAGS for a toolchain that starts wmain otherwise.
UNICODE_FLAGS ?= -municode
endif

WARNINGS = -std=c99 -pedantic -Wall -Wextra -Wshadow -Wstrict-prototypes \
           -Wmissing-prototypes -Wcast-qual -Wwrite-strings -Wvla \
           -Wconversion -Wsign-conversion
ifeq ($(WERROR),1)
WARNINGS += -Werror
endif
ALL_CFLAGS = $(WARNINGS) $(CPPFLAGS) $(CFLAGS)

LIB_SRC = src/pe.c src/cli.c
HEADERS = src/pe.h src/cli.h

all: dllpath$(EXEEXT)

dllpath$(EXEEXT): src/main.c $(LIB_SRC) $(HEADERS)
	$(CC) $(ALL_CFLAGS) $(UNICODE_FLAGS) $(LDFLAGS) -o $@ src/main.c $(LIB_SRC) $(LDLIBS)

test-dllpath$(EXEEXT): tests/test.c tests/fixture.c tests/fixture.h $(LIB_SRC) $(HEADERS)
	$(CC) $(ALL_CFLAGS) $(LDFLAGS) -o $@ tests/test.c tests/fixture.c $(LIB_SRC) $(LDLIBS)

# The program is built and run once too, so that main.c is compiled and the
# program starts.
check: test-dllpath$(EXEEXT) dllpath$(EXEEXT)
	./test-dllpath$(EXEEXT)
	./dllpath$(EXEEXT) --version

# libFuzzer, with clang.  Undefined behaviour aborts, so libFuzzer reports it
# as a crash instead of printing it and going on.
fuzz_parse: fuzz/fuzz_parse.c src/pe.c src/pe.h
	clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all $(WARNINGS) $(CPPFLAGS) -o $@ fuzz/fuzz_parse.c src/pe.c $(LDLIBS)

fuzz/corpus: test-dllpath$(EXEEXT)
	mkdir -p fuzz/corpus
	./test-dllpath$(EXEEXT) --corpus fuzz/corpus

fuzz: fuzz_parse fuzz/corpus

install: dllpath$(EXEEXT)
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 dllpath$(EXEEXT) $(DESTDIR)$(PREFIX)/bin/

clean:
	rm -rf dllpath$(EXEEXT) test-dllpath$(EXEEXT) fuzz_parse fuzz/corpus t-*

.PHONY: all check fuzz install clean
