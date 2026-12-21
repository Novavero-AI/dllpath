# dllpath's build: make, make check, make install PREFIX=...
#
# EXEEXT is .exe for Windows: set it where the environment does not say
# OS=Windows_NT, as in a Nix build.  WERROR=1 makes every warning an error.
#
# SPDX-License-Identifier: Apache-2.0

CC ?= cc
CFLAGS ?= -O2
PREFIX ?= /usr/local
ifeq ($(OS),Windows_NT)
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
ALL_CFLAGS = $(WARNINGS) $(CFLAGS)

LIB_SRC = src/pe.c src/cli.c
HEADERS = src/pe.h src/cli.h

all: dllpath$(EXEEXT)

dllpath$(EXEEXT): src/main.c $(LIB_SRC) $(HEADERS)
	$(CC) $(ALL_CFLAGS) $(UNICODE_FLAGS) $(LDFLAGS) -o $@ src/main.c $(LIB_SRC)

test-dllpath$(EXEEXT): tests/test.c tests/fixture.c tests/fixture.h $(LIB_SRC) $(HEADERS)
	$(CC) $(ALL_CFLAGS) $(LDFLAGS) -o $@ tests/test.c tests/fixture.c $(LIB_SRC)

check: test-dllpath$(EXEEXT)
	./test-dllpath$(EXEEXT)

# libFuzzer, with clang.  Undefined behaviour aborts, so libFuzzer reports it
# as a crash instead of printing it and going on.
fuzz_parse: fuzz/fuzz_parse.c src/pe.c src/pe.h
	clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all $(WARNINGS) -o $@ fuzz/fuzz_parse.c src/pe.c

fuzz/corpus: test-dllpath$(EXEEXT)
	mkdir -p fuzz/corpus
	./test-dllpath$(EXEEXT) --corpus fuzz/corpus

fuzz: fuzz_parse fuzz/corpus

install: dllpath$(EXEEXT)
	mkdir -p $(DESTDIR)$(PREFIX)/bin
	cp dllpath$(EXEEXT) $(DESTDIR)$(PREFIX)/bin/

clean:
	rm -rf dllpath$(EXEEXT) test-dllpath$(EXEEXT) fuzz_parse fuzz/corpus t-*

.PHONY: all check fuzz install clean
