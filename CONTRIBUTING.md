# Contributing to dllpath

Bug reports, questions and pull requests are welcome. Use
[GitHub issues](https://github.com/Novavero-AI/dllpath/issues) for bugs and
questions. Planned work is on the
[Nova roadmap](https://github.com/orgs/Novavero-AI/projects/1).

## Reporting a bug

Search the existing issues first. Include:

- the output of `dllpath --version`, and your operating system
- the command you ran, and the smallest PE file that reproduces the problem,
  or the `dllpath --list` output for it
- the full output, and what you expected

## Reporting a security issue

Do not open a public issue for a vulnerability. [SECURITY.md](SECURITY.md)
says how to report it privately.

## Submitting a pull request

Run the checks CI runs before you push. `make check` builds `dllpath` and
`test-dllpath`, runs the tests and starts the program; `WERROR=1` makes every
warning an error, as CI does, and `CC` selects the compiler. `make` does not
see a change of flags, so run `make clean` between builds that differ:

```console
$ make CC=gcc WERROR=1 check
$ make clean
$ make CC=clang WERROR=1 check
```

Under AddressSanitizer and UndefinedBehaviorSanitizer, with clang:

```console
$ make clean
$ make CC=clang WERROR=1 \
    CFLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer" \
    LDFLAGS="-fsanitize=address,undefined" check
```

MemorySanitizer finds reads of memory that was never written. It runs on
Linux with clang:

```console
$ make clean
$ make CC=clang WERROR=1 \
    CFLAGS="-O1 -g -fsanitize=memory -fsanitize-memory-track-origins=2 -fno-omit-frame-pointer" \
    LDFLAGS="-fsanitize=memory" check
```

The static analyzers, GCC's and clang's:

```console
$ make clean
$ make CC=gcc WERROR=1 CFLAGS="-O1 -fanalyzer" all test-dllpath
$ clang -std=c99 --analyze -Xclang -analyzer-werror -Xanalyzer -analyzer-output=text \
    src/pe.c src/cli.c src/main.c tests/test.c tests/fixture.c
```

The fuzz target is a libFuzzer program for the parser and the slot writer,
built with LLVM's clang (Apple's clang lacks the fuzzer runtime). `make fuzz`
builds it with the seed corpus under `fuzz/corpus`:

```console
$ make fuzz
$ ./fuzz_parse -max_total_time=60 -timeout=25 fuzz/corpus
```

On Windows, CI builds and tests with the MinGW-w64 GCC of MSYS2's MINGW64
environment, which links against `msvcrt`.

CI runs all of these, and also actionlint on the workflows and CodeQL. A
nightly run fuzzes the parser for thirty minutes from the corpus earlier runs
kept. Its last job, CI passed, is the check `main` requires.

- Keep each pull request to one change, written as [Code style](#code-style)
  says. Pull requests are rebase-merged through the merge queue, so each
  commit lands on `main` as written and builds and passes the tests on its
  own.
- Write commit subjects as `Area: summary`, with an area such as `Parser`,
  `CLI`, `Build`, `Tests`, `Docs` or `CI`.
- A fix comes with a test that fails without it, and new behaviour comes with
  tests of it. A crash the fuzzer finds becomes a test on an image
  `tests/fixture.c` builds.
- Document what dllpath writes or refuses in
  [docs/reference/dllpath-section.md](docs/reference/dllpath-section.md), and
  a command line change in `usage_text` in `src/cli.c`, which `--help` prints,
  and in the README's Usage section.
- Add an entry to [CHANGELOG.md](CHANGELOG.md), under a heading for the release
  it ships in, for a change a user of the program can see.
- CI checks workflow files with actionlint.

## Code style

### C

- **Strict C99.** The C in `src/`, `tests/` and `fuzz/` is C99 and compiles
  without warnings under the `WARNINGS` the `Makefile` sets, which CI makes
  errors. Code for one OS sits under its preprocessor test, and a Windows
  branch uses the Win32 API and standard C headers.
- **Layout.** GNU style, as the existing code is written: the return type on
  the line above a function's name, a space before a call's parenthesis, and
  braces on their own lines. C follows the layout of the file it is in.
- **No undefined behaviour.** No null pointer goes to a standard library
  function, even with a length of zero (`memcpy`, `memcmp`, `memset`). Size
  arithmetic is checked for overflow before it allocates or indexes, signed
  arithmetic never overflows, and a read of the image is checked against the
  image's size first.
- **Invariants abort, failures return.** A broken invariant is a defect in
  dllpath and aborts, as `INVARIANT` in `src/pe.c` does in every build. A fault
  of the file or the command line, an allocation or a system call is a return
  value the caller checks, with a message that says what is wrong.
- **Release what you acquire.** Every allocation and handle is released on
  every path, failure paths included.
- **Names for meaning.** A value with domain meaning, such as a limit or a
  size, is a named constant with a comment saying why it has that value.
- **Comments say why.** A comment says why, or what the code cannot show: a
  format constraint or why the obvious way is wrong. It is in the present
  tense and carries no history, issue numbers or line numbers. A comment that
  restates the code is removed.
- **Each source file** opens with a comment saying what it holds and the line
  `SPDX-License-Identifier: Apache-2.0`.
- **ASCII only** in source, docs and workflows.

## Documentation

- Docs describe `main` as it is and carry no history, issue numbers or line
  numbers.
- Reference pages go in `docs/reference/`.
- Links within the repository are relative.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
