# dllpath

`dllpath` writes the absolute path of each DLL a Windows program imports into
the program itself, so it loads exactly those DLLs from wherever it is started.
It is the Windows counterpart of an ELF RUNPATH or a Mach-O install name, for
package managers that keep each package in a store path of its own, as Nix
does.

A package set's fixup phase runs it on each program and DLL a build
produces.

## How it works

A linker writes each imported DLL by its bare name, which Windows looks up
through a search order. A store path is longer than that name, and a binary
cannot grow a string in place: code reaches the data behind it by fixed
addresses that nothing records. So the room is reserved when the program is
linked, and dllpath fills it in afterwards.

1. GNU ld, given `--enable-dllpath-section`, pads each imported DLL name,
   static and delay-loaded, to a fixed size (`--dllpath-size=N`, 301 bytes by
   default) and records each slot in a `.dllpath` section.
2. dllpath reads the program's import and delay import tables, overwrites each
   slot with the DLL's absolute path, and updates the PE checksum if its field
   is not zero, as it is where the linker wrote one. Nothing moves and no
   other byte changes, so a rewrite is reproducible.
3. Windows then loads each DLL from the path the program names: from any
   directory, and through a link to the program.

## What it needs

A program linked with `--enable-dllpath-section`, an option of a GNU ld that
carries the change credited below. A file linked without the section has no
slots. `--list` shows its imports with `none` for the slot, and `--replace`
and `--revert` refuse it, exit 1 and write nothing.

## Usage

```console
> dllpath --list hello.exe
section	3	301
static	slot	hello.dll	hello.dll
static	slot	KERNEL32.dll	KERNEL32.dll
delayed	slot	extra.dll	extra.dll
> dllpath --replace hello.dll 'C:\nix\store\...-hello\bin\hello.dll' hello.exe
```

`--list` prints the section's format version and slot size, or `section none`
for a file linked without one, then one line per import: its kind (`static`
or `delayed`), whether it has a slot (`slot` or `none`), the name it was
linked as, and the name it holds now, separated by tabs.

`--replace NAME PATH`, repeatable, writes PATH into the slot of each import
linked as NAME. PATH must be ASCII, since the loader reads an import name in
the process's code page, and absolute with a drive letter, end in NAME, fit
the slot and stay within the loader's limit of 260 bytes with the
terminating NUL. Its parts are separated by `/` or `\`, in any mix, and
written with `\` only (`C:/nix/store/x/bin/hello.dll` is written as
`C:\nix\store\x\bin\hello.dll`). dllpath refuses a path with a `.` or `..`
part, a part that ends in a period or a space (Windows drops it), two
separators in a row, or a separator at its end, and the `\\?\` prefix, which
no path within the loader's limit needs. It refuses a relative path, and one
rooted on the current drive (`\nix\store\...`): Windows resolves those
against the current directory or drive of the process, not the directory of
the program, so the DLL a program loaded would depend on where it was started
from.

`--revert NAME`, repeatable, writes back the name the import was linked
with, in the linker's spelling, undoing any path. Once every import is
reverted, the file is byte for byte what the linker wrote. `--replace` and
`--revert` may be mixed in one call, naming each DLL once.

```console
> dllpath --revert hello.dll hello.exe
```

`--` ends the options, so a FILE may be named like one.

dllpath refuses the whole file, changing nothing, if any `--replace` or
`--revert` cannot be done, refuses a signed file (sign after dllpath), and
refuses a file larger than 2 GiB, which no PE image is. It opens the file for
writing only if a byte changes, and writes only the bytes that changed, so an
operation that finds its slot as it would write it succeeds on a read-only
file. The PE checksum is set to the file's whenever its field is not zero, so
a stale one is repaired even where no slot changes.

[The `.dllpath` section](docs/reference/dllpath-section.md) describes the
section and what dllpath checks before it writes.

## Building

`make`, `make check` and `make install PREFIX=...` with any C99 compiler.
A mingw-w64 compiler, recognised by its target, builds `dllpath.exe`, which
starts at `wmain`, as MinGW calls it with `-municode`; `EXEEXT` and
`UNICODE_FLAGS` replace the extension and that flag for another toolchain.
`make check` builds and runs the program and its tests. `make fuzz` builds a
libFuzzer target with clang.

[CONTRIBUTING.md](CONTRIBUTING.md) lists the checks a change passes.

## Credits

dllpath is built on [fixPath](https://github.com/nixcloud/fixPath) by
Joachim Schiele: the idea of having the linker reserve room for each DLL name,
the section format dllpath's extends, and the GNU ld change the linker side is
ported from ([nixcloud/binutils-gdb](https://github.com/nixcloud/binutils-gdb/tree/ld-fixpath),
branch `ld-fixpath`). Joachim maintains dllpath.

## License

dllpath is licensed under the [Apache License 2.0](LICENSE).
